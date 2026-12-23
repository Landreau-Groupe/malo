use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::check::{MAX_SCAN_FILE_BYTES, StagedFile, run_check, run_check_staged_blobs};
use malo_core::error::{MaloError, Result};
use malo_core::init::{HOOK_REL_PATH, InitProfile, TargetKind, apply_init_with, plan_init};
use malo_os::fs_safe::write_repo_file_atomic_nofollow;

use crate::cli::{CheckArgs, CheckFormat, InitArgs, ProfileArg};
use crate::context::{AppContext, EXIT_OK, safe_disp, safe_err};

const MAX_GIT_STAGED_BYTES: u64 = 2 * 1024 * 1024;

fn parse_targets(raw: &str) -> Result<Vec<TargetKind>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "all" {
        return Ok(TargetKind::all().to_vec());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let kind = match part.trim() {
            "agents" => TargetKind::Agents,
            "claude" => TargetKind::Claude,
            "gemini" => TargetKind::Gemini,
            "cursor" => TargetKind::Cursor,
            "copilot" => TargetKind::Copilot,
            other => {
                return Err(MaloError::Config(format!(
                    "cible --targets invalide '{other}' (attendu : all ou liste séparée par virgules parmi agents,claude,gemini,cursor,copilot)"
                )));
            }
        };
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    Ok(out)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo init`"
)]
pub fn run_init(ctx: &AppContext, args: &InitArgs) -> Result<i32> {
    let targets = parse_targets(&args.targets)?;
    let profile = match args.profile {
        ProfileArg::Standard => InitProfile::Standard,
        ProfileArg::Strict => InitProfile::Strict,
    };
    let plan = plan_init(&args.dir, &targets, profile, args.install_hook)?;

    println!(
        "malo init ({}) : {} stack(s) détectée(s), {} fichier(s) planifié(s).",
        if args.dry_run { "dry-run" } else { "écriture" },
        plan.stacks.len(),
        plan.writes.len()
    );
    for st in &plan.stacks {
        println!("  stack : {} ({})", st.name, st.evidence);
    }
    for w in &plan.writes {
        println!("  [{}] {}", w.action, w.rel_path);
    }
    if args.install_hook && !plan.writes.iter().any(|w| w.rel_path == HOOK_REL_PATH) {
        eprintln!(
            "AVERTISSEMENT : hook pre-commit non installé (dossier `.git/` réel absent ou worktree détecté)."
        );
    }
    if args.dry_run {
        println!("Aucune modification effectuée (--dry-run).");
        return Ok(EXIT_OK);
    }

    // Preserve standard repo readability (`0644`/`0755`) for shared governance files & Git hooks.
    apply_init_with(&plan, write_repo_file_atomic_nofollow)?;
    if let Err(err) = ctx.append_audit(
        AuditCategory::Init,
        "init_sync",
        AuditDecision::Info,
        &safe_disp(&plan.repo_root),
        "cli",
        AuditRisk::Low,
        &format!("{} fichier(s) synchronisé(s)", plan.writes.len()),
    ) {
        eprintln!("ALERTE audit : {}", safe_err(&err));
    }
    println!("Synchronisation terminée et scellée dans .malo/manifest.sha256.");
    Ok(EXIT_OK)
}

fn run_git_bounded(repo_dir: &Path, args: &[&str], max_bytes: u64) -> Result<Vec<u8>> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "--no-optional-locks",
            "--no-pager",
        ])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| MaloError::io("exécution git", err))?;

    let mut raw_stdout = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut raw_stdout)
            .map_err(|err| MaloError::io("lecture sortie git", err))?;
    }
    let status = child
        .wait()
        .map_err(|err| MaloError::io("attente git", err))?;
    if u64::try_from(raw_stdout.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(MaloError::Config(format!(
            "sortie git trop volumineuse (> {max_bytes} octets)"
        )));
    }
    if !status.success() {
        return Err(MaloError::Config(
            "commande git échouée (dépôt Git non initialisé ou invalide)".to_owned(),
        ));
    }
    Ok(raw_stdout)
}

fn resolve_git_toplevel(repo_dir: &Path) -> Result<PathBuf> {
    let canon = std::fs::canonicalize(repo_dir)
        .map_err(|err| MaloError::io("canonicalisation dépôt Git", err))?;
    let raw = run_git_bounded(&canon, &["rev-parse", "--show-toplevel"], 8_192)?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| MaloError::Config("chemin racine Git non UTF-8".to_owned()))?
        .trim();
    if s.is_empty() {
        return Err(MaloError::Config("racine Git introuvable".to_owned()));
    }
    Ok(PathBuf::from(s))
}

fn read_git_index_blob(git_root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>> {
    let spec = format!(":{rel_path}");
    let mut child = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "--no-optional-locks",
            "--no-pager",
            "show",
            &spec,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| MaloError::io("exécution git show", err))?;
    let mut buf = Vec::new();
    let cap = MAX_SCAN_FILE_BYTES.saturating_add(1);
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(cap)
            .read_to_end(&mut buf)
            .map_err(|err| MaloError::io("lecture blob index git", err))?;
    }
    let status = child
        .wait()
        .map_err(|err| MaloError::io("attente git show", err))?;
    if !status.success() {
        return Ok(None);
    }
    Ok(Some(buf))
}

fn list_staged_blobs(repo_dir: &Path) -> Result<(PathBuf, Vec<StagedFile>)> {
    let git_root = resolve_git_toplevel(repo_dir)?;
    let raw_names = run_git_bounded(
        &git_root,
        &[
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        ],
        MAX_GIT_STAGED_BYTES,
    )?;

    // Inspect staged modes (`120000` == Git symlink) so staged symlinks are classified accurately.
    let raw_stage = run_git_bounded(
        &git_root,
        &["ls-files", "--stage", "-z"],
        MAX_GIT_STAGED_BYTES,
    )
    .unwrap_or_default();
    let mut symlink_paths = std::collections::BTreeSet::new();
    for entry in raw_stage.split(|&b| b == 0) {
        if let Ok(text) = std::str::from_utf8(entry)
            && let Some((meta, path)) = text.split_once('\t')
            && meta.starts_with("120000 ")
        {
            symlink_paths.insert(path.to_owned());
        }
    }

    let mut out = Vec::new();
    for chunk in raw_names.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(chunk)
            .map_err(|_| MaloError::Config("chemin stagé Git non UTF-8 refusé".to_owned()))?;
        let is_git_symlink = symlink_paths.contains(rel);
        let index_bytes = read_git_index_blob(&git_root, rel)?;
        out.push(StagedFile {
            rel_path: PathBuf::from(rel),
            index_bytes,
            is_git_symlink,
        });
    }
    Ok((git_root, out))
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo check`"
)]
pub fn run_check_cmd(ctx: &AppContext, args: &CheckArgs) -> Result<i32> {
    let report = if args.staged {
        let (git_root, staged_files) = list_staged_blobs(&args.dir)?;
        run_check_staged_blobs(&git_root, &staged_files)?
    } else {
        run_check(&args.dir, None)?
    };
    let rendered = match args.format {
        CheckFormat::Text => report.format_text(),
        CheckFormat::Json => report.format_json()?,
        CheckFormat::Sarif => report.format_sarif()?,
    };
    println!("{rendered}");

    if !report.findings.is_empty()
        && let Err(err) = ctx.append_audit(
            AuditCategory::Check,
            "check_findings",
            AuditDecision::Alert,
            &report.repo_root,
            "cli",
            AuditRisk::Medium,
            &format!("{} alerte(s) détectée(s)", report.findings.len()),
        )
    {
        eprintln!("ALERTE audit : {}", safe_err(&err));
    }
    Ok(report.exit_code())
}
