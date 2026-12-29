use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::check::{MAX_SCAN_FILE_BYTES, StagedFile, run_check};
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
    let text = std::str::from_utf8(&raw)
        .map_err(|_| MaloError::Config("chemin racine Git non UTF-8".to_owned()))?;
    // Strip only the single line terminator emitted by `git rev-parse --show-toplevel`
    // so leading/trailing spaces or tabs in repository directory names are preserved.
    let without_lf = text.strip_suffix('\n').unwrap_or(text);
    let s = if cfg!(windows) {
        without_lf.strip_suffix('\r').unwrap_or(without_lf)
    } else {
        without_lf
    };
    if s.is_empty() {
        return Err(MaloError::Config("racine Git introuvable".to_owned()));
    }
    Ok(PathBuf::from(s))
}

fn read_git_blob_by_oid(git_root: &Path, oid: &str) -> Result<Option<Vec<u8>>> {
    if oid.is_empty() || oid.bytes().all(|b| b == b'0') {
        return Ok(None);
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "--no-optional-locks",
            "--no-pager",
            "cat-file",
            "blob",
            oid,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| MaloError::io("exécution git cat-file blob", err))?;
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
        .map_err(|err| MaloError::io("attente git cat-file blob", err))?;
    // If we filled `cap` bytes, closing `stdout` early triggers SIGPIPE on `git cat-file`:
    // return `Some(buf)` so `scan_file_bytes` emits `MALO-ENV-001/002` + `MALO-SCAN-002`!
    if u64::try_from(buf.len()).unwrap_or(0) >= cap {
        return Ok(Some(buf));
    }
    if !status.success() {
        return Err(MaloError::Config(format!(
            "impossible de lire le blob stagé Git '{oid}' (fail-closed)"
        )));
    }
    Ok(Some(buf))
}

fn read_index_governance_snapshot(
    git_root: &Path,
    deleted_paths: std::collections::BTreeSet<String>,
) -> Result<malo_core::check::StagedIndexGovernance> {
    use malo_core::check::{IndexGovEntry, StagedIndexGovernance};
    use malo_core::init::{MANIFEST_REL_PATH, RULES_REL_PATH, TargetKind};

    let mut args = vec![
        "ls-files",
        "--stage",
        "-z",
        "--",
        MANIFEST_REL_PATH,
        RULES_REL_PATH,
        "malo.toml",
    ];
    for t in TargetKind::all() {
        args.push(t.rel_path());
    }
    let raw = run_git_bounded(git_root, &args, MAX_GIT_STAGED_BYTES)?;
    let mut entries = std::collections::BTreeMap::new();
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(rec)
            .map_err(|_| MaloError::Config("entrée index gouvernance non UTF-8".to_owned()))?;
        let Some((meta, rel)) = text.split_once('\t') else {
            continue;
        };
        let mut fields = meta.split_whitespace();
        let mode = fields.next().unwrap_or("");
        let oid = fields.next().unwrap_or("");
        let stage = fields.next().unwrap_or("0");
        if stage != "0" {
            continue;
        }
        let is_symlink = mode == "120000";
        let bytes = read_git_blob_by_oid(git_root, oid)?;
        entries.insert(rel.to_owned(), IndexGovEntry { is_symlink, bytes });
    }
    Ok(StagedIndexGovernance {
        entries,
        deleted_paths,
    })
}

fn list_staged_blobs(
    repo_dir: &Path,
) -> Result<(
    PathBuf,
    Vec<StagedFile>,
    malo_core::check::StagedIndexGovernance,
)> {
    let git_root = resolve_git_toplevel(repo_dir)?;
    // Single `git diff --cached --raw --no-renames -z` scales strictly with staged changes
    // (never repo size!), emits deletions as `D` even when `diff.renames=true`, and provides
    // exact `(new_mode, new_oid, status, path)` including type changes (`T`) & symlinks (`120000`).
    let raw_diff = run_git_bounded(
        &git_root,
        &[
            "diff",
            "--cached",
            "--raw",
            "--no-renames",
            "--diff-filter=ACMRTD",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        ],
        MAX_GIT_STAGED_BYTES,
    )?;

    let mut out = Vec::new();
    let mut deleted = std::collections::BTreeSet::new();
    let mut parts = raw_diff.split(|&b| b == 0).filter(|c| !c.is_empty());
    while let Some(header_bytes) = parts.next() {
        let header = std::str::from_utf8(header_bytes)
            .map_err(|_| MaloError::Config("en-tête diff stagé Git non UTF-8 refusé".to_owned()))?;
        let Some(rest) = header.strip_prefix(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let _old_mode = fields.next().unwrap_or("");
        let new_mode = fields.next().unwrap_or("");
        let _old_oid = fields.next().unwrap_or("");
        let new_oid = fields.next().unwrap_or("");
        let status = fields.next().unwrap_or("");
        let Some(path_bytes) = parts.next() else {
            break;
        };
        // For renames/copies (`R...`/`C...`), `-z` emits old path then new path.
        // Even with `--no-renames`, record `old_path` as deleted on `R` and fail closed if truncated.
        let effective_path_bytes = if status.starts_with('R') {
            let old_rel = std::str::from_utf8(path_bytes)
                .map_err(|_| MaloError::Config("chemin stagé Git non UTF-8 refusé".to_owned()))?;
            deleted.insert(old_rel.to_owned());
            parts
                .next()
                .ok_or_else(|| MaloError::Config("en-tête rename Git stagé incomplet".to_owned()))?
        } else if status.starts_with('C') {
            parts
                .next()
                .ok_or_else(|| MaloError::Config("en-tête copy Git stagé incomplet".to_owned()))?
        } else {
            path_bytes
        };
        let rel = std::str::from_utf8(effective_path_bytes)
            .map_err(|_| MaloError::Config("chemin stagé Git non UTF-8 refusé".to_owned()))?;
        if status.starts_with('D') {
            deleted.insert(rel.to_owned());
            continue;
        }
        let is_git_symlink = new_mode == "120000";
        let index_bytes = read_git_blob_by_oid(&git_root, new_oid)?;
        out.push(StagedFile {
            rel_path: PathBuf::from(rel),
            index_bytes,
            is_git_symlink,
        });
    }
    let gov_snapshot = read_index_governance_snapshot(&git_root, deleted)?;
    Ok((git_root, out, gov_snapshot))
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo check`"
)]
pub fn run_check_cmd(ctx: &AppContext, args: &CheckArgs) -> Result<i32> {
    let report = if args.staged {
        let (git_root, staged_files, gov_snapshot) = list_staged_blobs(&args.dir)?;
        malo_core::check::run_check_staged_blobs_with_governance(
            &git_root,
            &staged_files,
            Some(&gov_snapshot),
        )?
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
