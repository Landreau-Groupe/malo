use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::check::run_check;
use malo_core::error::{MaloError, Result};
use malo_core::init::{HOOK_REL_PATH, InitProfile, TargetKind, apply_init_with, plan_init};
use malo_os::fs_safe::write_atomic_nofollow;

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
                    "cible --targets invalide '{other}' (attendu : all ou agents,claude,gemini,cursor,copilot)"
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

    apply_init_with(&plan, write_atomic_nofollow)?;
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

fn list_staged_files(repo_dir: &Path) -> Result<Vec<PathBuf>> {
    let canon_repo = std::fs::canonicalize(repo_dir)
        .map_err(|err| MaloError::io("canonicalisation dépôt Git", err))?;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&canon_repo)
        .args([
            "-c",
            "core.fsmonitor=false",
            "--no-optional-locks",
            "--no-pager",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| MaloError::io("exécution git diff --cached", err))?;

    let mut raw_stdout = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(MAX_GIT_STAGED_BYTES.saturating_add(1))
            .read_to_end(&mut raw_stdout)
            .map_err(|err| MaloError::io("lecture sortie git diff --cached", err))?;
    }
    let status = child
        .wait()
        .map_err(|err| MaloError::io("attente git diff --cached", err))?;
    if u64::try_from(raw_stdout.len()).unwrap_or(u64::MAX) > MAX_GIT_STAGED_BYTES {
        return Err(MaloError::Config(
            "sortie git diff --cached trop volumineuse (> 2 Mio)".to_owned(),
        ));
    }
    if !status.success() {
        return Err(MaloError::Config(
            "git diff --cached a échoué (dépôt Git non initialisé ou invalide)".to_owned(),
        ));
    }
    let mut files = Vec::new();
    for chunk in raw_stdout.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(chunk)
            .map_err(|_| MaloError::Config("chemin stagé Git non UTF-8 refusé".to_owned()))?;
        files.push(PathBuf::from(s));
    }
    Ok(files)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo check`"
)]
pub fn run_check_cmd(ctx: &AppContext, args: &CheckArgs) -> Result<i32> {
    let staged = if args.staged {
        Some(list_staged_files(&args.dir)?)
    } else {
        None
    };
    let report = run_check(&args.dir, staged.as_deref())?;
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
