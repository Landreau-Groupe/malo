use std::path::Path;

use malo_core::audit::{AuditCategory, AuditEntry, export_csv, export_json, tail_entries};
use malo_core::error::{MaloError, Result};
use malo_core::levels::{SecurityLevel, preview_transition};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::fs_safe::{read_regular_bounded, verify_audit_files, write_atomic_nofollow};

use crate::cli::{AuditArgs, AuditSubcommand, ExportFormat, LevelArgs, LevelSubcommand, ScriptOs};
use crate::context::{AppContext, EXIT_ALERT, EXIT_OK, safe_disp};

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo audit`"
)]
pub fn run_audit(ctx: &AppContext, args: &AuditArgs) -> Result<i32> {
    match &args.subcommand {
        AuditSubcommand::Tail { lines } => run_audit_tail(ctx, *lines),
        AuditSubcommand::Verify => run_audit_verify(ctx),
        AuditSubcommand::Export { format, output } => {
            run_audit_export(ctx, *format, output.as_deref())
        }
    }
}

#[allow(clippy::print_stdout, reason = "sortie CLI `malo audit tail`")]
fn run_audit_tail(ctx: &AppContext, lines: usize) -> Result<i32> {
    if lines == 0 {
        println!("0 entrée demandée (-n 0).");
        return Ok(EXIT_OK);
    }
    let (entries, archived_used) = read_tail_audit_entries(ctx, lines)?;
    if archived_used > 0 {
        println!("(incluant {archived_used} segment(s) archivé(s))");
    }
    if entries.is_empty() {
        println!("Journal d'audit vide.");
        return Ok(EXIT_OK);
    }
    for e in entries {
        println!(
            "#{} [{}] {} {} {} -> {} ({})",
            e.seq,
            strip_unsafe_display_chars(&e.timestamp),
            e.category.as_str(),
            strip_unsafe_display_chars(&e.action),
            e.decision.as_str(),
            strip_unsafe_display_chars(&e.target),
            strip_unsafe_display_chars(&e.detail)
        );
    }
    Ok(EXIT_OK)
}

fn map_level3_audit_perm_err(ctx: &AppContext, err: MaloError) -> MaloError {
    if ctx.config.security_level == SecurityLevel::SystemShield
        && matches!(&err, MaloError::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return MaloError::LevelUnavailable(format!(
            "journal d'audit système ({}) réservé à root en Niveau 3 (relancez en tant qu'administrateur pour consulter/vérifier l'audit)",
            safe_disp(&ctx.paths.state_dir)
        ));
    }
    err
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo audit verify`"
)]
fn run_audit_verify(ctx: &AppContext) -> Result<i32> {
    let report = verify_audit_files(
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    )
    .map_err(|err| map_level3_audit_perm_err(ctx, err))?;
    let archived = list_archived_audit_segments(&ctx.paths.state_dir).len();
    let note = if archived > 0 {
        format!(" ({archived} segment(s) archivé(s) non inclus)")
    } else {
        String::new()
    };
    if report.ok {
        println!(
            "CHAÎNE VÉRIFIÉE (segment actif{note}) : {} entrée(s), tête = {}",
            report.entries_checked, report.head_hash
        );
        Ok(EXIT_OK)
    } else {
        let line_suffix = report
            .error_line
            .map_or_else(String::new, |n| format!(", ligne {n}"));
        eprintln!(
            "ALTÉRATION DÉTECTÉE ({}, segment actif{line_suffix}) : {}",
            safe_disp(&ctx.paths.audit_file),
            strip_unsafe_display_chars(report.reason.as_deref().unwrap_or("inconnue"))
        );
        eprintln!(
            "Action conseillée : sauvegardez les preuves via `malo audit export --format json` puis vérifiez `{}` et `{}`.",
            safe_disp(&ctx.paths.audit_file),
            safe_disp(&ctx.paths.audit_anchor_file)
        );
        Ok(EXIT_ALERT)
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo audit export`"
)]
fn run_audit_export(ctx: &AppContext, format: ExportFormat, output: Option<&Path>) -> Result<i32> {
    let report = verify_audit_files(
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    )?;
    if !report.ok {
        let line_suffix = report
            .error_line
            .map_or_else(String::new, |n| format!(" (ligne {n})"));
        eprintln!(
            "AVERTISSEMENT : intégrité du segment actif compromise{line_suffix} : {}",
            strip_unsafe_display_chars(report.reason.as_deref().unwrap_or("inconnue"))
        );
    }
    let (entries, _) = read_all_audit_entries_forensic(ctx)?;
    let payload = match format {
        ExportFormat::Json => export_json(&entries)?,
        ExportFormat::Csv => export_csv(&entries),
    };
    if let Some(out_path) = output {
        let abs = if out_path.is_absolute() {
            out_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|err| MaloError::io("lecture dossier courant", err))?
                .join(out_path)
        };
        reject_protected_state_overwrite(ctx, &abs)?;
        write_atomic_nofollow(&abs, &payload, false)?;
        println!(
            "{} entrée(s) exportée(s) dans {}.",
            entries.len(),
            safe_disp(&abs)
        );
    } else {
        print!("{payload}");
    }
    Ok(EXIT_OK)
}

fn reject_protected_state_overwrite(ctx: &AppContext, target: &Path) -> Result<()> {
    use malo_core::paths::{canonicalize_best_effort, normalize_for_glob, path_to_strict_utf8};

    let flavor = ctx.flavor;
    let norm_target = canonicalize_best_effort(target, flavor)?;
    let target_cmp = normalize_for_glob(&path_to_strict_utf8(&norm_target, flavor)?, flavor)?;
    let audit_lock = ctx.paths.state_dir.join(".audit.lock");
    let vault_lock = ctx.paths.vault_file.parent().map_or_else(
        || ctx.paths.config_dir.join(".vault.lock"),
        |p| p.join(".vault.lock"),
    );
    let mut protected = vec![
        ctx.paths.config_file.clone(),
        ctx.paths.audit_file.clone(),
        ctx.paths.audit_state_file.clone(),
        ctx.paths.audit_anchor_file.clone(),
        ctx.paths.vault_file.clone(),
        ctx.paths.vault_key_file.clone(),
        audit_lock,
        vault_lock,
    ];
    if !ctx.paths.socket_file.as_os_str().is_empty() {
        protected.push(ctx.paths.socket_file.clone());
    }
    for (_, arch_path) in list_archived_audit_segments(&ctx.paths.state_dir) {
        protected.push(arch_path);
    }
    for p in protected {
        let norm_p = canonicalize_best_effort(&p, flavor)?;
        let p_cmp = normalize_for_glob(&path_to_strict_utf8(&norm_p, flavor)?, flavor)?;
        if target_cmp == p_cmp {
            return Err(MaloError::Policy(format!(
                "refus d'écraser le fichier d'état malo : {}",
                safe_disp(target)
            )));
        }
    }
    if !ctx.paths.state_dir.as_os_str().is_empty() {
        let is_reserved_archive = match (
            norm_target.parent(),
            target_cmp.rsplit_once('/').map(|(_, name)| name),
        ) {
            (Some(parent), Some(file_name)) if is_audit_archive_name(file_name).is_some() => {
                let norm_state_dir = canonicalize_best_effort(&ctx.paths.state_dir, flavor)?;
                let state_dir_cmp =
                    normalize_for_glob(&path_to_strict_utf8(&norm_state_dir, flavor)?, flavor)?;
                let parent_cmp = normalize_for_glob(&path_to_strict_utf8(parent, flavor)?, flavor)?;
                parent_cmp == state_dir_cmp
            }
            _ => false,
        };
        if is_reserved_archive {
            return Err(MaloError::Policy(format!(
                "refus d'écraser le fichier d'état malo : {}",
                safe_disp(target)
            )));
        }
    }
    Ok(())
}

fn is_audit_archive_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("audit.")?.strip_suffix(".jsonl")?;
    let (ts_str, seq_str) = rest.split_once('.')?;
    let _ts = ts_str.parse::<u64>().ok()?;
    seq_str.parse::<u64>().ok()
}

fn list_archived_audit_segments(state_dir: &Path) -> Vec<(u64, std::path::PathBuf)> {
    let Ok(rd) = std::fs::read_dir(state_dir) else {
        return Vec::new();
    };
    let mut segments = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(seq) = is_audit_archive_name(name) {
            segments.push((seq, path));
        }
    }
    segments.sort_by_key(|(seq, _)| *seq);
    segments
}

fn read_tail_audit_entries(ctx: &AppContext, limit: usize) -> Result<(Vec<AuditEntry>, usize)> {
    if limit == 0 {
        return Ok((Vec::new(), 0));
    }
    let max_bytes = malo_core::audit::MAX_AUDIT_FILE_BYTES.saturating_mul(2);
    let mut collected_chunks: Vec<Vec<AuditEntry>> = Vec::new();
    let mut total = 0_usize;

    match std::fs::symlink_metadata(&ctx.paths.audit_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(map_level3_audit_perm_err(
                ctx,
                MaloError::io("stat audit.jsonl", err),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(MaloError::SymlinkRejected(ctx.paths.audit_file.clone()));
        }
        Ok(_) => {
            let content = read_regular_bounded(&ctx.paths.audit_file, max_bytes)?;
            let chunk = tail_entries(&content, limit)?;
            total = total.saturating_add(chunk.len());
            collected_chunks.push(chunk);
        }
    }

    let mut archived_used = 0_usize;
    if total < limit {
        let archives = list_archived_audit_segments(&ctx.paths.state_dir);
        for (_, path) in archives.iter().rev() {
            if total >= limit {
                break;
            }
            let remaining = limit.saturating_sub(total);
            let content = read_regular_bounded(path, max_bytes)?;
            let chunk = tail_entries(&content, remaining)?;
            if !chunk.is_empty() {
                archived_used = archived_used.saturating_add(1);
                total = total.saturating_add(chunk.len());
                collected_chunks.push(chunk);
            }
        }
    }

    let mut out = Vec::with_capacity(total);
    for chunk in collected_chunks.into_iter().rev() {
        out.extend(chunk);
    }
    Ok((out, archived_used))
}

#[allow(
    clippy::print_stderr,
    reason = "mode forensique `malo audit export` signalant les segments/lignes corrompus"
)]
fn read_all_audit_entries_forensic(ctx: &AppContext) -> Result<(Vec<AuditEntry>, usize)> {
    let max_bytes = malo_core::audit::MAX_AUDIT_FILE_BYTES.saturating_mul(2);
    let archives = list_archived_audit_segments(&ctx.paths.state_dir);
    let mut all = Vec::new();
    let mut expected_prev: Option<(u64, String)> = None;
    for (_, path) in &archives {
        let content = read_regular_bounded(path, max_bytes)?;
        let (parsed, bad_lines) = parse_entries_forensic(&content);
        if !bad_lines.is_empty() {
            eprintln!(
                "AVERTISSEMENT : {} ligne(s) corrompue(s) ignorée(s) dans l'archive {} (lignes : {}).",
                bad_lines.len(),
                safe_disp(path),
                bad_lines
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let (start_seq, start_prev) = expected_prev.clone().unwrap_or_else(|| {
            parsed.first().map_or_else(
                || (0, malo_core::audit::GENESIS_HASH.to_owned()),
                |e| (e.seq, e.prev_hash.clone()),
            )
        });
        let seg_report = malo_core::audit::verify_jsonl_from(&content, start_seq, &start_prev);
        if !seg_report.ok {
            let line_suffix = seg_report
                .error_line
                .map_or_else(String::new, |n| format!(" (ligne {n})"));
            eprintln!(
                "AVERTISSEMENT : intégrité du segment archivé {} compromise{line_suffix} : {}",
                safe_disp(path),
                strip_unsafe_display_chars(seg_report.reason.as_deref().unwrap_or("inconnue"))
            );
        }
        if let Some(last) = parsed.last() {
            expected_prev = Some((last.seq.saturating_add(1), last.entry_hash.clone()));
        }
        all.extend(parsed);
    }
    match std::fs::symlink_metadata(&ctx.paths.audit_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(map_level3_audit_perm_err(
                ctx,
                MaloError::io("stat audit.jsonl", err),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(MaloError::SymlinkRejected(ctx.paths.audit_file.clone()));
        }
        Ok(_) => {
            let content = read_regular_bounded(&ctx.paths.audit_file, max_bytes)?;
            let (parsed, bad_lines) = parse_entries_forensic(&content);
            if !bad_lines.is_empty() {
                eprintln!(
                    "AVERTISSEMENT : {} ligne(s) corrompue(s)/tronquée(s) ignorée(s) dans {} (lignes : {}).",
                    bad_lines.len(),
                    safe_disp(&ctx.paths.audit_file),
                    bad_lines
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            all.extend(parsed);
        }
    }
    Ok((all, archives.len()))
}

fn parse_entries_forensic(content: &str) -> (Vec<AuditEntry>, Vec<usize>) {
    let mut entries = Vec::new();
    let mut bad_lines = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match malo_core::audit::deserialize_entry_jsonl(trimmed) {
            Ok(entry) => entries.push(entry),
            Err(_) => bad_lines.push(idx.saturating_add(1)),
        }
    }
    (entries, bad_lines)
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI déterministe de `malo status`"
)]
pub fn run_status(ctx: &AppContext) -> Result<i32> {
    let platform = malo_os::current_platform_info();
    let audit = verify_audit_files(
        &ctx.paths.audit_file,
        &ctx.paths.audit_state_file,
        &ctx.paths.audit_anchor_file,
    )
    .map_err(|err| map_level3_audit_perm_err(ctx, err))?;
    let daemon_label = match malo_ipc::probe_daemon(&ctx.paths.socket_file) {
        malo_ipc::DaemonProbe::Running => "actif",
        malo_ipc::DaemonProbe::Inaccessible => "inaccessible (droits root requis)",
        malo_ipc::DaemonProbe::Stopped => "arrêté",
    };
    println!("malo v{}", env!("CARGO_PKG_VERSION"));
    println!(
        "Plateforme : {}{}",
        platform.os_name,
        if platform.is_wsl2 { " (WSL2)" } else { "" }
    );
    println!(
        "Stockage : {} · config : {}",
        if ctx.paths.portable {
            "portable (dossier exécutable)"
        } else if ctx.config_override.is_some() {
            "config explicite (--config)"
        } else {
            "standard OS"
        },
        safe_disp(&ctx.paths.config_file)
    );
    let sys_shield = malo_ipc::inspect_system_shield();
    println!(
        "Niveau utilisateur : {} ({})",
        ctx.config.security_level.as_u8(),
        ctx.config.security_level.label_fr()
    );
    println!(
        "Bouclier système (Niveau 3, au-dessus de 1/2) : [{}] {}",
        sys_shield.kind.badge_fr(),
        strip_unsafe_display_chars(&sys_shield.summary)
    );
    println!(
        "Règles : {} dossier(s), {} glob(s), {} hôte(s) SSH",
        ctx.config.guard.protected_dirs.len(),
        ctx.config.guard.protected_files.len(),
        ctx.config.ssh.hosts.len()
    );
    println!(
        "Démon IPC local : {} · audit (segment actif) : {} ({} entrée(s))",
        daemon_label,
        if audit.ok {
            "chaîne vérifiée"
        } else {
            "ALTÉRATION DÉTECTÉE"
        },
        audit.entries_checked
    );
    Ok(if audit.ok { EXIT_OK } else { EXIT_ALERT })
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo level`"
)]
pub fn run_level(ctx: &mut AppContext, args: &LevelArgs) -> Result<i32> {
    match &args.subcommand {
        LevelSubcommand::Show => {
            println!(
                "Niveau {} — {} : {}",
                ctx.config.security_level.as_u8(),
                ctx.config.security_level.label_fr(),
                ctx.config.security_level.summary_fr()
            );
            Ok(EXIT_OK)
        }
        LevelSubcommand::Preview { level } => {
            let target = SecurityLevel::from_u8(*level)?;
            let preview = preview_transition(ctx.config.security_level, target);
            println!(
                "Transition Niveau {} -> Niveau {} ({})",
                preview.from.as_u8(),
                preview.to.as_u8(),
                preview.to.label_fr()
            );
            println!(
                "Élévation requise : {}",
                if preview.requires_elevation {
                    "oui (manuelle)"
                } else {
                    "non"
                }
            );
            for item in &preview.automatic_changes {
                println!("  • {item}");
            }
            for step in &preview.manual_steps {
                println!("  [manuel] {step}");
            }
            for warn in &preview.warnings {
                println!("  ! {warn}");
            }
            Ok(EXIT_OK)
        }
        LevelSubcommand::Set { level } => run_level_set(ctx, *level),
        LevelSubcommand::Script { target_os, bin } => {
            let default_bin = match target_os {
                ScriptOs::Linux | ScriptOs::Macos => "/usr/local/bin/malo",
                ScriptOs::Windows => r"C:\Program Files\Malo\malo.exe",
            };
            let bin_path = bin.as_deref().unwrap_or(default_bin);
            let script = match target_os {
                ScriptOs::Linux => malo_os::level3::linux_systemd_unit(bin_path)?,
                ScriptOs::Macos => malo_os::level3::macos_launch_daemon_plist(bin_path)?,
                ScriptOs::Windows => malo_os::level3::windows_scheduled_task_script(bin_path)?,
            };
            print!("{script}");
            Ok(EXIT_OK)
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo level set`"
)]
fn run_level_set(ctx: &mut AppContext, level: u8) -> Result<i32> {
    let target = SecurityLevel::from_u8(level)?;
    let prev = ctx.config.security_level;
    if target == SecurityLevel::SystemShield {
        eprintln!(
            "Niveau 3 refusé automatiquement : exécutez `malo level script --os <linux|macos|windows>`, relisez le script, puis installez-le manuellement (docs/INSTALL_LEVEL3.md)."
        );
        return Ok(EXIT_ALERT);
    }
    if prev == SecurityLevel::SystemShield {
        eprintln!(
            "Rétrogradation depuis le Niveau 3 refusée via CLI utilisateur : suivez la procédure de retour arrière de docs/INSTALL_LEVEL3.md."
        );
        return Ok(EXIT_ALERT);
    }
    if prev == target {
        println!("Déjà au Niveau {} ({}).", target.as_u8(), target.label_fr());
        return Ok(EXIT_OK);
    }
    ctx.config.security_level = target;
    let detail = format!("transition niveau {} -> {}", prev.as_u8(), target.as_u8());
    let enforce = prev != SecurityLevel::Portable || target != SecurityLevel::Portable;
    match ctx.save_config(AuditCategory::Level, "level_change", &detail, enforce) {
        Ok(warn) => {
            println!("Niveau {} ({}) activé.", target.as_u8(), target.label_fr());
            if prev == SecurityLevel::Hardened
                && target == SecurityLevel::Portable
                && malo_ipc::ping_daemon(&ctx.paths.socket_file)
            {
                eprintln!(
                    "AVERTISSEMENT : le démon IPC Niveau 2 répond encore ; arrêtez-le manuellement."
                );
            }
            if let Some(w) = warn {
                eprintln!("ALERTE : {w}");
            }
            Ok(EXIT_OK)
        }
        Err(err) => {
            ctx.config.security_level = prev;
            Err(err)
        }
    }
}
