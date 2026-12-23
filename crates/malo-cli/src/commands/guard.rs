use malo_core::audit::AuditCategory;
use malo_core::config::{AccessKind, DirRule, FileRule};
use malo_core::error::{MaloError, Result};
use malo_core::levels::SecurityLevel;
use malo_core::policy::{GuardPolicy, PolicyDecision};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::KillswitchStatus;

use crate::cli::{AccessArg, GuardArgs, GuardSubcommand};
use crate::context::{AppContext, EXIT_ALERT, EXIT_OK, safe_disp};

pub fn run_guard(ctx: &mut AppContext, args: &GuardArgs) -> Result<i32> {
    match &args.subcommand {
        GuardSubcommand::Status => run_status(ctx),
        GuardSubcommand::List => run_list(ctx),
        GuardSubcommand::CheckConfig => run_check_config(ctx),
        GuardSubcommand::TestRule { path, action } => run_test_rule(ctx, path, *action),
        GuardSubcommand::AddDir {
            path,
            label,
            allow_ttl,
        } => run_add_rule(ctx, path, label, !allow_ttl, false),
        GuardSubcommand::RemoveDir { path } => run_remove_rule(ctx, path, false),
        GuardSubcommand::AddFile {
            glob,
            label,
            allow_ttl,
        } => run_add_rule(ctx, glob, label, !allow_ttl, true),
        GuardSubcommand::RemoveFile { glob } => run_remove_rule(ctx, glob, true),
        GuardSubcommand::DryRun => run_dry_run(ctx),
        GuardSubcommand::Daemon { max_requests } => run_daemon(ctx, *max_requests),
    }
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard list`")]
fn run_list(ctx: &AppContext) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    if !ctx.config.guard.enabled {
        println!("ATTENTION : guard.enabled = false dans la configuration active.");
    }
    if let Some((sys_paths, sys_cfg)) = crate::context::load_active_system_level3_config() {
        println!(
            "Couche système Niveau 3 ({}) : {} dossier(s), {} glob(s) (en lecture seule, prioritaire sur l'OS) :",
            safe_disp(&sys_paths.config_file),
            sys_cfg.guard.protected_dirs.len(),
            sys_cfg.guard.protected_files.len()
        );
        for d in &sys_cfg.guard.protected_dirs {
            println!(
                "  [système N3 | dossier | {}] {}",
                if d.strict { "strict" } else { "TTL" },
                strip_unsafe_display_chars(&d.path)
            );
        }
        for f in &sys_cfg.guard.protected_files {
            println!(
                "  [système N3 | glob    | {}] {}",
                if f.strict { "strict" } else { "TTL" },
                strip_unsafe_display_chars(&f.glob)
            );
        }
    }
    println!(
        "Règles utilisateur ({} dossier(s), {} glob(s), {} exclusion(s)) :",
        ctx.config.guard.protected_dirs.len(),
        ctx.config.guard.protected_files.len(),
        ctx.config.guard.exclusions.len()
    );
    for d in &ctx.config.guard.protected_dirs {
        let lbl = if d.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&d.label))
        };
        println!(
            "  [dossier | {}] {}{lbl}",
            if d.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&d.path),
        );
    }
    for f in &ctx.config.guard.protected_files {
        let lbl = if f.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&f.label))
        };
        println!(
            "  [glob    | {}] {}{lbl}",
            if f.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&f.glob),
        );
    }
    for ex in &ctx.config.guard.exclusions {
        println!("  [exclusion] {}", strip_unsafe_display_chars(ex));
    }
    Ok(EXIT_OK)
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard status`")]
fn run_status(ctx: &AppContext) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    let ks = malo_os::check_killswitch_level3();
    let ks_label = match &ks {
        KillswitchStatus::Inactive => "inactif".to_owned(),
        KillswitchStatus::Active { path } => {
            format!("ACTIF ({})", strip_unsafe_display_chars(path))
        }
        KillswitchStatus::Restricted { path, reason } => format!(
            "RESTREINT ({}) : {}",
            strip_unsafe_display_chars(path),
            strip_unsafe_display_chars(reason)
        ),
        KillswitchStatus::TamperedOrInvalid { path, reason } => format!(
            "ALTÉRÉ/INVALIDE ({}) : {} — ignoré (fail-closed)",
            strip_unsafe_display_chars(path),
            strip_unsafe_display_chars(reason)
        ),
    };
    let daemon_label = match malo_ipc::probe_daemon(&ctx.paths.socket_file) {
        malo_ipc::DaemonProbe::Running => "actif",
        malo_ipc::DaemonProbe::Inaccessible => "inaccessible (droits root requis)",
        malo_ipc::DaemonProbe::Stopped => "arrêté",
    };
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
        "Garde activé : {} · timeout : {} s · TTL max : {} s",
        if ctx.config.guard.enabled {
            "oui"
        } else {
            "non"
        },
        ctx.config.guard.timeout_seconds,
        ctx.config.guard.allow_ttl_seconds
    );
    println!(
        "Règles : {} dossier(s), {} glob(s) dispersé(s), {} exclusion(s)",
        ctx.config.guard.protected_dirs.len(),
        ctx.config.guard.protected_files.len(),
        ctx.config.guard.exclusions.len()
    );
    println!("Démon IPC local : {daemon_label}");
    println!("Kill-switch Niveau 3 : {ks_label}");
    Ok(EXIT_OK)
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI de `malo guard check-config`"
)]
fn run_check_config(ctx: &AppContext) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    let _policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    println!(
        "Configuration valide : {} ({} dossier(s), {} glob(s)).",
        safe_disp(&ctx.paths.config_file),
        ctx.config.guard.protected_dirs.len(),
        ctx.config.guard.protected_files.len()
    );
    Ok(EXIT_OK)
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard test-rule`")]
fn run_test_rule(ctx: &AppContext, path: &std::path::Path, action: AccessArg) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    let kind = match action {
        AccessArg::Read => AccessKind::Read,
        AccessArg::Write => AccessKind::Write,
    };
    if let Some((sys_paths, sys_cfg)) = crate::context::load_active_system_level3_config() {
        let sys_policy = GuardPolicy::compile(&sys_cfg, &sys_paths.config_dir, &[], ctx.flavor)?;
        if let PolicyDecision::Protected {
            rule_label, strict, ..
        } = sys_policy.evaluate(path, kind)
        {
            println!(
                "PROTÉGÉ [SYSTÈME Niveau 3] ({}) · règle : {}",
                if strict { "strict" } else { "TTL" },
                strip_unsafe_display_chars(&rule_label)
            );
            return Ok(EXIT_ALERT);
        }
    }
    let policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    match policy.evaluate(path, kind) {
        PolicyDecision::Protected {
            rule_label, strict, ..
        } => {
            println!(
                "PROTÉGÉ ({}) · règle : {}",
                if strict { "strict" } else { "TTL" },
                strip_unsafe_display_chars(&rule_label)
            );
            Ok(EXIT_ALERT)
        }
        PolicyDecision::DenyError { reason } => {
            println!(
                "REFUS (fail-closed) : {}",
                strip_unsafe_display_chars(&reason)
            );
            if reason.contains("chemin relatif") {
                println!("  -> action sûre : passez un chemin absolu (ex. `$(pwd)/...`).");
            }
            Ok(EXIT_ALERT)
        }
        PolicyDecision::Excluded { reason } => {
            println!("EXCLU : {}", strip_unsafe_display_chars(&reason));
            Ok(EXIT_OK)
        }
        PolicyDecision::Allow { reason } => {
            println!("AUTORISÉ : {}", strip_unsafe_display_chars(&reason));
            Ok(EXIT_OK)
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI de `malo guard add-dir/add-file`"
)]
fn run_add_rule(
    ctx: &mut AppContext,
    value: &str,
    label: &str,
    strict: bool,
    is_glob: bool,
) -> Result<i32> {
    if ctx.config.security_level == SecurityLevel::SystemShield
        && malo_os::current_platform_info().is_elevated != Some(true)
    {
        return Err(MaloError::LevelUnavailable(format!(
            "configuration Niveau 3 ({}) gérée par l'administrateur : modifiez-la en tant que root",
            safe_disp(&ctx.paths.config_file)
        )));
    }
    if is_glob {
        if ctx
            .config
            .guard
            .protected_files
            .iter()
            .any(|f| f.glob == value)
        {
            return Err(MaloError::Config(format!(
                "règle glob déjà présente : '{}'",
                strip_unsafe_display_chars(value)
            )));
        }
        ctx.config.guard.protected_files.push(FileRule {
            glob: value.to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict,
            label: label.to_owned(),
        });
    } else {
        if ctx
            .config
            .guard
            .protected_dirs
            .iter()
            .any(|d| d.path == value)
        {
            return Err(MaloError::Config(format!(
                "règle dossier déjà présente : '{}'",
                strip_unsafe_display_chars(value)
            )));
        }
        if !std::path::Path::new(value).exists() {
            eprintln!(
                "AVERTISSEMENT : le dossier '{}' n'existe pas encore sur le disque.",
                strip_unsafe_display_chars(value)
            );
        }
        ctx.config.guard.protected_dirs.push(DirRule {
            path: value.to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict,
            label: label.to_owned(),
        });
    }

    // Validate full policy compilation (including overlap with exclusions) BEFORE persisting.
    let kind_lbl = if is_glob { "glob" } else { "dossier" };
    let enforce = ctx.config.security_level != SecurityLevel::Portable;
    let res =
        GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor).and_then(|_| {
            ctx.save_config(
                AuditCategory::Guard,
                "guard_rule_add",
                &format!("ajout {kind_lbl} '{value}'"),
                enforce,
            )
        });

    match res {
        Ok(warn) => {
            println!(
                "Règle {kind_lbl} ajoutée : {}",
                strip_unsafe_display_chars(value)
            );
            if let Some(w) = warn {
                eprintln!("ALERTE : {w}");
            }
            Ok(EXIT_OK)
        }
        Err(err) => {
            if is_glob {
                let _ = ctx.config.guard.protected_files.pop();
            } else {
                let _ = ctx.config.guard.protected_dirs.pop();
            }
            Err(err)
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI de `malo guard remove-dir/remove-file`"
)]
fn run_remove_rule(ctx: &mut AppContext, value: &str, is_glob: bool) -> Result<i32> {
    let kind_lbl = if is_glob { "glob" } else { "dossier" };
    let enforce = ctx.config.security_level != SecurityLevel::Portable;
    if is_glob {
        let Some(pos) = ctx
            .config
            .guard
            .protected_files
            .iter()
            .position(|f| f.glob == value)
        else {
            return Err(MaloError::Config(format!(
                "règle glob introuvable : '{}'",
                strip_unsafe_display_chars(value)
            )));
        };
        let removed = ctx.config.guard.protected_files.remove(pos);
        match ctx.save_config(
            AuditCategory::Guard,
            "guard_rule_remove",
            &format!("retrait {kind_lbl} '{value}'"),
            enforce,
        ) {
            Ok(warn) => {
                println!(
                    "Règle {kind_lbl} retirée : {}",
                    strip_unsafe_display_chars(value)
                );
                if let Some(w) = warn {
                    eprintln!("ALERTE : {w}");
                }
                Ok(EXIT_OK)
            }
            Err(err) => {
                ctx.config.guard.protected_files.insert(pos, removed);
                Err(err)
            }
        }
    } else {
        let Some(pos) = ctx
            .config
            .guard
            .protected_dirs
            .iter()
            .position(|d| d.path == value)
        else {
            return Err(MaloError::Config(format!(
                "règle dossier introuvable : '{}'",
                strip_unsafe_display_chars(value)
            )));
        };
        let removed = ctx.config.guard.protected_dirs.remove(pos);
        match ctx.save_config(
            AuditCategory::Guard,
            "guard_rule_remove",
            &format!("retrait {kind_lbl} '{value}'"),
            enforce,
        ) {
            Ok(warn) => {
                println!(
                    "Règle {kind_lbl} retirée : {}",
                    strip_unsafe_display_chars(value)
                );
                if let Some(w) = warn {
                    eprintln!("ALERTE : {w}");
                }
                Ok(EXIT_OK)
            }
            Err(err) => {
                ctx.config.guard.protected_dirs.insert(pos, removed);
                Err(err)
            }
        }
    }
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard dry-run`")]
fn run_dry_run(ctx: &AppContext) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    let _policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    let fanotify = malo_os::probe_fanotify_support();
    if !ctx.config.guard.enabled {
        println!("ATTENTION : guard.enabled = false dans la configuration active.");
    }
    println!("Simulation guard (aucune interception noyau installée) :");
    for d in &ctx.config.guard.protected_dirs {
        let lbl = if d.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&d.label))
        };
        println!(
            "  [dossier   | {}] {}{lbl}",
            if d.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&d.path),
        );
    }
    for f in &ctx.config.guard.protected_files {
        let lbl = if f.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&f.label))
        };
        println!(
            "  [glob      | {}] {}{lbl}",
            if f.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&f.glob),
        );
    }
    for ex in &ctx.config.guard.exclusions {
        println!("  [exclusion] {}", strip_unsafe_display_chars(ex));
    }
    println!(
        "Support fanotify : {} ({})",
        if fanotify.supported { "oui" } else { "non" },
        strip_unsafe_display_chars(&fanotify.detail)
    );
    Ok(EXIT_OK)
}

fn run_daemon(ctx: &mut AppContext, max_requests: Option<usize>) -> Result<i32> {
    crate::context::require_existing_config_override(ctx)?;
    match ctx.config.security_level {
        SecurityLevel::Portable => Err(MaloError::LevelUnavailable(
            "le démon IPC n'est pas actif au Niveau 1 (Portable) ; passez au Niveau 2 via `malo level set 2`".to_owned(),
        )),
        SecurityLevel::Hardened => run_level2_ipc_daemon(ctx, max_requests),
        SecurityLevel::SystemShield => {
            if max_requests.is_some() {
                return Err(MaloError::Config(
                    "--max-requests n'est pas pris en charge au Niveau 3 (démon fanotify continu)"
                        .to_owned(),
                ));
            }
            run_level3_daemon(ctx)
        }
    }
}

#[cfg(any(unix, windows))]
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "journalisation démarrage démon IPC Niveau 2"
)]
fn run_level2_ipc_daemon(ctx: &mut AppContext, max_requests: Option<usize>) -> Result<i32> {
    use crate::context::safe_err;
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};

    let server = malo_ipc::LocalIpcServer::bind(&ctx.paths.socket_file)?;
    #[cfg(unix)]
    println!(
        "Démon Malo Niveau 2 démarré sur socket local {} (0 port TCP).",
        safe_disp(&ctx.paths.socket_file)
    );
    #[cfg(windows)]
    println!(
        "Démon Malo Niveau 2 démarré sur Named Pipe local Windows (PIPE_REJECT_REMOTE_CLIENTS, 0 port TCP)."
    );

    let mut handled_count = 0_usize;
    loop {
        if let Some(limit) = max_requests
            && handled_count >= limit
        {
            break;
        }
        let reload_override = ctx.config_override.clone();
        let was_portable = ctx.paths.portable;
        let expected_socket = ctx.paths.socket_file.clone();
        let mut new_ctx: Option<AppContext> = None;

        let res = server.serve_one(|msg| match msg {
            IpcMessage::Ping { .. } => IpcMessage::Pong {
                version: IPC_PROTOCOL_VERSION,
                security_level: ctx.config.security_level,
                pid: std::process::id(),
            },
            IpcMessage::StatusRequest { .. } => {
                let audit_head = read_audit_anchor_for_status(&ctx.paths.audit_anchor_file);
                let ks_active = matches!(
                    malo_os::check_killswitch_level3(),
                    KillswitchStatus::Active { .. }
                );
                let rules_count = ctx
                    .config
                    .guard
                    .protected_dirs
                    .len()
                    .saturating_add(ctx.config.guard.protected_files.len());
                IpcMessage::StatusResponse {
                    version: IPC_PROTOCOL_VERSION,
                    security_level: ctx.config.security_level,
                    daemon_running: true,
                    rules_count,
                    audit_head,
                    killswitch_active: ks_active,
                }
            }
            IpcMessage::ReloadConfig { .. } => handle_level2_reload(
                was_portable,
                reload_override.as_deref(),
                &expected_socket,
                &mut new_ctx,
            ),
            _ => IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message: "message non pris en charge".to_owned(),
            },
        });
        if let Some(reloaded) = new_ctx {
            *ctx = reloaded;
        }
        match res {
            Ok(()) => handled_count = handled_count.saturating_add(1),
            Err(err) => eprintln!("Requête IPC refusée : {}", safe_err(&err)),
        }
    }
    Ok(EXIT_OK)
}

#[cfg(any(unix, windows))]
fn handle_level2_reload(
    was_portable: bool,
    reload_override: Option<&std::path::Path>,
    expected_socket: &std::path::Path,
    new_ctx: &mut Option<AppContext>,
) -> malo_core::ipc_proto::IpcMessage {
    use crate::context::safe_err;
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};

    match AppContext::load(was_portable, reload_override) {
        Ok(reloaded)
            if reloaded.config.security_level == SecurityLevel::Hardened
                && reloaded.paths.socket_file == expected_socket =>
        {
            match GuardPolicy::compile(
                &reloaded.config,
                &reloaded.paths.config_dir,
                &[],
                reloaded.flavor,
            ) {
                Ok(_) => {
                    *new_ctx = Some(reloaded);
                    IpcMessage::Ack {
                        version: IPC_PROTOCOL_VERSION,
                        ok: true,
                        message: "configuration rechargée".to_owned(),
                    }
                }
                Err(err) => IpcMessage::Ack {
                    version: IPC_PROTOCOL_VERSION,
                    ok: false,
                    message: format!(
                        "rechargement refusé (politique invalide) : {}",
                        safe_err(&err)
                    ),
                },
            }
        }
        Ok(_) => IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            message: "rechargement refusé : changement de niveau ou de socket non autorisé à chaud"
                .to_owned(),
        },
        Err(err) => IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            message: format!("échec rechargement : {}", safe_err(&err)),
        },
    }
}

#[cfg(any(unix, windows))]
fn read_audit_anchor_for_status(anchor_path: &std::path::Path) -> String {
    match std::fs::symlink_metadata(anchor_path) {
        Ok(meta) if meta.file_type().is_file() => {
            malo_os::fs_safe::read_regular_bounded(anchor_path, 128)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| malo_core::hex::is_valid_sha256_hex(s))
                .unwrap_or_default()
        }
        _ => String::new(),
    }
}

#[cfg(not(any(unix, windows)))]
fn run_level2_ipc_daemon(_ctx: &mut AppContext, _max_requests: Option<usize>) -> Result<i32> {
    Err(MaloError::LevelUnavailable(
        "démon IPC Niveau 2 non disponible sur cette plateforme".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
struct Level3AuditMsg {
    action: &'static str,
    decision: malo_core::audit::AuditDecision,
    target: String,
    actor: String,
    risk: malo_core::audit::AuditRisk,
    detail: String,
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::print_stderr,
    reason = "worker d'audit asynchrone Niveau 3 évitant tout auto-deadlock FAN_OPEN_PERM"
)]
fn spawn_level3_audit_worker(
    audit_file: std::path::PathBuf,
    anchor_file: std::path::PathBuf,
) -> Result<std::sync::mpsc::SyncSender<Level3AuditMsg>> {
    use malo_core::audit::AuditEventInput;
    use malo_os::fs_safe::append_audit_entry;

    use crate::context::safe_err;

    let (tx, rx) = std::sync::mpsc::sync_channel::<Level3AuditMsg>(256);
    std::thread::Builder::new()
        .name("malo-l3-audit".to_owned())
        .spawn(move || {
            while let Ok(msg) = rx.recv() {
                if let Err(err) = append_audit_entry(
                    &audit_file,
                    &anchor_file,
                    &AuditEventInput {
                        category: AuditCategory::Guard,
                        action: msg.action,
                        decision: msg.decision,
                        target: &msg.target,
                        actor: &msg.actor,
                        risk: msg.risk,
                        detail: &msg.detail,
                    },
                ) {
                    eprintln!("ALERTE audit Niveau 3 : {}", safe_err(&err));
                }
            }
        })
        .map_err(|err| MaloError::io("démarrage worker audit Niveau 3", err))?;
    Ok(tx)
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::print_stderr,
    reason = "serveur IPC statut lecture seule pour démon Niveau 3"
)]
fn spawn_level3_status_server(
    socket_file: std::path::PathBuf,
    anchor_file: std::path::PathBuf,
    rules_count: usize,
) {
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};

    use crate::context::safe_err;

    let _ = std::thread::Builder::new()
        .name("malo-l3-status".to_owned())
        .spawn(move || {
            let server = match malo_ipc::LocalIpcServer::bind(&socket_file) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!(
                        "INFO : socket statut Niveau 3 indisponible : {}",
                        safe_err(&err)
                    );
                    return;
                }
            };
            loop {
                let res = server.serve_one(|msg| match msg {
                    IpcMessage::Ping { .. } => IpcMessage::Pong {
                        version: IPC_PROTOCOL_VERSION,
                        security_level: SecurityLevel::SystemShield,
                        pid: std::process::id(),
                    },
                    IpcMessage::StatusRequest { .. } => {
                        let audit_head = read_audit_anchor_for_status(&anchor_file);
                        let ks_active = matches!(
                            malo_os::check_killswitch_level3(),
                            KillswitchStatus::Active { .. }
                        );
                        IpcMessage::StatusResponse {
                            version: IPC_PROTOCOL_VERSION,
                            security_level: SecurityLevel::SystemShield,
                            daemon_running: true,
                            rules_count,
                            audit_head,
                            killswitch_active: ks_active,
                        }
                    }
                    _ => IpcMessage::Ack {
                        version: IPC_PROTOCOL_VERSION,
                        ok: false,
                        message: "opération non autorisée à chaud au Niveau 3".to_owned(),
                    },
                });
                if let Err(err) = res {
                    eprintln!("Requête IPC Niveau 3 refusée : {}", safe_err(&err));
                }
            }
        });
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "journalisation boucle Niveau 3 fanotify"
)]
fn run_level3_daemon(ctx: &AppContext) -> Result<i32> {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use malo_core::audit::{AuditDecision, AuditRisk};
    use malo_core::policy::TtlCache;
    use malo_os::linux::{FanotifyGuard, PollOutcome, is_root};

    if !is_root() {
        return Err(MaloError::LevelUnavailable(
            "Niveau 3 refuse de démarrer sans privilèges root/CAP_SYS_ADMIN (aucune rétrogradation silencieuse). Voir docs/INSTALL_LEVEL3.md.".to_owned(),
        ));
    }

    let exe =
        std::env::current_exe().map_err(|err| MaloError::io("localisation binaire malo", err))?;
    // Exclude ONLY Malo's exact operational files (never the whole `config_dir` or `vault.*`,
    // so relative `protected_dirs` and `vault.key` stay strictly protected!).
    let mut runtime_exclusions: Vec<PathBuf> = vec![
        ctx.paths.config_file.clone(),
        ctx.paths.audit_file.clone(),
        ctx.paths.audit_state_file.clone(),
        ctx.paths.audit_anchor_file.clone(),
        ctx.paths.runtime_dir.clone(),
    ];
    if let Ok(canon_exe) = std::fs::canonicalize(&exe) {
        runtime_exclusions.push(canon_exe);
    }

    let policy = Arc::new(GuardPolicy::compile(
        &ctx.config,
        &ctx.paths.config_dir,
        &runtime_exclusions,
        ctx.flavor,
    )?);
    let guard = Arc::new(FanotifyGuard::init()?);

    let mounted_count = mark_configured_mounts(ctx, &guard, &runtime_exclusions)?;
    if mounted_count == 0 {
        return Err(MaloError::Config(
            "aucun point de montage marqué pour fanotify : démarrage Niveau 3 refusé (fail-closed)"
                .to_owned(),
        ));
    }

    let audit_tx = spawn_level3_audit_worker(
        ctx.paths.audit_file.clone(),
        ctx.paths.audit_anchor_file.clone(),
    )?;
    let rules_count = ctx
        .config
        .guard
        .protected_dirs
        .len()
        .saturating_add(ctx.config.guard.protected_files.len());
    spawn_level3_status_server(
        ctx.paths.socket_file.clone(),
        ctx.paths.audit_anchor_file.clone(),
        rules_count,
    );

    let ttl_cache = Arc::new(Mutex::new(TtlCache::default()));
    let active_popups = Arc::new(AtomicUsize::new(0));
    let mut last_ks_log: Option<Instant> = None;

    println!(
        "Démon Malo Niveau 3 actif (fanotify FAN_OPEN_PERM | FAN_MARK_FILESYSTEM, {mounted_count} système(s) de fichiers marqué(s) — couvre les espaces de montage hôte, les sous-dossiers créés à chaud et `protected_files`)."
    );
    loop {
        let ks = malo_os::check_killswitch_level3();
        match guard.poll_next(500)? {
            PollOutcome::Timeout => {}
            PollOutcome::QueueOverflow => {
                let _ = audit_tx.try_send(Level3AuditMsg {
                    action: "fanotify_overflow",
                    decision: AuditDecision::Alert,
                    target: "kernel_queue".to_owned(),
                    actor: "fanotify".to_owned(),
                    risk: AuditRisk::High,
                    detail: "FAN_Q_OVERFLOW détecté : des événements peuvent avoir été perdus"
                        .to_owned(),
                });
            }
            PollOutcome::Event(event) => {
                dispatch_fanotify_event(
                    ctx,
                    &policy,
                    &guard,
                    &ttl_cache,
                    &active_popups,
                    &audit_tx,
                    &exe,
                    &ks,
                    &mut last_ks_log,
                    event,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    reason = "boucle rapide fanotify évitant les allocations superflues"
)]
fn dispatch_fanotify_event(
    ctx: &AppContext,
    policy: &GuardPolicy,
    guard: &std::sync::Arc<malo_os::linux::FanotifyGuard>,
    ttl_cache: &std::sync::Arc<std::sync::Mutex<malo_core::policy::TtlCache>>,
    active_popups: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    audit_tx: &std::sync::mpsc::SyncSender<Level3AuditMsg>,
    exe: &std::path::Path,
    ks: &KillswitchStatus,
    last_ks_log: &mut Option<std::time::Instant>,
    event: malo_os::linux::PendingFanotifyEvent,
) {
    use malo_core::audit::{AuditDecision, AuditRisk};
    use std::sync::atomic::Ordering;

    const MAX_ACTIVE_POPUPS: usize = 4;

    // ONLY the daemon's own PID bypasses policy evaluation (popup PIDs are untrusted user-space
    // processes and MUST be evaluated against `Protected` rules!).
    if guard.is_self(&event) {
        let _ = event.respond(true);
        return;
    }
    if killswitch_allows_access(audit_tx, ks, last_ks_log) {
        let _ = event.respond(true);
        return;
    }
    let Some(ref target_path) = event.resolved_path else {
        let _ = audit_tx.try_send(Level3AuditMsg {
            action: "file_access",
            decision: AuditDecision::Deny,
            target: "<unresolved-fd>".to_owned(),
            actor: format!("pid:{}", event.pid),
            risk: AuditRisk::High,
            detail: "impossible de résoudre /proc/self/fd (fail-closed)".to_owned(),
        });
        let _ = event.respond(false);
        return;
    };
    // Fast-path in-memory policy evaluation checking BOTH read & write (since `FAN_OPEN_PERM`
    // does not expose caller open flags `O_RDONLY`/`O_WRONLY`/`O_RDWR`).
    let (canonical_key, rule_label, strict) = match policy.evaluate_any_action(target_path) {
        PolicyDecision::Allow { .. } | PolicyDecision::Excluded { .. } => {
            let _ = event.respond(true);
            return;
        }
        PolicyDecision::DenyError { reason } => {
            let _ = audit_tx.try_send(Level3AuditMsg {
                action: "file_access",
                decision: AuditDecision::Deny,
                target: safe_disp(target_path),
                actor: format!("pid:{}", event.pid),
                risk: AuditRisk::High,
                detail: reason,
            });
            let _ = event.respond(false);
            return;
        }
        PolicyDecision::Protected {
            canonical_path,
            rule_label,
            strict,
            ..
        } => (canonical_path, rule_label, strict),
    };

    // Never allow a pop-up helper PID (unprivileged, potentially ptraced under yama=0/WSL2) to
    // access a Protected path, and never spawn a recursive pop-up for it.
    if guard.is_popup(&event) {
        let _ = audit_tx.try_send(Level3AuditMsg {
            action: "popup_protected_access_denied",
            decision: AuditDecision::Deny,
            target: safe_disp(target_path),
            actor: format!("popup_pid:{}", event.pid),
            risk: AuditRisk::High,
            detail: "tentative d'accès à une ressource protégée par un processus pop-up refusée"
                .to_owned(),
        });
        let _ = event.respond(false);
        return;
    }

    let prev = active_popups.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_ACTIVE_POPUPS {
        active_popups.fetch_sub(1, Ordering::AcqRel);
        let _ = audit_tx.try_send(Level3AuditMsg {
            action: "popup_limit_reached",
            decision: AuditDecision::Deny,
            target: safe_disp(target_path),
            actor: format!("pid:{}", event.pid),
            risk: AuditRisk::High,
            detail: "plafond de pop-ups concurrents atteint (fail-closed)".to_owned(),
        });
        let _ = event.respond(false);
        return;
    }
    spawn_fanotify_worker(
        ctx,
        guard,
        ttl_cache,
        active_popups,
        audit_tx,
        exe,
        event,
        canonical_key,
        rule_label,
        strict,
    );
}

#[cfg(target_os = "linux")]
struct PopupSlotGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(target_os = "linux")]
impl Drop for PopupSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    reason = "worker isolé fanotify évitant tout deadlock de la boucle poll_next"
)]
fn spawn_fanotify_worker(
    ctx: &AppContext,
    guard: &std::sync::Arc<malo_os::linux::FanotifyGuard>,
    ttl_cache: &std::sync::Arc<std::sync::Mutex<malo_core::policy::TtlCache>>,
    active_popups: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    audit_tx: &std::sync::mpsc::SyncSender<Level3AuditMsg>,
    exe: &std::path::Path,
    event: malo_os::linux::PendingFanotifyEvent,
    canonical_key: String,
    rule_label: String,
    strict: bool,
) {
    use malo_core::audit::{AuditDecision, AuditRisk};
    use std::sync::Arc;

    let worker_guard = Arc::clone(guard);
    let worker_cache = Arc::clone(ttl_cache);
    let slot_guard = PopupSlotGuard(Arc::clone(active_popups));
    let worker_exe = exe.to_path_buf();
    let worker_audit_file = ctx.paths.audit_file.clone();
    let worker_anchor_file = ctx.paths.audit_anchor_file.clone();
    let worker_timeout = ctx.config.guard.timeout_seconds;
    let worker_ttl = ctx.config.guard.allow_ttl_seconds;
    let worker_notify_before_popup = ctx.config.guard.notify_before_popup;
    let audit_tx_worker = audit_tx.clone();
    let fallback_target = event
        .resolved_path
        .as_deref()
        .map_or_else(|| "<unresolved-fd>".to_owned(), safe_disp);
    let fallback_pid = event.pid;

    // Never panic on thread spawn failure (`panic = "abort"` would close fanotify_fd and fail-open!).
    let spawn_res = std::thread::Builder::new()
        .name("malo-fanotify-worker".to_owned())
        .spawn(move || {
            let _slot = slot_guard;
            handle_fanotify_worker(
                &worker_audit_file,
                &worker_anchor_file,
                worker_timeout,
                worker_ttl,
                worker_notify_before_popup,
                &worker_guard,
                &worker_cache,
                &audit_tx_worker,
                &worker_exe,
                event,
                &canonical_key,
                &rule_label,
                strict,
            );
        });
    if let Err(err) = spawn_res {
        // `event` was moved into the closure and dropped on `Err`, sending `FAN_DENY` via Drop!
        let _ = audit_tx.try_send(Level3AuditMsg {
            action: "worker_spawn_failed",
            decision: AuditDecision::Deny,
            target: fallback_target,
            actor: format!("pid:{fallback_pid}"),
            risk: AuditRisk::High,
            detail: format!(
                "échec création thread worker fanotify (refus fail-closed) : {}",
                strip_unsafe_display_chars(&err.to_string())
            ),
        });
    }
}

#[cfg(target_os = "linux")]
fn mark_configured_mounts(
    ctx: &AppContext,
    guard: &malo_os::linux::FanotifyGuard,
    runtime_exclusions: &[std::path::PathBuf],
) -> Result<usize> {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    let mut marked_devs = BTreeSet::new();
    for dir_rule in &ctx.config.guard.protected_dirs {
        let candidate = PathBuf::from(&dir_rule.path);
        let resolved = if candidate.is_absolute() {
            candidate
        } else {
            ctx.paths.config_dir.join(candidate)
        };
        let meta = std::fs::symlink_metadata(&resolved).map_err(|err| {
            MaloError::io(format!("stat protected_dir {}", safe_disp(&resolved)), err)
        })?;
        if meta.file_type().is_symlink() {
            return Err(MaloError::SymlinkRejected(resolved));
        }
        let dev = guard.mark_mount(&resolved, runtime_exclusions)?;
        marked_devs.insert(dev);
    }
    Ok(marked_devs.len())
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    clippy::print_stderr,
    reason = "worker isolé fanotify évitant tout deadlock de la boucle poll_next"
)]
fn handle_fanotify_worker(
    audit_file: &std::path::Path,
    anchor_file: &std::path::Path,
    timeout_seconds: u64,
    allow_ttl_seconds: u64,
    notify_before_popup: bool,
    guard: &malo_os::linux::FanotifyGuard,
    ttl_cache: &std::sync::Mutex<malo_core::policy::TtlCache>,
    audit_tx: &std::sync::mpsc::SyncSender<Level3AuditMsg>,
    exe: &std::path::Path,
    event: malo_os::linux::PendingFanotifyEvent,
    canonical_key: &str,
    rule_label: &str,
    strict: bool,
) {
    use malo_core::audit::{AuditDecision, AuditEventInput, AuditRisk};
    use malo_os::fs_safe::append_audit_entry;

    use crate::context::safe_err;

    let Some(ref target_path) = event.resolved_path else {
        let _ = event.respond(false);
        return;
    };

    let proc_info = malo_os::read_process_info(event.pid);
    let (Some(caller_uid), Some(target_group)) = (
        proc_info.uid.filter(|&u| u > 0),
        proc_info.gid.filter(|&g| g > 0),
    ) else {
        let _ = audit_tx.try_send(Level3AuditMsg {
            action: "file_access",
            decision: AuditDecision::Deny,
            target: safe_disp(target_path),
            actor: format!("pid:{}", proc_info.pid),
            risk: AuditRisk::High,
            detail: "processus appelant root ou UID/GID non résolu : refus fail-closed".to_owned(),
        });
        let _ = event.respond(false);
        return;
    };
    let cache_actor = format!("uid:{caller_uid}");
    if !strict
        && ttl_cache
            .lock()
            .is_ok_and(|mut c| c.is_allowed(&cache_actor, canonical_key, event.access))
    {
        let _ = event.respond(true);
        return;
    }

    let (mut allow, reason) = prompt_fanotify_approval(
        timeout_seconds,
        allow_ttl_seconds,
        notify_before_popup,
        guard,
        exe,
        &proc_info,
        caller_uid,
        target_group,
        target_path,
        event.access,
        rule_label,
        strict,
    );
    let audit_res = append_audit_entry(
        audit_file,
        anchor_file,
        &AuditEventInput {
            category: AuditCategory::Guard,
            action: "file_access",
            decision: if allow {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            target: &safe_disp(target_path),
            actor: &format!("pid:{}", proc_info.pid),
            risk: AuditRisk::High,
            detail: &reason,
        },
    );
    match audit_res {
        Ok(_) if allow && !strict && allow_ttl_seconds > 0 => {
            // Only populate TTL cache after mandatory audit entry succeeded.
            if let Ok(mut c) = ttl_cache.lock() {
                c.record_allow(&cache_actor, canonical_key, event.access, allow_ttl_seconds);
            }
        }
        Ok(_) => {}
        Err(err) => {
            eprintln!("ALERTE audit fanotify : {}", safe_err(&err));
            if allow {
                // Fail-closed: never allow protected access if mandatory audit fails.
                allow = false;
            }
        }
    }
    let _ = event.respond(allow);
}

#[cfg(target_os = "linux")]
fn killswitch_allows_access(
    audit_tx: &std::sync::mpsc::SyncSender<Level3AuditMsg>,
    ks: &KillswitchStatus,
    last_ks_log: &mut Option<std::time::Instant>,
) -> bool {
    use std::time::{Duration, Instant};

    use malo_core::audit::{AuditDecision, AuditRisk};

    let ks_log_interval = Duration::from_secs(60);
    match ks {
        KillswitchStatus::Active { path } => {
            if last_ks_log.is_none_or(|t| t.elapsed() >= ks_log_interval) {
                *last_ks_log = Some(Instant::now());
                let _ = audit_tx.try_send(Level3AuditMsg {
                    action: "killswitch_active",
                    decision: AuditDecision::Alert,
                    target: path.clone(),
                    actor: "system".to_owned(),
                    risk: AuditRisk::High,
                    detail: "kill-switch d'urgence actif : accès autorisé temporairement"
                        .to_owned(),
                });
            }
            true
        }
        KillswitchStatus::Restricted { path, reason } => {
            if last_ks_log.is_none_or(|t| t.elapsed() >= ks_log_interval) {
                *last_ks_log = Some(Instant::now());
                let _ = audit_tx.try_send(Level3AuditMsg {
                    action: "killswitch_restricted",
                    decision: AuditDecision::Alert,
                    target: path.clone(),
                    actor: "system".to_owned(),
                    risk: AuditRisk::High,
                    detail: reason.clone(),
                });
            }
            false
        }
        KillswitchStatus::TamperedOrInvalid { path, reason } => {
            if last_ks_log.is_none_or(|t| t.elapsed() >= ks_log_interval) {
                *last_ks_log = Some(Instant::now());
                let _ = audit_tx.try_send(Level3AuditMsg {
                    action: "killswitch_invalid",
                    decision: AuditDecision::Alert,
                    target: path.clone(),
                    actor: "system".to_owned(),
                    risk: AuditRisk::High,
                    detail: reason.clone(),
                });
            }
            false
        }
        KillswitchStatus::Inactive => false,
    }
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    reason = "paramètres d'approbation fanotify passés explicitement"
)]
fn prompt_fanotify_approval(
    timeout_seconds: u64,
    allow_ttl_seconds: u64,
    notify_before_popup: bool,
    guard: &malo_os::linux::FanotifyGuard,
    exe: &std::path::Path,
    proc_info: &malo_os::ProcessInfo,
    caller_uid: u32,
    target_group: u32,
    target_path: &std::path::Path,
    access: AccessKind,
    rule_label: &str,
    strict: bool,
) -> (bool, String) {
    use malo_core::ipc_proto::{
        ApprovalDecision, ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, IpcMessage,
        encode_frame,
    };
    use malo_core::ssh::RiskLevel;
    use malo_os::linux::{PopupStdioMode, extract_safe_display_env, spawn_popup_mode_stdio};

    let Ok(nonce) = malo_os::generate_nonce_hex() else {
        return (false, "échec CSPRNG nonce (fail-closed)".to_owned());
    };
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let ttl_secs = if strict { 0 } else { allow_ttl_seconds };
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("guard-{short_nonce}-{}", malo_core::time::now_epoch_secs()),
        nonce,
        kind: ApprovalKind::FileAccess,
        target: safe_disp(target_path),
        action: access.as_str().to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: proc_info.pid,
        caller_ppid: proc_info.ppid,
        caller_cmd_untrusted: proc_info.cmdline_untrusted.clone(),
        reason_unverified: format!("règle : {}", strip_unsafe_display_chars(rule_label)),
        timeout_seconds,
        allow_ttl_seconds: ttl_secs,
        commands: Vec::new(),
    };
    let Ok(frame) = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req.clone()))) else {
        return (
            false,
            "échec encodage trame pop-up (fail-closed)".to_owned(),
        );
    };
    let caller_env = extract_safe_display_env(proc_info.pid, caller_uid);
    let env_refs: Vec<(&str, &str)> = caller_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mode = if notify_before_popup {
        PopupStdioMode::ApprovalNotify
    } else {
        PopupStdioMode::Approval
    };
    let resp = spawn_popup_mode_stdio(
        exe,
        mode,
        Some((caller_uid, target_group)),
        &env_refs,
        &frame,
        req.timeout_seconds,
        |pid, add| {
            if add {
                guard.track_popup_pid(pid);
            } else {
                guard.untrack_popup_pid(pid);
            }
        },
    )
    .ok()
    .map(|bytes| malo_ipc::validate_anonymous_approval_reply(&req, &bytes));

    let allow = matches!(
        resp.as_ref().map(|r| r.decision),
        Some(ApprovalDecision::AllowOnce)
    ) || matches!(
        resp.as_ref().map(|r| r.decision),
        Some(ApprovalDecision::AllowTtl) if !strict && ttl_secs > 0
    );
    let reason = resp.as_ref().map_or_else(
        || "pop-up indisponible (fail-closed)".to_owned(),
        |r| r.human_reason.clone(),
    );
    (allow, reason)
}

#[cfg(not(target_os = "linux"))]
fn run_level3_daemon(_ctx: &AppContext) -> Result<i32> {
    Err(MaloError::LevelUnavailable(
        "le démon Niveau 3 fanotify est spécifique à Linux/WSL2. Voir docs/INSTALL_LEVEL3.md."
            .to_owned(),
    ))
}
