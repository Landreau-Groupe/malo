#[cfg(target_os = "linux")]
mod broker;
mod request;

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
        GuardSubcommand::Request { path, reason } => request::run(ctx, path, reason),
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
                if d.strict { "strict" } else { "standard" },
                strip_unsafe_display_chars(&d.path)
            );
        }
        for f in &sys_cfg.guard.protected_files {
            println!(
                "  [système N3 | glob    | {}] {}",
                if f.strict { "strict" } else { "standard" },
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
            if d.strict { "strict" } else { "standard" },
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
            if f.strict { "strict" } else { "standard" },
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
        "Garde activé : {} · timeout : {} s · ancien TTL : {} s (ignoré pour les ouvertures)",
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
                if strict { "strict" } else { "standard" },
                strip_unsafe_display_chars(&rule_label)
            );
            request::explain(path, kind);
            return Ok(EXIT_ALERT);
        }
    }
    #[cfg(target_os = "linux")]
    if broker::protected(path)? {
        println!("PROTÉGÉ [SYSTÈME Niveau 3] · ouverture directe refusée");
        request::explain(path, kind);
        return Ok(EXIT_ALERT);
    }
    let policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    match policy.evaluate(path, kind) {
        PolicyDecision::Protected {
            rule_label, strict, ..
        } => {
            println!(
                "PROTÉGÉ ({}) · règle : {}",
                if strict { "strict" } else { "standard" },
                strip_unsafe_display_chars(&rule_label)
            );
            request::explain(path, kind);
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
            if d.strict { "strict" } else { "standard" },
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
            if f.strict { "strict" } else { "standard" },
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
const MAX_IPC_ACK_ERROR_BYTES: usize = 4_096;

#[cfg(any(unix, windows))]
fn handle_level2_reload(
    was_portable: bool,
    reload_override: Option<&std::path::Path>,
    expected_socket: &std::path::Path,
    new_ctx: &mut Option<AppContext>,
) -> malo_core::ipc_proto::IpcMessage {
    use crate::context::safe_err;
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};
    use malo_core::sanitize::truncate_utf8;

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
                        truncate_utf8(&safe_err(&err), MAX_IPC_ACK_ERROR_BYTES)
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
            message: format!(
                "échec rechargement : {}",
                truncate_utf8(&safe_err(&err), MAX_IPC_ACK_ERROR_BYTES)
            ),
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
    use std::sync::Arc;
    use std::time::Instant;

    use malo_core::audit::{AuditDecision, AuditRisk};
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

    // A broker failure must never turn off the kernel guard. No fallback from a
    // failed official request to an implicit prompt or to a cached permission.
    if let Err(err) = broker::start(ctx, Arc::clone(&policy), exe) {
        eprintln!(
            "Lecture officielle N3 indisponible (protection maintenue) : {}",
            crate::context::safe_err(&err)
        );
    }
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
                dispatch_fanotify_event(&policy, &guard, &audit_tx, &ks, &mut last_ks_log, event);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn dispatch_fanotify_event(
    policy: &GuardPolicy,
    guard: &malo_os::linux::FanotifyGuard,
    audit_tx: &std::sync::mpsc::SyncSender<Level3AuditMsg>,
    ks: &KillswitchStatus,
    last_ks_log: &mut Option<std::time::Instant>,
    event: malo_os::linux::PendingFanotifyEvent,
) {
    use malo_core::audit::{AuditDecision, AuditRisk};

    // No identity guessed from a program name or argv. Only our own threads
    // (including the credential-dropped reader) and the emergency switch are exempt.
    if guard.is_self(&event) || killswitch_allows_access(audit_tx, ks, last_ks_log) {
        let _ = event.respond(true);
        return;
    }
    let verdict = event
        .resolved_path
        .as_deref()
        .map(|path| policy.evaluate_any_action(path));
    let Some(detail) = implicit_denial(verdict) else {
        let _ = event.respond(true);
        return;
    };
    let target = event
        .resolved_path
        .as_deref()
        .map_or_else(|| "<unresolved-fd>".to_owned(), safe_disp);
    let pid = event.pid;
    // FAN_DENY has no text payload. Release the caller before queuing the
    // explanation: a full log queue must never block an open or launch a GUI.
    let _ = event.respond(false);
    let _ = audit_tx.try_send(Level3AuditMsg {
        action: "file_access",
        decision: AuditDecision::Deny,
        target,
        actor: format!("pid:{pid}"),
        risk: AuditRisk::High,
        detail,
    });
}

#[cfg(target_os = "linux")]
fn implicit_denial(verdict: Option<PolicyDecision>) -> Option<String> {
    match verdict {
        Some(PolicyDecision::Allow { .. } | PolicyDecision::Excluded { .. }) => None,
        Some(PolicyDecision::Protected { .. }) => Some(request::INSTRUCTIONS.to_owned()),
        Some(PolicyDecision::DenyError { reason }) => Some(reason),
        None => Some("chemin de l'ouverture impossible à résoudre (fail-closed)".to_owned()),
    }
}

#[cfg(target_os = "linux")]
fn mark_configured_mounts(
    ctx: &AppContext,
    guard: &malo_os::linux::FanotifyGuard,
    runtime_exclusions: &[std::path::PathBuf],
) -> Result<usize> {
    use std::path::PathBuf;

    let mut paths = Vec::new();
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
        paths.push(resolved);
    }
    guard.mark_mounts(&paths, runtime_exclusions)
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

#[cfg(all(test, unix))]
#[test]
fn level2_private_status_and_reload_even_when_system_overlay_is_installed()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION as V, IpcMessage};
    use malo_os::fs_safe::write_atomic_nofollow;
    use std::time::Duration;
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().canonicalize()?.join("local/malo.toml");
    let mut config = malo_core::MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    write_atomic_nofollow(&cfg, &config.to_toml_string()?, false)?;
    let mut ctx = AppContext::load(false, Some(&cfg))?;
    let addr = ctx.paths.socket_file.clone();
    let worker = std::thread::spawn(move || run_level2_ipc_daemon(&mut ctx, Some(4)));
    for _ in 0..200 {
        if addr.exists() || worker.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let send = |msg| malo_ipc::send_control_request(&addr, &msg);
    assert!(matches!(
        send(IpcMessage::Ping { version: V })?,
        IpcMessage::Pong {
            security_level: SecurityLevel::Hardened,
            ..
        }
    ));
    assert!(
        matches!(send(IpcMessage::StatusRequest { version: V })?, IpcMessage::StatusResponse { rules_count, .. } if rules_count == config.guard.protected_files.len())
    );
    config.guard.protected_files.clear();
    write_atomic_nofollow(&cfg, &config.to_toml_string()?, false)?;
    assert!(matches!(
        send(IpcMessage::ReloadConfig { version: V })?,
        IpcMessage::Ack { ok: true, .. }
    ));
    assert!(matches!(
        send(IpcMessage::StatusRequest { version: V })?,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));
    assert_eq!(
        worker
            .join()
            .map_err(|_| std::io::Error::other("démon N2 interrompu"))??,
        EXIT_OK
    );
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn level2_reload_oversized_config_load_error_returns_bounded_ack_frame()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use malo_core::ipc_proto::{
        IPC_PROTOCOL_VERSION, IpcMessage, MAX_IPC_FRAME_BYTES, encode_frame,
    };
    use malo_os::fs_safe::write_atomic_nofollow;

    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().canonicalize()?.join("local/malo.toml");
    let mut cfg = malo_core::MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files.clear();
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;
    let ctx = AppContext::load(false, Some(&cfg_path))?;

    cfg.guard.protected_files = vec![FileRule {
        glob: format!("[{}", "a".repeat(70_000)),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    }];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let mut new_ctx = None;
    let reply = handle_level2_reload(false, Some(&cfg_path), &ctx.paths.socket_file, &mut new_ctx);
    assert!(new_ctx.is_none());
    assert!(matches!(
        reply,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            ref message,
        } if message.starts_with("échec rechargement : ")
    ));
    let frame = encode_frame(&reply)?;
    assert!(frame.len() <= 4_usize.saturating_add(MAX_IPC_FRAME_BYTES));
    let decoded = malo_ipc::read_frame(&mut frame.as_slice())?;
    assert_eq!(decoded, reply);
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn level2_reload_oversized_policy_compile_error_returns_bounded_ack_frame()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION as V, IpcMessage, MAX_IPC_FRAME_BYTES};
    use malo_os::fs_safe::write_atomic_nofollow;
    use std::time::Duration;

    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_path = base.join("local/malo.toml");
    let mut cfg = malo_core::MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files.clear();
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let mut ctx = AppContext::load(false, Some(&cfg_path))?;
    let addr = ctx.paths.socket_file.clone();
    let worker = std::thread::spawn(move || run_level2_ipc_daemon(&mut ctx, Some(3)));
    for _ in 0..200 {
        if addr.exists() || worker.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let send = |msg| malo_ipc::send_control_request(&addr, &msg);
    assert!(matches!(
        send(IpcMessage::StatusRequest { version: V })?,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));

    let prot_dir = base.join("prot_dir");
    std::fs::create_dir_all(&prot_dir)?;
    let prot_str = prot_dir
        .to_str()
        .ok_or_else(|| std::io::Error::other("chemin prot_dir non UTF-8"))?
        .to_owned();
    cfg.guard.protected_dirs = vec![DirRule {
        path: prot_str.clone(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "\"".repeat(70_000),
    }];
    cfg.guard.exclusions = vec![prot_str];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let reply = send(IpcMessage::ReloadConfig { version: V })?;
    match &reply {
        IpcMessage::Ack {
            version: V,
            ok: false,
            message,
        } => {
            assert!(message.starts_with("rechargement refusé (politique invalide) : "));
            let frame = malo_core::ipc_proto::encode_frame(&reply)?;
            assert!(frame.len() <= MAX_IPC_FRAME_BYTES);
        }
        other => {
            return Err(format!("réponse inattendue : {other:?}").into());
        }
    }

    assert!(matches!(
        send(IpcMessage::StatusRequest { version: V })?,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));
    assert_eq!(
        worker
            .join()
            .map_err(|_| std::io::Error::other("démon N2 interrompu"))??,
        EXIT_OK
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run_level3_daemon(_ctx: &AppContext) -> Result<i32> {
    Err(MaloError::LevelUnavailable(
        "le démon Niveau 3 fanotify est spécifique à Linux/WSL2. Voir docs/INSTALL_LEVEL3.md."
            .to_owned(),
    ))
}
