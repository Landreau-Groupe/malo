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
        GuardSubcommand::Status => Ok(run_status(ctx)),
        GuardSubcommand::CheckConfig => run_check_config(ctx),
        GuardSubcommand::TestRule { path, action } => run_test_rule(ctx, path, *action),
        GuardSubcommand::AddDir {
            path,
            label,
            allow_ttl,
        } => run_add_rule(ctx, path, label, !allow_ttl, false),
        GuardSubcommand::AddFile {
            glob,
            label,
            allow_ttl,
        } => run_add_rule(ctx, glob, label, !allow_ttl, true),
        GuardSubcommand::DryRun => run_dry_run(ctx),
        GuardSubcommand::Daemon { max_requests } => run_daemon(ctx, *max_requests),
    }
}

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard status`")]
fn run_status(ctx: &AppContext) -> i32 {
    let ks = malo_os::check_killswitch_level3();
    let ks_label = match &ks {
        KillswitchStatus::Inactive => "inactif".to_owned(),
        KillswitchStatus::Active { path } => {
            format!("ACTIF ({})", strip_unsafe_display_chars(path))
        }
        KillswitchStatus::TamperedOrInvalid { path, reason } => format!(
            "ALTÉRÉ/INVALIDE ({}) : {} — ignoré (fail-closed)",
            strip_unsafe_display_chars(path),
            strip_unsafe_display_chars(reason)
        ),
    };
    let daemon_up = malo_ipc::ping_daemon(&ctx.paths.socket_file);
    println!(
        "Niveau actif : {} ({})",
        ctx.config.security_level.as_u8(),
        ctx.config.security_level.label_fr()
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
    println!(
        "Démon IPC local : {}",
        if daemon_up { "actif" } else { "arrêté" }
    );
    println!("Kill-switch Niveau 3 : {ks_label}");
    EXIT_OK
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI de `malo guard check-config`"
)]
fn run_check_config(ctx: &AppContext) -> Result<i32> {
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
    let policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    let kind = match action {
        AccessArg::Read => AccessKind::Read,
        AccessArg::Write => AccessKind::Write,
    };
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
    if is_glob {
        ctx.config.guard.protected_files.push(FileRule {
            glob: value.to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict,
            label: label.to_owned(),
        });
    } else {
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

#[allow(clippy::print_stdout, reason = "sortie CLI de `malo guard dry-run`")]
fn run_dry_run(ctx: &AppContext) -> Result<i32> {
    let _policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    let fanotify = malo_os::probe_fanotify_support();
    println!("Simulation guard (aucune interception noyau installée) :");
    for d in &ctx.config.guard.protected_dirs {
        println!(
            "  [dossier   | {}] {} ({})",
            if d.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&d.path),
            strip_unsafe_display_chars(&d.label)
        );
    }
    for f in &ctx.config.guard.protected_files {
        println!(
            "  [glob      | {}] {} ({})",
            if f.strict { "strict" } else { "TTL" },
            strip_unsafe_display_chars(&f.glob),
            strip_unsafe_display_chars(&f.label)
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

#[cfg(unix)]
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "journalisation démarrage démon IPC Niveau 2"
)]
fn run_level2_ipc_daemon(ctx: &mut AppContext, max_requests: Option<usize>) -> Result<i32> {
    use crate::context::safe_err;
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};

    let server = malo_ipc::LocalIpcServer::bind(&ctx.paths.socket_file)?;
    println!(
        "Démon Malo Niveau 2 démarré sur socket local {} (0 port TCP).",
        safe_disp(&ctx.paths.socket_file)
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
            IpcMessage::ReloadConfig { .. } => {
                match AppContext::load(was_portable, reload_override.as_deref()) {
                    Ok(reloaded)
                        if reloaded.config.security_level == SecurityLevel::Hardened
                            && reloaded.paths.socket_file == expected_socket =>
                    {
                        new_ctx = Some(reloaded);
                        IpcMessage::Ack {
                            version: IPC_PROTOCOL_VERSION,
                            ok: true,
                            message: "configuration rechargée".to_owned(),
                        }
                    }
                    Ok(_) => IpcMessage::Ack {
                        version: IPC_PROTOCOL_VERSION,
                        ok: false,
                        message: "rechargement refusé : changement de niveau ou de socket non autorisé à chaud".to_owned(),
                    },
                    Err(err) => IpcMessage::Ack {
                        version: IPC_PROTOCOL_VERSION,
                        ok: false,
                        message: format!("échec rechargement : {}", safe_err(&err)),
                    },
                }
            }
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

#[cfg(unix)]
fn read_audit_anchor_for_status(anchor_path: &std::path::Path) -> String {
    match std::fs::symlink_metadata(anchor_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => "ERREUR_ANCRE".to_owned(),
        Ok(_) => malo_os::fs_safe::read_regular_bounded(anchor_path, 128)
            .map_or_else(|_| "ERREUR_ANCRE".to_owned(), |s| s.trim().to_owned()),
    }
}

#[cfg(not(unix))]
fn run_level2_ipc_daemon(_ctx: &mut AppContext, _max_requests: Option<usize>) -> Result<i32> {
    Err(MaloError::LevelUnavailable(
        "démon IPC Niveau 2 réservé aux plateformes Unix (Named Pipe Windows planifié sous service dédié)".to_owned(),
    ))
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

    use crate::context::safe_err;

    if !is_root() {
        return Err(MaloError::LevelUnavailable(
            "Niveau 3 refuse de démarrer sans privilèges root/CAP_SYS_ADMIN (aucune rétrogradation silencieuse). Voir docs/INSTALL_LEVEL3.md.".to_owned(),
        ));
    }

    let exe =
        std::env::current_exe().map_err(|err| MaloError::io("localisation binaire malo", err))?;
    let mut runtime_exclusions: Vec<PathBuf> = vec![
        ctx.paths.config_dir.clone(),
        ctx.paths.state_dir.clone(),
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

    let ttl_cache = Arc::new(Mutex::new(TtlCache::default()));
    let active_popups = Arc::new(AtomicUsize::new(0));
    let mut last_ks_log: Option<Instant> = None;

    println!(
        "Démon Malo Niveau 3 actif (fanotify FAN_OPEN_PERM | FAN_MARK_MOUNT, {mounted_count} point(s) de montage marqué(s) — couvre aussi les sous-dossiers créés à chaud et `protected_files` sur ces montages)."
    );
    loop {
        let ks = malo_os::check_killswitch_level3();
        match guard.poll_next(500)? {
            PollOutcome::Timeout => {}
            PollOutcome::QueueOverflow => {
                if let Err(err) = ctx.append_audit(
                    AuditCategory::Guard,
                    "fanotify_overflow",
                    AuditDecision::Alert,
                    "kernel_queue",
                    "fanotify",
                    AuditRisk::High,
                    "FAN_Q_OVERFLOW détecté : des événements peuvent avoir été perdus",
                ) {
                    eprintln!("ALERTE audit : {}", safe_err(&err));
                }
            }
            PollOutcome::Event(event) => {
                dispatch_fanotify_event(
                    ctx,
                    &policy,
                    &guard,
                    &ttl_cache,
                    &active_popups,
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
    exe: &std::path::Path,
    ks: &KillswitchStatus,
    last_ks_log: &mut Option<std::time::Instant>,
    event: malo_os::linux::PendingFanotifyEvent,
) {
    use malo_core::audit::{AuditDecision, AuditRisk};
    use std::sync::atomic::Ordering;

    const MAX_ACTIVE_POPUPS: usize = 4;

    if guard.is_self_or_popup(&event) {
        let _ = event.respond(true);
        return;
    }
    if killswitch_allows_access(ctx, ks, last_ks_log) {
        let _ = event.respond(true);
        return;
    }
    let Some(ref target_path) = event.resolved_path else {
        let _ = event.respond(false);
        return;
    };
    // Fast-path in-memory policy evaluation prevents harmless traffic from saturating worker slots.
    let (canonical_key, rule_label, strict) = match policy.evaluate(target_path, event.access) {
        PolicyDecision::Allow { .. } | PolicyDecision::Excluded { .. } => {
            let _ = event.respond(true);
            return;
        }
        PolicyDecision::DenyError { reason } => {
            let _ = ctx.append_audit(
                AuditCategory::Guard,
                "file_access",
                AuditDecision::Deny,
                &safe_disp(target_path),
                &format!("pid:{}", event.pid),
                AuditRisk::High,
                &reason,
            );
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

    let prev = active_popups.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_ACTIVE_POPUPS {
        active_popups.fetch_sub(1, Ordering::AcqRel);
        let _ = ctx.append_audit(
            AuditCategory::Guard,
            "popup_limit_reached",
            AuditDecision::Deny,
            &safe_disp(target_path),
            &format!("pid:{}", event.pid),
            AuditRisk::High,
            "plafond de pop-ups concurrents atteint (fail-closed)",
        );
        let _ = event.respond(false);
        return;
    }
    spawn_fanotify_worker(
        ctx,
        guard,
        ttl_cache,
        active_popups,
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
    exe: &std::path::Path,
    event: malo_os::linux::PendingFanotifyEvent,
    canonical_key: String,
    rule_label: String,
    strict: bool,
) {
    use std::sync::Arc;

    let worker_guard = Arc::clone(guard);
    let worker_cache = Arc::clone(ttl_cache);
    let slot_guard = PopupSlotGuard(Arc::clone(active_popups));
    let worker_exe = exe.to_path_buf();
    let worker_audit_file = ctx.paths.audit_file.clone();
    let worker_anchor_file = ctx.paths.audit_anchor_file.clone();
    let worker_timeout = ctx.config.guard.timeout_seconds;
    let worker_ttl = ctx.config.guard.allow_ttl_seconds;
    // Keep the poll loop non-blocking so self/pop-up accesses are allowed immediately (zero deadlock).
    std::thread::spawn(move || {
        let _slot = slot_guard;
        handle_fanotify_worker(
            &worker_audit_file,
            &worker_anchor_file,
            worker_timeout,
            worker_ttl,
            &worker_guard,
            &worker_cache,
            &worker_exe,
            event,
            &canonical_key,
            &rule_label,
            strict,
        );
    });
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
    guard: &malo_os::linux::FanotifyGuard,
    ttl_cache: &std::sync::Mutex<malo_core::policy::TtlCache>,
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
    ctx: &AppContext,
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
                let _ = ctx.append_audit(
                    AuditCategory::Guard,
                    "killswitch_active",
                    AuditDecision::Alert,
                    path,
                    "system",
                    AuditRisk::High,
                    "kill-switch d'urgence actif : accès autorisé temporairement",
                );
            }
            true
        }
        KillswitchStatus::TamperedOrInvalid { path, reason } => {
            if last_ks_log.is_none_or(|t| t.elapsed() >= ks_log_interval) {
                *last_ks_log = Some(Instant::now());
                let _ = ctx.append_audit(
                    AuditCategory::Guard,
                    "killswitch_invalid",
                    AuditDecision::Alert,
                    path,
                    "system",
                    AuditRisk::High,
                    reason,
                );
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
    use malo_os::linux::{extract_safe_display_env, spawn_popup_stdio};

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
    let resp = spawn_popup_stdio(
        exe,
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
