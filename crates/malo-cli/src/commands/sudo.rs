//! Opt-in `malo sudo exec` handler using the Critical Red Alert window (doubled timer,
//! mandatory confirmation checkbox, zero TTL) and blind `SUDO_ASKPASS` backed exclusively by
//! a dedicated encrypted secret from `malo vault` (`[sudo] password_secret`).

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::config::{HARD_MAX_SSH_TOTAL_CHARS, critical_approval_timeout};
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    validate_approval_request,
};
use malo_core::sanitize::{sanitize_log_field, strip_unsafe_display_chars};
use malo_core::ssh::{MAX_CALLER_REASON_BYTES, RiskLevel};
use malo_core::sudo::validate_sudo_argv;

use crate::cli::{MockDecision, SudoArgs, SudoExecArgs, SudoSubcommand};
use crate::context::{
    AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, gate_with_system_notification,
    print_human_denial_for_agent, require_reason_if_noninteractive, safe_err,
};

pub fn run_sudo(ctx: &AppContext, args: &SudoArgs) -> Result<i32> {
    match &args.subcommand {
        SudoSubcommand::Exec(exec_args) => run_sudo_exec(ctx, exec_args),
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo sudo exec`"
)]
fn run_sudo_exec(ctx: &AppContext, args: &SudoExecArgs) -> Result<i32> {
    let preview = match validate_sudo_argv(&ctx.config.sudo, &args.command).and_then(|p| {
        if p.len() > HARD_MAX_SSH_TOTAL_CHARS {
            Err(MaloError::Policy(format!(
                "commande sudo trop longue après échappement ({} > plafond {HARD_MAX_SSH_TOTAL_CHARS})",
                p.len()
            )))
        } else {
            Ok(p)
        }
    }) {
        Ok(p) => p,
        Err(err) => {
            let msg = safe_err(&err);
            let _ = ctx.append_audit(
                AuditCategory::System,
                "sudo_exec_blocked",
                AuditDecision::Deny,
                "sudo",
                "cli",
                AuditRisk::High,
                &msg,
            );
            eprintln!("malo sudo exec BLOQUÉ : {msg}");
            return Ok(EXIT_ALERT);
        }
    };
    let Some(secret_name) = ctx
        .config
        .sudo
        .password_secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        eprintln!(
            "malo sudo exec BLOQUÉ : aucun secret coffre configuré dans `[sudo] password_secret`."
        );
        eprintln!(
            "[ALTERNATIVES SÛRES]\n  - Ajoutez votre mot de passe sudo chiffré via `malo vault set sudo-local` (terminal interactif) ou `malo gui`, puis renseignez `password_secret = \"sudo-local\"` dans `[sudo]` de `malo.toml`."
        );
        return Ok(EXIT_ALERT);
    };
    let vault = malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file)?;
    if vault.find(secret_name).is_none() {
        eprintln!(
            "malo sudo exec BLOQUÉ : secret '{}' introuvable dans le coffre (vérifiez `malo vault list`).",
            strip_unsafe_display_chars(secret_name)
        );
        return Ok(EXIT_ALERT);
    }
    if !args.dry_run
        && args.mock_decision.is_none()
        && let Err(err) = require_reason_if_noninteractive(&args.reason, false, None)
    {
        eprintln!("malo sudo exec BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }

    let timeout_secs = critical_approval_timeout(ctx.config.guard.timeout_seconds);
    if args.dry_run {
        println!(
            "Simulation `malo sudo exec` (ACTION CRITIQUE · timer doublé {timeout_secs} s · zéro TTL) :"
        );
        println!("  Commande : sudo -A -k -- {preview}");
        println!(
            "  Secret coffre : {} (injecté aveuglément via SUDO_ASKPASS)",
            strip_unsafe_display_chars(secret_name)
        );
        println!("Mode --dry-run : aucune notification, aucune exécution sudo.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_sudo_mock(ctx, &preview, mock));
    }

    let boot_id =
        malo_os::boot_grants::compute_id("sudo_exec", "sudo", &format!("{secret_name}\0{preview}"));
    if !approve_or_boot_reuse_sudo(ctx, &boot_id, &preview, &args.reason, timeout_secs)? {
        return Ok(EXIT_HUMAN_DENIED);
    }
    execute_sudo_blind(ctx, secret_name, &args.command)
}

fn approve_or_boot_reuse_sudo(
    ctx: &AppContext,
    boot_id: &str,
    preview: &str,
    reason: &str,
    timeout_secs: u64,
) -> Result<bool> {
    if malo_os::boot_grants::has_all(&ctx.paths, &[boot_id.to_owned()])? {
        ctx.append_audit(
            AuditCategory::System,
            "sudo_exec_boot_auto",
            AuditDecision::Allow,
            preview,
            "boot_session",
            AuditRisk::High,
            "sudo local (accord jusqu'au redémarrage)",
        )?;
        return Ok(true);
    }
    let resp = request_sudo_critical_approval(ctx, preview, reason, timeout_secs)?;
    if !matches!(
        resp.decision,
        ApprovalDecision::AllowOnce | ApprovalDecision::AllowUntilReboot
    ) {
        let why = if resp.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&resp.human_reason)
        };
        let _ = ctx.append_audit(
            AuditCategory::System,
            "sudo_exec",
            AuditDecision::Deny,
            preview,
            "human",
            AuditRisk::High,
            &why,
        );
        print_human_denial_for_agent("exécuter sudo local", preview, &why);
        return Ok(false);
    }
    if resp.decision == ApprovalDecision::AllowUntilReboot {
        let lbl = format!("sudo {preview}");
        malo_os::boot_grants::record_batch(
            &ctx.paths,
            &[(boot_id.to_owned(), "sudo_exec", "sudo", lbl.as_str())],
        )?;
    }
    ctx.append_audit(
        AuditCategory::System,
        "sudo_exec",
        AuditDecision::Allow,
        preview,
        "human",
        AuditRisk::High,
        &format!(
            "action critique sudo approuvée ({})",
            sanitize_log_field(reason, 128)
        ),
    )?;
    Ok(true)
}

fn handle_sudo_mock(ctx: &AppContext, preview: &str, mock: MockDecision) -> i32 {
    match mock {
        MockDecision::Deny => {
            let _ = ctx.append_audit(
                AuditCategory::System,
                "sudo_exec_mock",
                AuditDecision::Deny,
                preview,
                "mock",
                AuditRisk::High,
                "refus simulé (--mock-decision deny)",
            );
            print_human_denial_for_agent(
                "exécuter sudo local",
                preview,
                "refus simulé (--mock-decision deny)",
            );
            EXIT_HUMAN_DENIED
        }
        MockDecision::Allow => {
            let _ = ctx.append_audit(
                AuditCategory::System,
                "sudo_exec_mock",
                AuditDecision::Allow,
                preview,
                "mock",
                AuditRisk::High,
                "approbation simulée (--mock-decision allow, aucune exécution sudo)",
            );
            #[allow(clippy::print_stdout, reason = "sortie CLI simulation sudo")]
            {
                println!(
                    "Simulation (--mock-decision allow) : 'sudo -A -k -- {preview}' validé (aucune exécution réelle)."
                );
            }
            EXIT_OK
        }
    }
}

fn request_sudo_critical_approval(
    ctx: &AppContext,
    preview: &str,
    reason: &str,
    timeout_secs: u64,
) -> Result<ApprovalResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let id = format!("sudo-{short_nonce}-{}", malo_core::time::now_epoch_secs());
    let self_info = malo_os::read_process_info(std::process::id());
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        kind: ApprovalKind::SudoExec,
        target: "Système local (root / sudo)".to_owned(),
        action: "sudo_exec".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo sudo exec".to_owned(),
        reason_unverified: sanitize_log_field(reason, MAX_CALLER_REASON_BYTES),
        timeout_seconds: timeout_secs,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: vec![preview.to_owned()],
    };
    validate_approval_request(&req)?;
    let notif_body =
        crate::context::notification_body_from_reason(reason, format!("sudo : {preview}"));
    if let Some(deny_reason) =
        gate_with_system_notification(ctx, "ACTION CRITIQUE — SUDO", &notif_body, timeout_secs)
    {
        return Ok(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: req.id,
            nonce: req.nonce,
            decision: ApprovalDecision::Deny,
            human_reason: deny_reason,
        });
    }

    #[cfg(target_os = "linux")]
    {
        use malo_core::ipc_proto::{IpcMessage, encode_frame};

        let exe = std::env::current_exe()
            .map_err(|err| MaloError::io("localisation binaire malo", err))?;
        let display_vars: Vec<(String, String)> = [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "XAUTHORITY",
        ]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_owned(), v)))
        .collect();
        let display_refs: Vec<(&str, &str)> = display_vars
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req.clone())))?;
        let reply_bytes = match malo_os::linux::spawn_popup_stdio(
            &exe,
            None,
            &display_refs,
            &frame,
            req.timeout_seconds,
            |_, _| {},
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(ApprovalResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: req.id.clone(),
                    nonce: req.nonce.clone(),
                    decision: ApprovalDecision::Deny,
                    human_reason: format!(
                        "pop-up critique indisponible ou en erreur (fail-closed) : {}",
                        safe_err(&err)
                    ),
                });
            }
        };
        Ok(malo_ipc::validate_anonymous_approval_reply(
            &req,
            &reply_bytes,
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = malo_os::current_platform_info().has_gui_session;
        Ok(malo_ui::popup::run_popup_request(&req, has_gui))
    }
}

#[cfg(unix)]
fn execute_sudo_blind(ctx: &AppContext, secret_name: &str, command: &[String]) -> Result<i32> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let secret = crate::commands::vault::load_decrypted_secret(ctx, secret_name)?;
    let secret_copy = zeroize::Zeroizing::new(secret.as_str().to_owned());
    let askpass = crate::commands::ssh_askpass::AskpassGuard::start_with_secret(secret)?;

    // Trusted-system resolution only (`/usr/bin`, `/bin`, `/usr/local/bin`,
    // `/opt/homebrew/bin` on macOS) — never the user-controlled `PATH`.
    // Windows hosts never reach this Unix-only path (see the `not(unix)` stub below:
    // `sudo exec` is reserved to Linux/macOS/WSL2, Windows elevation goes through UAC).
    let sudo_bin = malo_os::resolve_trusted_system_binary("sudo").ok_or_else(|| {
        MaloError::Policy(format!(
            "binaire `sudo` introuvable dans les répertoires système de confiance ({}) ; `malo sudo exec` est réservé aux systèmes Unix (Linux/macOS/WSL2), installez `sudo` ou utilisez l'élévation native de l'OS",
            malo_os::trusted_system_binary_dirs_display()
        ))
    })?;
    let mut cmd = Command::new(&sudo_bin);
    cmd.args(["-A", "-k", "--"])
        .args(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    askpass.apply_to_sudo(&mut cmd);

    let output = cmd
        .output()
        .map_err(|err| MaloError::io("lancement sudo -A -k", err))?;
    let pairs = [(secret_name, secret_copy.as_str())];
    let (out_bytes, _) = malo_core::vault::scrub_secrets_from_bytes(&output.stdout, &pairs);
    let (err_bytes, _) = malo_core::vault::scrub_secrets_from_bytes(&output.stderr, &pairs);
    let _ = std::io::stdout().write_all(&out_bytes);
    let _ = std::io::stderr().write_all(&err_bytes);
    Ok(output.status.code().unwrap_or(EXIT_ALERT))
}

#[cfg(not(unix))]
fn execute_sudo_blind(_ctx: &AppContext, _secret_name: &str, _command: &[String]) -> Result<i32> {
    Err(MaloError::LevelUnavailable(
        "`malo sudo exec` est réservé aux systèmes Unix (Linux/macOS/WSL2) ; sous Windows utilisez UAC.".to_owned(),
    ))
}
