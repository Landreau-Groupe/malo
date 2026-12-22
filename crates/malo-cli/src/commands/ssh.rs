use std::process::Command;

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::config::{Environment, SshHost, validate_ssh_alias, validate_ssh_target};
use malo_core::error::{MaloError, Result};
use malo_core::hex::sha256_hex;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_core::ssh::{SshFilterOutcome, SshPreparedRequest, evaluate_ssh_request};

use crate::cli::{EnvArg, MockDecision, SshArgs, SshExecArgs, SshHostAction, SshSubcommand};
use crate::context::{AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, safe_err};

pub fn run_ssh(ctx: &mut AppContext, args: &SshArgs) -> Result<i32> {
    match &args.subcommand {
        SshSubcommand::Host(host_args) => run_host_action(ctx, &host_args.action),
        SshSubcommand::Exec(exec_args) => run_exec(ctx, exec_args),
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh host`"
)]
fn run_host_action(ctx: &mut AppContext, action: &SshHostAction) -> Result<i32> {
    match action {
        SshHostAction::Add { alias, env, target } => {
            validate_ssh_alias(alias)?;
            validate_ssh_target(target)?;
            let environment = match env {
                EnvArg::Dev => Environment::Dev,
                EnvArg::Staging => Environment::Staging,
                EnvArg::Prod => Environment::Prod,
            };
            ctx.config.ssh.hosts.push(SshHost {
                alias: alias.clone(),
                environment,
                target: target.clone(),
            });
            let detail = format!("ajout hôte SSH '{alias}' ({})", environment.as_str());
            let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
            match ctx.save_config(AuditCategory::Ssh, "ssh_host_add", &detail, enforce) {
                Ok(warn) => {
                    println!(
                        "Hôte SSH '{alias}' ({}) ajouté -> {}",
                        environment.as_str(),
                        strip_unsafe_display_chars(target)
                    );
                    if let Some(w) = warn {
                        eprintln!("ALERTE : {w}");
                    }
                    Ok(EXIT_OK)
                }
                Err(err) => {
                    let _ = ctx.config.ssh.hosts.pop();
                    Err(err)
                }
            }
        }
        SshHostAction::List => {
            if ctx.config.ssh.hosts.is_empty() {
                println!("Aucun hôte SSH configuré.");
                return Ok(EXIT_OK);
            }
            for h in &ctx.config.ssh.hosts {
                println!(
                    "  {} [{}] -> {}",
                    strip_unsafe_display_chars(&h.alias),
                    h.environment.as_str(),
                    strip_unsafe_display_chars(&h.target)
                );
            }
            Ok(EXIT_OK)
        }
        SshHostAction::Remove { alias } => {
            let Some(pos) = ctx.config.ssh.hosts.iter().position(|h| h.alias == *alias) else {
                return Err(MaloError::Config(format!(
                    "hôte SSH introuvable : '{}'",
                    strip_unsafe_display_chars(alias)
                )));
            };
            let removed = ctx.config.ssh.hosts.remove(pos);
            let detail = format!("retrait hôte SSH '{}'", removed.alias);
            let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
            match ctx.save_config(AuditCategory::Ssh, "ssh_host_remove", &detail, enforce) {
                Ok(warn) => {
                    println!(
                        "Hôte SSH '{}' retiré.",
                        strip_unsafe_display_chars(&removed.alias)
                    );
                    if let Some(w) = warn {
                        eprintln!("ALERTE : {w}");
                    }
                    Ok(EXIT_OK)
                }
                Err(err) => {
                    ctx.config.ssh.hosts.insert(pos, removed);
                    Err(err)
                }
            }
        }
    }
}

/// Splits `--`-separated command groups passed after the first `--`.
fn split_command_groups(raw_args: &[String]) -> Result<Vec<String>> {
    let mut groups = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for tok in raw_args {
        if tok == "--" {
            if current.is_empty() {
                return Err(MaloError::SshRejected(
                    "segment de commande vide".to_owned(),
                ));
            }
            groups.push(current.join(" "));
            current.clear();
        } else {
            current.push(tok.as_str());
        }
    }
    if current.is_empty() {
        return Err(MaloError::SshRejected("commande SSH vide".to_owned()));
    }
    groups.push(current.join(" "));
    Ok(groups)
}

/// Extracts optional `:port` and strips brackets around IPv6 hosts (`user@[::1]` -> `user@::1`,
/// `user@[::1]:2222` -> `-p 2222 -- user@::1`) so OpenSSH parses all validated targets properly.
fn normalize_openssh_exec_argv(base_argv: &[String]) -> Vec<String> {
    let Some(target) = base_argv.last() else {
        return base_argv.to_vec();
    };
    let (user_prefix, host_port) = match target.split_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, target.as_str()),
    };
    let (clean_host, port_opt) = if let Some(after_open) = host_port.strip_prefix('[') {
        match after_open.split_once(']') {
            Some((h, rest)) => (h, rest.strip_prefix(':')),
            None => (host_port, None),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        }
    };
    let Some(sep) = base_argv.iter().position(|a| a == "--") else {
        return base_argv.to_vec();
    };
    let mut out = Vec::with_capacity(base_argv.len().saturating_add(2));
    out.extend_from_slice(base_argv.get(..sep).unwrap_or(&[]));
    if let Some(port) = port_opt {
        out.push("-p".to_owned());
        out.push(port.to_owned());
    }
    out.push("--".to_owned());
    let formatted_target = match user_prefix {
        Some(u) => format!("{u}@{clean_host}"),
        None => clean_host.to_owned(),
    };
    out.push(formatted_target);
    out
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh exec`"
)]
fn run_exec(ctx: &AppContext, args: &SshExecArgs) -> Result<i32> {
    let commands = match split_command_groups(&args.raw_args) {
        Ok(cmds) => cmds,
        Err(err) => {
            eprintln!("malo ssh BLOQUÉ : {}", safe_err(&err));
            return Ok(EXIT_ALERT);
        }
    };
    let outcome = evaluate_ssh_request(&ctx.config.ssh, &args.host, &args.reason, &commands);
    let prepared = match outcome {
        SshFilterOutcome::Blocked { reason } => {
            if let Err(err) = ctx.append_audit(
                AuditCategory::Ssh,
                "ssh_blocked",
                AuditDecision::Deny,
                &args.host,
                "cli",
                AuditRisk::High,
                &reason,
            ) {
                eprintln!("ALERTE audit : {}", safe_err(&err));
            }
            eprintln!("malo ssh BLOQUÉ : {}", strip_unsafe_display_chars(&reason));
            return Ok(EXIT_ALERT);
        }
        SshFilterOutcome::AllowedForApproval(req) => req,
    };

    let exec_argv = normalize_openssh_exec_argv(&prepared.ssh_argv);
    if args.dry_run {
        print_prepared_summary(&prepared, &exec_argv);
        println!("Mode --dry-run : aucun pop-up ouvert, aucune exécution SSH.");
        return Ok(EXIT_OK);
    }

    if let Some(mock) = args.mock_decision {
        return Ok(handle_mock_decision(ctx, &prepared, &exec_argv, mock));
    }

    let approval = request_human_approval(ctx, &prepared)?;
    if approval.decision == ApprovalDecision::Deny {
        let human_reason = if approval.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&approval.human_reason)
        };
        if let Err(err) = ctx.append_audit(
            AuditCategory::Ssh,
            "ssh_exec",
            AuditDecision::Deny,
            &prepared.host_alias,
            "human",
            risk_to_audit(prepared.overall_risk),
            &human_reason,
        ) {
            eprintln!("ALERTE audit : {}", safe_err(&err));
        }
        eprintln!("Refus humain : {human_reason}");
        return Ok(EXIT_HUMAN_DENIED);
    }

    let remote_batch = prepared
        .commands
        .iter()
        .map(|c| c.raw.as_str())
        .collect::<Vec<_>>()
        .join(" && ");
    let digest = sha256_hex(remote_batch.as_bytes());
    let short_digest = digest.get(..12).unwrap_or(&digest);
    // Fail-closed: refuse to execute SSH if mandatory audit entry cannot be persisted.
    ctx.append_audit(
        AuditCategory::Ssh,
        "ssh_exec",
        AuditDecision::Allow,
        &prepared.host_alias,
        "human",
        risk_to_audit(prepared.overall_risk),
        &format!(
            "{} commande(s) approuvée(s) (sha256:{short_digest})",
            prepared.commands.len()
        ),
    )?;

    execute_approved_ssh(&remote_batch, &exec_argv)
}

#[allow(clippy::print_stdout, reason = "résumé dry-run SSH")]
fn print_prepared_summary(prepared: &SshPreparedRequest, exec_argv: &[String]) {
    println!(
        "Hôte : {} [{}] · risque global : {}",
        strip_unsafe_display_chars(&prepared.host_alias),
        prepared.environment.as_str(),
        prepared.overall_risk.label_fr()
    );
    for cmd in &prepared.commands {
        println!(
            "  {}. [{}] {}",
            cmd.index,
            cmd.risk.label_fr(),
            strip_unsafe_display_chars(&cmd.raw)
        );
    }
    println!("Arguments OpenSSH prévus : {}", exec_argv.join(" "));
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI pour --mock-decision"
)]
fn handle_mock_decision(
    ctx: &AppContext,
    prepared: &SshPreparedRequest,
    exec_argv: &[String],
    decision: MockDecision,
) -> i32 {
    match decision {
        MockDecision::Deny => {
            if let Err(err) = ctx.append_audit(
                AuditCategory::Ssh,
                "ssh_exec_mock",
                AuditDecision::Deny,
                &prepared.host_alias,
                "mock",
                risk_to_audit(prepared.overall_risk),
                "refus simulé (--mock-decision deny)",
            ) {
                eprintln!("ALERTE audit : {}", safe_err(&err));
            }
            eprintln!("Refus humain simulé (--mock-decision deny) : arrêt demandé.");
            EXIT_HUMAN_DENIED
        }
        MockDecision::Allow => {
            if let Err(err) = ctx.append_audit(
                AuditCategory::Ssh,
                "ssh_exec_mock",
                AuditDecision::Allow,
                &prepared.host_alias,
                "mock",
                risk_to_audit(prepared.overall_risk),
                "autorisation simulée sans exécution SSH",
            ) {
                eprintln!("ALERTE audit : {}", safe_err(&err));
            }
            print_prepared_summary(prepared, exec_argv);
            println!("Mode --mock-decision allow : aucune exécution SSH réelle.");
            EXIT_OK
        }
    }
}

fn risk_to_audit(risk: malo_core::ssh::RiskLevel) -> AuditRisk {
    match risk {
        malo_core::ssh::RiskLevel::Lecture => AuditRisk::Low,
        malo_core::ssh::RiskLevel::Ecriture => AuditRisk::Medium,
        malo_core::ssh::RiskLevel::Dangereux => AuditRisk::High,
    }
}

fn request_human_approval(
    ctx: &AppContext,
    prepared: &SshPreparedRequest,
) -> Result<ApprovalResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let id = format!("ssh-{short_nonce}-{}", malo_core::time::now_epoch_secs());
    let self_info = malo_os::read_process_info(std::process::id());
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        kind: ApprovalKind::SshExec,
        target: prepared.host_alias.clone(),
        action: format!("ssh [{}]", prepared.environment.as_str()),
        risk: prepared.overall_risk,
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: prepared.reason_unverified.clone(),
        timeout_seconds: ctx.config.guard.timeout_seconds,
        allow_ttl_seconds: 0, // SSH executions are always one-shot approval.
        commands: prepared.commands.iter().map(|c| c.raw.clone()).collect(),
    };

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
                    id: req.id,
                    nonce: req.nonce,
                    decision: ApprovalDecision::Deny,
                    human_reason: format!(
                        "pop-up indisponible ou délai dépassé (fail-closed) : {}",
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

fn execute_approved_ssh(remote_batch: &str, exec_argv: &[String]) -> Result<i32> {
    #[cfg(unix)]
    let ssh_bin = std::path::PathBuf::from("/usr/bin/ssh");
    #[cfg(windows)]
    let ssh_bin = std::path::PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe");
    #[cfg(not(any(unix, windows)))]
    let ssh_bin = std::path::PathBuf::from("ssh");

    let status = Command::new(&ssh_bin)
        .args(exec_argv)
        .arg(remote_batch)
        .status()
        .map_err(|err| MaloError::io("lancement OpenSSH", err))?;
    Ok(status.code().unwrap_or(EXIT_ALERT))
}
