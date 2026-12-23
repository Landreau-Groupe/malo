#![forbid(unsafe_code)]

mod cli;
mod commands;
mod context;

use clap::Parser;
use malo_core::error::Result;
use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_core::sanitize::strip_unsafe_display_chars;

use crate::cli::{Cli, Command};
use crate::context::{AppContext, EXIT_CONFIG_ERROR, EXIT_OK, safe_err};

/// On macOS, double-clicking `Malo.app` invokes `Contents/MacOS/malo` with either zero
/// arguments or Finder's legacy `-psn_0_...` flag; transparently route to `malo gui`.
fn should_autolaunch_gui_from_bundle() -> bool {
    #[cfg(target_os = "macos")]
    {
        let mut args = std::env::args_os().skip(1);
        let no_user_args = match (args.next(), args.next()) {
            (None, _) => true,
            (Some(first), None) => first.to_string_lossy().starts_with("-psn_"),
            _ => false,
        };
        if !no_user_args {
            return false;
        }
        std::env::current_exe().is_ok_and(|exe| {
            let s = exe.to_string_lossy();
            s.contains(".app/Contents/MacOS/")
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

#[allow(
    clippy::exit,
    clippy::print_stderr,
    reason = "point d'entrée unique de l'exécutable `malo` traduisant les codes retour déterministes"
)]
fn main() {
    let cli = if should_autolaunch_gui_from_bundle() {
        Cli {
            portable: false,
            config: None,
            command: Command::Gui,
        }
    } else {
        Cli::parse()
    };
    let code = match dispatch(&cli) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("malo erreur : {}", safe_err(&err));
            EXIT_CONFIG_ERROR
        }
    };
    std::process::exit(code);
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI de `malo popup` hors mode stdio"
)]
fn dispatch(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Command::Gui => {
            // Lazy Slint initialization: only runs for `gui`. Uses `resolve_paths_for_gui` so
            // invalid user `malo.toml` opens in read-only alert mode instead of exiting rc=2.
            let paths = context::resolve_paths_for_gui(cli.portable, cli.config.as_deref())?;
            malo_ui::run_gui(&paths)?;
            Ok(EXIT_OK)
        }
        Command::Popup(args) => dispatch_popup(args),
        Command::InternalSshAskpass { prompt } => {
            Ok(commands::ssh_askpass::run_internal_ssh_askpass(prompt))
        }
        Command::Init(args) => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::init_check::run_init(&ctx, args)
        }
        Command::Check(args) => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::init_check::run_check_cmd(&ctx, args)
        }
        Command::Ssh(args) => {
            let mut ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::ssh::run_ssh(&mut ctx, args)
        }
        Command::Vault(args) => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::vault::run_vault(&ctx, args)
        }
        Command::Sudo(args) => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::sudo::run_sudo(&ctx, args)
        }
        Command::Guard(args) => {
            let mut ctx = if matches!(args.subcommand, crate::cli::GuardSubcommand::Daemon { .. }) {
                AppContext::load_for_guard_daemon(cli.portable, cli.config.as_deref())?
            } else {
                AppContext::load(cli.portable, cli.config.as_deref())?
            };
            commands::guard::run_guard(&mut ctx, args)
        }
        Command::Audit(args) => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::audit_level::run_audit(&ctx, args)
        }
        Command::Status => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::audit_level::run_status(&ctx)
        }
        Command::Level(args) => {
            let mut ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            commands::audit_level::run_level(&mut ctx, args)
        }
        Command::Doctor => {
            let ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
            Ok(commands::doctor::run_doctor(&ctx))
        }
    }
}

#[allow(
    clippy::print_stdout,
    reason = "sortie CLI de `malo popup` hors mode stdio"
)]
fn dispatch_popup(args: &crate::cli::PopupArgs) -> Result<i32> {
    let has_gui = malo_os::current_platform_info().has_gui_session;
    if args.stdio_approval {
        malo_ui::popup::run_popup_stdio(has_gui)?;
    } else if args.stdio_approval_notify {
        malo_ui::popup::run_popup_stdio_with_gate(has_gui, |req| {
            if !has_gui {
                return None;
            }
            let body = context::notification_body_from_reason(
                &req.reason_unverified,
                format!("{} ({})", req.target, req.action),
            );
            match malo_os::notify::wait_system_notification_before_popup(
                "Accès fichier protégé",
                &body,
                req.timeout_seconds,
                false,
                std::path::Path::new(""),
            ) {
                malo_os::notify::SystemNotifyOutcome::Clicked
                | malo_os::notify::SystemNotifyOutcome::Unavailable => None,
                malo_os::notify::SystemNotifyOutcome::TimedOut => Some(format!(
                    "délai expiré ({} s) : notification système non ouverte (fail-closed)",
                    req.timeout_seconds
                )),
                malo_os::notify::SystemNotifyOutcome::Dismissed => {
                    Some("notification système ignorée par l'opérateur (fail-closed)".to_owned())
                }
            }
        })?;
    } else if args.stdio_secret_prompt {
        malo_ui::secret_popup::run_secret_prompt_stdio(has_gui)?;
    } else if args.stdio_ssh_host_prompt {
        malo_ui::ssh_host_popup::run_ssh_host_prompt_stdio(has_gui)?;
    } else if args.demo_secret {
        let req = malo_ui::secret_popup::demo_secret_prompt_request()?;
        let resp = malo_ui::secret_popup::run_secret_prompt_request(&req, has_gui);
        let label = match resp.decision {
            SecretPromptDecision::Deny => "Refusé",
            SecretPromptDecision::UseOnce => "Utilisé une fois",
            SecretPromptDecision::SaveAndUse => "Enregistré & utilisé",
        };
        let reason = if resp.human_reason.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
        };
        println!("Décision pop-up secret : {label}{reason}");
    } else if args.demo_ssh_host {
        let req = malo_ui::ssh_host_popup::demo_ssh_host_prompt_request()?;
        let resp = malo_ui::ssh_host_popup::run_ssh_host_prompt_request(&req, has_gui);
        let label = match resp.decision {
            SshHostPromptDecision::Deny => "Refusé",
            SshHostPromptDecision::SaveHost => "Hôte validé",
        };
        let detail = if resp.decision == SshHostPromptDecision::SaveHost {
            format!(
                " ('{}' [{}] -> {})",
                strip_unsafe_display_chars(&resp.alias),
                resp.environment.as_str(),
                strip_unsafe_display_chars(&resp.target)
            )
        } else if resp.human_reason.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
        };
        println!("Décision pop-up hôte SSH : {label}{detail}");
    } else {
        let req = malo_ui::popup::demo_popup_request()?;
        let resp = malo_ui::popup::run_popup_request(&req, has_gui);
        let label = match resp.decision {
            ApprovalDecision::Deny => "Refusé",
            ApprovalDecision::AllowOnce => "Autorisé une fois",
            ApprovalDecision::AllowTtl => "Autorisé temporairement",
        };
        let reason = if resp.human_reason.is_empty() {
            String::new()
        } else {
            format!(" ({})", strip_unsafe_display_chars(&resp.human_reason))
        };
        println!("Décision pop-up : {label}{reason}");
    }
    Ok(EXIT_OK)
}
