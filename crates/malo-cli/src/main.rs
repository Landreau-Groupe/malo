#![forbid(unsafe_code)]

mod cli;
mod commands;
mod context;

use clap::Parser;
use malo_core::error::Result;
use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision};
use malo_core::sanitize::strip_unsafe_display_chars;

use crate::cli::{Cli, Command};
use crate::context::{AppContext, EXIT_CONFIG_ERROR, EXIT_OK, resolve_paths, safe_err};

#[allow(
    clippy::exit,
    clippy::print_stderr,
    reason = "point d'entrée unique de l'exécutable `malo` traduisant les codes retour déterministes"
)]
fn main() {
    let cli = Cli::parse();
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
            // Lazy Slint initialization: only runs for `gui`.
            let (paths, _cfg) = resolve_paths(cli.portable, cli.config.as_deref())?;
            malo_ui::run_gui(&paths)?;
            Ok(EXIT_OK)
        }
        Command::Popup(args) => {
            let has_gui = malo_os::current_platform_info().has_gui_session;
            if args.stdio_approval {
                malo_ui::popup::run_popup_stdio(has_gui)?;
                Ok(EXIT_OK)
            } else if args.stdio_secret_prompt {
                malo_ui::secret_popup::run_secret_prompt_stdio(has_gui)?;
                Ok(EXIT_OK)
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
                Ok(EXIT_OK)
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
                Ok(EXIT_OK)
            }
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
        Command::Guard(args) => {
            let mut ctx = AppContext::load(cli.portable, cli.config.as_deref())?;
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
