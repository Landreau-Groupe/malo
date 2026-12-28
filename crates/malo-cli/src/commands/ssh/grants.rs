//! Human consent is the only writer of new rules. Dry runs, test decisions,
//! other SSH operations and rejected batches never enter this path.
use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::error::{MaloError, Result};
use malo_core::ssh::SshPreparedRequest;
use malo_core::ssh_grants::{GrantKey, candidate};
use malo_os::ssh_grants::{self, Claim};

use crate::cli::{GrantAction, SshExecArgs};
use crate::context::{AppContext, EXIT_ALERT, EXIT_OK, safe_err};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    Manual,
    Saved,
    Automatic,
}

pub(super) fn key(
    ctx: &AppContext,
    args: &SshExecArgs,
    batch: &[SshPreparedRequest],
) -> Option<GrantKey> {
    let [one] = batch else {
        return None;
    };
    if !ssh_grants::SUPPORTED || args.mock_decision.is_some() || args.dry_run {
        return None;
    }
    let host = ctx.config.ssh.hosts.iter().find(|h| h.alias == args.host)?;
    candidate(&args.host, host, one)
}

#[allow(
    clippy::print_stdout,
    reason = "affichage CLI des autorisations révocables"
)]
pub(super) fn manage(ctx: &AppContext, action: &GrantAction) -> Result<i32> {
    if !ssh_grants::SUPPORTED {
        return Err(MaloError::LevelUnavailable(
            "mémorisation SSH indisponible sur cette plateforme".into(),
        ));
    }
    match action {
        GrantAction::List => {
            let rows = ssh_grants::list(&ctx.paths)?;
            if rows.is_empty() {
                println!(
                    "Aucun accord SSH mémorisé. Les commandes dev admissibles proposent ce choix dans la fenêtre."
                );
            }
            let cooldown = ctx.config.ssh.dev_grant_cooldown_seconds;
            for row in rows {
                let when = malo_core::time::format_epoch_rfc3339(row.last_used_ns / 1_000_000_000);
                println!(
                    "{}  {} [dev]  {}  ·  {cooldown} s minimum  ·  dernière réservation : {when}",
                    row.id, row.alias, row.label
                );
            }
        }
        GrantAction::Revoke { id } => {
            if !malo_core::hex::is_valid_sha256_hex(id) || !ssh_grants::revoke(&ctx.paths, id)? {
                return Err(MaloError::Config(
                    "accord introuvable ; fournir l’ID complet de `malo ssh grants list`".into(),
                ));
            }
            // Failure to write the log must never resurrect a removed permission.
            ctx.append_audit(
                AuditCategory::Ssh,
                "ssh_grant_revoke",
                AuditDecision::Info,
                id,
                "cli",
                AuditRisk::Low,
                "accord dev révoqué",
            )?;
            println!("Accord révoqué. Toute nouvelle utilisation repassera par l’opérateur.");
        }
    }
    Ok(EXIT_OK)
}

fn notice(ctx: &AppContext, key: &GrantKey) -> Result<()> {
    let cooldown = ctx.config.ssh.dev_grant_cooldown_seconds;
    if !malo_os::current_platform_info().has_gui_session
        || !malo_os::notify::send_system_notice(
            "Malo · Accord SSH utilisé",
            &format!(
                "{} · dev · {} · {cooldown} s minimum entre deux usages",
                key.alias(),
                key.label()
            ),
            ctx.paths.portable,
            &ctx.paths.state_dir,
        )
    {
        return Err(MaloError::Policy(
            "notification système indisponible : aucune exécution automatique".into(),
        ));
    }
    Ok(())
}

pub(super) enum Reuse {
    Ask,
    Allow,
    Block(i32),
}

pub(super) fn reuse(ctx: &AppContext, key: &GrantKey) -> Result<Reuse> {
    reuse_with(ctx, key, || notice(ctx, key))
}

#[allow(
    clippy::print_stderr,
    reason = "expliquer le délai sans rouvrir une fenêtre ni relancer la commande"
)]
fn reuse_with(
    ctx: &AppContext,
    key: &GrantKey,
    notify: impl FnOnce() -> Result<()>,
) -> Result<Reuse> {
    let cooldown = ctx.config.ssh.dev_grant_cooldown_seconds;
    let (action, detail) = match ssh_grants::claim_with_cooldown(&ctx.paths, key, cooldown, notify)
    {
        Ok(Claim::Absent) => return Ok(Reuse::Ask),
        Ok(Claim::Usable) => return Ok(Reuse::Allow),
        Ok(Claim::TooSoon(remaining)) => {
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            (
                "ssh_grant_rate_limit",
                format!("{cooldown} s minimum entre deux usages ; encore {seconds} s"),
            )
        }
        Err(err) => ("ssh_grant_blocked", safe_err(&err)),
    };
    ctx.append_audit(
        AuditCategory::Ssh,
        action,
        AuditDecision::Deny,
        key.alias(),
        "automatic",
        AuditRisk::High,
        &detail,
    )?;
    eprintln!("malo ssh BLOQUÉ : {detail}");
    eprintln!(
        "[DIRECTIVE AGENT IA] Aucune commande exécutée. Ne pas relancer en boucle ni changer les arguments pour éviter la limite."
    );
    Ok(Reuse::Block(EXIT_ALERT))
}

pub(super) fn remember(ctx: &AppContext, key: &GrantKey) -> Result<()> {
    let cooldown = ctx.config.ssh.dev_grant_cooldown_seconds;
    let id = key.id(&ctx.paths.config_file, ctx.paths.portable);
    ctx.append_audit(
        AuditCategory::Ssh,
        "ssh_grant_consent",
        AuditDecision::Allow,
        key.alias(),
        "human",
        AuditRisk::High,
        &format!(
            "Accord humain dev · {} · délai {cooldown} s · {}",
            key.label(),
            id.get(..12).unwrap_or(&id)
        ),
    )?;
    ssh_grants::remember_with_cooldown(&ctx.paths, key, cooldown)
}
