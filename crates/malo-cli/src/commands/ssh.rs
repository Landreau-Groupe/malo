mod grants;

use grants::{Reuse, Source};
use std::process::Command;

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::config::{
    Environment, SshHost, build_ssh_target_from_parts, default_ssh_password_secret_name,
    validate_ssh_alias, validate_ssh_identity_file, validate_ssh_jump_host, validate_ssh_target,
};
use malo_core::error::{MaloError, Result};
use malo_core::hex::sha256_hex;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse,
};
use malo_core::sanitize::{sanitize_log_field, strip_unsafe_display_chars, truncate_utf8};
use malo_core::ssh::{
    MAX_CALLER_REASON_BYTES, SshFilterOutcome, SshPreparedRequest, evaluate_ssh_for_host,
    validate_raw_approved_command, validate_single_command,
};
use malo_core::ssh_ops::{resolve_host_exact_or_prefix, resolve_host_selectors};
use zeroize::Zeroizing;

use crate::cli::{MockDecision, SshArgs, SshExecArgs, SshHostAction, SshSubcommand};
use crate::commands::ssh_extra;
use crate::context::{
    AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, gate_with_system_notification,
    print_human_denial_for_agent, safe_err,
};

pub fn run_ssh(ctx: &mut AppContext, args: &SshArgs) -> Result<i32> {
    match &args.subcommand {
        SshSubcommand::Host(host_args) => run_host_action(ctx, &host_args.action),
        SshSubcommand::Grants { action } => grants::manage(ctx, action),
        SshSubcommand::Exec(exec_args) => run_exec(ctx, exec_args),
        SshSubcommand::Connect(c_args) => ssh_extra::run_connect(ctx, c_args),
        SshSubcommand::Ping(p_args) => ssh_extra::run_ping(ctx, p_args),
        SshSubcommand::Cp(cp_args) => ssh_extra::run_cp(ctx, cp_args),
        SshSubcommand::Tunnel(t_args) => ssh_extra::run_tunnel(ctx, t_args),
        SshSubcommand::CopyId(ci_args) => ssh_extra::run_copy_id(ctx, ci_args),
        SshSubcommand::Log { lines } => Ok(ssh_extra::run_ssh_log(ctx, *lines)),
    }
}

fn run_host_action(ctx: &mut AppContext, action: &SshHostAction) -> Result<i32> {
    match action {
        SshHostAction::Add {
            alias,
            env,
            target,
            user,
            host,
            port,
            tags,
            description,
            jump,
            identity,
            password_secret,
            password_stdin,
        } => run_host_add(
            ctx,
            alias,
            *env,
            target.as_deref(),
            user.as_deref(),
            host.as_deref(),
            port.as_deref(),
            tags,
            description,
            jump.as_deref(),
            identity.as_deref(),
            password_secret.as_deref(),
            *password_stdin,
        ),
        SshHostAction::List { tag } => Ok(run_host_list(ctx, tag.as_deref())),
        SshHostAction::Show { alias } => ssh_extra::run_host_show(ctx, alias),
        SshHostAction::Edit {
            alias,
            env,
            target,
            tags,
            description,
            jump,
            clear_jump,
            identity,
            clear_identity,
            password_secret,
            clear_password_secret,
            password_stdin,
            rename,
        } => {
            let password = if *clear_password_secret {
                ssh_extra::PasswordEdit::Clear
            } else if *password_stdin {
                ssh_extra::PasswordEdit::FromStdin
            } else if let Some(sec) = password_secret.as_deref() {
                ssh_extra::PasswordEdit::Secret(sec)
            } else {
                ssh_extra::PasswordEdit::Keep
            };
            ssh_extra::run_host_edit(
                ctx,
                &ssh_extra::HostEditParams {
                    alias,
                    env: *env,
                    target: target.as_deref(),
                    tags: tags.as_deref(),
                    description: description.as_deref(),
                    jump: jump.as_deref(),
                    clear_jump: *clear_jump,
                    identity: identity.as_deref(),
                    clear_identity: *clear_identity,
                    password,
                    rename: rename.as_deref(),
                },
            )
        }
        SshHostAction::Remove { alias } => run_host_remove(ctx, alias),
        SshHostAction::Request {
            alias,
            env,
            target,
            reason,
            mock_decision,
        } => run_host_request(
            ctx,
            alias,
            env.map_or(Environment::Dev, ssh_extra::env_from_arg),
            target.as_deref().unwrap_or(""),
            reason,
            *mock_decision,
        ),
        SshHostAction::Import { file, env, dry_run } => {
            ssh_extra::run_host_import(ctx, file.as_deref(), *env, *dry_run)
        }
        SshHostAction::Export => Ok(ssh_extra::run_host_export(ctx)),
    }
}

struct VaultEntryRollback {
    secret_name: String,
    written_nonce_hex: String,
    prev_entry: Option<malo_core::vault::EncryptedSecretEntry>,
    vault_existed: bool,
}

impl VaultEntryRollback {
    fn rollback(self, ctx: &AppContext) -> Result<()> {
        let _lock = malo_os::vault_fs::lock_vault(&ctx.paths.vault_file)?;
        let mut vault = malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file)?;
        let Some(pos) = vault
            .entries
            .iter()
            .position(|e| e.name == self.secret_name && e.nonce_hex == self.written_nonce_hex)
        else {
            return Ok(());
        };
        match self.prev_entry {
            Some(prev) => {
                if let Some(slot) = vault.entries.get_mut(pos) {
                    *slot = prev;
                }
            }
            None => {
                let _ = vault.entries.remove(pos);
            }
        }
        if !self.vault_existed && vault.entries.is_empty() {
            match std::fs::remove_file(&ctx.paths.vault_file) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(MaloError::io("suppression rollback vault.enc.json", err)),
            }
        } else {
            malo_os::vault_fs::save_vault_atomic(&ctx.paths.vault_file, &vault)
        }
    }
}

fn store_ssh_password_secret_with_rollback(
    ctx: &AppContext,
    secret_name: &str,
    alias: &str,
    secret_value: &Zeroizing<String>,
) -> Result<VaultEntryRollback> {
    malo_core::vault::validate_secret_name(secret_name)?;
    malo_core::vault::validate_secret_value(secret_value)?;
    let key = malo_os::vault_fs::load_or_create_vault_key(&ctx.paths.vault_key_file)?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let written_nonce_hex = malo_core::hex::encode_lower(nonce.as_slice());
    let desc = format!("Mot de passe SSH ({})", strip_unsafe_display_chars(alias));
    let (meta, rollback) = {
        let _lock = malo_os::vault_fs::lock_vault(&ctx.paths.vault_file)?;
        let vault_existed = match std::fs::symlink_metadata(&ctx.paths.vault_file) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(MaloError::io("stat vault.enc.json", err)),
        };
        let mut vault = malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file)?;
        let prev_entry = vault.find(secret_name).cloned();
        if let Some(existing) = prev_entry.as_ref()
            && existing.description != desc
        {
            return Err(MaloError::Vault(format!(
                "collision sur le nom de secret coffre '{}' (entrée existante '{}') ; utilisez un alias plus court ou `--password-secret <nom>`",
                strip_unsafe_display_chars(secret_name),
                strip_unsafe_display_chars(&existing.description)
            )));
        }
        let meta = vault.upsert_secret(
            &key,
            &nonce,
            secret_name,
            malo_core::vault::SecretKind::Password,
            None,
            &desc,
            secret_value,
        )?;
        malo_os::vault_fs::save_vault_atomic(&ctx.paths.vault_file, &vault)?;
        (
            meta,
            VaultEntryRollback {
                secret_name: secret_name.to_owned(),
                written_nonce_hex,
                prev_entry,
                vault_existed,
            },
        )
    };
    if let Err(err) = ctx.append_audit(
        AuditCategory::Vault,
        "vault_set_ssh",
        AuditDecision::Info,
        &meta.name,
        "ssh",
        AuditRisk::Medium,
        &format!(
            "mot de passe SSH chiffré ({})",
            strip_unsafe_display_chars(&meta.fingerprint)
        ),
    ) {
        return match rollback.rollback(ctx) {
            Ok(()) => Err(err),
            Err(rb_err) => Err(MaloError::Vault(format!(
                "{} (échec rollback coffre : {})",
                safe_err(&err),
                safe_err(&rb_err)
            ))),
        };
    }
    Ok(rollback)
}

fn save_added_host_with_password(
    ctx: &AppContext,
    alias: &str,
    password_secret: Option<&str>,
    stdin_password: Option<&Zeroizing<String>>,
    detail: &str,
    enforce: bool,
) -> Result<Option<String>> {
    let vault_rollback = if let (Some(sec_name), Some(pwd)) = (password_secret, stdin_password) {
        Some(store_ssh_password_secret_with_rollback(
            ctx, sec_name, alias, pwd,
        )?)
    } else {
        None
    };
    match ctx.save_config(AuditCategory::Ssh, "ssh_host_add", detail, enforce) {
        Ok(warn) => Ok(warn),
        Err(err) => {
            if let Some(rb) = vault_rollback
                && let Err(rb_err) = rb.rollback(ctx)
            {
                return Err(MaloError::Vault(format!(
                    "{} (échec rollback coffre : {})",
                    safe_err(&err),
                    safe_err(&rb_err)
                )));
            }
            Err(err)
        }
    }
}

fn resolve_added_host_password_secret(
    ctx: &AppContext,
    alias: &str,
    password_secret_arg: Option<&str>,
    has_stdin_password: bool,
) -> Result<Option<String>> {
    if let Some(sec) = password_secret_arg {
        malo_core::vault::validate_secret_name(sec)?;
        let vault = malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file)?;
        if vault.find(sec).is_none() {
            return Err(MaloError::Vault(format!(
                "secret mot de passe SSH introuvable dans le coffre : '{}'",
                strip_unsafe_display_chars(sec)
            )));
        }
        Ok(Some(sec.to_owned()))
    } else if has_stdin_password {
        let sec_name = default_ssh_password_secret_name(alias)?;
        if let Some(other) =
            ctx.config.ssh.hosts.iter().find(|h| {
                h.alias != alias && h.password_secret.as_deref() == Some(sec_name.as_str())
            })
        {
            return Err(MaloError::Vault(format!(
                "collision sur le nom de secret coffre dérivé '{}' déjà utilisé par l'hôte '{}' ; utilisez un alias plus court ou `--password-secret <nom>`",
                strip_unsafe_display_chars(&sec_name),
                strip_unsafe_display_chars(&other.alias)
            )));
        }
        Ok(Some(sec_name))
    } else {
        Ok(None)
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh host add`"
)]
fn run_host_add(
    ctx: &mut AppContext,
    alias: &str,
    env: crate::cli::EnvArg,
    target_opt: Option<&str>,
    user_opt: Option<&str>,
    host_opt: Option<&str>,
    port_opt: Option<&str>,
    tags: &str,
    description: &str,
    jump: Option<&str>,
    identity: Option<&str>,
    password_secret_arg: Option<&str>,
    password_stdin: bool,
) -> Result<i32> {
    validate_ssh_alias(alias)?;
    let target = if let Some(t) = target_opt {
        validate_ssh_target(t)?;
        t.to_owned()
    } else if let Some(h) = host_opt {
        build_ssh_target_from_parts(user_opt.unwrap_or(""), h, port_opt.unwrap_or(""))?
    } else {
        return Err(MaloError::Config(
            "précisez soit `--target [user@]hôte[:port]`, soit `--host <hôte>` (avec `--user`/`--port` optionnels)".to_owned(),
        ));
    };
    let parsed_tags = ssh_extra::parse_tags_csv(tags)?;
    let jump_host = match jump {
        Some(j) => {
            validate_ssh_jump_host(j)?;
            Some(j.trim().to_owned())
        }
        None => None,
    };
    let identity_file = match identity {
        Some(i) => {
            validate_ssh_identity_file(i)?;
            Some(i.trim().to_owned())
        }
        None => None,
    };
    let stdin_password = if password_stdin {
        Some(malo_os::vault_fs::read_secret_from_stdin(true)?)
    } else {
        None
    };
    let password_secret = resolve_added_host_password_secret(
        ctx,
        alias,
        password_secret_arg,
        stdin_password.is_some(),
    )?;
    let environment = ssh_extra::env_from_arg(env);
    let has_pwd = password_secret.is_some();
    ctx.config.ssh.hosts.push(SshHost {
        alias: alias.to_owned(),
        environment,
        target: target.clone(),
        tags: parsed_tags,
        description: sanitize_log_field(description, 256),
        jump_host,
        identity_file,
        password_secret: password_secret.clone(),
    });
    if let Err(err) = ctx.config.validate(ctx.flavor) {
        let _ = ctx.config.ssh.hosts.pop();
        return Err(err);
    }
    let detail = format!(
        "ajout hôte SSH '{alias}' ({}{})",
        environment.as_str(),
        if has_pwd { ", mdp coffre" } else { "" }
    );
    let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
    match save_added_host_with_password(
        ctx,
        alias,
        password_secret.as_deref(),
        stdin_password.as_ref(),
        &detail,
        enforce,
    ) {
        Ok(warn) => {
            println!(
                "Hôte SSH '{alias}' ({}) ajouté -> {}{}",
                environment.as_str(),
                strip_unsafe_display_chars(&target),
                if has_pwd {
                    " [mot de passe chiffré dans le coffre]"
                } else {
                    ""
                }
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

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh host remove`"
)]
fn run_host_remove(ctx: &mut AppContext, alias: &str) -> Result<i32> {
    let Some(pos) = ctx.config.ssh.hosts.iter().position(|h| h.alias == alias) else {
        return Err(MaloError::Config(format!(
            "hôte SSH introuvable : '{}'",
            strip_unsafe_display_chars(alias)
        )));
    };
    let dependents: Vec<String> = ctx
        .config
        .ssh
        .hosts
        .iter()
        .filter(|h| {
            h.alias != alias
                && h.jump_host
                    .as_deref()
                    .is_some_and(|j| j.split(',').any(|hop| hop.trim() == alias))
        })
        .map(|h| h.alias.clone())
        .collect();
    if !dependents.is_empty() {
        return Err(MaloError::Config(format!(
            "impossible de retirer '{}' : référencé en ProxyJump (-J) par {}",
            strip_unsafe_display_chars(alias),
            dependents.join(", ")
        )));
    }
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

#[allow(clippy::print_stdout, reason = "sortie CLI `malo ssh host list`")]
fn run_host_list(ctx: &AppContext, tag_filter: Option<&str>) -> i32 {
    let hosts: Vec<&SshHost> = ctx
        .config
        .ssh
        .hosts
        .iter()
        .filter(|h| tag_filter.is_none_or(|t| h.tags.iter().any(|ht| ht == t)))
        .collect();
    if hosts.is_empty() {
        if let Some(t) = tag_filter {
            println!(
                "Aucun hôte SSH trouvé pour le tag '{}'.",
                strip_unsafe_display_chars(t)
            );
        } else {
            println!(
                "Aucun hôte SSH configuré. Ajoutez-en un avec `malo ssh host add --alias <nom> --env dev --user <user> --host <ip>` (ou `--target user@hote`) ou `malo ssh host import`."
            );
        }
        return EXIT_OK;
    }
    for h in hosts {
        let tags_str = if h.tags.is_empty() {
            String::new()
        } else {
            format!(" [tags: {}]", h.tags.join(","))
        };
        let jump_str = h.jump_host.as_deref().map_or_else(String::new, |j| {
            format!(" via -J {}", strip_unsafe_display_chars(j))
        });
        let desc_str = if h.description.is_empty() {
            String::new()
        } else {
            format!(" — {}", strip_unsafe_display_chars(&h.description))
        };
        println!(
            "  {} [{}] -> {}{jump_str}{tags_str}{desc_str}",
            strip_unsafe_display_chars(&h.alias),
            h.environment.as_str(),
            strip_unsafe_display_chars(&h.target)
        );
    }
    EXIT_OK
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh host request`"
)]
fn run_host_request(
    ctx: &mut AppContext,
    alias: &str,
    suggested_env: Environment,
    suggested_target: &str,
    reason: &str,
    mock_decision: Option<MockDecision>,
) -> Result<i32> {
    validate_ssh_alias(alias)?;
    if !suggested_target.is_empty() {
        validate_ssh_target(suggested_target)?;
    }

    if let Some(existing) = ctx.config.ssh.hosts.iter().find(|h| h.alias == alias) {
        println!(
            "Hôte SSH '{}' déjà configuré ([{}] -> {}).",
            strip_unsafe_display_chars(&existing.alias),
            existing.environment.as_str(),
            strip_unsafe_display_chars(&existing.target)
        );
        return Ok(EXIT_OK);
    }

    if let Some(mock) = mock_decision {
        return match mock {
            MockDecision::Deny => {
                if let Err(err) = ctx.append_audit(
                    AuditCategory::Ssh,
                    "ssh_host_request_mock",
                    AuditDecision::Deny,
                    alias,
                    "mock",
                    AuditRisk::Medium,
                    "demande d'enregistrement d'hôte refusée (--mock-decision deny)",
                ) {
                    eprintln!("ALERTE audit : {}", safe_err(&err));
                }
                crate::context::print_human_denial_for_agent(
                    "enregistrer l'hôte SSH",
                    alias,
                    "refus simulé (--mock-decision deny) : hôte SSH non enregistré",
                );
                Ok(EXIT_HUMAN_DENIED)
            }
            MockDecision::Allow => {
                println!(
                    "Simulation (--mock-decision allow) : la fenêtre d'enregistrement s'ouvrirait pour '{}' [{}].",
                    strip_unsafe_display_chars(alias),
                    suggested_env.as_str()
                );
                Ok(EXIT_OK)
            }
        };
    }

    if let Err(err) = crate::context::require_reason_if_noninteractive(reason, false, mock_decision)
    {
        eprintln!("malo ssh host request BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let mut resp = request_human_ssh_host_registration(
        ctx,
        alias,
        suggested_env,
        suggested_target,
        "",
        reason,
    )?;
    if resp.decision != SshHostPromptDecision::SaveHost {
        resp.ssh_password.clear();
        let why = if resp.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&resp.human_reason)
        };
        if let Err(err) = ctx.append_audit(
            AuditCategory::Ssh,
            "ssh_host_request",
            AuditDecision::Deny,
            alias,
            "human",
            AuditRisk::Medium,
            &why,
        ) {
            eprintln!("ALERTE audit : {}", safe_err(&err));
        }
        print_human_denial_for_agent("enregistrer l'hôte SSH", alias, &why);
        return Ok(EXIT_HUMAN_DENIED);
    }

    let saved_pwd = !resp.ssh_password.is_empty();
    persist_prompted_ssh_host(ctx, &mut resp, "ssh_host_request")?;
    println!(
        "Hôte SSH '{}' [{}] enregistré -> {}{}.",
        strip_unsafe_display_chars(&resp.alias),
        resp.environment.as_str(),
        strip_unsafe_display_chars(&resp.target),
        if saved_pwd {
            " (mot de passe chiffré dans le coffre)"
        } else {
            ""
        }
    );
    Ok(EXIT_OK)
}

#[allow(clippy::print_stderr, reason = "signalement d'avertissement audit")]
fn persist_prompted_ssh_host(
    ctx: &mut AppContext,
    resp: &mut SshHostPromptResponse,
    audit_action: &str,
) -> Result<()> {
    let pwd = Zeroizing::new(std::mem::take(&mut resp.ssh_password));
    validate_ssh_alias(&resp.alias)?;
    validate_ssh_target(&resp.target)?;
    if let Some(ref id_file) = resp.identity_file {
        validate_ssh_identity_file(id_file)?;
    }
    let password_secret = if pwd.is_empty() {
        None
    } else {
        malo_core::vault::validate_secret_value(&pwd)?;
        Some(default_ssh_password_secret_name(&resp.alias)?)
    };
    let mut host = SshHost::simple(resp.alias.clone(), resp.environment, resp.target.clone());
    host.identity_file.clone_from(&resp.identity_file);
    host.password_secret.clone_from(&password_secret);
    ctx.config.ssh.hosts.push(host);
    if let Err(err) = ctx.config.validate(ctx.flavor) {
        let _ = ctx.config.ssh.hosts.pop();
        return Err(err);
    }
    if let Some(ref sec_name) = password_secret
        && let Err(err) =
            crate::commands::vault::store_ssh_password_secret(ctx, sec_name, &resp.alias, &pwd)
    {
        let _ = ctx.config.ssh.hosts.pop();
        return Err(err);
    }
    let detail = format!(
        "hôte SSH '{}' [{}] enregistré par l'opérateur{}",
        resp.alias,
        resp.environment.as_str(),
        if password_secret.is_some() {
            " (mdp coffre)"
        } else {
            ""
        }
    );
    let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
    match ctx.save_config(AuditCategory::Ssh, audit_action, &detail, enforce) {
        Ok(warn) => {
            if let Some(w) = warn {
                eprintln!("ALERTE : {w}");
            }
            Ok(())
        }
        Err(err) => {
            let _ = ctx.config.ssh.hosts.pop();
            Err(err)
        }
    }
}

/// Validates command count, total length, and strict lexical anti-obfuscation rules BEFORE
/// ever opening an unknown-host registration prompt (so malicious commands are blocked immediately).
fn precheck_commands_for_missing_host(
    ctx: &AppContext,
    host_alias: &str,
    commands: &[String],
) -> std::result::Result<String, String> {
    if let Err(err) = validate_ssh_alias(host_alias) {
        return Err(safe_err(&err));
    }
    if commands.is_empty() {
        return Err("aucune commande fournie".to_owned());
    }
    if commands.len() > ctx.config.ssh.max_commands {
        return Err(format!(
            "trop de commandes ({} > plafond {})",
            commands.len(),
            ctx.config.ssh.max_commands
        ));
    }
    let total_chars: usize = commands.iter().map(String::len).sum();
    if total_chars > ctx.config.ssh.max_total_chars {
        return Err(format!(
            "longueur totale excessive ({total_chars} > plafond {})",
            ctx.config.ssh.max_total_chars
        ));
    }
    for (idx, raw) in commands.iter().enumerate() {
        if let Err(err) = validate_single_command(raw) {
            if ctx.config.ssh.allow_raw_approved {
                if let Err(raw_err) = validate_raw_approved_command(raw) {
                    return Err(format!(
                        "commande #{} bloquée (même en mode raw approuvé) : {raw_err}",
                        idx.saturating_add(1)
                    ));
                }
            } else {
                return Err(format!(
                    "commande #{} bloquée : {err}",
                    idx.saturating_add(1)
                ));
            }
        }
    }
    let preview = commands.join(" && ");
    if preview.len() > malo_core::config::HARD_MAX_SSH_TOTAL_CHARS {
        return Err("aperçu des commandes SSH trop long".to_owned());
    }
    Ok(preview)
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

#[allow(
    clippy::print_stderr,
    reason = "affichage déterministe d'un blocage SSH et de ses alternatives sûres"
)]
pub(crate) fn print_ssh_blocked(
    ctx: &AppContext,
    label: &str,
    host_alias: &str,
    reason: &str,
    commands: &[String],
) {
    eprintln!("{label} : {}", strip_unsafe_display_chars(reason));
    if !ctx.config.ssh.allow_raw_approved
        && matches!(commands, [one] if malo_core::ssh_grants::can_remember_command(one, true))
        && ctx
            .config
            .ssh
            .hosts
            .iter()
            .any(|h| h.alias == host_alias && h.environment == Environment::Dev)
    {
        if commands
            .first()
            .is_some_and(|c| c.starts_with("docker compose "))
        {
            eprintln!(
                "Docker Compose : le mode SSH avancé (allow_raw_approved) est désactivé. Seul l’opérateur peut décider de l’activer dans Paramètres. Aucun accord n’a été enregistré."
            );
        } else {
            eprintln!(
                "MariaDB : le mode SSH avancé (allow_raw_approved) est désactivé. Seul l’opérateur peut décider de l’activer dans Paramètres. Aucun accord n’a été enregistré."
            );
        }
    }
    if reason.to_ascii_lowercase().contains("hôte ssh inconnu") {
        eprintln!(
            "Config active : {}",
            crate::context::safe_disp(&ctx.paths.config_file)
        );
    }
    let read_only_cfg = ctx.config.security_level == malo_core::levels::SecurityLevel::SystemShield
        && malo_os::current_platform_info().is_elevated != Some(true);
    let alts = malo_core::ssh::suggest_ssh_alternatives_with_mode(
        &ctx.config.ssh,
        host_alias,
        reason,
        commands,
        read_only_cfg,
    );
    if !alts.is_empty() {
        eprintln!("[ALTERNATIVES SÛRES]");
        for alt in alts {
            eprintln!("  - {alt}");
        }
    }
}

#[allow(
    clippy::print_stderr,
    reason = "retour de blocage ou refus humain lors de l'enregistrement interactif d'un hôte SSH"
)]
fn ensure_host_registered_if_needed(
    ctx: &mut AppContext,
    args: &SshExecArgs,
    commands: &[String],
) -> Result<Option<i32>> {
    // Multi-host selectors (`#tag` or comma list) or known exact/prefix host do not open host-registration prompt.
    let is_multi_selector = args.host.contains(',') || args.host.starts_with('#');
    let host_known =
        is_multi_selector || resolve_host_exact_or_prefix(&ctx.config.ssh, &args.host).is_ok();
    if host_known || args.no_prompt || args.dry_run || args.mock_decision.is_some() {
        return Ok(None);
    }
    let preview = match precheck_commands_for_missing_host(ctx, &args.host, commands) {
        Ok(p) => p,
        Err(reason) => {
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
            print_ssh_blocked(ctx, "malo ssh BLOQUÉ", &args.host, &reason, commands);
            return Ok(Some(EXIT_ALERT));
        }
    };
    if let Err(err) = crate::context::require_reason_if_noninteractive(
        &args.reason,
        args.dry_run,
        args.mock_decision,
    ) {
        eprintln!("malo ssh BLOQUÉ : {}", safe_err(&err));
        return Ok(Some(EXIT_ALERT));
    }
    let mut resp = request_human_ssh_host_registration(
        ctx,
        &args.host,
        Environment::Dev,
        "",
        &preview,
        &args.reason,
    )?;
    if resp.decision != SshHostPromptDecision::SaveHost {
        resp.ssh_password.clear();
        let why = if resp.human_reason.is_empty() {
            "refusé par l'opérateur".to_owned()
        } else {
            strip_unsafe_display_chars(&resp.human_reason)
        };
        if let Err(err) = ctx.append_audit(
            AuditCategory::Ssh,
            "ssh_host_prompt_missing",
            AuditDecision::Deny,
            &args.host,
            "human",
            AuditRisk::Medium,
            &why,
        ) {
            eprintln!("ALERTE audit : {}", safe_err(&err));
        }
        print_human_denial_for_agent("enregistrer l'hôte SSH", &args.host, &why);
        return Ok(Some(EXIT_HUMAN_DENIED));
    }
    persist_prompted_ssh_host(ctx, &mut resp, "ssh_host_prompt_save")?;
    Ok(None)
}

fn evaluate_batch_for_targets(
    ctx: &AppContext,
    targets: &[SshHost],
    reason: &str,
    commands: &[String],
) -> std::result::Result<Vec<SshPreparedRequest>, i32> {
    let mut prepared_batch = Vec::with_capacity(targets.len());
    for host in targets {
        match evaluate_ssh_for_host(&ctx.config.ssh, host, reason, commands) {
            SshFilterOutcome::Blocked { reason: why } => {
                if let Err(err) = ctx.append_audit(
                    AuditCategory::Ssh,
                    "ssh_blocked",
                    AuditDecision::Deny,
                    &host.alias,
                    "cli",
                    AuditRisk::High,
                    &why,
                ) {
                    #[allow(clippy::print_stderr, reason = "signalement d'erreur audit CLI")]
                    {
                        eprintln!("ALERTE audit : {}", safe_err(&err));
                    }
                }
                print_ssh_blocked(ctx, "malo ssh BLOQUÉ", &host.alias, &why, commands);
                return Err(EXIT_ALERT);
            }
            SshFilterOutcome::AllowedForApproval(req) => prepared_batch.push(req),
        }
    }
    Ok(prepared_batch)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI déterministe de `malo ssh exec`"
)]
fn run_exec(ctx: &mut AppContext, args: &SshExecArgs) -> Result<i32> {
    let commands = match split_command_groups(&args.raw_args) {
        Ok(cmds) => cmds,
        Err(err) => {
            print_ssh_blocked(ctx, "malo ssh BLOQUÉ", &args.host, &safe_err(&err), &[]);
            return Ok(EXIT_ALERT);
        }
    };
    if let Some(code) = ensure_host_registered_if_needed(ctx, args, &commands)? {
        return Ok(code);
    }

    let targets: Vec<SshHost> = match resolve_host_selectors(&ctx.config.ssh, &args.host) {
        Ok(list) => list.into_iter().cloned().collect(),
        Err(err) => {
            print_ssh_blocked(
                ctx,
                "malo ssh BLOQUÉ",
                &args.host,
                &safe_err(&err),
                &commands,
            );
            return Ok(EXIT_ALERT);
        }
    };
    let prepared_batch = match evaluate_batch_for_targets(ctx, &targets, &args.reason, &commands) {
        Ok(batch) => batch,
        Err(code) => return Ok(code),
    };
    let Some(first) = prepared_batch.first() else {
        return Ok(EXIT_ALERT);
    };
    if args.dry_run {
        for p in &prepared_batch {
            print_prepared_summary(p, &p.ssh_argv);
        }
        println!("Mode --dry-run : aucun pop-up ouvert, aucune exécution SSH.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_mock_decision(ctx, first, &first.ssh_argv, mock));
    }
    if let Err(err) = crate::context::require_reason_if_noninteractive(
        &args.reason,
        args.dry_run,
        args.mock_decision,
    ) {
        eprintln!("malo ssh BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }

    if grants::try_reuse_boot_batch(ctx, &prepared_batch)? {
        return execute_approved_batch(ctx, &prepared_batch, first, Source::BootSession);
    }
    let key = grants::key(ctx, args, &prepared_batch);
    if let Some(key) = key.as_ref() {
        match grants::reuse(ctx, key)? {
            Reuse::Ask => (),
            Reuse::Block(code) => return Ok(code),
            Reuse::Allow => {
                return execute_approved_batch(ctx, &prepared_batch, first, Source::Automatic);
            }
        }
    }
    approve_batch(ctx, &prepared_batch, first, key.as_ref())
}

#[allow(
    clippy::print_stderr,
    reason = "afficher l'échec d'audit après refus sans autoriser l'exécution"
)]
fn approve_batch(
    ctx: &AppContext,
    prepared_batch: &[SshPreparedRequest],
    first: &SshPreparedRequest,
    key: Option<&malo_core::ssh_grants::GrantKey>,
) -> Result<i32> {
    let approval_req = combine_approval_request(prepared_batch, first);
    let approval = request_human_approval(ctx, &approval_req, key.is_some())?;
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
            &approval_req.host_alias,
            "human",
            risk_to_audit(approval_req.overall_risk),
            &human_reason,
        ) {
            eprintln!("ALERTE audit : {}", safe_err(&err));
        }
        print_human_denial_for_agent(
            "approuver l'exécution SSH",
            &approval_req.host_alias,
            &human_reason,
        );
        return Ok(EXIT_HUMAN_DENIED);
    }

    let source = match (approval.decision, key) {
        (ApprovalDecision::AllowOnce, _) => Source::Manual,
        (ApprovalDecision::AllowUntilReboot, _) => {
            grants::record_boot_batch(ctx, prepared_batch)?;
            Source::Saved
        }
        (ApprovalDecision::RememberDev, Some(grant)) => {
            grants::remember(ctx, grant)?;
            Source::Saved
        }
        _ => return Err(MaloError::Policy("décision SSH hors périmètre".into())),
    };
    execute_approved_batch(ctx, prepared_batch, first, source)
}

fn combine_approval_request(
    prepared_batch: &[SshPreparedRequest],
    first: &SshPreparedRequest,
) -> SshPreparedRequest {
    if prepared_batch.len() <= 1 {
        return first.clone();
    }
    let mut combined = first.clone();
    combined.host_alias = prepared_batch
        .iter()
        .map(|p| format!("{} [{}]", p.host_alias, p.environment.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    combined.overall_risk = prepared_batch
        .iter()
        .map(|p| p.overall_risk)
        .max()
        .unwrap_or(first.overall_risk);
    combined.requires_critical_popup = prepared_batch.iter().any(|p| p.requires_critical_popup);
    if let Some(max_env) = prepared_batch.iter().map(|p| p.environment).max() {
        combined.environment = max_env;
    }
    combined
}

#[allow(clippy::print_stdout, reason = "en-tête multi-hôtes SSH approuvé")]
fn execute_approved_batch(
    ctx: &AppContext,
    prepared_batch: &[SshPreparedRequest],
    first: &SshPreparedRequest,
    source: Source,
) -> Result<i32> {
    let remote_batch = first
        .commands
        .iter()
        .map(|c| c.raw.as_str())
        .collect::<Vec<_>>()
        .join(" && ");
    let digest = sha256_hex(remote_batch.as_bytes());
    let short_digest = digest.get(..12).unwrap_or(&digest);
    let mut final_code = EXIT_OK;
    for prepared in prepared_batch {
        // Fail-closed: refuse to execute SSH if mandatory audit entry cannot be persisted.
        ctx.append_audit(
            AuditCategory::Ssh,
            match source {
                Source::Automatic => "ssh_exec_auto",
                Source::BootSession => "ssh_exec_boot_auto",
                Source::Manual | Source::Saved => "ssh_exec",
            },
            AuditDecision::Allow,
            &prepared.host_alias,
            match source {
                Source::Automatic => "automatic",
                Source::BootSession => "boot_session",
                Source::Manual | Source::Saved => "human",
            },
            risk_to_audit(prepared.overall_risk),
            &format!(
                "{} commande(s) approuvée(s) (sha256:{short_digest})",
                prepared.commands.len()
            ),
        )?;
        if prepared_batch.len() > 1 {
            println!(
                "=== {} ===",
                strip_unsafe_display_chars(&prepared.host_alias)
            );
        }
        let code = execute_approved_ssh(
            ctx,
            &remote_batch,
            &prepared.ssh_argv,
            source,
            ctx.config
                .ssh
                .hosts
                .iter()
                .find(|h| h.alias == prepared.host_alias)
                .and_then(|h| h.password_secret.as_deref()),
        )?;
        if code != EXIT_OK {
            final_code = code;
        }
    }
    Ok(final_code)
}

#[allow(clippy::print_stdout, reason = "résumé dry-run SSH")]
fn print_prepared_summary(prepared: &SshPreparedRequest, exec_argv: &[String]) {
    println!(
        "Hôte : {} [{}] · risque global : {}{}",
        strip_unsafe_display_chars(&prepared.host_alias),
        prepared.environment.as_str(),
        prepared.overall_risk.label_fr(),
        if prepared.requires_critical_popup {
            " · FENÊTRE CRITIQUE ROUGE (timer doublé, 0 TTL)"
        } else {
            ""
        }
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
            crate::context::print_human_denial_for_agent(
                "approuver l'exécution SSH",
                &prepared.host_alias,
                "refus simulé (--mock-decision deny) : arrêt demandé",
            );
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

const MAX_APPROVAL_TARGET_BYTES: usize = 4_096;

fn truncation_suffix(value: &str) -> String {
    let digest = sha256_hex(value.as_bytes());
    let short_digest = digest.get(..12).unwrap_or(&digest);
    format!("… (tronqué, sha256:{short_digest})")
}

fn compact_approval_target(target: String) -> String {
    if target.len() <= MAX_APPROVAL_TARGET_BYTES {
        return target;
    }
    let suffix = truncation_suffix(&target);
    let mut out = truncate_utf8(
        &target,
        MAX_APPROVAL_TARGET_BYTES.saturating_sub(suffix.len()),
    );
    out.push_str(&suffix);
    out
}

fn build_dev_grant_target(prepared: &SshPreparedRequest) -> String {
    let mut full = format!("{} · {}", prepared.host_alias, prepared.target);
    let mut jump_value = None;
    let mut jump_count = 0_usize;
    let mut identity_values = Vec::new();
    for pair in prepared.ssh_argv.windows(2) {
        if let [flag, value] = pair
            && matches!(flag.as_str(), "-J" | "-i")
        {
            full.push_str(" · ");
            full.push_str(flag);
            full.push(' ');
            full.push_str(value);
            if flag == "-J" {
                jump_value = Some(value.as_str());
                jump_count = jump_count.saturating_add(1);
            } else {
                identity_values.push(value.as_str());
            }
        }
    }
    if full.len() <= MAX_APPROVAL_TARGET_BYTES {
        return full;
    }

    // Preserve host_alias, target, and -i identity paths when -J expands past the IPC bound.
    if jump_count == 1
        && let Some(jump) = jump_value
    {
        let prefix = " · -J ";
        let suffix = truncation_suffix(jump);
        let mut overhead = prepared
            .host_alias
            .len()
            .saturating_add(" · ".len())
            .saturating_add(prepared.target.len())
            .saturating_add(prefix.len())
            .saturating_add(suffix.len());
        for value in &identity_values {
            overhead = overhead
                .saturating_add(" · -i ".len())
                .saturating_add(value.len());
        }
        if overhead < MAX_APPROVAL_TARGET_BYTES {
            let budget = MAX_APPROVAL_TARGET_BYTES.saturating_sub(overhead);
            let mut out = format!(
                "{} · {}{prefix}{}{suffix}",
                prepared.host_alias,
                prepared.target,
                truncate_utf8(jump, budget)
            );
            for value in &identity_values {
                out.push_str(" · -i ");
                out.push_str(value);
            }
            return out;
        }
    }

    compact_approval_target(full)
}

fn build_ssh_exec_approval_request(
    prepared: &SshPreparedRequest,
    id: String,
    nonce: String,
    kind: ApprovalKind,
    timeout_secs: u64,
    dev_grant_cooldown_seconds: u64,
) -> ApprovalRequest {
    let self_info = malo_os::read_process_info(std::process::id());
    let is_critical = kind.is_critical();
    let target = if kind.offers_dev_grant() {
        build_dev_grant_target(prepared)
    } else {
        compact_approval_target(prepared.host_alias.clone())
    };
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        kind,
        target,
        action: format!("ssh [{}]", prepared.environment.as_str()),
        risk: if is_critical {
            malo_core::ssh::RiskLevel::Dangereux
        } else {
            prepared.overall_risk
        },
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: prepared.reason_unverified.clone(),
        timeout_seconds: timeout_secs,
        allow_ttl_seconds: 0, // A saved dev rule is never a blanket time window.
        dev_grant_cooldown_seconds: if kind.offers_dev_grant() {
            dev_grant_cooldown_seconds
        } else {
            0
        },
        allow_until_reboot: true,
        commands: prepared.commands.iter().map(|c| c.raw.clone()).collect(),
    }
}

fn request_human_approval(
    ctx: &AppContext,
    prepared: &SshPreparedRequest,
    eligible: bool,
) -> Result<ApprovalResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let id = format!("ssh-{short_nonce}-{}", malo_core::time::now_epoch_secs());
    let is_prod_critical = prepared.environment.is_prod() && ctx.config.ssh.allow_prod_approved;
    let is_raw_critical = prepared.requires_critical_popup && !is_prod_critical;
    let is_critical = is_prod_critical || is_raw_critical;
    let timeout_secs = if is_critical {
        malo_core::config::critical_approval_timeout(ctx.config.guard.timeout_seconds)
    } else {
        ctx.config.guard.timeout_seconds
    };
    let notif_title = if is_prod_critical {
        "ACTION CRITIQUE — PROD"
    } else if is_raw_critical {
        "ACTION CRITIQUE — SSH AVANCÉ"
    } else {
        "Demande SSH"
    };
    let first_cmd = prepared.commands.first().map_or("", |c| c.raw.as_str());
    let notif_body = crate::context::notification_body_from_reason(
        &prepared.reason_unverified,
        format!("{} : {first_cmd}", prepared.host_alias),
    );
    if let Some(deny_reason) =
        gate_with_system_notification(ctx, notif_title, &notif_body, timeout_secs)
    {
        return Ok(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id,
            nonce,
            decision: ApprovalDecision::Deny,
            human_reason: deny_reason,
        });
    }
    let kind = match (is_prod_critical, is_raw_critical, eligible) {
        (true, _, _) => ApprovalKind::ProdSshExec,
        (false, true, true) => ApprovalKind::DevSqlRead,
        (false, false, true) => ApprovalKind::DevSshRead,
        (false, true, false) => ApprovalKind::RawSshExec,
        _ => ApprovalKind::SshExec,
    };
    let cd = ctx.config.ssh.dev_grant_cooldown_seconds;
    let req = build_ssh_exec_approval_request(prepared, id, nonce, kind, timeout_secs, cd);
    malo_core::ipc_proto::validate_approval_request(&req)?;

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
                        "pop-up indisponible ou en erreur (fail-closed) : {}",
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

fn request_human_ssh_host_registration(
    ctx: &AppContext,
    alias: &str,
    suggested_env: Environment,
    suggested_target: &str,
    command_preview: &str,
    reason: &str,
) -> Result<SshHostPromptResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let id = format!(
        "ssh-host-{short_nonce}-{}",
        malo_core::time::now_epoch_secs()
    );
    let self_info = malo_os::read_process_info(std::process::id());
    let timeout_secs = ctx.config.guard.timeout_seconds.clamp(
        malo_core::config::DEFAULT_INPUT_PROMPT_TIMEOUT_SECONDS,
        malo_core::config::MAX_TIMEOUT_SECONDS,
    );
    let notif_body = crate::context::notification_body_from_reason(
        reason,
        format!("Nouvel hôte SSH demandé : {alias}"),
    );
    if let Some(deny_reason) =
        gate_with_system_notification(ctx, "Enregistrement hôte SSH", &notif_body, timeout_secs)
    {
        return Ok(SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id,
            nonce,
            decision: SshHostPromptDecision::Deny,
            alias: alias.to_owned(),
            environment: suggested_env,
            target: String::new(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: deny_reason,
        });
    }
    let req = SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        alias: alias.to_owned(),
        suggested_env,
        suggested_target: suggested_target.to_owned(),
        command_preview: command_preview.to_owned(),
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: "malo ssh".to_owned(),
        reason_unverified: sanitize_log_field(reason, MAX_CALLER_REASON_BYTES),
        timeout_seconds: timeout_secs,
    };
    dispatch_ssh_host_prompt(&req)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "retourne Result sous Linux pour encode_frame/current_exe"
)]
fn dispatch_ssh_host_prompt(req: &SshHostPromptRequest) -> Result<SshHostPromptResponse> {
    #[cfg(target_os = "linux")]
    {
        use malo_core::ipc_proto::{IpcMessage, encode_frame};
        use malo_os::linux::{PopupStdioMode, spawn_popup_mode_stdio};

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
        let frame = encode_frame(&IpcMessage::SshHostPromptRequest(Box::new(req.clone())))?;
        let reply_bytes = match spawn_popup_mode_stdio(
            &exe,
            PopupStdioMode::SshHostPrompt,
            None,
            &display_refs,
            &frame,
            req.timeout_seconds,
            |_, _| {},
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Ok(SshHostPromptResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: req.id.clone(),
                    nonce: req.nonce.clone(),
                    decision: SshHostPromptDecision::Deny,
                    alias: req.alias.clone(),
                    environment: req.suggested_env,
                    target: String::new(),
                    identity_file: None,
                    ssh_password: String::new(),
                    human_reason: format!(
                        "pop-up hôte SSH indisponible ou en erreur (fail-closed) : {}",
                        safe_err(&err)
                    ),
                });
            }
        };
        Ok(malo_ipc::validate_anonymous_ssh_host_prompt_reply(
            req,
            &reply_bytes,
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = malo_os::current_platform_info().has_gui_session;
        Ok(malo_ui::ssh_host_popup::run_ssh_host_prompt_request(
            req, has_gui,
        ))
    }
}

fn execute_approved_ssh(
    ctx: &AppContext,
    remote_batch: &str,
    exec_argv: &[String],
    source: Source,
    password_secret: Option<&str>,
) -> Result<i32> {
    use std::io::Write;
    // Trusted-system resolution only (never user `PATH`): /usr/bin|/bin|/usr/local/bin
    // (+ /opt/homebrew/bin on macOS), or %SystemRoot%\System32\OpenSSH on Windows.
    let ssh_bin = ssh_extra::require_openssh_binary("ssh")?;

    let mut cmd = Command::new(&ssh_bin);
    if source != Source::Manual {
        // The same hardened transport is used on enrollment and reuse. Ignore
        // editable OpenSSH host aliases/multiplexers, never accept new host keys,
        // and never feed stdin into a command with repeatable approval.
        cmd.args([
            "-F",
            "none",
            "-n",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ControlPath=none",
        ])
        .stdin(std::process::Stdio::null())
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_ASKPASS_REQUIRE");
        if password_secret.is_none() {
            cmd.args(["-o", "BatchMode=yes"]);
        }
    }
    cmd.args(exec_argv).arg(remote_batch);
    if let Some(sec_name) = password_secret {
        let pwd = crate::commands::vault::load_decrypted_secret(ctx, sec_name)?;
        let askpass = crate::commands::ssh_askpass::AskpassGuard::start_with_secret(pwd.clone())?;
        askpass.apply_to(&mut cmd);
        let output = cmd
            .output()
            .map_err(|err| MaloError::io("lancement OpenSSH", err))?;
        drop(askpass);
        let pairs = [(sec_name, pwd.as_str())];
        let (clean_out, _) = malo_core::vault::scrub_secrets_from_bytes(&output.stdout, &pairs);
        let (clean_err, _) = malo_core::vault::scrub_secrets_from_bytes(&output.stderr, &pairs);
        let _ = std::io::stdout()
            .write_all(&clean_out)
            .and_then(|()| std::io::stdout().flush());
        let _ = std::io::stderr()
            .write_all(&clean_err)
            .and_then(|()| std::io::stderr().flush());
        return Ok(output.status.code().unwrap_or(EXIT_ALERT));
    }
    let status = cmd
        .status()
        .map_err(|err| MaloError::io("lancement OpenSSH", err))?;
    Ok(status.code().unwrap_or(EXIT_ALERT))
}
