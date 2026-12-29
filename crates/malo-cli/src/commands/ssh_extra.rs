use std::path::Path;
use std::process::Command;

use malo_core::audit::{AuditCategory, AuditDecision, AuditRisk};
use malo_core::config::{
    Environment, MAX_CONFIG_FILE_BYTES, SshHost, default_ssh_password_secret_name,
    validate_ssh_alias, validate_ssh_identity_file, validate_ssh_jump_host, validate_ssh_tag,
    validate_ssh_target,
};
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
};
use malo_core::paths::OsPathFlavor;
use malo_core::sanitize::{sanitize_log_field, strip_unsafe_display_chars};
use malo_core::ssh::{MAX_CALLER_REASON_BYTES, RiskLevel};
use malo_core::ssh_ops::{
    build_copy_id_argv, build_host_ssh_argv, build_ping_argv, build_scp_operation,
    build_tunnel_operation, export_openssh_config, parse_openssh_config,
    resolve_host_exact_or_prefix, resolve_host_selectors, resolve_jump_spec,
};
use malo_os::fs_safe::read_regular_bounded;

use crate::cli::{
    EnvArg, MockDecision, SshConnectArgs, SshCopyIdArgs, SshCpArgs, SshPingArgs, SshTunnelArgs,
};
use crate::context::{
    AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, gate_with_system_notification,
    print_human_denial_for_agent, require_reason_if_noninteractive, safe_disp, safe_err,
};

pub(crate) const fn env_from_arg(e: EnvArg) -> Environment {
    match e {
        EnvArg::Dev => Environment::Dev,
        EnvArg::Staging => Environment::Staging,
        EnvArg::Prod => Environment::Prod,
    }
}

pub(crate) fn parse_tags_csv(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        validate_ssh_tag(t)?;
        if !out.iter().any(|x| x == t) {
            out.push(t.to_owned());
        }
    }
    if out.len() > 16 {
        return Err(MaloError::Config(
            "trop de tags SSH : maximum 16".to_owned(),
        ));
    }
    Ok(out)
}

/// Platform-specific remediation hint shown when an OpenSSH binary cannot be resolved
/// in trusted system directories (never from user-controlled `PATH`).
#[must_use]
pub(crate) fn openssh_install_hint(flavor: OsPathFlavor) -> &'static str {
    match flavor {
        OsPathFlavor::Linux => {
            "installez le client OpenSSH (ex. `sudo apt-get install -y openssh-client`)"
        }
        OsPathFlavor::MacOs => {
            "vérifiez le client système `/usr/bin/ssh` ou installez OpenSSH via Homebrew (`brew install openssh`)"
        }
        OsPathFlavor::Windows => {
            "activez l'optional feature OpenSSH Client (Paramètres > Applications > Fonctionnalités facultatives), livrée sous %SystemRoot%\\System32\\OpenSSH"
        }
    }
}

/// Resolves an OpenSSH binary (`ssh`, `scp`, `ssh-copy-id`) from trusted system directories
/// only (`/usr/bin`, `/bin`, `/usr/local/bin`, `/opt/homebrew/bin` on macOS/Linux;
/// `%SystemRoot%\System32\OpenSSH` then `%SystemRoot%\System32` on Windows).
///
/// # Errors
/// Returns `MaloError::Policy` with the trusted directories and remediation hint when absent.
pub(crate) fn require_openssh_binary(file_name: &str) -> Result<std::path::PathBuf> {
    malo_os::resolve_trusted_system_binary(file_name).ok_or_else(|| {
        MaloError::Policy(format!(
            "binaire OpenSSH '{file_name}' introuvable dans les répertoires système de confiance ({}) : {}",
            malo_os::trusted_system_binary_dirs_display(),
            openssh_install_hint(OsPathFlavor::current())
        ))
    })
}

#[allow(clippy::print_stdout, reason = "sortie CLI `malo ssh host show`")]
pub fn run_host_show(ctx: &AppContext, alias_or_prefix: &str) -> Result<i32> {
    let host = resolve_host_exact_or_prefix(&ctx.config.ssh, alias_or_prefix)?;
    let argv = build_host_ssh_argv(&ctx.config.ssh, host, true)?;
    let resolved_jump = resolve_jump_spec(&ctx.config.ssh, host)?;

    println!("Alias       : {}", strip_unsafe_display_chars(&host.alias));
    println!("Profil      : {}", host.environment.as_str());
    println!("Cible       : {}", strip_unsafe_display_chars(&host.target));
    if !host.tags.is_empty() {
        println!("Tags        : {}", host.tags.join(", "));
    }
    if !host.description.is_empty() {
        println!(
            "Description : {}",
            strip_unsafe_display_chars(&host.description)
        );
    }
    if let Some(ref jump) = host.jump_host {
        let resolved = resolved_jump.as_deref().unwrap_or(jump.as_str());
        println!(
            "Rebond (-J) : {} (résolu : {})",
            strip_unsafe_display_chars(jump),
            strip_unsafe_display_chars(resolved)
        );
    }
    if let Some(ref id_file) = host.identity_file {
        println!("Clé (-i)    : {}", strip_unsafe_display_chars(id_file));
    }
    if let Some(ref sec_name) = host.password_secret {
        println!(
            "Mot de passe: coffre Malo ({})",
            strip_unsafe_display_chars(sec_name)
        );
    }
    println!("Commande    : ssh {}", argv.join(" "));
    Ok(EXIT_OK)
}

pub enum PasswordEdit<'a> {
    Keep,
    Clear,
    Secret(&'a str),
    FromStdin,
}

pub struct HostEditParams<'a> {
    pub alias: &'a str,
    pub env: Option<EnvArg>,
    pub target: Option<&'a str>,
    pub tags: Option<&'a str>,
    pub description: Option<&'a str>,
    pub jump: Option<&'a str>,
    pub clear_jump: bool,
    pub identity: Option<&'a str>,
    pub clear_identity: bool,
    pub password: PasswordEdit<'a>,
    pub rename: Option<&'a str>,
}

fn resolve_password_edit(
    ctx: &AppContext,
    updated: &mut SshHost,
    password: &PasswordEdit<'_>,
) -> Result<(Option<String>, Option<zeroize::Zeroizing<String>>)> {
    match password {
        PasswordEdit::Keep => Ok((None, None)),
        PasswordEdit::Clear => {
            updated.password_secret = None;
            Ok((None, None))
        }
        PasswordEdit::Secret(sec) => {
            malo_core::vault::validate_secret_name(sec)?;
            let vault = malo_os::vault_fs::load_vault_strict(&ctx.paths.vault_file)?;
            if vault.find(sec).is_none() {
                return Err(MaloError::Vault(format!(
                    "secret mot de passe SSH introuvable dans le coffre : '{}'",
                    strip_unsafe_display_chars(sec)
                )));
            }
            updated.password_secret = Some((*sec).to_owned());
            Ok((None, None))
        }
        PasswordEdit::FromStdin => {
            let pwd = malo_os::vault_fs::read_secret_from_stdin(true)?;
            let sec_name = default_ssh_password_secret_name(&updated.alias)?;
            updated.password_secret = Some(sec_name.clone());
            Ok((Some(sec_name), Some(pwd)))
        }
    }
}

fn rewrite_jump_aliases(hosts: &mut [SshHost], old_alias: &str, new_alias: &str) {
    if old_alias == new_alias {
        return;
    }
    for h in hosts {
        if let Some(ref mut j) = h.jump_host {
            let rewritten: Vec<String> = j
                .split(',')
                .map(|hop| {
                    let t = hop.trim();
                    if t == old_alias {
                        new_alias.to_owned()
                    } else {
                        t.to_owned()
                    }
                })
                .collect();
            *j = rewritten.join(",");
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "édition complète des attributs d'un hôte SSH"
)]
pub fn run_host_edit(ctx: &mut AppContext, params: &HostEditParams<'_>) -> Result<i32> {
    let alias = params.alias;
    let Some(pos) = ctx.config.ssh.hosts.iter().position(|h| h.alias == alias) else {
        return Err(MaloError::Config(format!(
            "hôte SSH introuvable : '{}'",
            strip_unsafe_display_chars(alias)
        )));
    };
    let Some(prev) = ctx.config.ssh.hosts.get(pos).cloned() else {
        return Err(MaloError::Config("index hôte SSH invalide".to_owned()));
    };
    let mut updated = prev.clone();
    if let Some(new_name) = params.rename {
        validate_ssh_alias(new_name)?;
        if new_name != alias && ctx.config.ssh.hosts.iter().any(|h| h.alias == new_name) {
            return Err(MaloError::Config(format!(
                "alias SSH déjà utilisé : '{}'",
                strip_unsafe_display_chars(new_name)
            )));
        }
        new_name.clone_into(&mut updated.alias);
    }
    if let Some(e) = params.env {
        updated.environment = env_from_arg(e);
    }
    if let Some(t) = params.target {
        validate_ssh_target(t)?;
        t.clone_into(&mut updated.target);
    }
    if let Some(raw_tags) = params.tags {
        updated.tags = parse_tags_csv(raw_tags)?;
    }
    if let Some(desc) = params.description {
        updated.description = sanitize_log_field(desc, 256);
    }
    if params.clear_jump {
        updated.jump_host = None;
    } else if let Some(j) = params.jump {
        validate_ssh_jump_host(j)?;
        updated.jump_host = Some(j.trim().to_owned());
    }
    if params.clear_identity {
        updated.identity_file = None;
    } else if let Some(i) = params.identity {
        validate_ssh_identity_file(i)?;
        updated.identity_file = Some(i.trim().to_owned());
    }
    let (store_secret_name, stdin_pwd) =
        resolve_password_edit(ctx, &mut updated, &params.password)?;

    let prev_hosts = ctx.config.ssh.hosts.clone();
    if let Some(slot) = ctx.config.ssh.hosts.get_mut(pos) {
        *slot = updated.clone();
    }
    rewrite_jump_aliases(&mut ctx.config.ssh.hosts, &prev.alias, &updated.alias);
    if let Err(err) = ctx.config.validate(ctx.flavor) {
        ctx.config.ssh.hosts = prev_hosts;
        return Err(err);
    }
    if let (Some(sec_name), Some(pwd)) = (store_secret_name.as_deref(), stdin_pwd.as_ref())
        && let Err(err) =
            crate::commands::vault::store_ssh_password_secret(ctx, sec_name, &updated.alias, pwd)
    {
        ctx.config.ssh.hosts = prev_hosts;
        return Err(err);
    }
    let detail = format!(
        "modification hôte SSH '{}' -> '{}' [{}]",
        prev.alias,
        updated.alias,
        updated.environment.as_str()
    );
    let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
    match ctx.save_config(AuditCategory::Ssh, "ssh_host_edit", &detail, enforce) {
        Ok(warn) => {
            println!(
                "Hôte SSH '{}' [{}] mis à jour -> {}.",
                strip_unsafe_display_chars(&updated.alias),
                updated.environment.as_str(),
                strip_unsafe_display_chars(&updated.target)
            );
            if let Some(w) = warn {
                eprintln!("ALERTE : {w}");
            }
            Ok(EXIT_OK)
        }
        Err(err) => {
            ctx.config.ssh.hosts = prev_hosts;
            Err(err)
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh host import`"
)]
pub fn run_host_import(
    ctx: &mut AppContext,
    file_override: Option<&Path>,
    default_env: EnvArg,
    dry_run: bool,
) -> Result<i32> {
    let source = if let Some(p) = file_override {
        p.to_path_buf()
    } else {
        let home = malo_os::authoritative_user_home().ok_or_else(|| {
            MaloError::Config("répertoire HOME introuvable : précisez `--file <chemin>`".to_owned())
        })?;
        home.join(".ssh").join("config")
    };
    let raw = read_regular_bounded(&source, MAX_CONFIG_FILE_BYTES)?;
    let parsed = parse_openssh_config(&raw, env_from_arg(default_env));
    let mut added: Vec<SshHost> = Vec::new();
    let mut skipped = 0_usize;
    for host in parsed {
        if ctx.config.ssh.hosts.iter().any(|h| h.alias == host.alias)
            || added.iter().any(|h| h.alias == host.alias)
        {
            skipped = skipped.saturating_add(1);
            continue;
        }
        added.push(host);
    }
    println!(
        "Import depuis {} : {} hôte(s) à ajouter, {} déjà présent(s).",
        safe_disp(&source),
        added.len(),
        skipped
    );
    for h in &added {
        println!(
            "  + {} [{}] -> {}",
            strip_unsafe_display_chars(&h.alias),
            h.environment.as_str(),
            strip_unsafe_display_chars(&h.target)
        );
    }
    if dry_run {
        let mut preview_cfg = ctx.config.clone();
        preview_cfg.ssh.hosts.extend(added.clone());
        preview_cfg.validate(ctx.flavor)?;
        println!("Mode --dry-run : configuration fusionnée valide, aucune modification effectuée.");
        return Ok(EXIT_OK);
    }
    if added.is_empty() {
        return Ok(EXIT_OK);
    }
    let prev_len = ctx.config.ssh.hosts.len();
    ctx.config.ssh.hosts.extend(added.clone());
    let detail = format!(
        "import {} hôte(s) SSH depuis {}",
        added.len(),
        safe_disp(&source)
    );
    let enforce = ctx.config.security_level != malo_core::levels::SecurityLevel::Portable;
    match ctx.save_config(AuditCategory::Ssh, "ssh_host_import", &detail, enforce) {
        Ok(warn) => {
            if let Some(w) = warn {
                eprintln!("ALERTE : {w}");
            }
            println!("{} hôte(s) importé(s) dans malo.toml.", added.len());
            Ok(EXIT_OK)
        }
        Err(err) => {
            ctx.config.ssh.hosts.truncate(prev_len);
            Err(err)
        }
    }
}

#[allow(clippy::print_stdout, reason = "sortie CLI `malo ssh host export`")]
pub fn run_host_export(ctx: &AppContext) -> i32 {
    print!("{}", export_openssh_config(&ctx.config.ssh.hosts));
    EXIT_OK
}

#[allow(
    clippy::too_many_arguments,
    reason = "demande d'approbation générique SSH (connect/ping/cp/tunnel/copy-id)"
)]
fn request_ssh_op_approval(
    ctx: &AppContext,
    id_prefix: &str,
    target: &str,
    action: &str,
    risk: RiskLevel,
    commands: Vec<String>,
    reason: &str,
) -> Result<ApprovalResponse> {
    request_ssh_op_approval_mode(
        ctx, id_prefix, target, action, risk, commands, reason, false,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "demande d'approbation générique SSH (connect/ping/cp/tunnel/copy-id)"
)]
fn request_ssh_op_approval_mode(
    ctx: &AppContext,
    id_prefix: &str,
    target: &str,
    action: &str,
    risk: RiskLevel,
    commands: Vec<String>,
    reason: &str,
    is_prod_critical: bool,
) -> Result<ApprovalResponse> {
    let nonce = malo_os::generate_nonce_hex()?;
    let short_nonce = nonce.get(..8).unwrap_or(&nonce);
    let id = format!(
        "{id_prefix}-{short_nonce}-{}",
        malo_core::time::now_epoch_secs()
    );
    let self_info = malo_os::read_process_info(std::process::id());
    let timeout_secs = if is_prod_critical {
        malo_core::config::critical_approval_timeout(ctx.config.guard.timeout_seconds)
    } else {
        ctx.config.guard.timeout_seconds
    };
    let notif_title = if is_prod_critical {
        "ACTION CRITIQUE — PROD"
    } else {
        "Demande SSH"
    };
    let notif_body =
        crate::context::notification_body_from_reason(reason, format!("{target} ({action})"));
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
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        kind: if is_prod_critical {
            ApprovalKind::ProdSshExec
        } else {
            ApprovalKind::SshOp
        },
        target: target.to_owned(),
        action: action.to_owned(),
        risk: if is_prod_critical {
            RiskLevel::Dangereux
        } else {
            risk
        },
        caller_pid: self_info.pid,
        caller_ppid: self_info.ppid,
        caller_cmd_untrusted: format!("malo ssh {id_prefix}"),
        reason_unverified: sanitize_log_field(reason, MAX_CALLER_REASON_BYTES),
        timeout_seconds: timeout_secs,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands,
    };
    dispatch_approval_request(&req)
}

fn split_scp_remote_path(arg: &str) -> Option<&str> {
    let host_and_path = match arg.split_once('@') {
        Some((user, rest)) if !user.contains(':') && !user.contains('/') => rest,
        _ => arg,
    };
    if let Some(after_open) = host_and_path.strip_prefix('[') {
        let (_, remote_path) = after_open.split_once("]:")?;
        return Some(remote_path);
    }
    let (_, remote_path) = host_and_path.split_once(':')?;
    Some(remote_path)
}

fn scp_remote_dir_scope(argv: &[String], host_alias: &str, direction: &str) -> String {
    let remote_arg = match direction {
        "envoi (local -> distant)" => argv.last(),
        "téléchargement (distant -> local)" => argv.iter().rev().nth(1),
        _ => None,
    };
    if let Some(arg) = remote_arg
        && let Some(remote_path) = split_scp_remote_path(arg)
    {
        let parent = match remote_path.rsplit_once('/') {
            Some((dir, _)) if dir.is_empty() => "/",
            Some((dir, _)) => dir,
            None if remote_path == ".." => "..",
            None => ".",
        };
        return format!("{host_alias}:{parent}");
    }
    host_alias.to_owned()
}

struct SshOpApprovalSpec<'a> {
    boot_id: String,
    boot_category: &'a str,
    boot_scope: &'a str,
    boot_label: &'a str,
    id_prefix: &'a str,
    target: &'a str,
    action: &'a str,
    risk: RiskLevel,
    audit_risk: AuditRisk,
    audit_action: &'a str,
    audit_boot_action: &'a str,
    audit_target: &'a str,
    deny_verb: &'a str,
    allow_detail: &'a str,
    boot_detail: &'a str,
    commands: Vec<String>,
    reason: &'a str,
    is_prod_critical: bool,
}

fn approve_or_boot_reuse_ssh_op(ctx: &AppContext, spec: SshOpApprovalSpec<'_>) -> Result<bool> {
    if malo_os::boot_grants::has_all(&ctx.paths, std::slice::from_ref(&spec.boot_id))? {
        ctx.append_audit(
            AuditCategory::Ssh,
            spec.audit_boot_action,
            AuditDecision::Allow,
            spec.audit_target,
            "boot_session",
            spec.audit_risk,
            spec.boot_detail,
        )?;
        return Ok(true);
    }
    let resp = request_ssh_op_approval_mode(
        ctx,
        spec.id_prefix,
        spec.target,
        spec.action,
        spec.risk,
        spec.commands,
        spec.reason,
        spec.is_prod_critical,
    )?;
    if resp.decision == ApprovalDecision::Deny {
        let why = fallback_reason(&resp.human_reason);
        let _ = ctx.append_audit(
            AuditCategory::Ssh,
            spec.audit_action,
            AuditDecision::Deny,
            spec.audit_target,
            "human",
            spec.audit_risk,
            &why,
        );
        print_human_denial_for_agent(spec.deny_verb, spec.audit_target, &why);
        return Ok(false);
    }
    if resp.decision == ApprovalDecision::AllowUntilReboot {
        malo_os::boot_grants::record_batch(
            &ctx.paths,
            &[(
                spec.boot_id,
                spec.boot_category,
                spec.boot_scope,
                spec.boot_label,
            )],
        )?;
    }
    ctx.append_audit(
        AuditCategory::Ssh,
        spec.audit_action,
        AuditDecision::Allow,
        spec.audit_target,
        "human",
        spec.audit_risk,
        spec.allow_detail,
    )?;
    Ok(true)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "retourne Result sous Linux pour encode_frame/current_exe"
)]
fn dispatch_approval_request(req: &ApprovalRequest) -> Result<ApprovalResponse> {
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
                        "pop-up indisponible ou en erreur (fail-closed) : {}",
                        safe_err(&err)
                    ),
                });
            }
        };
        Ok(malo_ipc::validate_anonymous_approval_reply(
            req,
            &reply_bytes,
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let has_gui = malo_os::current_platform_info().has_gui_session;
        Ok(malo_ui::popup::run_popup_request(req, has_gui))
    }
}

fn block_ssh_op(ctx: &AppContext, label: &str, alias: &str, reason: &str) -> i32 {
    crate::commands::ssh::print_ssh_blocked(ctx, label, alias, reason, &[]);
    EXIT_ALERT
}

fn exec_openssh_with_host_secret(
    ctx: &AppContext,
    host_alias: &str,
    file_name: &str,
    argv: &[String],
    err_label: &str,
) -> Result<i32> {
    let bin = require_openssh_binary(file_name)?;
    let mut cmd = Command::new(&bin);
    cmd.args(argv);
    let _askpass = match ctx
        .config
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == host_alias)
        .and_then(|h| h.password_secret.as_deref())
    {
        Some(sec) => {
            let guard = crate::commands::ssh_askpass::AskpassGuard::start_for_secret(ctx, sec)?;
            guard.apply_to(&mut cmd);
            Some(guard)
        }
        None => None,
    };
    let status = cmd.status().map_err(|err| MaloError::io(err_label, err))?;
    Ok(status.code().unwrap_or(EXIT_ALERT))
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh connect`"
)]
pub fn run_connect(ctx: &AppContext, args: &SshConnectArgs) -> Result<i32> {
    if let Err(err) =
        require_reason_if_noninteractive(&args.reason, args.dry_run, args.mock_decision)
    {
        eprintln!("malo ssh connect BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let host = match resolve_host_exact_or_prefix(&ctx.config.ssh, &args.alias) {
        Ok(h) => h,
        Err(err) => {
            return Ok(block_ssh_op(
                ctx,
                "malo ssh connect BLOQUÉ",
                &args.alias,
                &safe_err(&err),
            ));
        }
    };
    let is_prod_critical = host.environment.is_prod();
    if is_prod_critical && !ctx.config.ssh.allow_prod_approved {
        let msg = format!(
            "session interactive refusée par défaut sur l'hôte PROD '{}'.",
            strip_unsafe_display_chars(&host.alias)
        );
        return Ok(block_ssh_op(ctx, "malo ssh BLOQUÉ", &host.alias, &msg));
    }
    let ssh_cmd = build_host_ssh_argv(&ctx.config.ssh, host, true)?;
    let preview = format!("ssh {}", ssh_cmd.join(" "));
    if args.dry_run {
        println!(
            "Hôte : {} [{}] -> {}",
            strip_unsafe_display_chars(&host.alias),
            host.environment.as_str(),
            strip_unsafe_display_chars(&host.target)
        );
        println!("Commande OpenSSH prévue : {preview}");
        if is_prod_critical {
            println!("Mode critique PROD (minuteur doublé, case obligatoire, zéro TTL).");
        }
        println!("Mode --dry-run : aucun pop-up ouvert, aucune connexion.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_simple_mock(
            ctx,
            "ssh_connect_mock",
            &host.alias,
            &preview,
            mock,
        ));
    }
    let popup_cmds = if is_prod_critical {
        vec![
            preview,
            "Session interactive PROD (active jusqu'a fermeture)".to_owned(),
        ]
    } else {
        vec![
            preview,
            "ATTENTION : une session interactive reste active jusqu'à sa fermeture.".to_owned(),
        ]
    };
    let boot_id = malo_os::boot_grants::compute_id(
        "ssh_op",
        &host.alias,
        &format!("connect\0{}\0{}", host.environment.as_str(), host.target),
    );
    let target_s = format!("{} ({})", host.alias, host.target);
    let action_s = format!("session interactive [{}]", host.environment.as_str());
    let boot_lbl = format!("connect {} [{}]", host.alias, host.environment.as_str());
    if !approve_or_boot_reuse_ssh_op(
        ctx,
        SshOpApprovalSpec {
            boot_id,
            boot_category: "ssh_op",
            boot_scope: &host.alias,
            boot_label: &boot_lbl,
            id_prefix: "connect",
            target: &target_s,
            action: &action_s,
            risk: RiskLevel::Dangereux,
            audit_risk: AuditRisk::High,
            audit_action: "ssh_connect",
            audit_boot_action: "ssh_connect_boot_auto",
            audit_target: &host.alias,
            deny_verb: "ouvrir la session SSH",
            allow_detail: "session interactive approuvée",
            boot_detail: "session interactive (accord jusqu'au redémarrage)",
            commands: popup_cmds,
            reason: &args.reason,
            is_prod_critical,
        },
    )? {
        return Ok(EXIT_HUMAN_DENIED);
    }
    launch_interactive_ssh(ctx, host, &ssh_cmd)
}

fn launch_interactive_ssh(ctx: &AppContext, host: &SshHost, ssh_cmd: &[String]) -> Result<i32> {
    let bin = require_openssh_binary("ssh")?;
    let mut cmd = Command::new(&bin);
    cmd.args(ssh_cmd);
    let _askpass = match host.password_secret.as_deref() {
        Some(sec) => {
            let guard = crate::commands::ssh_askpass::AskpassGuard::start_for_secret(ctx, sec)?;
            guard.apply_to(&mut cmd);
            Some(guard)
        }
        None => None,
    };
    let status = cmd
        .status()
        .map_err(|err| MaloError::io("lancement OpenSSH interactif", err))?;
    Ok(status.code().unwrap_or(EXIT_ALERT))
}

fn select_ping_hosts<'a>(ctx: &'a AppContext, args: &SshPingArgs) -> Result<Vec<&'a SshHost>> {
    if let Some(ref sel) = args.host {
        resolve_host_selectors(&ctx.config.ssh, sel)
    } else if let Some(ref tag) = args.tag {
        validate_ssh_tag(tag)?;
        resolve_host_selectors(&ctx.config.ssh, &format!("#{tag}"))
    } else {
        let non_prod: Vec<&SshHost> = ctx
            .config
            .ssh
            .hosts
            .iter()
            .filter(|h| !h.environment.is_prod())
            .collect();
        if ctx.config.ssh.hosts.is_empty() {
            return Err(MaloError::SshRejected(
                "hôte SSH inconnu : aucun hôte SSH n'est configuré dans le fichier actif"
                    .to_owned(),
            ));
        }
        if non_prod.is_empty() {
            return Err(MaloError::SshRejected(
                "aucun hôte SSH non-prod configuré (précisez `--host` si allow_prod_readonly = true)."
                    .to_owned(),
            ));
        }
        if non_prod.len() > 10 {
            #[allow(clippy::print_stderr, reason = "avertissement limite ping multi-hôtes")]
            {
                eprintln!(
                    "INFO : {} hôtes non-prod configurés ; test limité aux 10 premiers (utilisez `--host` ou `--tag` pour cibler).",
                    non_prod.len()
                );
            }
        }
        Ok(non_prod.into_iter().take(10).collect())
    }
}

fn prepare_ping_probes(
    ctx: &AppContext,
    hosts: &[&SshHost],
) -> std::result::Result<Vec<PingProbe>, i32> {
    let mut probes = Vec::with_capacity(hosts.len());
    for h in hosts {
        let probe_cmd = match build_ping_argv(&ctx.config.ssh, h) {
            Ok(a) => a,
            Err(err) => {
                return Err(block_ssh_op(
                    ctx,
                    "malo ssh ping BLOQUÉ",
                    &h.alias,
                    &safe_err(&err),
                ));
            }
        };
        probes.push(PingProbe {
            alias: h.alias.clone(),
            env: h.environment,
            target: h.target.clone(),
            probe_cmd,
            password_secret: h.password_secret.clone(),
        });
    }
    Ok(probes)
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh ping`"
)]
pub fn run_ping(ctx: &AppContext, args: &SshPingArgs) -> Result<i32> {
    if let Err(err) =
        require_reason_if_noninteractive(&args.reason, args.dry_run, args.mock_decision)
    {
        eprintln!("malo ssh ping BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let hosts = match select_ping_hosts(ctx, args) {
        Ok(v) => v,
        Err(err) => {
            let sel = args
                .host
                .as_deref()
                .or(args.tag.as_deref())
                .unwrap_or("<alias>");
            return Ok(block_ssh_op(
                ctx,
                "malo ssh ping BLOQUÉ",
                sel,
                &safe_err(&err),
            ));
        }
    };
    let probes = match prepare_ping_probes(ctx, &hosts) {
        Ok(p) => p,
        Err(code) => return Ok(code),
    };
    let summary_full: Vec<String> = probes
        .iter()
        .map(|p| {
            format!(
                "ping {} [{}] ({})",
                strip_unsafe_display_chars(&p.alias),
                p.env.as_str(),
                strip_unsafe_display_chars(&p.target)
            )
        })
        .collect();
    if args.dry_run {
        println!("Test de connectivité prévu sur {} hôte(s) :", probes.len());
        for line in &summary_full {
            println!("  - {line}");
        }
        println!("Mode --dry-run : aucun pop-up ouvert, aucun test réseau.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_simple_mock(
            ctx,
            "ssh_ping_mock",
            &summary_full.join(", "),
            "ssh ping",
            mock,
        ));
    }
    let ping_sig = probes
        .iter()
        .map(|p| format!("{}:{}", p.alias, p.env.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let boot_id = malo_os::boot_grants::compute_id("ssh_op", "ping", &format!("ping\0{ping_sig}"));
    let target_lbl = format!("{} hôte(s)", probes.len());
    let boot_lbl = format!("ping {ping_sig}");
    let popup_lines = group_ping_popup_lines(summary_full);
    let has_prod_probe = probes.iter().any(|p| p.env.is_prod());
    let is_prod_critical = has_prod_probe && !ctx.config.ssh.allow_prod_readonly;
    if !approve_or_boot_reuse_ssh_op(
        ctx,
        SshOpApprovalSpec {
            boot_id,
            boot_category: "ssh_op",
            boot_scope: "ping",
            boot_label: &boot_lbl,
            id_prefix: "ping",
            target: &target_lbl,
            action: "test connectivité SSH",
            risk: if is_prod_critical {
                RiskLevel::Dangereux
            } else {
                RiskLevel::Lecture
            },
            audit_risk: AuditRisk::Low,
            audit_action: "ssh_ping",
            audit_boot_action: "ssh_ping_boot_auto",
            audit_target: &target_lbl,
            deny_verb: "tester la connectivité SSH",
            allow_detail: "ping SSH approuvé",
            boot_detail: "ping SSH (accord jusqu'au redémarrage)",
            commands: popup_lines,
            reason: &args.reason,
            is_prod_critical,
        },
    )? {
        return Ok(EXIT_HUMAN_DENIED);
    }
    Ok(run_ping_probes_parallel(ctx, probes))
}

fn group_ping_popup_lines(summary_full: Vec<String>) -> Vec<String> {
    // Keep popup `commands` strictly <= 5 entries (`HARD_MAX_SSH_COMMANDS`).
    if summary_full.len() <= 5 {
        summary_full
    } else {
        summary_full
            .chunks(2)
            .map(|pair| pair.join(" | "))
            .collect()
    }
}

struct PingProbe {
    alias: String,
    env: Environment,
    target: String,
    probe_cmd: Vec<String>,
    password_secret: Option<String>,
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh ping`"
)]
fn run_ping_probes_parallel(ctx: &AppContext, probes: Vec<PingProbe>) -> i32 {
    let bin = match require_openssh_binary("ssh") {
        Ok(bin) => bin,
        Err(err) => {
            eprintln!("malo ssh ping BLOQUÉ : {}", safe_err(&err));
            return EXIT_ALERT;
        }
    };
    let mut handles = Vec::with_capacity(probes.len());
    let mut pre_failed: Vec<(String, Environment, String, Option<String>)> = Vec::new();
    for p in probes {
        let secret = match p.password_secret.as_deref() {
            Some(sec) => match crate::commands::vault::load_decrypted_secret(ctx, sec) {
                Ok(s) => Some(s),
                Err(err) => {
                    pre_failed.push((p.alias, p.env, p.target, Some(safe_err(&err))));
                    continue;
                }
            },
            None => None,
        };
        let bin_c = bin.clone();
        handles.push(std::thread::spawn(move || {
            let mut cmd = Command::new(&bin_c);
            cmd.args(&p.probe_cmd)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped());
            let _askpass = match secret {
                Some(s) => match crate::commands::ssh_askpass::AskpassGuard::start_with_secret(s) {
                    Ok(guard) => {
                        guard.apply_to(&mut cmd);
                        Some(guard)
                    }
                    Err(err) => {
                        return (p.alias, p.env, p.target, Some(safe_err(&err)));
                    }
                },
                None => None,
            };
            match cmd.output() {
                Ok(out) if out.status.success() => (p.alias, p.env, p.target, None),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let last = stderr
                        .lines()
                        .rev()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .map(strip_unsafe_display_chars)
                        .filter(|l| !l.is_empty());
                    (p.alias, p.env, p.target, last)
                }
                Err(err) => (
                    p.alias,
                    p.env,
                    p.target,
                    Some(strip_unsafe_display_chars(&err.to_string())),
                ),
            }
        }));
    }
    let mut all_ok = pre_failed.is_empty();
    for (alias, env, target, detail) in pre_failed {
        let suffix = detail.map_or_else(String::new, |d| format!(" — {d}"));
        println!(
            "  [ÉCHEC] {} [{}] ({}){suffix}",
            strip_unsafe_display_chars(&alias),
            env.as_str(),
            strip_unsafe_display_chars(&target)
        );
    }
    for h in handles {
        if let Ok((alias, env, target, err_detail)) = h.join() {
            let ok = err_detail.is_none();
            let suffix = err_detail.map_or_else(String::new, |d| format!(" — {d}"));
            println!(
                "  [{}] {} [{}] ({}){suffix}",
                if ok { "OK" } else { "ÉCHEC" },
                strip_unsafe_display_chars(&alias),
                env.as_str(),
                strip_unsafe_display_chars(&target)
            );
            if !ok {
                all_ok = false;
            }
        } else {
            println!("  [ÉCHEC] thread de sonde SSH interrompu");
            all_ok = false;
        }
    }
    if all_ok { EXIT_OK } else { EXIT_ALERT }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh cp`"
)]
pub fn run_cp(ctx: &AppContext, args: &SshCpArgs) -> Result<i32> {
    if let Err(err) =
        require_reason_if_noninteractive(&args.reason, args.dry_run, args.mock_decision)
    {
        eprintln!("malo ssh cp BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let op = match build_scp_operation(&ctx.config.ssh, &args.src, &args.dst) {
        Ok(op) => op,
        Err(err) => {
            let msg = safe_err(&err);
            let extracted_alias = msg
                .rsplit_once("hôte SSH inconnu : '")
                .and_then(|(_, rest)| rest.split_once('\'').map(|(a, _)| a))
                .unwrap_or("<alias>");
            return Ok(block_ssh_op(
                ctx,
                "malo ssh cp BLOQUÉ",
                extracted_alias,
                &msg,
            ));
        }
    };
    let preview = strip_unsafe_display_chars(&format!("scp {}", op.argv.join(" ")));
    if args.dry_run {
        println!(
            "Transfert SCP : {} [{}] ({})",
            strip_unsafe_display_chars(&op.host_alias),
            op.environment.as_str(),
            op.direction
        );
        println!("Commande prévue : {preview}");
        println!("Mode --dry-run : aucun pop-up ouvert, aucun transfert.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_simple_mock(
            ctx,
            "ssh_cp_mock",
            &op.host_alias,
            &preview,
            mock,
        ));
    }
    let remote_dir = scp_remote_dir_scope(&op.argv, &op.host_alias, op.direction);
    let boot_id = malo_os::boot_grants::compute_id(
        "ssh_cp",
        &op.host_alias,
        &format!(
            "{}\0{}\0{remote_dir}",
            op.environment.as_str(),
            op.direction
        ),
    );
    if malo_os::boot_grants::has_all(&ctx.paths, std::slice::from_ref(&boot_id))? {
        ctx.append_audit(
            AuditCategory::Ssh,
            "ssh_cp_boot_auto",
            AuditDecision::Allow,
            &op.host_alias,
            "boot_session",
            AuditRisk::Medium,
            &format!("{} (accord jusqu'au redémarrage)", op.summary),
        )?;
        return exec_openssh_with_host_secret(
            ctx,
            &op.host_alias,
            "scp",
            &op.argv,
            "lancement scp",
        );
    }
    let resp = request_ssh_op_approval(
        ctx,
        "cp",
        &op.host_alias,
        op.direction,
        RiskLevel::Ecriture,
        vec![
            preview,
            "NOTE : le contenu des fichiers transférés n'est pas inspecté par la fenêtre."
                .to_owned(),
        ],
        &args.reason,
    )?;
    if resp.decision == ApprovalDecision::Deny {
        let why = fallback_reason(&resp.human_reason);
        let _ = ctx.append_audit(
            AuditCategory::Ssh,
            "ssh_cp",
            AuditDecision::Deny,
            &op.host_alias,
            "human",
            AuditRisk::Medium,
            &why,
        );
        print_human_denial_for_agent("transférer via scp", &op.host_alias, &why);
        return Ok(EXIT_HUMAN_DENIED);
    }
    if resp.decision == ApprovalDecision::AllowUntilReboot {
        let lbl = format!("scp {} ({remote_dir}/*)", op.direction);
        malo_os::boot_grants::record_batch(
            &ctx.paths,
            &[(boot_id, "ssh_cp", op.host_alias.as_str(), lbl.as_str())],
        )?;
    }
    ctx.append_audit(
        AuditCategory::Ssh,
        "ssh_cp",
        AuditDecision::Allow,
        &op.host_alias,
        "human",
        AuditRisk::Medium,
        &op.summary,
    )?;
    exec_openssh_with_host_secret(ctx, &op.host_alias, "scp", &op.argv, "lancement scp")
}

#[allow(clippy::print_stdout, reason = "sortie CLI dry-run tunnel SSH")]
fn print_tunnel_dry_run(op: &malo_core::ssh_ops::TunnelOperation, preview: &str) -> i32 {
    println!(
        "Tunnel local loopback : {} -> {} [{}]",
        op.forward_spec,
        strip_unsafe_display_chars(&op.host_alias),
        op.environment.as_str()
    );
    if let Some(lp) = op
        .forward_spec
        .strip_prefix("127.0.0.1:")
        .and_then(|s| s.split(':').next())
        .and_then(|p| p.parse::<u16>().ok())
        && lp < 1024
    {
        println!(
            "AVERTISSEMENT : port local privilégié ({lp} < 1024) — utilisez plutôt un port local >= 1024 (ex. 8{lp:03}:127.0.0.1:{lp})."
        );
    }
    println!("Commande prévue : {preview}");
    println!("Mode --dry-run : aucun pop-up ouvert, aucun tunnel ouvert.");
    EXIT_OK
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh tunnel`"
)]
pub fn run_tunnel(ctx: &AppContext, args: &SshTunnelArgs) -> Result<i32> {
    if let Err(err) =
        require_reason_if_noninteractive(&args.reason, args.dry_run, args.mock_decision)
    {
        eprintln!("malo ssh tunnel BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let host = match resolve_host_exact_or_prefix(&ctx.config.ssh, &args.alias) {
        Ok(h) => h,
        Err(err) => {
            return Ok(block_ssh_op(
                ctx,
                "malo ssh tunnel BLOQUÉ",
                &args.alias,
                &safe_err(&err),
            ));
        }
    };
    let op = match build_tunnel_operation(&ctx.config.ssh, host, &args.spec) {
        Ok(op) => op,
        Err(err) => {
            return Ok(block_ssh_op(
                ctx,
                "malo ssh tunnel BLOQUÉ",
                &host.alias,
                &safe_err(&err),
            ));
        }
    };
    let preview = format!("ssh {}", op.argv.join(" "));
    if args.dry_run {
        return Ok(print_tunnel_dry_run(&op, &preview));
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_simple_mock(
            ctx,
            "ssh_tunnel_mock",
            &op.host_alias,
            &preview,
            mock,
        ));
    }
    let boot_id = malo_os::boot_grants::compute_id(
        "ssh_op",
        &op.host_alias,
        &format!("tunnel\0{}\0{}", op.environment.as_str(), op.forward_spec),
    );
    let target_s = format!("{} ({})", op.host_alias, op.forward_spec);
    let allow_det = format!("tunnel {} approuvé", op.forward_spec);
    let boot_det = format!("tunnel {} (accord jusqu'au redémarrage)", op.forward_spec);
    let boot_lbl = format!("tunnel {} ({})", op.host_alias, op.forward_spec);
    if !approve_or_boot_reuse_ssh_op(
        ctx,
        SshOpApprovalSpec {
            boot_id,
            boot_category: "ssh_op",
            boot_scope: &op.host_alias,
            boot_label: &boot_lbl,
            id_prefix: "tunnel",
            target: &target_s,
            action: "tunnel local 127.0.0.1",
            risk: RiskLevel::Dangereux,
            audit_risk: AuditRisk::High,
            audit_action: "ssh_tunnel",
            audit_boot_action: "ssh_tunnel_boot_auto",
            audit_target: &op.host_alias,
            deny_verb: "ouvrir le tunnel SSH",
            allow_detail: &allow_det,
            boot_detail: &boot_det,
            commands: vec![
                preview,
                "ATTENTION : le tunnel maintient un accès réseau local tant qu'il reste ouvert."
                    .to_owned(),
            ],
            reason: &args.reason,
            is_prod_critical: false,
        },
    )? {
        return Ok(EXIT_HUMAN_DENIED);
    }
    exec_openssh_with_host_secret(
        ctx,
        &op.host_alias,
        "ssh",
        &op.argv,
        "lancement tunnel OpenSSH",
    )
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh copy-id`"
)]
pub fn run_copy_id(ctx: &AppContext, args: &SshCopyIdArgs) -> Result<i32> {
    if let Err(err) =
        require_reason_if_noninteractive(&args.reason, args.dry_run, args.mock_decision)
    {
        eprintln!("malo ssh copy-id BLOQUÉ : {}", safe_err(&err));
        return Ok(EXIT_ALERT);
    }
    let host = match resolve_host_exact_or_prefix(&ctx.config.ssh, &args.alias) {
        Ok(h) => h,
        Err(err) => {
            return Ok(block_ssh_op(
                ctx,
                "malo ssh copy-id BLOQUÉ",
                &args.alias,
                &safe_err(&err),
            ));
        }
    };
    let copy_cmd = match build_copy_id_argv(&ctx.config.ssh, host) {
        Ok(a) => a,
        Err(err) => {
            return Ok(block_ssh_op(
                ctx,
                "malo ssh copy-id BLOQUÉ",
                &host.alias,
                &safe_err(&err),
            ));
        }
    };
    let preview = format!("ssh-copy-id {}", copy_cmd.join(" "));
    if args.dry_run {
        println!(
            "Installation clé publique : {} [{}] -> {}",
            strip_unsafe_display_chars(&host.alias),
            host.environment.as_str(),
            strip_unsafe_display_chars(&host.target)
        );
        println!("Commande prévue : {preview}");
        println!("Mode --dry-run : aucun pop-up ouvert, aucune copie de clé.");
        return Ok(EXIT_OK);
    }
    if let Some(mock) = args.mock_decision {
        return Ok(handle_simple_mock(
            ctx,
            "ssh_copy_id_mock",
            &host.alias,
            &preview,
            mock,
        ));
    }
    let boot_id = malo_os::boot_grants::compute_id(
        "ssh_op",
        &host.alias,
        &format!("copy-id\0{}\0{}", host.environment.as_str(), host.target),
    );
    let target_s = format!("{} ({})", host.alias, host.target);
    let boot_lbl = format!("copy-id {}", host.alias);
    if !approve_or_boot_reuse_ssh_op(
        ctx,
        SshOpApprovalSpec {
            boot_id,
            boot_category: "ssh_op",
            boot_scope: &host.alias,
            boot_label: &boot_lbl,
            id_prefix: "copy-id",
            target: &target_s,
            action: "installation clé publique SSH",
            risk: RiskLevel::Dangereux,
            audit_risk: AuditRisk::High,
            audit_action: "ssh_copy_id",
            audit_boot_action: "ssh_copy_id_boot_auto",
            audit_target: &host.alias,
            deny_verb: "installer la clé publique SSH",
            allow_detail: "ssh-copy-id approuvé",
            boot_detail: "ssh-copy-id (accord jusqu'au redémarrage)",
            commands: vec![
                preview,
                "ATTENTION : installer une clé publique accorde un accès persistant à l'hôte."
                    .to_owned(),
            ],
            reason: &args.reason,
            is_prod_critical: false,
        },
    )? {
        return Ok(EXIT_HUMAN_DENIED);
    }
    exec_openssh_with_host_secret(
        ctx,
        &host.alias,
        "ssh-copy-id",
        &copy_cmd,
        "lancement ssh-copy-id",
    )
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI `malo ssh log`"
)]
pub fn run_ssh_log(ctx: &AppContext, lines: usize) -> i32 {
    if lines == 0 {
        println!("0 entrée demandée (-n 0).");
        return EXIT_OK;
    }
    let raw = match read_regular_bounded(
        &ctx.paths.audit_file,
        malo_core::audit::MAX_AUDIT_FILE_BYTES.saturating_mul(2),
    ) {
        Ok(content) => content,
        Err(MaloError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            String::new()
        }
        Err(MaloError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::PermissionDenied
                && ctx.config.security_level == malo_core::levels::SecurityLevel::SystemShield =>
        {
            eprintln!(
                "malo ssh log : journal système ({}) réservé à root en Niveau 3.",
                safe_disp(&ctx.paths.audit_file)
            );
            return EXIT_ALERT;
        }
        Err(err) => {
            eprintln!(
                "malo ssh log : impossible de lire {} : {}",
                safe_disp(&ctx.paths.audit_file),
                safe_err(&err)
            );
            return EXIT_ALERT;
        }
    };
    let mut ssh_entries: Vec<malo_core::audit::AuditEntry> = raw
        .lines()
        .filter_map(|l| malo_core::audit::deserialize_entry_jsonl(l.trim()).ok())
        .filter(|e| e.category == AuditCategory::Ssh)
        .collect();
    if ssh_entries.is_empty() {
        println!("Aucune entrée SSH dans le journal d'audit.");
        return EXIT_OK;
    }
    let start = ssh_entries.len().saturating_sub(lines);
    for e in ssh_entries.drain(start..) {
        println!(
            "#{} [{}] {} {} -> {} ({})",
            e.seq,
            strip_unsafe_display_chars(&e.timestamp),
            strip_unsafe_display_chars(&e.action),
            e.decision.as_str(),
            strip_unsafe_display_chars(&e.target),
            strip_unsafe_display_chars(&e.detail)
        );
    }
    EXIT_OK
}

fn fallback_reason(raw: &str) -> String {
    if raw.is_empty() {
        "refusé par l'opérateur".to_owned()
    } else {
        strip_unsafe_display_chars(raw)
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "sortie CLI simulée --mock-decision"
)]
fn handle_simple_mock(
    ctx: &AppContext,
    action: &str,
    target: &str,
    preview: &str,
    decision: MockDecision,
) -> i32 {
    match decision {
        MockDecision::Deny => {
            let _ = ctx.append_audit(
                AuditCategory::Ssh,
                action,
                AuditDecision::Deny,
                target,
                "mock",
                AuditRisk::Medium,
                "refus simulé (--mock-decision deny)",
            );
            print_human_denial_for_agent(action, target, "refus simulé (--mock-decision deny)");
            EXIT_HUMAN_DENIED
        }
        MockDecision::Allow => {
            let _ = ctx.append_audit(
                AuditCategory::Ssh,
                action,
                AuditDecision::Allow,
                target,
                "mock",
                AuditRisk::Low,
                "approbation simulée (--mock-decision allow, aucune exécution)",
            );
            println!(
                "Simulation (--mock-decision allow) : '{}' validé (aucune exécution réelle).",
                strip_unsafe_display_chars(preview)
            );
            EXIT_OK
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_install_hint_is_platform_specific() {
        assert!(openssh_install_hint(OsPathFlavor::Linux).contains("openssh-client"));
        assert!(openssh_install_hint(OsPathFlavor::MacOs).contains("Homebrew"));
        assert!(openssh_install_hint(OsPathFlavor::Windows).contains("OpenSSH"));
        // Unknown bare names can never resolve through the trusted whitelist.
        assert!(require_openssh_binary("../ssh").is_err());
        assert!(require_openssh_binary("malo-bin-introuvable-xyz").is_err());
    }
}
