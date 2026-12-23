//! Pure deterministic SSH host operations providing complete parity with `joshuaVayer/sshm`
//! (unique prefix & `#tag` multi-host selection, `-J` jump chains, `-i` identity files, `connect`,
//! `ping`, `cp`, loopback-only `tunnel`, `copy-id`, and `~/.ssh/config` import/export) while
//! preserving Malo's fail-closed security posture (zero shell invocation, prod blocked by default).

use std::collections::BTreeSet;

use crate::config::{
    Environment, SshConfig, SshHost, validate_ssh_alias, validate_ssh_identity_file,
    validate_ssh_jump_host, validate_ssh_target,
};
use crate::error::{MaloError, Result};
use crate::sanitize::strip_unsafe_display_chars;

pub const MAX_MULTI_HOSTS: usize = 10;

/// Splits `[user@]host[:port]` or `[user@][ipv6][:port]` into `(user, clean_host, port)`.
#[must_use]
pub fn split_ssh_target(target: &str) -> (Option<&str>, &str, Option<&str>) {
    let (user, host_port) = match target.split_once('@') {
        Some((u, rest)) => (Some(u), rest),
        None => (None, target),
    };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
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
    (user, host, port)
}

/// Resolves a single host alias by exact match or unique prefix (matching `sshm` ergonomics).
///
/// # Errors
/// Returns an error if no host matches or if the prefix matches multiple hosts ambiguously.
pub fn resolve_host_exact_or_prefix<'a>(config: &'a SshConfig, query: &str) -> Result<&'a SshHost> {
    let q = query.trim();
    if let Some(exact) = config.hosts.iter().find(|h| h.alias == q) {
        return Ok(exact);
    }
    let matches: Vec<&SshHost> = config
        .hosts
        .iter()
        .filter(|h| h.alias.starts_with(q))
        .collect();
    match matches.as_slice() {
        [only] => Ok(only),
        [] => Err(MaloError::SshRejected(format!(
            "hôte SSH inconnu : '{}'",
            strip_unsafe_display_chars(q)
        ))),
        many => {
            let names: Vec<&str> = many.iter().map(|h| h.alias.as_str()).collect();
            Err(MaloError::SshRejected(format!(
                "préfixe SSH '{}' ambigu ({})",
                strip_unsafe_display_chars(q),
                names.join(", ")
            )))
        }
    }
}

/// Resolves a selector supporting exact aliases, unique prefixes, `#tag`, and comma-separated
/// combinations (e.g. `#web,db-1`), deduplicated and capped at `MAX_MULTI_HOSTS`.
///
/// # Errors
/// Returns an error if empty, unknown, ambiguous, or exceeding `MAX_MULTI_HOSTS`.
pub fn resolve_host_selectors<'a>(
    config: &'a SshConfig,
    selector: &str,
) -> Result<Vec<&'a SshHost>> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(MaloError::SshRejected(
            "sélecteur d'hôtes SSH vide".to_owned(),
        ));
    }
    let mut out: Vec<&'a SshHost> = Vec::new();
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();

    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Some(tag) = token.strip_prefix('#') {
            let tagged: Vec<&SshHost> = config
                .hosts
                .iter()
                .filter(|h| h.tags.iter().any(|t| t == tag))
                .collect();
            if tagged.is_empty() {
                return Err(MaloError::SshRejected(format!(
                    "aucun hôte SSH trouvé pour le tag '#{}'",
                    strip_unsafe_display_chars(tag)
                )));
            }
            for h in tagged {
                if seen.insert(h.alias.as_str()) {
                    out.push(h);
                }
            }
        } else {
            let h = resolve_host_exact_or_prefix(config, token)?;
            if seen.insert(h.alias.as_str()) {
                out.push(h);
            }
        }
        if out.len() > MAX_MULTI_HOSTS {
            return Err(MaloError::SshRejected(format!(
                "trop d'hôtes sélectionnés (> plafond {MAX_MULTI_HOSTS})"
            )));
        }
    }
    if out.is_empty() {
        return Err(MaloError::SshRejected(
            "aucun hôte SSH sélectionné".to_owned(),
        ));
    }
    Ok(out)
}

/// Resolves a host's `jump_host` specification recursively across `malo.toml` aliases into
/// concrete OpenSSH `-J` hop target(s) (with cycle detection up to depth 5).
///
/// # Errors
/// Returns an error if a cycle or invalid hop is encountered.
pub fn resolve_jump_spec(config: &SshConfig, host: &SshHost) -> Result<Option<String>> {
    let Some(ref raw_jump) = host.jump_host else {
        return Ok(None);
    };
    let mut hops = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(host.alias.clone());
    expand_jump_recursive(config, raw_jump, &mut visited, &mut hops, 0)?;
    if hops.is_empty() {
        Ok(None)
    } else {
        Ok(Some(hops.join(",")))
    }
}

fn expand_jump_recursive(
    config: &SshConfig,
    spec: &str,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth >= 5 {
        return Err(MaloError::SshRejected(
            "chaîne de rebonds SSH (-J) trop profonde (max 5)".to_owned(),
        ));
    }
    for raw_hop in spec.split(',') {
        let hop = raw_hop.trim();
        if hop.is_empty() {
            continue;
        }
        if let Some(jump_host) = config.hosts.iter().find(|h| h.alias == hop) {
            if !visited.insert(jump_host.alias.clone()) {
                return Err(MaloError::SshRejected(format!(
                    "boucle de rebonds SSH (-J) détectée sur '{}'",
                    strip_unsafe_display_chars(&jump_host.alias)
                )));
            }
            if let Some(ref parent_jump) = jump_host.jump_host {
                expand_jump_recursive(config, parent_jump, visited, out, depth.saturating_add(1))?;
            }
            out.push(jump_host.target.clone());
        } else {
            validate_ssh_target(hop)?;
            out.push(hop.to_owned());
        }
    }
    Ok(())
}

fn push_common_host_opts(
    argv: &mut Vec<String>,
    config: &SshConfig,
    host: &SshHost,
    port_flag: &str,
) -> Result<String> {
    validate_ssh_target(&host.target)?;
    if let Some(jump) = resolve_jump_spec(config, host)? {
        argv.push("-J".to_owned());
        argv.push(jump);
    }
    if let Some(ref id_file) = host.identity_file {
        validate_ssh_identity_file(id_file)?;
        argv.push("-i".to_owned());
        argv.push(id_file.clone());
    }
    let (user, clean_host, port) = split_ssh_target(&host.target);
    if let Some(p) = port {
        argv.push(port_flag.to_owned());
        argv.push(p.to_owned());
    }
    Ok(match user {
        Some(u) => format!("{u}@{clean_host}"),
        None => clean_host.to_owned(),
    })
}

/// Builds hardened OpenSSH arguments for either batch execution (`interactive = false`) or an
/// interactive `malo ssh connect` session (`interactive = true`), including `-J`, `-i`, and `-p`.
///
/// # Errors
/// Returns an error if the host target, jump chain, or identity file fails validation.
pub fn build_host_ssh_argv(
    config: &SshConfig,
    host: &SshHost,
    interactive: bool,
) -> Result<Vec<String>> {
    let mut argv = vec![
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "-o".to_owned(),
        "BatchMode=no".to_owned(),
    ];
    if !interactive {
        argv.push("-o".to_owned());
        argv.push("RequestTTY=no".to_owned());
    }
    let formatted_target = push_common_host_opts(&mut argv, config, host, "-p")?;
    argv.push("--".to_owned());
    argv.push(formatted_target);
    Ok(argv)
}

/// Builds hardened non-interactive OpenSSH connectivity probe arguments (`malo ssh ping`).
///
/// # Errors
/// Returns an error if host metadata fails validation.
pub fn build_ping_argv(config: &SshConfig, host: &SshHost) -> Result<Vec<String>> {
    let mut argv = vec![
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ConnectTimeout=5".to_owned(),
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "-o".to_owned(),
        "ControlMaster=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "-o".to_owned(),
        "RequestTTY=no".to_owned(),
    ];
    let formatted_target = push_common_host_opts(&mut argv, config, host, "-p")?;
    argv.push("--".to_owned());
    argv.push(formatted_target);
    argv.push("true".to_owned());
    Ok(argv)
}

/// Prepared SCP transfer (`malo ssh cp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScpOperation {
    pub host_alias: String,
    pub environment: Environment,
    pub direction: &'static str,
    pub argv: Vec<String>,
    pub summary: String,
}

fn validate_cp_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 1_024 {
        return Err(MaloError::SshRejected(
            "chemin scp vide ou trop long".to_owned(),
        ));
    }
    if path.starts_with('-') || path.contains('\0') || path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(MaloError::SshRejected(format!(
            "chemin scp invalide : '{}'",
            strip_unsafe_display_chars(path)
        )));
    }
    Ok(())
}

fn parse_remote_spec(spec: &str) -> Option<(&str, &str)> {
    // Avoid confusing Windows drive letters (`C:\...`) with `alias:/path`.
    let (lhs, rhs) = spec.split_once(':')?;
    if lhs.len() <= 1 || lhs.contains(['/', '\\']) || rhs.is_empty() {
        return None;
    }
    Some((lhs, rhs))
}

/// Builds a hardened `scp` invocation resolving `alias:/path` on either source or destination.
///
/// # Errors
/// Returns an error if neither or both endpoints are remote, paths are unsafe, or target is `prod`.
pub fn build_scp_operation(config: &SshConfig, src: &str, dst: &str) -> Result<ScpOperation> {
    let (remote_src, remote_dst) = (parse_remote_spec(src), parse_remote_spec(dst));
    let (host, direction, local_path, remote_path, is_upload) = match (remote_src, remote_dst) {
        (Some((alias, rpath)), None) => (
            resolve_host_exact_or_prefix(config, alias)?,
            "téléchargement (distant -> local)",
            dst,
            rpath,
            false,
        ),
        (None, Some((alias, rpath))) => (
            resolve_host_exact_or_prefix(config, alias)?,
            "envoi (local -> distant)",
            src,
            rpath,
            true,
        ),
        (Some(_), Some(_)) => {
            return Err(MaloError::SshRejected(
                "copie distant-à-distant refusée : un des deux chemins doit être local".to_owned(),
            ));
        }
        (None, None) => {
            return Err(MaloError::SshRejected(
                "aucun hôte distant spécifié (format attendu : alias:/chemin)".to_owned(),
            ));
        }
    };
    validate_cp_path(local_path)?;
    validate_cp_path(remote_path)?;
    if host.environment.is_prod() && (is_upload || !config.allow_prod_readonly) {
        return Err(MaloError::SshRejected(format!(
            "transfert scp sur l'hôte PROD '{}' bloqué par défaut",
            strip_unsafe_display_chars(&host.alias)
        )));
    }

    let mut argv = vec![
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "-o".to_owned(),
        "BatchMode=no".to_owned(),
    ];
    let formatted_target = push_common_host_opts(&mut argv, config, host, "-P")?;
    let remote_arg = format!("{formatted_target}:{remote_path}");
    argv.push("--".to_owned());
    if is_upload {
        argv.push(local_path.to_owned());
        argv.push(remote_arg);
    } else {
        argv.push(remote_arg);
        argv.push(local_path.to_owned());
    }
    Ok(ScpOperation {
        host_alias: host.alias.clone(),
        environment: host.environment,
        direction,
        argv,
        summary: format!("scp {src} -> {dst} ({direction})"),
    })
}

/// Prepared loopback-only local SSH tunnel (`malo ssh tunnel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelOperation {
    pub host_alias: String,
    pub environment: Environment,
    pub forward_spec: String,
    pub argv: Vec<String>,
}

fn parse_port(raw: &str) -> Result<u16> {
    let p = raw
        .parse::<u16>()
        .map_err(|_| MaloError::SshRejected(format!("port TCP invalide : '{raw}'")))?;
    if p == 0 {
        return Err(MaloError::SshRejected("port TCP 0 interdit".to_owned()));
    }
    Ok(p)
}

/// Builds a strictly loopback-bound (`127.0.0.1`) SSH local port-forwarding invocation.
/// Accepts `<port>`, `<local_port>:<remote_port>`, or `<local_port>:<remote_host>:<remote_port>`.
///
/// # Errors
/// Returns an error on invalid port/host, non-loopback bind attempt, or `prod` host.
pub fn build_tunnel_operation(
    config: &SshConfig,
    host: &SshHost,
    spec: &str,
) -> Result<TunnelOperation> {
    if host.environment.is_prod() {
        return Err(MaloError::SshRejected(format!(
            "tunnel SSH persistant interdit sur l'hôte PROD '{}'",
            strip_unsafe_display_chars(&host.alias)
        )));
    }
    let parts: Vec<&str> = spec.trim().split(':').collect();
    let (local_port, remote_host, remote_port) = match parts.as_slice() {
        [p] => {
            let port = parse_port(p)?;
            (port, "127.0.0.1", port)
        }
        [lp, rp] => (parse_port(lp)?, "127.0.0.1", parse_port(rp)?),
        [lp, rhost, rp] => {
            validate_ssh_target(rhost)?;
            if rhost.contains('@') {
                return Err(MaloError::SshRejected(
                    "hôte distant de tunnel invalide (pas de '@')".to_owned(),
                ));
            }
            (parse_port(lp)?, *rhost, parse_port(rp)?)
        }
        _ => {
            return Err(MaloError::SshRejected(
                "spécification de tunnel invalide (attendu : PORT, LOCAL:DISTANT ou LOCAL:HOTE:DISTANT)"
                    .to_owned(),
            ));
        }
    };
    let forward_spec = format!("127.0.0.1:{local_port}:{remote_host}:{remote_port}");
    let mut argv = vec![
        "-N".to_owned(),
        "-T".to_owned(),
        "-o".to_owned(),
        "ExitOnForwardFailure=yes".to_owned(),
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "-o".to_owned(),
        "BatchMode=no".to_owned(),
        "-L".to_owned(),
        forward_spec.clone(),
    ];
    let formatted_target = push_common_host_opts(&mut argv, config, host, "-p")?;
    argv.push("--".to_owned());
    argv.push(formatted_target);
    Ok(TunnelOperation {
        host_alias: host.alias.clone(),
        environment: host.environment,
        forward_spec,
        argv,
    })
}

/// Builds a hardened `ssh-copy-id` invocation (blocked on `prod`).
///
/// # Errors
/// Returns an error if the host is `prod` or metadata fails validation.
pub fn build_copy_id_argv(config: &SshConfig, host: &SshHost) -> Result<Vec<String>> {
    if host.environment.is_prod() {
        return Err(MaloError::SshRejected(format!(
            "ssh-copy-id interdit sur l'hôte PROD '{}'",
            strip_unsafe_display_chars(&host.alias)
        )));
    }
    let mut argv = vec![
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
    ];
    let formatted_target = push_common_host_opts(&mut argv, config, host, "-p")?;
    argv.push("--".to_owned());
    argv.push(formatted_target);
    Ok(argv)
}

#[derive(Default)]
struct OpenSshBlock {
    aliases: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<String>,
    jump_host: Option<String>,
    identity_file: Option<String>,
}

fn finalize_openssh_block(block: &OpenSshBlock, default_env: Environment, out: &mut Vec<SshHost>) {
    for alias in &block.aliases {
        if alias.contains(['*', '?', '!']) || validate_ssh_alias(alias).is_err() {
            continue;
        }
        let raw_host = block.hostname.as_deref().unwrap_or(alias.as_str());
        let host_part = if raw_host.contains(':') && !raw_host.starts_with('[') {
            format!("[{raw_host}]")
        } else {
            raw_host.to_owned()
        };
        let with_user = match block.user.as_deref() {
            Some(u) if !u.is_empty() => format!("{u}@{host_part}"),
            _ => host_part,
        };
        let target = match block.port.as_deref() {
            Some(p) if !p.is_empty() && p != "22" => format!("{with_user}:{p}"),
            _ => with_user,
        };
        if validate_ssh_target(&target).is_err() {
            continue;
        }
        let jump_host = block
            .jump_host
            .as_deref()
            .filter(|j| validate_ssh_jump_host(j).is_ok())
            .map(ToOwned::to_owned);
        let identity_file = block
            .identity_file
            .as_deref()
            .filter(|i| validate_ssh_identity_file(i).is_ok())
            .map(ToOwned::to_owned);
        out.push(SshHost {
            alias: alias.clone(),
            environment: default_env,
            target,
            tags: Vec::new(),
            description: String::new(),
            jump_host,
            identity_file,
        });
    }
}

/// Parses an OpenSSH `config` text deterministically into validated `SshHost` entries, skipping
/// wildcard blocks (`Host *`, `Host *.example.com`) and invalid directives.
#[must_use]
pub fn parse_openssh_config(content: &str, default_env: Environment) -> Vec<SshHost> {
    let mut out = Vec::new();
    let mut current: Option<OpenSshBlock> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace() || c == '=');
        let Some(key) = parts.next().map(str::trim) else {
            continue;
        };
        let val = parts.next().map_or("", |s| {
            s.trim().trim_start_matches('=').trim().trim_matches('"')
        });
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("Host") {
            if let Some(prev) = current.take() {
                finalize_openssh_block(&prev, default_env, &mut out);
            }
            let aliases = val.split_whitespace().map(ToOwned::to_owned).collect();
            current = Some(OpenSshBlock {
                aliases,
                ..OpenSshBlock::default()
            });
            continue;
        }
        if key.eq_ignore_ascii_case("Match") {
            if let Some(prev) = current.take() {
                finalize_openssh_block(&prev, default_env, &mut out);
            }
            continue;
        }
        if let Some(ref mut blk) = current {
            if key.eq_ignore_ascii_case("HostName") {
                blk.hostname = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("User") {
                blk.user = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("Port") {
                blk.port = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("ProxyJump") {
                blk.jump_host = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("IdentityFile") {
                blk.identity_file = Some(val.to_owned());
            }
        }
    }
    if let Some(last) = current {
        finalize_openssh_block(&last, default_env, &mut out);
    }
    out
}

/// Exports Malo SSH hosts into a clean OpenSSH `~/.ssh/config` formatted string.
#[must_use]
pub fn export_openssh_config(hosts: &[SshHost]) -> String {
    let mut out = String::from("# Généré par malo ssh host export\n");
    for h in hosts {
        let (user, clean_host, port) = split_ssh_target(&h.target);
        out.push('\n');
        if !h.description.is_empty() {
            out.push_str("# ");
            out.push_str(&strip_unsafe_display_chars(&h.description));
            out.push('\n');
        }
        out.push_str("Host ");
        out.push_str(&h.alias);
        out.push('\n');
        out.push_str("    HostName ");
        out.push_str(clean_host);
        out.push('\n');
        if let Some(u) = user {
            out.push_str("    User ");
            out.push_str(u);
            out.push('\n');
        }
        if let Some(p) = port {
            out.push_str("    Port ");
            out.push_str(p);
            out.push('\n');
        }
        if let Some(ref jump) = h.jump_host {
            out.push_str("    ProxyJump ");
            out.push_str(jump);
            out.push('\n');
        }
        if let Some(ref id_file) = h.identity_file {
            out.push_str("    IdentityFile ");
            out.push_str(id_file);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample_cfg() -> SshConfig {
        let mut cfg = SshConfig::default();
        cfg.hosts.push(SshHost {
            alias: "bastion".to_owned(),
            environment: Environment::Dev,
            target: "ops@bastion.example.invalid:2222".to_owned(),
            tags: vec!["infra".to_owned()],
            description: "Bastion dev".to_owned(),
            jump_host: None,
            identity_file: Some("~/.ssh/id_dev".to_owned()),
        });
        cfg.hosts.push(SshHost {
            alias: "db-dev".to_owned(),
            environment: Environment::Dev,
            target: "postgres@10.0.0.9".to_owned(),
            tags: vec!["db".to_owned(), "web".to_owned()],
            description: "Base dev".to_owned(),
            jump_host: Some("bastion".to_owned()),
            identity_file: None,
        });
        cfg.hosts.push(SshHost {
            alias: "prod-web".to_owned(),
            environment: Environment::Prod,
            target: "deploy@prod.example.invalid".to_owned(),
            tags: vec!["web".to_owned(), "prod".to_owned()],
            description: "Prod".to_owned(),
            jump_host: None,
            identity_file: None,
        });
        cfg
    }

    #[test]
    fn resolves_prefix_tags_and_recursive_jump_chains() -> TestResult {
        let cfg = sample_cfg();
        assert_eq!(resolve_host_exact_or_prefix(&cfg, "bas")?.alias, "bastion");
        let multi = resolve_host_selectors(&cfg, "#web,bas")?;
        assert_eq!(multi.len(), 3);
        let db = resolve_host_exact_or_prefix(&cfg, "db-dev")?;
        assert_eq!(
            resolve_jump_spec(&cfg, db)?.as_deref(),
            Some("ops@bastion.example.invalid:2222")
        );
        let argv = build_host_ssh_argv(&cfg, db, true)?;
        assert!(
            argv.windows(2)
                .any(|w| w == ["-J", "ops@bastion.example.invalid:2222"])
        );
        Ok(())
    }

    #[test]
    fn builds_safe_scp_tunnel_copy_id_and_roundtrips_openssh_config() -> TestResult {
        let cfg = sample_cfg();
        let dl = build_scp_operation(&cfg, "db-dev:/var/log/app.log", "./app.log")?;
        assert!(dl.argv.contains(&"-J".to_owned()));
        assert!(build_scp_operation(&cfg, "./x", "prod-web:/tmp/x").is_err());

        let db = resolve_host_exact_or_prefix(&cfg, "db-dev")?;
        let tun = build_tunnel_operation(&cfg, db, "5432")?;
        assert_eq!(tun.forward_spec, "127.0.0.1:5432:127.0.0.1:5432");
        assert!(tun.argv.contains(&"-N".to_owned()));

        let prod = resolve_host_exact_or_prefix(&cfg, "prod-web")?;
        assert!(build_tunnel_operation(&cfg, prod, "5432").is_err());
        assert!(build_copy_id_argv(&cfg, prod).is_err());

        let exported = export_openssh_config(&cfg.hosts);
        let imported = parse_openssh_config(&exported, Environment::Dev);
        assert_eq!(imported.len(), 3);
        let first = imported.first().ok_or("hôte 0 manquant")?;
        let second = imported.get(1).ok_or("hôte 1 manquant")?;
        assert_eq!(first.alias, "bastion");
        assert_eq!(first.target, "ops@bastion.example.invalid:2222");
        assert_eq!(second.jump_host.as_deref(), Some("bastion"));
        Ok(())
    }
}
