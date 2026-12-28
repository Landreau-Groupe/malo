//! Positive grammar only. The caller must first evaluate the current SSH policy
//! and pass the original, unexpanded single-host selector.
use crate::{Environment, SshHost, hex::encode_lower, ssh::SshPreparedRequest};
use sha2::{Digest, Sha256};
use std::path::Path;

#[must_use]
pub fn checksum(bytes: &[u8]) -> String {
    encode_lower(&Sha256::digest(bytes))
}

const READ: &[&str] = &[
    "pwd",
    "hostname",
    "whoami",
    "id",
    "uptime",
    "uname",
    "uname -a",
    "df -h",
    "free -h",
    "ls",
    "ls -l",
    "ls -la",
    "date",
    "ss -tlnp",
    "ss -tulnp",
    "ss -tln",
];
const DB: &str = "mariadb (lecture)";
const DOCKER_READ: &str = "docker (lecture)";
const SYSTEMD_READ: &str = "systemd (lecture)";
const GIT_READ: &str = "git (lecture)";

#[must_use]
pub fn valid_label(s: &str) -> bool {
    READ.contains(&s) || matches!(s, DB | DOCKER_READ | SYSTEMD_READ | GIT_READ)
}
#[must_use]
pub fn valid_alias(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn identifier(word: &str) -> bool {
    (1..=64).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn table(word: &str) -> bool {
    word.split_once('.').map_or_else(
        || identifier(word),
        |(db, name)| identifier(db) && identifier(name),
    )
}

// This is a positive grammar, not a generic "starts_with SELECT" permission.
// No client metacommands, extra statements, shell substitutions, user-defined
// functions, paths, credentials or unbounded result sets. Case and whitespace
// are *not* normalized when computing the actual approval key.
fn sql_diagnostic(raw: &str) -> bool {
    let sql = raw.strip_suffix(';').unwrap_or(raw).to_ascii_uppercase();
    let parts = sql.split(' ').collect::<Vec<_>>();
    match parts.as_slice() {
        ["SELECT", "1" | "VERSION()" | "DATABASE()" | "NOW()"]
        | ["SHOW", "TABLES" | "DATABASES" | "STATUS"] => true,
        ["SHOW", "TABLES", "FROM" | "IN", db] => identifier(db),
        ["DESCRIBE" | "DESC", name]
        | ["SELECT", "COUNT(*)", "FROM", name]
        | ["SHOW", "COLUMNS" | "INDEX", "FROM", name] => table(name),
        _ => false,
    }
}

fn diagnostic(s: &str) -> bool {
    if !crate::sanitize::is_strict_printable_ascii(s) {
        return false;
    }
    let Some(args) = s.strip_prefix("mariadb ") else {
        return false;
    };
    if matches!(args, "--version" | "-V") {
        return true;
    }
    let mut db_seen = false;
    let mut remaining = args;
    loop {
        let sql = remaining
            .strip_prefix("-e ")
            .or_else(|| remaining.strip_prefix("--execute="))
            .or_else(|| remaining.strip_prefix("--execute "));
        if let Some(arg) = sql {
            return arg
                .strip_prefix('\'')
                .and_then(|x| x.strip_suffix('\''))
                .or_else(|| arg.strip_prefix('"').and_then(|x| x.strip_suffix('"')))
                .is_some_and(sql_diagnostic);
        }
        let Some((option, rest)) = remaining.split_once(' ') else {
            return false;
        };
        if !matches!(option, "-N" | "--skip-column-names" | "-B" | "--batch") {
            if db_seen || !identifier(option.strip_prefix("--database=").unwrap_or(option)) {
                return false;
            }
            db_seen = true;
        }
        remaining = rest;
    }
}

fn safe_container_name(word: &str) -> bool {
    (1..=96).contains(&word.len())
        && word
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !word.contains("..")
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn safe_unit_name(word: &str) -> bool {
    (1..=96).contains(&word.len())
        && word
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && !word.contains("..")
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
}

fn parse_bounded_u32(word: &str, min: u32, max: u32) -> bool {
    !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_digit())
        && word.parse::<u32>().is_ok_and(|n| (min..=max).contains(&n))
}

/// Strict read-only Docker diagnostics on `dev` (`docker ps`, `docker logs`, etc.).
/// Deliberately excludes `docker inspect` (dumps `Config.Env` secrets) and `-f`/`--follow`.
fn docker_readonly(raw: &str) -> bool {
    if !crate::sanitize::is_strict_printable_ascii(raw) || raw.contains("  ") {
        return false;
    }
    if matches!(
        raw,
        "docker ps"
            | "docker ps -a"
            | "docker stats --no-stream"
            | "docker version"
            | "docker info"
    ) {
        return true;
    }
    raw.strip_prefix("docker logs ")
        .is_some_and(docker_logs_args_ok)
}

/// Strict read-only `docker compose` diagnostics on `dev` (routed through `allow_raw_approved`
/// critical first consent; deliberately excludes `config`, `up`, `exec`, `run`, `-f`/`--follow`).
fn docker_compose_readonly(raw: &str) -> bool {
    if !crate::sanitize::is_strict_printable_ascii(raw) || raw.contains("  ") {
        return false;
    }
    if matches!(raw, "docker compose ps" | "docker compose ps -a") {
        return true;
    }
    raw.strip_prefix("docker compose logs ")
        .is_some_and(docker_logs_args_ok)
}

fn docker_logs_args_ok(rest: &str) -> bool {
    let tokens: Vec<&str> = rest.split(' ').collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
        return false;
    }
    let mut i = 0;
    let mut seen_tail = false;
    let mut target: Option<&str> = None;
    while let Some(&tok) = tokens.get(i) {
        if let Some(n) = tok.strip_prefix("--tail=") {
            if seen_tail || !parse_bounded_u32(n, 1, 500) {
                return false;
            }
            seen_tail = true;
            i += 1;
        } else if matches!(tok, "--tail" | "-n") {
            let Some(&n) = tokens.get(i + 1) else {
                return false;
            };
            if seen_tail || !parse_bounded_u32(n, 1, 500) {
                return false;
            }
            seen_tail = true;
            i += 2;
        } else if matches!(tok, "--timestamps" | "-t" | "--no-color") {
            i += 1;
        } else if !tok.starts_with('-') && target.is_none() && safe_container_name(tok) {
            target = Some(tok);
            i += 1;
        } else {
            return false;
        }
    }
    target.is_some()
}

/// Strict read-only systemd/journald status checks on `dev` (no `--follow`, no arbitrary files).
fn systemd_readonly(raw: &str) -> bool {
    if !crate::sanitize::is_strict_printable_ascii(raw) || raw.contains("  ") {
        return false;
    }
    if let Some(rest) = raw.strip_prefix("systemctl ") {
        let tokens: Vec<&str> = rest.split(' ').collect();
        return match tokens.as_slice() {
            ["status" | "is-active" | "is-enabled", unit]
            | ["status", unit, "--no-pager"]
            | ["--no-pager", "status", unit] => safe_unit_name(unit),
            _ => false,
        };
    }
    let Some(rest) = raw.strip_prefix("journalctl ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split(' ').collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
        return false;
    }
    let mut i = 0;
    let mut seen_unit = false;
    let mut seen_lines = false;
    while let Some(&tok) = tokens.get(i) {
        if let Some(u) = tok.strip_prefix("--unit=") {
            if seen_unit || !safe_unit_name(u) {
                return false;
            }
            seen_unit = true;
            i += 1;
        } else if tok == "-u" {
            let Some(&u) = tokens.get(i + 1) else {
                return false;
            };
            if seen_unit || !safe_unit_name(u) {
                return false;
            }
            seen_unit = true;
            i += 2;
        } else if let Some(n) = tok.strip_prefix("--lines=") {
            if seen_lines || !parse_bounded_u32(n, 1, 200) {
                return false;
            }
            seen_lines = true;
            i += 1;
        } else if tok == "-n" {
            let Some(&n) = tokens.get(i + 1) else {
                return false;
            };
            if seen_lines || !parse_bounded_u32(n, 1, 200) {
                return false;
            }
            seen_lines = true;
            i += 2;
        } else if tok == "--no-pager" {
            i += 1;
        } else {
            return false;
        }
    }
    seen_unit
}

/// Strict read-only git inspection on `dev` (no `-c`/`-C`/`--format`/`--pretty`/`ext::`/paths).
fn git_readonly(raw: &str) -> bool {
    if !crate::sanitize::is_strict_printable_ascii(raw) || raw.contains("  ") {
        return false;
    }
    if matches!(
        raw,
        "git status"
            | "git status --short"
            | "git status -s"
            | "git branch"
            | "git branch --show-current"
            | "git rev-parse HEAD"
            | "git rev-parse --short HEAD"
            | "git rev-parse --abbrev-ref HEAD"
    ) {
        return true;
    }
    let Some(rest) = raw.strip_prefix("git log ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split(' ').collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
        return false;
    }
    let mut i = 0;
    let mut seen_count = false;
    let mut seen_oneline = false;
    let mut seen_stat = false;
    while let Some(&tok) = tokens.get(i) {
        if let Some(n) = tok.strip_prefix("--max-count=") {
            if seen_count || !parse_bounded_u32(n, 1, 50) {
                return false;
            }
            seen_count = true;
            i += 1;
        } else if tok == "-n" {
            let Some(&n) = tokens.get(i + 1) else {
                return false;
            };
            if seen_count || !parse_bounded_u32(n, 1, 50) {
                return false;
            }
            seen_count = true;
            i += 2;
        } else if tok == "--oneline" && !seen_oneline {
            seen_oneline = true;
            i += 1;
        } else if tok == "--stat" && !seen_stat {
            seen_stat = true;
            i += 1;
        } else {
            return false;
        }
    }
    seen_count
}

/// Returns the bounded audit/store label for a rememberable `dev` command, if eligible.
#[must_use]
pub fn command_label(command: &str, critical: bool) -> Option<&'static str> {
    if critical {
        if diagnostic(command) {
            return Some(DB);
        }
        if docker_compose_readonly(command) {
            return Some(DOCKER_READ);
        }
        return None;
    }
    if let Some(&exact) = READ.iter().find(|&&r| r == command) {
        return Some(exact);
    }
    if docker_readonly(command) {
        return Some(DOCKER_READ);
    }
    if systemd_readonly(command) {
        return Some(SYSTEMD_READ);
    }
    if git_readonly(command) {
        return Some(GIT_READ);
    }
    None
}

#[must_use]
pub fn can_remember_command(command: &str, critical: bool) -> bool {
    command_label(command, critical).is_some()
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct GrantKey {
    alias: String,
    label: String,
    digest: String,
}
impl GrantKey {
    #[must_use]
    pub fn alias(&self) -> &str {
        &self.alias
    }
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }
    #[must_use]
    pub fn id(&self, config: &Path, portable: bool) -> String {
        let mut h = Sha256::new();
        h.update(b"malo:ssh:v1");
        h.update([u8::from(portable)]);
        h.update(self.digest.as_bytes());
        h.update(config.as_os_str().as_encoded_bytes());
        encode_lower(&h.finalize())
    }
}

/// Only for requests returned by `evaluate_ssh_for_host`: its critical bit
/// proves that strict-filter rejection was overridden by `allow_raw_approved`.
#[must_use]
pub fn candidate(
    selector: &str,
    host: &SshHost,
    prepared: &SshPreparedRequest,
) -> Option<GrantKey> {
    let [cmd] = prepared.commands.as_slice() else {
        return None;
    };
    if !valid_alias(selector)
        || selector != host.alias
        || prepared.host_alias != host.alias
        || host.environment != Environment::Dev
        || prepared.environment != Environment::Dev
        || prepared.target != host.target
        || prepared.ssh_argv.is_empty()
    {
        return None;
    }
    let label = command_label(&cmd.raw, prepared.requires_critical_popup)?.to_owned();
    let bytes = serde_json::to_vec(&(
        selector,
        &host.target,
        &host.jump_host,
        &host.identity_file,
        &host.password_secret,
        &prepared.ssh_argv,
        &cmd.raw,
    ))
    .ok()?;
    Some(GrantKey {
        alias: selector.into(),
        label,
        digest: encode_lower(&Sha256::digest(bytes)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        SshConfig,
        ssh::{SshFilterOutcome, evaluate_ssh_for_host},
    };
    #[test]
    fn eligibility() {
        let mut host = SshHost::simple("dev".into(), Environment::Dev, "dev.invalid".into());
        let cfg = SshConfig {
            allow_raw_approved: true,
            ..Default::default()
        };
        for raw in ["pwd", "mariadb -e 'SELECT 1'", "mariadb -e \"SHOW TABLES\""] {
            let out = evaluate_ssh_for_host(&cfg, &host, "diagnostic routine", &[raw.into()]);
            assert!(
                matches!(out, SshFilterOutcome::AllowedForApproval(_)),
                "{out:?}"
            );
            if let SshFilterOutcome::AllowedForApproval(mut p) = out {
                let key = candidate("dev", &host, &p);
                assert!(key.is_some());
                assert!(candidate("de", &host, &p).is_none());
                assert!(candidate("tag:dev", &host, &p).is_none());
                p.ssh_argv.push("different".into());
                assert_ne!(key, candidate("dev", &host, &p));
                p.ssh_argv.pop();
                host.password_secret = Some("other".into());
                assert_ne!(key, candidate("dev", &host, &p));
                host.password_secret = None;
                host.target.push('x');
                assert!(candidate("dev", &host, &p).is_none());
                host.target.pop();
                p.commands.extend(p.commands.clone());
                assert!(candidate("dev", &host, &p).is_none());
            }
        }
        for raw in [
            "mariadb -e 'select 1;'",
            "mariadb --database=dev -e 'SHOW TABLES'",
            "mariadb -B --execute=\"SELECT COUNT(*) FROM demo.events\"",
        ] {
            assert!(diagnostic(raw));
        }
    }

    #[test]
    fn dev_readonly_diagnostics_grammar() {
        let host = SshHost::simple("dev".into(), Environment::Dev, "dev.invalid".into());
        let cfg = SshConfig {
            allow_raw_approved: true,
            ..Default::default()
        };
        for (raw, expect_critical) in [
            ("docker ps", false),
            ("docker compose ps", true),
            ("docker logs --tail 80 leo-web", false),
            ("docker compose logs --tail=50 --no-color backend", true),
            ("systemctl status malo-guard.service --no-pager", false),
            ("systemctl is-active nginx", false),
            ("journalctl -u nginx -n 40 --no-pager", false),
            ("git status --short", false),
            ("git log -n 10 --oneline", false),
            ("git rev-parse --short HEAD", false),
            ("ss -tlnp", false),
        ] {
            let out = evaluate_ssh_for_host(&cfg, &host, "diagnostic dev", &[raw.into()]);
            assert!(
                matches!(out, SshFilterOutcome::AllowedForApproval(_)),
                "expected allowed for {raw}: {out:?}"
            );
            if let SshFilterOutcome::AllowedForApproval(p) = out {
                assert_eq!(
                    p.requires_critical_popup, expect_critical,
                    "unexpected critical flag for {raw}"
                );
                let k = candidate("dev", &host, &p);
                assert!(k.is_some(), "expected dev grant candidate for {raw}");
                if let Some(grant) = k {
                    assert!(valid_label(grant.label()), "invalid label for {raw}");
                }
            }
        }
        for s in [
            "mariadb",
            "mariadb -e 'SHOW TABLES' | cat",
            "mariadb --host=other -e 'SHOW TABLES'",
            "mariadb -e 'SELECT COUNT(*) FROM x;DELETE FROM y'",
            "mariadb -e 'SELECT 1 INTO OUTFILE file'",
            "mariadb -e 'USE db; SHOW TABLES'",
            "mariadb -e 'SHOW TABLES' --defaults-file=/tmp/x",
            "mariadb -pfoo -e 'SELECT 1'",
            "mariadb -e 'SELECT 1; DROP TABLE x'",
            "mariadb -e 'SELECT * FROM x'",
            "mariadb -e \"SELECT $(id)\"",
            "mariadb -e 'DELETE FROM x'",
            "docker inspect leo-web",
            "docker compose config",
            "docker logs -f leo-web",
            "docker logs --tail 9999 leo-web",
            "docker logs ../etc",
            "docker exec leo-web id",
            "systemctl restart nginx",
            "journalctl -u nginx -f",
            "journalctl --file=/etc/shadow -u nginx",
            "git log",
            "git log -n 100 --oneline",
            "git -c core.sshCommand=id status",
            "git log -n 5 --format=%H",
            "sudo id",
            "sh",
            "ls *",
        ] {
            assert!(
                !can_remember_command(s, false) && !can_remember_command(s, true),
                "must reject {s}"
            );
        }
    }
}
