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
    "pwd", "hostname", "whoami", "id", "uptime", "uname", "uname -a", "df -h", "free -h", "ls",
    "ls -l", "ls -la", "date",
];
const DB: &str = "mariadb (lecture)";

#[must_use]
pub fn valid_label(s: &str) -> bool {
    READ.contains(&s) || s == DB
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

#[must_use]
pub fn can_remember_command(command: &str, critical: bool) -> bool {
    if critical {
        diagnostic(command)
    } else {
        READ.contains(&command)
    }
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
    if !can_remember_command(&cmd.raw, prepared.requires_critical_popup) {
        return None;
    }
    let label = if prepared.requires_critical_popup {
        DB.to_owned()
    } else {
        cmd.raw.clone()
    };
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
            "sudo id",
            "sh",
            "ls *",
        ] {
            assert!(!diagnostic(s) && !READ.contains(&s));
        }
    }
}
