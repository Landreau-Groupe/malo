//! Pure deterministic pre-filter for opt-in `malo sudo exec` (`sudo.allow_sudo_approved`).
//!
//! Security posture:
//! - Strictly **disabled by default** (`sudo.allow_sudo_approved = false`).
//! - Never executes through a shell; validates direct `argv` only.
//! - Rejects interpreters, shells, obfuscation, privilege-escalation chains, secret files,
//!   `/etc/sudoers*`, `/etc/shadow`, and catastrophic root filesystem mutations BEFORE any popup.

use crate::config::{HARD_MAX_SSH_TOTAL_CHARS, SudoConfig};
use crate::error::{MaloError, Result};
use crate::sanitize::is_strict_printable_ascii;

const BLOCKED_SUDO_COMMANDS: &[&str] = &[
    // Shells & indirect launchers
    "sh",
    "rbash",
    "bash",
    "zsh",
    "dash",
    "ash",
    "fish",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "env",
    "eval",
    "exec",
    "xargs",
    "parallel",
    "timeout",
    "nohup",
    "setsid",
    "chroot",
    "nsenter",
    "unshare",
    "systemd-run",
    // Escalation & auth config
    "sudo",
    "su",
    "pkexec",
    "doas",
    "runuser",
    "run0",
    "visudo",
    "passwd",
    "chpasswd",
    "usermod",
    // Encoders / network shells
    "base64",
    "base32",
    "basenc",
    "xxd",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "ssh",
    "scp",
    "sftp",
    "crontab",
    "at",
    // Destructive disk commands
    "dd",
    "fdisk",
    "parted",
    "wipefs",
    "shred",
    // Editors & pagers that allow shell escapes
    "vi",
    "vim",
    "nvim",
    "nano",
    "emacs",
    "less",
    "more",
    "ed",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "expect",
];

const BLOCKED_SUDO_PREFIXES: &[&str] = &[
    "python", "pypy", "perl", "ruby", "php", "lua", "node", "nodejs", "deno", "bun", "mkfs",
    "bash", "sh", "zsh", "ksh", "busybox", "nc", "ncat",
];

const SENSITIVE_SUDO_PATTERNS: &[&str] = &[
    "/etc/sudoers",
    "/etc/shadow",
    "/etc/gshadow",
    "vault.key",
    "vault.enc.json",
    ".ssh/id_",
    ".ssh/authorized_keys",
    ".git-credentials",
    "/.env",
];

fn basename_lower(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase()
}

fn is_blocked_sudo_binary(base: &str) -> bool {
    if BLOCKED_SUDO_COMMANDS.contains(&base) {
        return true;
    }
    BLOCKED_SUDO_PREFIXES.iter().any(|prefix| {
        base.strip_prefix(prefix).is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with(['-', '.'])
                || rest.starts_with(|c: char| c.is_ascii_digit())
        })
    })
}

fn is_catastrophic_root_arg(arg: &str) -> bool {
    let norm = crate::paths::lexical_normalize_str(arg, crate::paths::OsPathFlavor::Linux);
    matches!(norm.as_str(), "/" | "/*" | "~" | "/home" | "/root")
}

fn touches_forbidden_sudo_target(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase().replace('\\', "/");
    let norm = crate::paths::lexical_normalize_str(&lower, crate::paths::OsPathFlavor::Linux);
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    file_name == ".env"
        || file_name.starts_with(".env.")
        || SENSITIVE_SUDO_PATTERNS
            .iter()
            .any(|p| lower.contains(p) || norm.contains(p))
}

/// Validates an opt-in `malo sudo exec` command `argv` strictly BEFORE any notification or popup.
///
/// # Errors
/// Returns `MaloError::Policy` if `allow_sudo_approved` is false or the command violates policy.
pub fn validate_sudo_argv(config: &SudoConfig, argv: &[String]) -> Result<String> {
    if !config.allow_sudo_approved {
        return Err(MaloError::Policy(
            "`malo sudo exec` est désactivé par défaut. Pour l'autoriser avec fenêtre critique (timer doublé, sans TTL), activez `[sudo] allow_sudo_approved = true` et `password_secret = \"<nom-secret-vault>\"` dans `malo.toml` (ou via `malo gui > Paramètres`).".to_owned(),
        ));
    }
    let Some((first, rest)) = argv.split_first() else {
        return Err(MaloError::Policy("commande sudo vide".to_owned()));
    };
    let total_bytes: usize = argv.iter().map(String::len).sum();
    if total_bytes > HARD_MAX_SSH_TOTAL_CHARS {
        return Err(MaloError::Policy(format!(
            "commande sudo trop longue ({total_bytes} > plafond {HARD_MAX_SSH_TOTAL_CHARS})"
        )));
    }
    for arg in argv {
        if arg.is_empty() || !is_strict_printable_ascii(arg) {
            return Err(MaloError::Policy(
                "argument sudo vide ou non ASCII imprimable refusé (fail-closed)".to_owned(),
            ));
        }
    }
    if first.starts_with('-') || first.contains('=') {
        return Err(MaloError::Policy(
            "exécutable sudo invalide (drapeau ou affectation interdit en tête)".to_owned(),
        ));
    }
    let base = basename_lower(first);
    if is_blocked_sudo_binary(&base) {
        return Err(MaloError::Policy(format!(
            "commande '{base}' interdite avec `malo sudo exec` (shell, interpréteur, élévation chaînée ou commande disque destructive)"
        )));
    }
    if base == "git" && crate::ssh::git_has_exec_override(rest) {
        return Err(MaloError::Policy(
            "option ou sous-commande git dangereuse interdite avec `malo sudo exec`".to_owned(),
        ));
    }
    if base == "find"
        && rest.iter().any(|a| {
            matches!(
                a.as_str(),
                "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete"
            )
        })
    {
        return Err(MaloError::Policy(
            "`find` avec `-exec`/`-delete` interdit avec `malo sudo exec`".to_owned(),
        ));
    }
    for arg in rest {
        if touches_forbidden_sudo_target(arg) {
            return Err(MaloError::Policy(
                "cible sensible (sudoers, shadow, .env, clés SSH, coffre, .git-credentials) interdite avec `malo sudo exec`".to_owned(),
            ));
        }
        if matches!(base.as_str(), "rm" | "chmod" | "chown") && is_catastrophic_root_arg(arg) {
            return Err(MaloError::Policy(
                "opération destructive/recursive sur `/`, `/*`, `/home`, `/root` ou `~` interdite"
                    .to_owned(),
            ));
        }
    }
    Ok(crate::vault::format_command_preview(argv))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_cfg() -> SudoConfig {
        SudoConfig {
            allow_sudo_approved: true,
            password_secret: Some("sudo-local".to_owned()),
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn disabled_by_default_and_blocks_dangerous_commands() {
        assert!(validate_sudo_argv(&SudoConfig::default(), &s(&["systemctl", "status"])).is_err());
        let cfg = enabled_cfg();
        for bad in [
            &["bash", "-c", "id"][..],
            &["sh"][..],
            &["python3", "-c", "import os"][..],
            &["sudo", "id"][..],
            &["visudo"][..],
            &["cat", "/etc/sudoers"][..],
            &["cat", "/etc/shadow"][..],
            &["cat", "/home/u/.env"][..],
            &["cat", "/home/u/.local/state/malo/vault.key"][..],
            &["rm", "-rf", "/"][..],
            &["rm", "-rf", "/home"][..],
            &["dd", "if=/dev/zero", "of=/dev/sda"][..],
            &["mkfs.ext4", "/dev/sda1"][..],
            &["find", "/tmp", "-delete"][..],
            &["VAR=1", "id"][..],
            &["-i"][..],
        ] {
            assert!(
                validate_sudo_argv(&cfg, &s(bad)).is_err(),
                "sudo filter must block {bad:?}"
            );
        }
    }

    #[test]
    fn allows_scoped_admin_commands_when_explicitly_enabled() {
        let cfg = enabled_cfg();
        for good in [
            &["systemctl", "restart", "malo-guard.service"][..],
            &[
                "install",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0755",
                "/home/u/.local/bin/malo",
                "/usr/local/bin/malo",
            ][..],
            &["apt-get", "update"][..],
            &["ls", "-la", "/var/lib/malo"][..],
        ] {
            assert!(
                validate_sudo_argv(&cfg, &s(good)).is_ok(),
                "sudo filter should allow {good:?}"
            );
        }
    }
}
