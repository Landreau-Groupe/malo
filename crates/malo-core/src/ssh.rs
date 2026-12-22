use serde::{Deserialize, Serialize};

use crate::config::{Environment, SshConfig, SshHost, validate_ssh_target};
use crate::error::{MaloError, Result};
use crate::sanitize::{is_strict_printable_ascii, sanitize_log_field, strip_unsafe_display_chars};

pub const MAX_CALLER_REASON_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Lecture,
    Ecriture,
    Dangereux,
}

impl RiskLevel {
    #[must_use]
    pub const fn label_fr(self) -> &'static str {
        match self {
            Self::Lecture => "LECTURE",
            Self::Ecriture => "ÉCRITURE",
            Self::Dangereux => "DANGEREUX",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NumberedCommand {
    pub index: usize,
    pub raw: String,
    pub risk: RiskLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshPreparedRequest {
    pub host_alias: String,
    pub environment: Environment,
    pub target: String,
    pub commands: Vec<NumberedCommand>,
    pub overall_risk: RiskLevel,
    /// Quarantined statement supplied by the caller; always displayed as unverified.
    pub reason_unverified: String,
    pub ssh_argv: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SshFilterOutcome {
    AllowedForApproval(SshPreparedRequest),
    Blocked { reason: String },
}

const BLOCKED_EXACT_COMMANDS: &[&str] = &[
    // Encoders / decoders / interpreters / shells
    "base64",
    "base32",
    "basenc",
    "uuencode",
    "uudecode",
    "xxd",
    "eval",
    "exec",
    "source",
    ".",
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "ash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "pwsh.exe",
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "wsl",
    "wsl.exe",
    "node",
    "nodejs",
    "deno",
    "bun",
    "luajit",
    "tclsh",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "busybox",
    "expect",
    "dc",
    "ed",
    // Network / transfer / decompression
    "openssl",
    "gzip",
    "gunzip",
    "bzip2",
    "xz",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    // Wrappers, shell keywords & indirect launchers
    "!",
    "time",
    "coproc",
    "xargs",
    "parallel",
    "command",
    "builtin",
    "nohup",
    "setsid",
    "timeout",
    "nice",
    "ionice",
    "chrt",
    "taskset",
    "numactl",
    "unshare",
    "nsenter",
    "chroot",
    "flock",
    "setarch",
    "stdbuf",
    "env",
    "sudo",
    "su",
    "runuser",
    "sg",
    "newgrp",
    "pkexec",
    "doas",
    "ssh",
    "scp",
    "sshm",
    "watch",
    "gdb",
    "lldb",
    "strace",
    "ltrace",
    "script",
    "tmux",
    "screen",
];

const BLOCKED_VERSIONED_PREFIXES: &[&str] = &["python", "pypy", "perl", "ruby", "php", "lua"];

/// Builds hardened OpenSSH arguments with options strictly before `--` (never invoked via a shell).
///
/// # Errors
/// Returns an error if `target` fails SSH target validation (e.g. leading `-`).
pub fn build_ssh_argv(target: &str) -> Result<Vec<String>> {
    validate_ssh_target(target)?;
    Ok(vec![
        "-o".to_owned(),
        "ForwardAgent=no".to_owned(),
        "-o".to_owned(),
        "ForwardX11=no".to_owned(),
        "-o".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "-o".to_owned(),
        "RequestTTY=no".to_owned(),
        "-o".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "-o".to_owned(),
        "BatchMode=no".to_owned(),
        "--".to_owned(),
        target.to_owned(),
    ])
}

/// Evaluates and prepares an SSH execution batch deterministically BEFORE any pop-up.
#[must_use]
pub fn evaluate_ssh_request(
    config: &SshConfig,
    host_alias: &str,
    reason: &str,
    commands: &[String],
) -> SshFilterOutcome {
    let Some(host) = config.hosts.iter().find(|h| h.alias == host_alias) else {
        return SshFilterOutcome::Blocked {
            reason: format!(
                "hôte SSH inconnu : '{}'",
                strip_unsafe_display_chars(host_alias)
            ),
        };
    };
    evaluate_ssh_for_host(config, host, reason, commands)
}

#[must_use]
pub fn evaluate_ssh_for_host(
    config: &SshConfig,
    host: &SshHost,
    reason: &str,
    commands: &[String],
) -> SshFilterOutcome {
    let ssh_argv = match build_ssh_argv(&host.target) {
        Ok(argv) => argv,
        Err(err) => {
            return SshFilterOutcome::Blocked {
                reason: format!("cible SSH invalide : {err}"),
            };
        }
    };
    if commands.is_empty() {
        return SshFilterOutcome::Blocked {
            reason: "aucune commande fournie".to_owned(),
        };
    }
    if commands.len() > config.max_commands {
        return SshFilterOutcome::Blocked {
            reason: format!(
                "trop de commandes ({} > plafond {})",
                commands.len(),
                config.max_commands
            ),
        };
    }
    let total_chars: usize = commands.iter().map(String::len).sum();
    if total_chars > config.max_total_chars {
        return SshFilterOutcome::Blocked {
            reason: format!(
                "longueur totale excessive ({total_chars} > plafond {})",
                config.max_total_chars
            ),
        };
    }

    let mut numbered = Vec::with_capacity(commands.len());
    let mut overall_risk = RiskLevel::Lecture;

    for (idx, raw) in commands.iter().enumerate() {
        if let Err(err) = validate_single_command(raw) {
            return SshFilterOutcome::Blocked {
                reason: format!("commande #{} bloquée : {err}", idx.saturating_add(1)),
            };
        }
        let risk = classify_command_risk(raw);
        if risk > overall_risk {
            overall_risk = risk;
        }
        numbered.push(NumberedCommand {
            index: idx.saturating_add(1),
            raw: raw.clone(),
            risk,
        });
    }

    if host.environment.is_prod() {
        if !config.allow_prod_readonly {
            return SshFilterOutcome::Blocked {
                reason: format!(
                    "hôte '{}' en environnement PROD : bloqué par défaut",
                    strip_unsafe_display_chars(&host.alias)
                ),
            };
        }
        for cmd in &numbered {
            let exact_allowed = config
                .prod_readonly_allowlist
                .iter()
                .any(|allowed| allowed == &cmd.raw);
            if !exact_allowed || cmd.risk != RiskLevel::Lecture {
                return SshFilterOutcome::Blocked {
                    reason: format!(
                        "commande #{} non autorisée sur PROD (liste blanche lecture seule stricte)",
                        cmd.index
                    ),
                };
            }
        }
    }

    SshFilterOutcome::AllowedForApproval(SshPreparedRequest {
        host_alias: host.alias.clone(),
        environment: host.environment,
        target: host.target.clone(),
        commands: numbered,
        overall_risk,
        reason_unverified: sanitize_log_field(reason, MAX_CALLER_REASON_BYTES),
        ssh_argv,
    })
}

/// Strict fail-closed POSIX lexical validator.
///
/// # Errors
/// Returns `MaloError::SshRejected` if the command violates ASCII, shell syntax, interpreter, wrapper, or flag policies.
pub fn validate_single_command(raw: &str) -> Result<()> {
    if raw.trim().is_empty() {
        return Err(MaloError::SshRejected("commande vide".to_owned()));
    }
    if !is_strict_printable_ascii(raw) {
        return Err(MaloError::SshRejected(
            "caractères non ASCII imprimables, contrôles, ANSI ou Unicode invisibles interdits"
                .to_owned(),
        ));
    }

    // Reject shell control syntax, expansions, redirections, escapes, globs (including `[]`), subshells, comments.
    for ch in raw.chars() {
        if matches!(
            ch,
            ';' | '&'
                | '>'
                | '<'
                | '$'
                | '`'
                | '\\'
                | '*'
                | '?'
                | '['
                | ']'
                | '('
                | ')'
                | '{'
                | '}'
                | '~'
                | '#'
        ) {
            return Err(MaloError::SshRejected(format!(
                "métacaractère shell interdit : '{ch}'"
            )));
        }
    }

    let segments = split_unquoted_pipes(raw)?;
    for segment in segments {
        let tokens = tokenize_segment(&segment)?;
        let Some(first_token) = tokens.first() else {
            return Err(MaloError::SshRejected(
                "segment de pipe vide interdit".to_owned(),
            ));
        };
        // Reject any quote character inside the command token to defeat `"sh"` or `'s''h'`.
        if first_token.contains('\'') || first_token.contains('"') {
            return Err(MaloError::SshRejected(
                "guillemets interdits dans le nom de commande".to_owned(),
            ));
        }
        let unquoted_args: Vec<String> = tokens.iter().skip(1).map(|t| strip_quotes(t)).collect();
        check_command_token(first_token, &unquoted_args)?;
    }

    Ok(())
}

fn split_unquoted_pipes(raw: &str) -> Result<Vec<String>> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            None if ch == '|' => {
                if current.trim().is_empty() {
                    return Err(MaloError::SshRejected(
                        "pipe invalide ou double '||' interdit".to_owned(),
                    ));
                }
                segments.push(std::mem::take(&mut current));
            }
            Some(_) | None => current.push(ch),
        }
    }

    if quote.is_some() {
        return Err(MaloError::SshRejected("guillemet non fermé".to_owned()));
    }
    if current.trim().is_empty() {
        return Err(MaloError::SshRejected(
            "pipe terminal vide interdit".to_owned(),
        ));
    }
    segments.push(current);
    Ok(segments)
}

fn tokenize_segment(segment: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in segment.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            None if ch == ' ' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            Some(_) | None => current.push(ch),
        }
    }
    if quote.is_some() {
        return Err(MaloError::SshRejected("guillemet non fermé".to_owned()));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn strip_quotes(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut quote: Option<char> = None;
    for ch in token.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            Some(_) | None => out.push(ch),
        }
    }
    out
}

fn command_basename(token: &str) -> String {
    token
        .rsplit('/')
        .next()
        .unwrap_or(token)
        .to_ascii_lowercase()
}

fn is_blocked_command_name(base: &str) -> bool {
    if BLOCKED_EXACT_COMMANDS.contains(&base) {
        return true;
    }
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    for prefix in BLOCKED_VERSIONED_PREFIXES {
        if let Some(rest) = stem.strip_prefix(prefix)
            && (rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        {
            return true;
        }
    }
    false
}

fn check_command_token(cmd_token: &str, args: &[String]) -> Result<()> {
    let base = command_basename(cmd_token);
    if base.is_empty() || base.contains('=') {
        return Err(MaloError::SshRejected(
            "préfixe d'affectation d'environnement ou commande vide interdit".to_owned(),
        ));
    }
    if is_blocked_command_name(&base) {
        return Err(MaloError::SshRejected(format!(
            "commande/interpréteur/wrapper interdit : '{base}'"
        )));
    }

    match base.as_str() {
        "printf" if args.iter().any(|a| a.contains("%b")) => {
            return Err(MaloError::SshRejected(
                "printf avec format '%b' interdit".to_owned(),
            ));
        }
        "find"
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-exec"
                        | "-execdir"
                        | "-ok"
                        | "-okdir"
                        | "-delete"
                        | "-fprint"
                        | "-fprint0"
                        | "-fprintf"
                        | "-fls"
                )
            }) =>
        {
            return Err(MaloError::SshRejected(
                "find avec action d'exécution/écriture/suppression interdit".to_owned(),
            ));
        }
        "sed" if sed_has_dangerous_action(args) => {
            return Err(MaloError::SshRejected(
                "sed avec option '-f' ou commande/drapeau e/w/W/r/R interdit".to_owned(),
            ));
        }
        "tar" if tar_has_exec_option(args) => {
            return Err(MaloError::SshRejected(
                "tar avec exécution de commande ou script externe interdit".to_owned(),
            ));
        }
        "zip"
            if args
                .iter()
                .any(|a| a == "-T" || a == "-TT" || a.starts_with("-TT")) =>
        {
            return Err(MaloError::SshRejected(
                "zip avec option -T/-TT interdite".to_owned(),
            ));
        }
        "sort" if args.iter().any(|a| a.starts_with("--compress-prog")) => {
            return Err(MaloError::SshRejected(
                "sort avec --compress-program interdit".to_owned(),
            ));
        }
        "split" if args.iter().any(|a| a.starts_with("--filter")) => {
            return Err(MaloError::SshRejected(
                "split avec --filter interdit".to_owned(),
            ));
        }
        "rsync"
            if args
                .iter()
                .any(|a| a == "-e" || a.starts_with("-e") || a.starts_with("--rsh")) =>
        {
            return Err(MaloError::SshRejected(
                "rsync avec -e/--rsh interdit".to_owned(),
            ));
        }
        "git" if git_has_exec_override(args) => {
            return Err(MaloError::SshRejected(
                "git avec -c/alias/--exec-path/--upload-pack interdit".to_owned(),
            ));
        }
        "docker" | "podman" if container_has_dangerous_exec(args) => {
            return Err(MaloError::SshRejected(
                "docker/podman avec montage hôte racine ou shell interdit".to_owned(),
            ));
        }
        _ => {}
    }

    Ok(())
}

fn tar_has_exec_option(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.starts_with("--checkpoint-a")
            || a.starts_with("--to-c")
            || a.starts_with("--use-compress")
            || a.starts_with("--rsh")
            || a.starts_with("--info-script")
            || a.starts_with("--new-volume")
            || (a.starts_with('-') && !a.starts_with("--") && (a.contains('I') || a.contains('F')))
    })
}

fn git_has_exec_override(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-c"
            || a.starts_with("-c")
            || a == "alias"
            || a.starts_with("--exec")
            || a.starts_with("--upload-pack")
            || a.starts_with("--receive-pack")
            || a.starts_with("--ext-diff")
            || a == "--textconv"
    })
}

fn container_has_dangerous_exec(args: &[String]) -> bool {
    if let Some(pos) = args.iter().position(|s| s == "exec" || s == "run") {
        for arg in args.iter().skip(pos.saturating_add(1)) {
            let base = command_basename(arg);
            if is_blocked_command_name(&base) {
                return true;
            }
        }
    }
    args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        lower == "--privileged"
            || lower == "--pid=host"
            || lower.starts_with("--cap-add")
            || lower.starts_with("-v/:/")
            || lower.starts_with("/:/")
            || lower.starts_with("--volume=/:/")
            || (lower.contains("type=bind")
                && (lower.contains("src=/,")
                    || lower.contains("source=/,")
                    || lower.ends_with("src=/")
                    || lower.ends_with("source=/")))
    })
}

/// Strictly inspects GNU `sed` arguments, rejecting `-f` and any script with `e`, `w`, `W`, `r`, or `R`
/// (including inverted/ranged addresses like `1!e id`, `0,/a/e id`, `/a/,/b/e id`, `1s/a/b/e`,
/// `-es/a/b/e`, `--expression '...'`, `--expression=...`).
/// Leaves harmless commands like `sed -n '1,10p' app.log` allowed.
fn sed_has_dangerous_action(args: &[String]) -> bool {
    let mut expect_expr = false;
    let mut seen_expr = false;

    for arg in args {
        if expect_expr {
            seen_expr = true;
            if sed_script_is_dangerous(arg) {
                return true;
            }
            expect_expr = false;
            continue;
        }
        if arg == "-f" || arg.starts_with("-f") || arg.starts_with("--file") {
            return true;
        }
        if arg == "-e" || arg == "--expression" {
            expect_expr = true;
            continue;
        }
        if let Some(expr) = arg.strip_prefix("-e") {
            seen_expr = true;
            if sed_script_is_dangerous(expr) {
                return true;
            }
            continue;
        }
        if let Some(expr) = arg.strip_prefix("--expression=") {
            seen_expr = true;
            if sed_script_is_dangerous(expr) {
                return true;
            }
            continue;
        }
        if arg.starts_with('-') {
            if arg.starts_with("-n") && arg.len() > 2 && arg.contains('e') {
                return true;
            }
            continue;
        }
        if !seen_expr {
            seen_expr = true;
            if sed_script_is_dangerous(arg) {
                return true;
            }
        }
    }
    expect_expr
}

fn sed_script_is_dangerous(script: &str) -> bool {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return false;
    }
    let after_addr = strip_sed_addresses_and_bang(trimmed);
    let Some(cmd_char) = after_addr.chars().next() else {
        return false;
    };
    if matches!(cmd_char, 'e' | 'w' | 'W' | 'r' | 'R') {
        return true;
    }
    if cmd_char == 's'
        && let Some(rest) = after_addr.get(1..)
        && let Some(delim) = rest.chars().next()
    {
        let parts: Vec<&str> = rest.split(delim).collect();
        if let Some(flags) = parts.get(3)
            && flags.chars().any(|c| matches!(c, 'e' | 'w' | 'W'))
        {
            return true;
        }
    }
    false
}

/// Loops through single or ranged addresses (`1`, `$`, `/re/`, `0,/re/`, `/a/,/b/`, `+N`, `~N`)
/// and optional negation `!` before returning the actual `sed` command verb.
fn strip_sed_addresses_and_bang(s: &str) -> &str {
    let mut rest = s.trim_start();
    loop {
        if let Some(after_slash) = rest.strip_prefix('/') {
            if let Some(close_idx) = after_slash.find('/') {
                rest = after_slash
                    .get(close_idx.saturating_add(1)..)
                    .unwrap_or("")
                    .trim_start();
                continue;
            }
            break;
        }
        if let Some(after_sep) = rest
            .strip_prefix(',')
            .or_else(|| rest.strip_prefix('!'))
            .or_else(|| rest.strip_prefix('$'))
        {
            rest = after_sep.trim_start();
            continue;
        }
        let digit_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit() || matches!(b, b'+' | b'~' | b' '))
            .count();
        if digit_len > 0 {
            rest = rest.get(digit_len..).unwrap_or("").trim_start();
            continue;
        }
        break;
    }
    rest
}

fn sed_modifies_in_place(args: &[String]) -> bool {
    args.iter().any(|a| {
        if a == "--in-place" || a.starts_with("--in-place=") || a == "-i" || a.starts_with("-i") {
            return true;
        }
        // Combined short flags like `-ni` or `-nri`.
        a.starts_with('-') && !a.starts_with("--") && a.contains('i')
    })
}

/// Classifies risk across **every** unquoted pipe segment after stripping quotes.
/// Any failure to parse fails closed as `RiskLevel::Dangereux`.
#[must_use]
pub fn classify_command_risk(raw: &str) -> RiskLevel {
    let Ok(segments) = split_unquoted_pipes(raw) else {
        return RiskLevel::Dangereux;
    };
    let mut max_risk = RiskLevel::Lecture;

    for segment in segments {
        let Ok(tokens) = tokenize_segment(&segment) else {
            return RiskLevel::Dangereux;
        };
        let unquoted: Vec<String> = tokens.iter().map(|t| strip_quotes(t)).collect();
        let seg_risk = classify_unquoted_segment(&unquoted);
        if seg_risk > max_risk {
            max_risk = seg_risk;
        }
    }
    max_risk
}

fn classify_unquoted_segment(tokens: &[String]) -> RiskLevel {
    let joined_lower = tokens.join(" ").to_ascii_lowercase();

    let sensitive_targets = [
        ".ssh",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".env",
        "site_config.json",
        ".pem",
        ".key",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/proc/",
        "environ",
        "printenv",
        "authorized_keys",
        "export -p",
        "declare -p",
        "show-environment",
        ".aws",
        ".kube",
        ".docker/config.json",
        ".netrc",
        ".npmrc",
        ".pgpass",
    ];
    if sensitive_targets
        .iter()
        .any(|pat| joined_lower.contains(pat))
    {
        return RiskLevel::Dangereux;
    }

    let first_cmd = tokens
        .first()
        .map_or("", |t| t.rsplit('/').next().unwrap_or(t))
        .to_ascii_lowercase();
    let args = tokens.get(1..).unwrap_or(&[]);

    match first_cmd.as_str() {
        "rm" | "rmdir" | "dd" | "mkfs" | "fdisk" | "parted" | "shutdown" | "reboot"
        | "poweroff" | "halt" | "chmod" | "chown" | "chgrp" | "kill" | "killall" | "pkill"
        | "iptables" | "ufw" | "useradd" | "userdel" | "usermod" | "passwd" | "mount"
        | "umount" | "crontab" => RiskLevel::Dangereux,
        "sed" => {
            if sed_modifies_in_place(args) {
                RiskLevel::Ecriture
            } else {
                RiskLevel::Lecture
            }
        }
        "mv" | "cp" | "mkdir" | "touch" | "ln" | "tee" | "tar" | "unzip" | "zip" | "systemctl"
        | "service" | "docker" | "podman" | "git" | "apt" | "apt-get" | "dnf" | "yum" | "pip"
        | "npm" | "cargo" | "truncate" => {
            if joined_lower.contains("rm ")
                || joined_lower.contains("delete")
                || joined_lower.contains("drop ")
                || joined_lower.contains("force")
                || joined_lower.contains("reset --hard")
                || joined_lower.contains("push")
            {
                RiskLevel::Dangereux
            } else {
                RiskLevel::Ecriture
            }
        }
        "ls" | "cat" | "head" | "tail" | "less" | "grep" | "rg" | "stat" | "wc" | "df" | "du"
        | "uptime" | "uname" | "whoami" | "id" | "pwd" | "date" | "ps" | "free" | "hostname"
        | "journalctl" | "echo" => RiskLevel::Lecture,
        _ => RiskLevel::Ecriture,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SshConfig;

    fn dev_cfg() -> SshConfig {
        let mut cfg = SshConfig::default();
        cfg.hosts.push(SshHost {
            alias: "dev".to_owned(),
            environment: Environment::Dev,
            target: "dev.example.invalid".to_owned(),
        });
        cfg.hosts.push(SshHost {
            alias: "prod".to_owned(),
            environment: Environment::Prod,
            target: "prod.example.invalid".to_owned(),
        });
        cfg
    }

    #[test]
    fn allows_legitimate_commands_without_false_positives() {
        let cfg = dev_cfg();
        let cmds = vec![
            "uptime".to_owned(),
            "cat source.txt".to_owned(),
            "sed -n '1,10p' app.log".to_owned(),
            "docker exec app uptime".to_owned(),
            "df -h | head -n 5".to_owned(),
        ];
        let outcome = evaluate_ssh_request(&cfg, "dev", "diagnostic routine", &cmds);
        assert!(matches!(outcome, SshFilterOutcome::AllowedForApproval(_)));
    }

    #[test]
    fn blocks_all_obfuscation_wrapper_and_option_bypasses() {
        let bypasses = [
            "echo ZWNobyAx | base64 -d | bash",
            "echo id | $SHELL",
            "echo id | \"sh\"",
            "echo id | 's''h'",
            "echo id | /bin/sh",
            "command sh",
            "builtin exec ls",
            "time sh",
            "coproc bash",
            "nohup bash",
            "env sh",
            "basenc --base64 -d",
            "python3.12 -c print",
            "pypy3 -V",
            "perl5 -v",
            "sed 's/a/b/e' f",
            "sed '1e id' f",
            "sed '1!e id' f",
            "sed '1!s/a/b/e' f",
            "sed '0,/a/e id' f",
            "sed '/a/,/b/e id' f",
            "sed --expression '1,2p' --expression 'e id' f",
            "sed '1,2s/a/b/e' f",
            "sed -es/a/b/e f",
            "sed -f script.sed f",
            "tar --checkpoint-action=exec=id -cf a.tar b",
            "tar --checkpoint-act=exec=id -cf a.tar b",
            "tar --use-compress-program=sh -xf a.tar",
            "tar -I sh -xf a.tar",
            "tar -xIf sh a.tar",
            "tar -xFf sh a.tar",
            "find . -okdir sh",
            "find . -fls out.txt",
            "find . -fprint0 out.txt",
            "git -c alias.x=!id x",
            "git archive --exec=sh HEAD",
            "docker exec app sh",
            "docker container exec app sh",
            "docker run --rm alpine sh",
            "docker run --rm --mount type=bind,src=/,dst=/host alpine ls",
            "docker run -v /:/host alpine ls",
            "cat .en[v]",
            "eval ls",
            "ls; id",
            "ls && id",
            "ls > /tmp/out",
            "echo $(id)",
            "echo `id`",
            "cat file # comment",
            "ls ~",
            "echo ok\u{202E}bad",
            "echo ok\u{001B}[31mred",
            "printf '%b' hi",
            "zip -T -TT sh a.zip b",
            "sort --compress-program=sh a",
            "split --filter=sh a",
            "rsync -e sh a b",
        ];
        for cmd in bypasses {
            assert!(
                validate_single_command(cmd).is_err(),
                "aurait dû bloquer : {cmd}"
            );
        }
    }

    #[test]
    fn classifies_piped_and_quoted_sensitive_commands_correctly() {
        assert_eq!(
            classify_command_risk("echo hi | rm /tmp/x"),
            RiskLevel::Dangereux
        );
        assert_eq!(
            classify_command_risk("echo hi | tee /etc/crontab"),
            RiskLevel::Ecriture
        );
        assert_eq!(
            classify_command_risk("cat \".e\"\"nv\""),
            RiskLevel::Dangereux
        );
        assert_eq!(
            classify_command_risk("cat /etc/'sha'dow"),
            RiskLevel::Dangereux
        );
        assert_eq!(
            classify_command_risk("sed -ni 's/a/b/' file"),
            RiskLevel::Ecriture
        );
        assert_eq!(
            classify_command_risk("sed -n '1,5p' app.log"),
            RiskLevel::Lecture
        );
    }

    #[test]
    fn enforces_prod_block_and_sensitive_read_promotion() {
        let mut cfg = dev_cfg();
        let blocked = evaluate_ssh_request(&cfg, "prod", "check", &["uptime".to_owned()]);
        assert!(matches!(blocked, SshFilterOutcome::Blocked { .. }));

        cfg.allow_prod_readonly = true;
        cfg.prod_readonly_allowlist.push("printenv".to_owned());
        assert_eq!(classify_command_risk("printenv"), RiskLevel::Dangereux);
        assert!(matches!(
            evaluate_ssh_request(&cfg, "prod", "debug", &["printenv".to_owned()]),
            SshFilterOutcome::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_ssh_request(&cfg, "prod", "status", &["uptime".to_owned()]),
            SshFilterOutcome::AllowedForApproval(_)
        ));
    }

    #[test]
    fn enforces_batch_caps_and_hardened_ssh_argv() {
        let cfg = dev_cfg();
        let six: Vec<String> = (0..6).map(|_| "uptime".to_owned()).collect();
        assert!(matches!(
            evaluate_ssh_request(&cfg, "dev", "too many", &six),
            SshFilterOutcome::Blocked { .. }
        ));
        assert!(build_ssh_argv("-oProxyCommand=id").is_err());
        let argv = build_ssh_argv("user@dev.example.invalid").unwrap_or_default();
        assert!(argv.contains(&"ForwardAgent=no".to_owned()));
        assert!(argv.contains(&"ClearAllForwardings=yes".to_owned()));
        assert_eq!(
            argv.last().map(String::as_str),
            Some("user@dev.example.invalid")
        );
    }
}
