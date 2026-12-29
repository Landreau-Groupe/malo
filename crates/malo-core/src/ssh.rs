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
    /// True when the batch requires the critical red alert window (doubled timer, mandatory
    /// acknowledgement checkbox, zero TTL): either opt-in PROD or opt-in raw advanced SSH.
    pub requires_critical_popup: bool,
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
    "hexdump",
    "hd",
    "od",
    "rev",
    "strings",
    "eval",
    "exec",
    "source",
    ".",
    "sh",
    "rbash",
    "bash",
    "zsh",
    "dash",
    "ash",
    "fish",
    "ksh",
    "mksh",
    "pdksh",
    "oksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "wsl",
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
    "osascript",
    "dc",
    "ed",
    "vi",
    "vim",
    "nvim",
    "ex",
    "view",
    "rvim",
    "vimdiff",
    "gvim",
    "rview",
    "evim",
    "nano",
    "emacs",
    "less",
    "more",
    "sqlite3",
    "psql",
    "mysql",
    "mariadb",
    "man",
    "git-shell",
    "git-upload-pack",
    "git-receive-pack",
    // Shell builtins that mutate state or register deferred execution
    "trap",
    "export",
    "declare",
    "typeset",
    "readonly",
    "local",
    "alias",
    "unalias",
    "set",
    "unset",
    "enable",
    "shopt",
    "ulimit",
    "umask",
    // Network / transfer / decompression
    "openssl",
    "gzip",
    "gunzip",
    "bzip2",
    "xz",
    "7z",
    "7za",
    "7zz",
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
    "bwrap",
    "systemd-run",
    "systemd-inhibit",
    "systemd-cat",
    "setpriv",
    "prlimit",
    "start-stop-daemon",
    "run0",
    "ansible",
    "ansible-playbook",
    "uvx",
    "npx",
    "make",
    "ninja",
    "helm",
    "terraform",
    "fakeroot",
    "fakechroot",
    "linux32",
    "linux64",
    "x86_64",
    "i386",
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
    "sftp",
    "ssh-keygen",
    "ssh-agent",
    "sshpass",
    "sshfs",
    "ftp",
    "telnet",
    "at",
    "batch",
    "watch",
    "gdb",
    "lldb",
    "strace",
    "ltrace",
    "script",
    "tmux",
    "screen",
];

const BLOCKED_VERSIONED_PREFIXES: &[&str] = &[
    "python", "pypy", "perl", "ruby", "php", "lua", "vim", "nvim", "nc", "ncat", "tclsh", "lldb",
    "gdb", "gawk", "awk", "mawk", "nawk", "bash", "sh", "zsh", "ksh", "mksh", "busybox", "node",
    "nodejs", "sqlite", "expect", "emacs", "nano", "less",
];

/// Builds hardened OpenSSH arguments with options strictly before `--` (never invoked via a shell).
///
/// # Errors
/// Returns an error if `target` fails SSH target validation (e.g. leading `-`).
pub fn build_ssh_argv(target: &str) -> Result<Vec<String>> {
    validate_ssh_target(target)?;
    let (user, clean_host, port) = crate::ssh_ops::split_ssh_target(target);
    let mut argv = vec![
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
    ];
    if let Some(p) = port {
        argv.push("-p".to_owned());
        argv.push(p.to_owned());
    }
    let formatted_target = match user {
        Some(u) => format!("{u}@{clean_host}"),
        None => clean_host.to_owned(),
    };
    argv.push("--".to_owned());
    argv.push(formatted_target);
    Ok(argv)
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
    let ssh_argv = match crate::ssh_ops::build_host_ssh_argv(config, host, false) {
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
    let max_cmds = config.effective_max_commands(host.environment);
    if commands.len() > max_cmds {
        return SshFilterOutcome::Blocked {
            reason: format!(
                "trop de commandes ({} > plafond {max_cmds})",
                commands.len()
            ),
        };
    }
    let total_chars: usize = commands.iter().map(String::len).sum();
    let max_chars = config.effective_max_total_chars(host.environment);
    if total_chars > max_chars {
        return SshFilterOutcome::Blocked {
            reason: format!("longueur totale excessive ({total_chars} > plafond {max_chars})"),
        };
    }

    let (numbered, mut overall_risk, mut requires_critical_popup) =
        match evaluate_batch_commands(config, commands) {
            Ok(v) => v,
            Err(reason) => return SshFilterOutcome::Blocked { reason },
        };

    if host.environment.is_prod() {
        // Every command executed against PROD is unconditionally classified as critical/dangerous
        // and requires either `allow_prod_approved` (critical red popup, doubled timer, zero TTL)
        // or the stricter legacy `allow_prod_readonly` + exact allowlist.
        if config.allow_prod_approved {
            overall_risk = RiskLevel::Dangereux;
            requires_critical_popup = true;
        } else if !config.allow_prod_readonly {
            return SshFilterOutcome::Blocked {
                reason: format!(
                    "hôte '{}' en environnement PROD : bloqué par défaut",
                    strip_unsafe_display_chars(&host.alias)
                ),
            };
        } else {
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
    }

    SshFilterOutcome::AllowedForApproval(SshPreparedRequest {
        host_alias: host.alias.clone(),
        environment: host.environment,
        target: host.target.clone(),
        commands: numbered,
        overall_risk,
        requires_critical_popup,
        reason_unverified: sanitize_log_field(reason, MAX_CALLER_REASON_BYTES),
        ssh_argv,
    })
}

fn evaluate_batch_commands(
    config: &SshConfig,
    commands: &[String],
) -> std::result::Result<(Vec<NumberedCommand>, RiskLevel, bool), String> {
    let mut numbered = Vec::with_capacity(commands.len());
    let mut overall_risk = RiskLevel::Lecture;
    let mut cwd_sensitive = false;
    let mut requires_critical_popup = false;

    for (idx, raw) in commands.iter().enumerate() {
        let mut risk = match validate_single_command(raw) {
            Ok(()) => classify_command_risk(raw),
            Err(strict_err) => {
                if config.allow_raw_approved {
                    if let Err(raw_err) = validate_raw_approved_command(raw) {
                        return Err(format!(
                            "commande #{} bloquée (même en mode raw approuvé) : {raw_err}",
                            idx.saturating_add(1)
                        ));
                    }
                    requires_critical_popup = true;
                    RiskLevel::Dangereux
                } else {
                    return Err(format!(
                        "commande #{} bloquée : {strict_err}",
                        idx.saturating_add(1)
                    ));
                }
            }
        };
        if let Some(next_sensitive) = update_batch_cd_sensitivity(raw) {
            cwd_sensitive = next_sensitive;
        } else if cwd_sensitive {
            risk = RiskLevel::Dangereux;
        }
        if risk > overall_risk {
            overall_risk = risk;
        }
        numbered.push(NumberedCommand {
            index: idx.saturating_add(1),
            raw: raw.clone(),
            risk,
        });
    }
    Ok((numbered, overall_risk, requires_critical_popup))
}

/// Validates a command routed to the critical red alert window under opt-in `allow_raw_approved`.
/// Allows readable admin commands (`sudo docker`, SQL clients, `;`, `>`, `*`, parentheses) while
/// still guaranteeing visual honesty (strict printable ASCII, no ANSI/bidi/newlines/NUL) and
/// blocking opaque encoded-execution obfuscation that a human cannot verify by sight.
///
/// # Errors
/// Returns `MaloError::SshRejected` if empty, non-ASCII, or visibly obfuscated.
pub fn validate_raw_approved_command(raw: &str) -> Result<()> {
    if raw.trim().is_empty() {
        return Err(MaloError::SshRejected("commande vide".to_owned()));
    }
    if !is_strict_printable_ascii(raw) {
        return Err(MaloError::SshRejected(
            "caractères non ASCII imprimables, contrôles, ANSI ou Unicode invisibles interdits"
                .to_owned(),
        ));
    }
    let lower = normalize_raw_for_check(raw);
    let b64_dec = [
        ("base", "64 -d"),
        ("base", "64 --decode"),
        ("base", "32 -d"),
        ("base", "32 --decode"),
        ("xxd", " -r"),
    ];
    for (a, b) in b64_dec {
        let needle = format!("{a}{b}");
        if lower.contains(&needle) {
            return Err(MaloError::SshRejected(
                "décodage binaire obfusqué interdit même sur fenêtre critique (l'humain ne peut pas le vérifier visuellement)"
                    .to_owned(),
            ));
        }
    }
    let enc_cmd = ["-encoded", "command"].concat();
    if lower.contains(&enc_cmd)
        || lower.contains(" -enc ")
        || contains_command_position_eval(&lower)
    {
        return Err(MaloError::SshRejected(
            "évaluation dynamique ou commande encodée interdite même sur fenêtre critique"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Lowercases and collapses consecutive ASCII spaces so repeated-space
/// obfuscation cannot bypass raw-command pattern checks.
fn normalize_raw_for_check(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    out
}

/// Detects dynamic evaluation at command start or after shell separators/subshells.
fn contains_command_position_eval(lower: &str) -> bool {
    lower.match_indices("eval ").any(|(pos, _)| {
        let Some(before) = lower.get(..pos).map(|s| s.trim_end_matches(' ')) else {
            return false;
        };
        matches!(
            before.as_bytes().last(),
            None | Some(b';' | b'&' | b'|' | b'(' | b'`' | b'{')
        )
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

    // Reject shell control syntax, expansions, redirections, escapes (incl. Windows `^`), globs, subshells, comments.
    for ch in raw.chars() {
        if matches!(
            ch,
            ';' | '&'
                | '>'
                | '<'
                | '$'
                | '`'
                | '\\'
                | '^'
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
    let lower = token
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or(token)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".com"))
        .unwrap_or(&lower)
        .to_owned()
}

fn is_blocked_command_name(base: &str) -> bool {
    if BLOCKED_EXACT_COMMANDS.contains(&base) {
        return true;
    }
    if base.starts_with("ld-linux")
        || base.starts_with("ld-musl")
        || base.starts_with("ld.so")
        || (base.starts_with("ld-") && base.contains(".so"))
    {
        return true;
    }
    if std::path::Path::new(base).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("bat")
            || ext.eq_ignore_ascii_case("cmd")
            || ext.eq_ignore_ascii_case("ps1")
    }) {
        return true;
    }
    for prefix in BLOCKED_VERSIONED_PREFIXES {
        if let Some(rest) = base.strip_prefix(prefix)
            && (rest.is_empty()
                || rest.starts_with(['-', '.'])
                || rest.starts_with(|c: char| c.is_ascii_digit())
                || matches!(base, "luac"))
        {
            return true;
        }
    }
    false
}

fn check_command_token(cmd_token: &str, args: &[String]) -> Result<()> {
    // Reject env assignments (`VAR=/path cmd`) BEFORE stripping path separators!
    if cmd_token.contains('=') {
        return Err(MaloError::SshRejected(
            "préfixe d'affectation d'environnement interdit".to_owned(),
        ));
    }
    let base = command_basename(cmd_token);
    if base.is_empty() {
        return Err(MaloError::SshRejected("commande vide interdite".to_owned()));
    }
    if is_blocked_command_name(&base) {
        return Err(MaloError::SshRejected(format!(
            "commande/interpréteur/wrapper interdit : '{base}'"
        )));
    }

    check_command_dangerous_options(&base, args)
}

fn check_command_dangerous_options(base: &str, args: &[String]) -> Result<()> {
    let blocked_msg: Option<&'static str> = match base {
        "printf" if args.iter().any(|a| a.contains("%b")) => {
            Some("printf avec format '%b' interdit")
        }
        "rg" if args.iter().any(|a| a == "--pre" || a.starts_with("--pre=")) => {
            Some("rg avec --pre (préprocesseur externe) interdit")
        }
        "find" if find_has_dangerous_action(args) => {
            Some("find avec action d'exécution/écriture/suppression interdit")
        }
        "sed" if sed_has_dangerous_action(args) => {
            Some("sed avec option '-f' ou commande/drapeau e/w/W/r/R interdit")
        }
        "tar" if tar_has_exec_option(args) => {
            Some("tar avec exécution de commande ou script externe interdit")
        }
        "zip" if zip_has_exec_option(args) => {
            Some("zip avec option -T/-TT/--test/--unzip-command interdite")
        }
        "sort" if args.iter().any(|a| a.starts_with("--co")) => {
            Some("sort avec --compress-program interdit")
        }
        "split" if args.iter().any(|a| a.starts_with("--f")) => {
            Some("split avec --filter interdit")
        }
        "cpio" if cpio_has_remote_or_rsh(args) => {
            Some("cpio avec --rsh-command ou archive distante ':' interdit")
        }
        "cmake" if cmake_has_exec_option(args) => {
            Some("cmake avec -E/-P/--build/--install/--workflow interdit")
        }
        "uv" if args
            .iter()
            .any(|a| matches!(a.as_str(), "run" | "tool" | "python" | "x")) =>
        {
            Some("uv avec run/tool/python interdit")
        }
        "kubectl" if kubectl_has_dangerous_subcommand(args) => {
            Some("kubectl avec sous-commande d'exécution/mutation/proxy interdite")
        }
        "rsync" if rsync_has_network_or_exec(args) => {
            Some("rsync avec transfert réseau, --daemon, --config ou -e/--rsh interdit")
        }
        "git" if git_has_exec_override(args) => {
            Some("git avec option/sous-commande d'exécution externe interdite")
        }
        "docker" | "podman" | "docker-compose" | "podman-compose" | "nerdctl" | "ctr"
        | "crictl"
            if container_has_dangerous_exec(args) =>
        {
            Some(
                "conteneur avec montage hôte sensible, --entrypoint, unshare/build ou shell interdit",
            )
        }
        _ => None,
    };
    if let Some(msg) = blocked_msg {
        return Err(MaloError::SshRejected(msg.to_owned()));
    }
    Ok(())
}

fn find_has_dangerous_action(args: &[String]) -> bool {
    args.iter().any(|a| {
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
    })
}

fn zip_has_exec_option(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-T"
            || a == "-TT"
            || a.starts_with("-TT")
            || a == "--test"
            || a.starts_with("--te")
            || a.starts_with("--un")
            || (a.starts_with('-') && !a.starts_with("--") && a.contains('T'))
    })
}

fn cmake_has_exec_option(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-E"
            || a.starts_with("-E")
            || a == "-P"
            || a.starts_with("-P")
            || a == "--build"
            || a.starts_with("--build=")
            || a == "--install"
            || a.starts_with("--install=")
            || a == "--workflow"
            || a.starts_with("--workflow=")
            || a == "--open"
            || a.starts_with("--open=")
    })
}

fn kubectl_has_dangerous_subcommand(args: &[String]) -> bool {
    args.iter().any(|a| {
        matches!(
            a.as_str(),
            "exec"
                | "run"
                | "debug"
                | "cp"
                | "proxy"
                | "port-forward"
                | "edit"
                | "apply"
                | "patch"
                | "auth"
                | "attach"
                | "create"
                | "replace"
                | "delete"
                | "plugin"
        )
    })
}

fn rsync_has_network_or_exec(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-e"
            || a == "-M"
            || a.starts_with("-M")
            || a.starts_with("--rs")
            || a.starts_with("--da")
            || a.starts_with("--config")
            || a.starts_with("--remote-option")
            || a.starts_with("rsync://")
            || a.contains(':')
            || (a.starts_with('-') && !a.starts_with("--") && a.contains(['e', 'M']))
    })
}

fn cpio_has_remote_or_rsh(args: &[String]) -> bool {
    let has_force_local = args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--force-local");
    args.iter()
        .any(|a| a.starts_with("--rs") || (!has_force_local && a.contains(':')))
}

fn tar_has_exec_option(args: &[String]) -> bool {
    let has_force_local = args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--force-local");
    let bsd_first_exec = args
        .first()
        .is_some_and(|a| !a.starts_with('-') && (a.contains('I') || a.contains('F')));
    let has_remote_target = !has_force_local && args.iter().any(|a| a.contains(':'));
    bsd_first_exec
        || has_remote_target
        || args.iter().any(|a| {
            a.starts_with("--checkpoint-")
                || a.starts_with("--to-c")
                || a.starts_with("--use")
                || a.starts_with("--rs")
                || a.starts_with("--rm")
                || a.starts_with("--inf")
                || a.starts_with("--new-")
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && (a.contains('I') || a.contains('F')))
        })
}

pub(crate) fn git_has_exec_override(args: &[String]) -> bool {
    find_git_exec_override(args).is_some()
}

pub(crate) fn find_git_exec_override(args: &[String]) -> Option<&'static str> {
    if args
        .iter()
        .any(|a| a.to_ascii_lowercase().contains("ext::"))
    {
        return Some("ext::");
    }
    if args.iter().any(|a| a == "rebase")
        && args
            .iter()
            .any(|a| a == "-x" || a.starts_with("-x") || a == "--exec" || a.starts_with("--exec="))
    {
        return Some("rebase -x/--exec");
    }
    // Global git options appearing before the subcommand can override config/dir/exec paths.
    let mut seen_subcommand = false;
    let mut skip_global_value = false;
    let mut is_init_or_clone = false;
    let mut is_clone = false;
    let mut skip_clone_value = false;
    let mut is_rebase = false;
    let mut skip_rebase_value = false;
    for a in args {
        if skip_global_value {
            skip_global_value = false;
            continue;
        }
        if a == "--" {
            break;
        }
        if !seen_subcommand {
            if matches!(a.as_str(), "-c" | "-C") || a.starts_with("-c") || a.starts_with("-C") {
                return Some("-c/-C");
            }
            if matches!(a.as_str(), "--git-dir" | "--work-tree" | "--template")
                || a.starts_with("--git-dir=")
                || a.starts_with("--work-tree=")
                || a.starts_with("--template=")
            {
                return Some("--git-dir/--work-tree/--template");
            }
            if matches!(
                a.as_str(),
                "--namespace" | "--super-prefix" | "--attr-source"
            ) {
                skip_global_value = true;
                continue;
            }
            if !a.starts_with('-') {
                seen_subcommand = true;
                is_init_or_clone = matches!(a.as_str(), "init" | "clone");
                is_clone = a == "clone";
                is_rebase = a == "rebase";
            }
        }
        if is_init_or_clone && (a == "--template" || a.starts_with("--template=")) {
            return Some("--git-dir/--work-tree/--template");
        }
        if let Some(bad) = git_dangerous_token_anywhere(a) {
            return Some(bad);
        }
        if is_clone {
            if skip_clone_value {
                skip_clone_value = false;
                continue;
            }
            if let Some(short) = a.strip_prefix('-').filter(|s| !s.starts_with('-')) {
                let mut chars = short.chars();
                while let Some(ch) = chars.next() {
                    if ch == 'u' {
                        return Some("clone -u/--upload-pack");
                    }
                    if matches!(ch, 'b' | 'c' | 'j' | 'o') {
                        if chars.as_str().is_empty() {
                            skip_clone_value = true;
                        }
                        break;
                    }
                }
            }
        }
        if is_rebase && rebase_short_arg_has_exec(a, &mut skip_rebase_value) {
            return Some("rebase -x/--exec");
        }
    }
    None
}

fn rebase_short_arg_has_exec(arg: &str, skip_value: &mut bool) -> bool {
    if *skip_value {
        *skip_value = false;
        return false;
    }
    let Some(short) = arg.strip_prefix('-').filter(|s| !s.starts_with('-')) else {
        return false;
    };
    let mut chars = short.chars();
    while let Some(ch) = chars.next() {
        if ch == 'x' {
            return true;
        }
        if matches!(ch, 'C' | 's' | 'X') {
            if chars.as_str().is_empty() {
                *skip_value = true;
            }
            break;
        }
        if matches!(ch, 'S' | 'r') {
            break;
        }
    }
    false
}

fn git_dangerous_token_anywhere(a: &str) -> Option<&'static str> {
    match a {
        "alias" | "config" | "submodule" | "bisect" | "filter-branch" | "difftool"
        | "mergetool" | "send-email" | "hook" | "credential" | "help" | "instaweb" | "daemon"
        | "shell" => Some("sous-commande git restreinte"),
        "--textconv"
        | "--pager"
        | "--paginate"
        | "--extcmd"
        | "--tool"
        | "--open-files-in-pager"
        | "--ext-diff" => Some("option d'exécution externe git"),
        _ if a == "-O"
            || a.starts_with("-O")
            || a.starts_with("--config")
            || a.starts_with("--exec")
            || a.starts_with("--extcmd=")
            || a.starts_with("--tool=")
            || a.starts_with("--upload-pack")
            || a.starts_with("--receive-pack")
            || a.starts_with("--ext-diff")
            || a.starts_with("--pag")
            || a.starts_with("--open-f") =>
        {
            Some("option d'exécution externe git")
        }
        _ => None,
    }
}

fn lexical_normalize_unix_path(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() {
                    stack.pop();
                } else if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

fn is_sensitive_host_mount_source(src: &str) -> bool {
    let lower = src.to_ascii_lowercase().replace('\\', "/");
    if lower.split('/').any(|seg| seg == "..") {
        return true;
    }
    let norm = lexical_normalize_unix_path(&lower);
    let trimmed = norm.trim_end_matches('/');
    trimmed.is_empty()
        || matches!(
            trimmed,
            "/etc"
                | "/proc"
                | "/sys"
                | "/dev"
                | "/root"
                | "/boot"
                | "/var/run"
                | "/run"
                | "/home"
                | "/users"
        )
        || trimmed.starts_with("/etc/")
        || trimmed.starts_with("/proc/")
        || trimmed.starts_with("/sys/")
        || trimmed.starts_with("/dev/")
        || trimmed.starts_with("/root/")
        || trimmed.starts_with("/boot/")
        || trimmed.starts_with("/var/run/")
        || trimmed.starts_with("/run/")
        || trimmed.starts_with("/home/")
        || trimmed.starts_with("/users/")
        || trimmed.contains("docker.sock")
        || trimmed.contains("podman.sock")
        || trimmed.contains("containerd.sock")
        || trimmed.contains("crio.sock")
}

fn container_mount_arg_is_dangerous(args: &[String]) -> bool {
    let mut expect_vol = false;
    let mut expect_mount = false;
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if expect_vol {
            expect_vol = false;
            let src = lower.split(':').next().unwrap_or("");
            if is_sensitive_host_mount_source(src) {
                return true;
            }
            continue;
        }
        if expect_mount {
            expect_mount = false;
            if container_mount_spec_is_dangerous(&lower) {
                return true;
            }
            continue;
        }
        if lower == "-v" || lower == "--volume" {
            expect_vol = true;
        } else if lower == "--mount" {
            expect_mount = true;
        } else if let Some(short) = lower
            .strip_prefix('-')
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            && let Some(v_pos) = short.find('v')
        {
            let rest = short.get(v_pos.saturating_add(1)..).unwrap_or("");
            if rest.is_empty() {
                expect_vol = true;
            } else {
                let val = rest.strip_prefix('=').unwrap_or(rest);
                let src = val.split(':').next().unwrap_or("");
                if is_sensitive_host_mount_source(src) {
                    return true;
                }
            }
        } else if let Some(val) = lower.strip_prefix("--volume=") {
            let src = val.split(':').next().unwrap_or("");
            if is_sensitive_host_mount_source(src) {
                return true;
            }
        } else if let Some(spec) = lower.strip_prefix("--mount=")
            && container_mount_spec_is_dangerous(spec)
        {
            return true;
        }
    }
    false
}

fn container_mount_spec_is_dangerous(spec: &str) -> bool {
    for part in spec.split(',') {
        if let Some(src) = part
            .strip_prefix("src=")
            .or_else(|| part.strip_prefix("source="))
            && is_sensitive_host_mount_source(src)
        {
            return true;
        }
    }
    false
}

fn container_has_dangerous_exec(args: &[String]) -> bool {
    if args
        .iter()
        .any(|s| matches!(s.as_str(), "unshare" | "build" | "buildx" | "compose"))
    {
        return true;
    }
    if let Some(pos) = args
        .iter()
        .position(|s| matches!(s.as_str(), "exec" | "run" | "create"))
    {
        for arg in args.iter().skip(pos.saturating_add(1)) {
            let base = command_basename(arg);
            if is_blocked_command_name(&base) {
                return true;
            }
        }
    }
    let has_split_host_ns = args.windows(2).any(|w| {
        let flag = w.first().map(|a| a.to_ascii_lowercase());
        let val = w.get(1).map(|b| b.to_ascii_lowercase());
        matches!(
            flag.as_deref(),
            Some("--pid" | "--net" | "--network" | "--ipc" | "--userns" | "--uts")
        ) && val.as_deref() == Some("host")
    });
    has_split_host_ns
        || container_mount_arg_is_dangerous(args)
        || args.iter().any(|a| {
            let lower = a.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "--privileged"
                    | "--pid=host"
                    | "--net=host"
                    | "--network=host"
                    | "--ipc=host"
                    | "--userns=host"
                    | "--uts=host"
                    | "--entrypoint"
                    | "--device"
                    | "--security-opt"
                    | "--volumes-from"
            ) || lower.starts_with("--privileged=")
                || lower.starts_with("--entrypoint=")
                || lower.starts_with("--cap-add")
                || lower.starts_with("--device=")
                || lower.starts_with("--security-opt=")
                || lower.starts_with("--volumes-from=")
        })
}

fn is_safe_sed_long_flag(arg: &str) -> bool {
    arg.starts_with("--in")
        || matches!(
            arg,
            "--quiet"
                | "--silent"
                | "--regexp-extended"
                | "--posix"
                | "--separate"
                | "--unbuffered"
                | "--null-data"
                | "--zero-terminated"
                | "--sandbox"
                | "--follow-symlinks"
                | "--binary"
                | "--debug"
        )
}

/// Strictly inspects GNU `sed` arguments using a safe long-option allowlist, rejecting `-f`/`--fi*`,
/// unknown GNU long abbreviations, and any script with `e`, `w`, `W`, `r`, or `R`.
fn sed_has_dangerous_action(args: &[String]) -> bool {
    let mut expect_expr = false;
    let mut skip_next_val = false;
    let mut seen_expr = false;
    let mut after_double_dash = false;

    for arg in args {
        if skip_next_val {
            skip_next_val = false;
            continue;
        }
        if expect_expr {
            seen_expr = true;
            if sed_script_is_dangerous(arg) {
                return true;
            }
            expect_expr = false;
            continue;
        }
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with("--") {
            if let Some(rest) = arg.strip_prefix("--e") {
                if let Some((_, expr)) = rest.split_once('=') {
                    seen_expr = true;
                    if sed_script_is_dangerous(expr) {
                        return true;
                    }
                } else {
                    expect_expr = true;
                }
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--l") {
                if !rest.contains('=') {
                    skip_next_val = true;
                }
                continue;
            }
            if is_safe_sed_long_flag(arg) {
                continue;
            }
            return true;
        }
        if !after_double_dash
            && let Some(short) = arg
                .strip_prefix('-')
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
        {
            for (idx, ch) in short.char_indices() {
                match ch {
                    'f' => return true,
                    'i' => break,
                    'e' => {
                        let rest = short.get(idx.saturating_add(1)..).unwrap_or("");
                        if rest.is_empty() {
                            expect_expr = true;
                        } else {
                            seen_expr = true;
                            if sed_script_is_dangerous(rest) {
                                return true;
                            }
                        }
                        break;
                    }
                    'l' => {
                        if short.get(idx.saturating_add(1)..).unwrap_or("").is_empty() {
                            skip_next_val = true;
                        }
                        break;
                    }
                    _ => {}
                }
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
        && let Some(flags) = rest.splitn(4, delim).nth(3)
        && flags.chars().any(|c| matches!(c, 'e' | 'w' | 'W'))
    {
        return true;
    }
    false
}

/// Loops through single or ranged addresses (`1`, `$`, `/re/I`, `/re/M`, `0,/re/`, `/a/,/b/`, `+N`, `~N`)
/// and optional negation `!` before returning the actual `sed` command verb.
fn strip_sed_addresses_and_bang(s: &str) -> &str {
    let mut rest = s.trim_start();
    loop {
        if let Some(after_slash) = rest.strip_prefix('/') {
            if let Some(close_idx) = after_slash.find('/') {
                let after_close = after_slash.get(close_idx.saturating_add(1)..).unwrap_or("");
                let mod_len = after_close
                    .bytes()
                    .take_while(|b| matches!(b, b'I' | b'M'))
                    .count();
                rest = after_close.get(mod_len..).unwrap_or("").trim_start();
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
    for a in args {
        if a == "--" {
            break;
        }
        if a.starts_with("--in") || a == "-i" || a.starts_with("-i") {
            return true;
        }
        if let Some(short) = a
            .strip_prefix('-')
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
            && short
                .chars()
                .take_while(|&c| !matches!(c, 'e' | 'f' | 'l'))
                .any(|c| c == 'i')
        {
            return true;
        }
    }
    false
}

fn is_sensitive_directory_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase().replace('\\', "/");
    let norm = lexical_normalize_unix_path(&lower);
    let trimmed = norm.trim_end_matches('/');
    matches!(
        trimmed,
        "/etc" | "/proc" | "/root" | "/var/run/secrets" | "/etc/ssl/private"
    ) || trimmed.starts_with("/etc/")
        || trimmed.starts_with("/proc/")
        || trimmed.starts_with("/root/")
        || trimmed.starts_with("/var/run/secrets/")
        || trimmed.contains(".ssh")
        || trimmed.contains(".docker")
        || trimmed.contains(".aws")
        || trimmed.contains(".kube")
}

fn extract_cd_target(args: &[String]) -> Option<&str> {
    let mut after_double_dash = false;
    for arg in args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if after_double_dash || arg == "-" || !arg.starts_with('-') {
            return Some(arg.as_str());
        }
    }
    None
}

fn update_batch_cd_sensitivity(raw: &str) -> Option<bool> {
    let Ok(segments) = split_unquoted_pipes(raw) else {
        return Some(true);
    };
    if segments.len() != 1 {
        return None;
    }
    let first_seg = segments.first()?;
    let Ok(tokens) = tokenize_segment(first_seg) else {
        return Some(true);
    };
    let unquoted: Vec<String> = tokens.iter().map(|t| strip_quotes(t)).collect();
    let first_cmd = unquoted.first().map(|t| command_basename(t))?;
    if first_cmd != "cd" {
        return None;
    }
    let Some(target) = extract_cd_target(unquoted.get(1..).unwrap_or(&[])) else {
        return Some(false);
    };
    if target == "-" || is_sensitive_directory_path(target) {
        return Some(true);
    }
    if target.starts_with('/') {
        return Some(false);
    }
    None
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

const SENSITIVE_TARGETS: &[&str] = &[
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
    "/etc/ssl/private",
    "/var/run/secrets",
    "/proc/",
    "/root/",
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
    ".pypirc",
    ".git-credentials",
    ".my.cnf",
    "_history",
    "vault.enc.json",
    "vault.key",
    "terraform.tfstate",
];

fn touches_sensitive_target(tokens: &[String], joined_lower: &str) -> bool {
    let norm_tokens: Vec<String> = tokens
        .iter()
        .map(|t| {
            let low = t.to_ascii_lowercase();
            if low.contains('/') {
                lexical_normalize_unix_path(&low)
            } else {
                low
            }
        })
        .collect();
    let norm_joined = norm_tokens.join(" ");
    SENSITIVE_TARGETS
        .iter()
        .any(|pat| joined_lower.contains(pat) || norm_joined.contains(pat))
        || norm_tokens
            .iter()
            .any(|t| matches!(t.trim_end_matches('/'), "/proc" | "/root"))
}

fn classify_unquoted_segment(tokens: &[String]) -> RiskLevel {
    let joined_lower = tokens.join(" ").to_ascii_lowercase();
    if touches_sensitive_target(tokens, &joined_lower)
        || tokens.first().is_some_and(|t| t.contains('='))
    {
        return RiskLevel::Dangereux;
    }
    let first_cmd = tokens
        .first()
        .map_or_else(String::new, |t| command_basename(t));
    let args = tokens.get(1..).unwrap_or(&[]);

    match first_cmd.as_str() {
        "rm" | "rmdir" | "dd" | "mkfs" | "fdisk" | "parted" | "shutdown" | "reboot"
        | "poweroff" | "halt" | "chmod" | "chown" | "chgrp" | "kill" | "killall" | "pkill"
        | "iptables" | "ufw" | "useradd" | "userdel" | "usermod" | "passwd" | "mount"
        | "umount" | "crontab" => RiskLevel::Dangereux,
        "cd" => {
            if args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .any(|a| is_sensitive_directory_path(a))
            {
                RiskLevel::Dangereux
            } else {
                RiskLevel::Ecriture
            }
        }
        "ps" => {
            let exposes_env = args.iter().any(|a| {
                !a.starts_with('-') && a.bytes().all(|b| b.is_ascii_alphabetic()) && a.contains('e')
            });
            if exposes_env {
                RiskLevel::Dangereux
            } else {
                RiskLevel::Lecture
            }
        }
        "jq" | "yq" => {
            if joined_lower.contains("env") {
                RiskLevel::Dangereux
            } else {
                RiskLevel::Ecriture
            }
        }
        "sed" => {
            if sed_modifies_in_place(args) {
                RiskLevel::Ecriture
            } else {
                RiskLevel::Lecture
            }
        }
        "journalctl" | "date" | "hostname" => {
            if readonly_tool_mutates(&first_cmd, args) {
                RiskLevel::Ecriture
            } else {
                RiskLevel::Lecture
            }
        }
        "mv" | "cp" | "mkdir" | "touch" | "ln" | "tee" | "tar" | "unzip" | "zip" | "rsync"
        | "systemctl" | "service" | "docker" | "podman" | "git" | "apt" | "apt-get" | "dnf"
        | "yum" | "pip" | "npm" | "cargo" | "truncate" => {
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
        "ls" | "cat" | "head" | "tail" | "grep" | "rg" | "stat" | "wc" | "df" | "du" | "uptime"
        | "uname" | "whoami" | "id" | "pwd" | "free" | "echo" => RiskLevel::Lecture,
        _ => RiskLevel::Ecriture,
    }
}

fn readonly_tool_mutates(cmd: &str, args: &[String]) -> bool {
    match cmd {
        "journalctl" => args.iter().any(|a| {
            a.starts_with("--vac")
                || a.starts_with("--rot")
                || a.starts_with("--fl")
                || a.starts_with("--syn")
                || a.starts_with("--rel")
                || a.starts_with("--sm")
                || a.starts_with("--up")
                || a.starts_with("--set")
        }),
        "date" => args.iter().any(|a| {
            a.starts_with("--se") || (a.starts_with('-') && !a.starts_with("--") && a.contains('s'))
        }),
        "hostname" => args.iter().any(|a| {
            !a.starts_with('-')
                || a.starts_with("--fi")
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('F'))
        }),
        _ => false,
    }
}

fn push_unique_capped(out: &mut Vec<String>, msg: String) {
    const MAX_ALTERNATIVES: usize = 6;
    if out.len() < MAX_ALTERNATIVES && !out.iter().any(|existing| existing == &msg) {
        out.push(msg);
    }
}

fn extract_blocked_cmd_names(block_reason: &str, commands: &[String]) -> Vec<String> {
    let mut names = Vec::new();
    for raw in commands {
        if let Ok(segments) = split_unquoted_pipes(raw) {
            for seg in segments {
                if let Ok(tokens) = tokenize_segment(&seg)
                    && let Some(first) = tokens.first()
                {
                    let base = command_basename(first);
                    if !base.is_empty() && !names.iter().any(|n| n == &base) {
                        names.push(base);
                    }
                }
            }
        }
    }
    if let Some((_, tail)) = block_reason.rsplit_once("interdit : '")
        && let Some((name, _)) = tail.split_once('\'')
    {
        let base = command_basename(name);
        if !base.is_empty() && !names.iter().any(|n| n == &base) {
            names.push(base);
        }
    }
    names
}

fn is_shell_or_interpreter(base: &str) -> bool {
    matches!(
        base,
        "base64"
            | "base32"
            | "basenc"
            | "uuencode"
            | "uudecode"
            | "xxd"
            | "hexdump"
            | "hd"
            | "od"
            | "rev"
            | "eval"
            | "exec"
            | "source"
            | "."
            | "sh"
            | "rbash"
            | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "fish"
            | "ksh"
            | "mksh"
            | "pdksh"
            | "oksh"
            | "csh"
            | "tcsh"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "awk"
            | "gawk"
            | "mawk"
            | "nawk"
    ) || BLOCKED_VERSIONED_PREFIXES.iter().any(|prefix| {
        !matches!(*prefix, "nc" | "ncat")
            && base.strip_prefix(prefix).is_some_and(|rest| {
                rest.is_empty()
                    || rest.starts_with(['-', '.'])
                    || rest.starts_with(|c: char| c.is_ascii_digit())
            })
    })
}

fn push_network_or_transfer_alts(base: &str, alias: &str, out: &mut Vec<String>) -> bool {
    if matches!(base, "nc" | "ncat" | "netcat" | "socat" | "telnet" | "ftp") {
        push_unique_capped(
            out,
            format!(
                "Ports en écoute SUR '{alias}' uniquement (pas vers un hôte tiers) : `malo ssh exec --host {alias} -m \"vérifier les ports en écoute\" -- ss -tlnp`."
            ),
        );
        push_unique_capped(
            out,
            format!(
                "Exposer un port distant en local (127.0.0.1, reste ouvert au premier plan) : `malo ssh tunnel {alias} <port> -m \"<motif>\"` ou `malo ssh tunnel {alias} <local>:<hôte>:<distant> -m \"<motif>\"`."
            ),
        );
        push_unique_capped(
            out,
            format!(
                "Tester uniquement la joignabilité SSH (pas un port applicatif) : `malo ssh ping --host {alias} -m \"<motif>\"`. Pour tester un port tiers depuis '{alias}', proposez la commande exacte à l'humain."
            ),
        );
        return true;
    }
    if matches!(base, "curl" | "wget") {
        push_unique_capped(
            out,
            format!(
                "Service HTTP interne derrière '{alias}' : ouvrez `malo ssh tunnel {alias} <port> -m \"<motif>\"` (ou `<local>:<hôte>:<distant>`, au premier plan) puis testez `http://127.0.0.1:<port>/` en local (hors SNI/Host spécifique)."
            ),
        );
        push_unique_capped(
            out,
            format!(
                "Transférer un fichier : `malo ssh cp <local> {alias}:/chemin -m \"<motif>\"` ou `malo ssh cp {alias}:/chemin <local> -m \"<motif>\"`."
            ),
        );
        push_unique_capped(
            out,
            "Si un appel HTTP sortant depuis le serveur est indispensable, proposez la commande exacte à l'opérateur humain.".to_owned(),
        );
        return true;
    }
    if matches!(base, "scp" | "sftp" | "rsync") {
        push_unique_capped(
            out,
            format!(
                "Utilisez `malo ssh cp <local> {alias}:/chemin/distant -m \"<motif>\"` (ou `{alias}:/chemin/distant <local> -m \"<motif>\"`)."
            ),
        );
        return true;
    }
    if matches!(base, "ssh" | "sshm") {
        push_unique_capped(
            out,
            format!(
                "Utilisez `malo ssh exec --host {alias} -m \"<motif>\" -- <cmd>`, `malo ssh connect {alias} -m \"<motif>\"`, `malo ssh tunnel {alias} <port> -m \"<motif>\"` ou `malo ssh ping --host {alias} -m \"<motif>\"`."
            ),
        );
        return true;
    }
    false
}

fn push_extra_tool_alts(base: &str, alias: &str, out: &mut Vec<String>) -> bool {
    if matches!(
        base,
        "timeout"
            | "nice"
            | "ionice"
            | "nohup"
            | "stdbuf"
            | "flock"
            | "command"
            | "builtin"
            | "time"
            | "setsid"
    ) {
        push_unique_capped(
            out,
            format!(
                "Retirez le wrapper '{base}' et exécutez directement la commande atomique nue via `malo ssh exec --host {alias} -m \"<motif>\" -- <cmd>`."
            ),
        );
        return true;
    }
    if matches!(
        base,
        "gzip" | "gunzip" | "bzip2" | "xz" | "7z" | "7za" | "7zz"
    ) {
        push_unique_capped(
            out,
            format!(
                "Pour lister une archive : `tar -tzf <archive.tar.gz>`. Sinon rapatriez via `malo ssh cp {alias}:/chemin/archive <local> -m \"<motif>\"` puis décompressez en local."
            ),
        );
        return true;
    }
    if matches!(
        base,
        "make" | "ninja" | "npx" | "uvx" | "helm" | "terraform" | "ansible" | "ansible-playbook"
    ) {
        push_unique_capped(
            out,
            "Les lanceurs globaux de build/déploiement sont bloqués : appelez le binaire précis autorisé (sans wrapper) ou confiez la commande exacte à l'opérateur humain.".to_owned(),
        );
        return true;
    }
    if matches!(
        base,
        "strings"
            | "openssl"
            | "man"
            | "tmux"
            | "screen"
            | "watch"
            | "export"
            | "set"
            | "unset"
            | "alias"
            | "trap"
            | "ulimit"
            | "umask"
    ) {
        push_unique_capped(
            out,
            "Commande interactive/système non autorisée en lot : consultez en lecture simple (`cat`, `head`, `tail`, `stat`) ou proposez la commande exacte à l'humain.".to_owned(),
        );
        return true;
    }
    false
}

fn push_alternatives_for_command(base: &str, alias: &str, out: &mut Vec<String>) {
    if push_network_or_transfer_alts(base, alias, out) || push_extra_tool_alts(base, alias, out) {
        return;
    }
    if matches!(base, "sudo" | "su" | "pkexec" | "doas" | "runuser" | "run0") {
        push_unique_capped(
            out,
            "L'élévation de privilèges est réservée à l'opérateur humain : inspectez d'abord sans élévation (`id`, `ls -la`, `ss -tlnp`, `systemctl status <service>`).".to_owned(),
        );
        push_unique_capped(
            out,
            format!(
                "Si une action administrateur est indispensable, proposez la commande exacte à l'humain (ex. via `malo ssh connect {alias} -m \"<motif>\"`)."
            ),
        );
    } else if base == "sqlite3" {
        push_unique_capped(
            out,
            format!(
                "SQLite est une base fichier locale : rapatriez-la via `malo ssh cp {alias}:/chemin/db.sqlite <local> -m \"<motif>\"` pour inspection, ou demandez à l'humain."
            ),
        );
    } else if matches!(base, "psql" | "mysql" | "mariadb") {
        push_unique_capped(
            out,
            format!(
                "Base distante : ouvrez `malo ssh tunnel {alias} <port_local>:127.0.0.1:<port_db> -m \"<motif>\"` (au premier plan) puis utilisez le client local après validation humaine."
            ),
        );
    } else if matches!(
        base,
        "vi" | "vim" | "nvim" | "nano" | "emacs" | "less" | "more" | "ed"
    ) {
        push_unique_capped(
            out,
            "Lire sans pager/éditeur interactif : `cat`, `head -n 100`, `tail -n 100` ou `grep -n`.".to_owned(),
        );
        push_unique_capped(
            out,
            format!(
                "Éditer un fichier : rapatriez via `malo ssh cp {alias}:/chemin <local> -m \"<motif>\"`, modifiez localement, puis renvoyez via `malo ssh cp <local> {alias}:/chemin -m \"<motif>\"`."
            ),
        );
    } else if matches!(base, "xargs" | "find") {
        push_unique_capped(
            out,
            "Listez d'abord sans joker (`*`, `?`, `[`, `]` interdits même entre guillemets) : `find <dossier> -maxdepth 3 | grep <motif>`, puis lancez des commandes atomiques sans `-exec`/`-delete`.".to_owned(),
        );
    } else if matches!(base, "env") {
        push_unique_capped(
            out,
            "Ne lisez pas les variables d'environnement distantes (risque de secrets) ; injectez vos secrets aveuglément via `malo vault list` puis `malo vault exec --secret <nom>=<VAR> -m \"...\" -- <cmd>`.".to_owned(),
        );
    } else if matches!(
        base,
        "docker" | "podman" | "docker-compose" | "podman-compose" | "nerdctl" | "kubectl"
    ) {
        push_unique_capped(
            out,
            "Limitez-vous aux sous-commandes d'inspection (`docker ps`, `docker logs --tail 100 <ctn>`, `kubectl get`, `kubectl logs`), ou demandez à l'humain pour toute mutation/shell.".to_owned(),
        );
    } else if is_shell_or_interpreter(base) {
        push_unique_capped(
            out,
            "Écrivez les commandes atomiques directement en clair (sans pipe vers un shell, sans encodage ni interpréteur), séparées par `--`.".to_owned(),
        );
        push_unique_capped(
            out,
            format!(
                "Traitement multi-étapes complexe : versionnez un script localement, transférez-le via `malo ssh cp <script> {alias}:/chemin -m \"<motif>\"`, puis faites-le exécuter par l'humain."
            ),
        );
    } else {
        push_specific_dev_tool_alt(base, out);
    }
}

fn push_specific_dev_tool_alt(base: &str, out: &mut Vec<String>) {
    match base {
        "git" => push_unique_capped(
            out,
            "Remplacez `git -C <dir> ...` par `-- cd <dir> -- git ...` ; évitez `-c`/`--config`/`--exec` (sous-commandes sûres : `git status`, `git diff`, `git log -n 20`).".to_owned(),
        ),
        "tar" | "cpio" => push_unique_capped(
            out,
            "Pour une archive locale contenant ':' dans son nom, ajoutez `--force-local` ; n'utilisez pas d'options d'exécution (`-I`, `-F`, `--to-command`, `--rsh-command`).".to_owned(),
        ),
        "sed" => push_unique_capped(
            out,
            "Utilisez des expressions simples sans `-f` ni commandes `e`/`w`/`W`/`r`/`R` (ex. `sed -n 1,50p fichier.log`).".to_owned(),
        ),
        "zip" => push_unique_capped(
            out,
            "Retirez `-T`/`-TT`/`--test`/`--unzip-command` ; utilisez `unzip -l` pour lister ou `zip` sans test externe.".to_owned(),
        ),
        "cmake" => push_unique_capped(
            out,
            "Les modes `-E`/`-P`/`--build`/`--install`/`--workflow` sont bloqués : exécutez la configuration en lecture/génération simple ou confiez la compilation à l'humain.".to_owned(),
        ),
        "uv" => push_unique_capped(
            out,
            "Retirez `uv run`/`tool`/`python`/`x` ; utilisez un script versionné relu par l'humain ou une commande atomique sans interpréteur.".to_owned(),
        ),
        _ => {}
    }
}

fn push_unknown_host_alts(
    config: &SshConfig,
    alias: &str,
    read_only_config: bool,
    out: &mut Vec<String>,
) {
    if config.hosts.is_empty() {
        push_unique_capped(
            out,
            "Aucun hôte SSH n'est déclaré dans le fichier de configuration actif (`malo ssh host list`).".to_owned(),
        );
    } else {
        let names: Vec<String> = config
            .hosts
            .iter()
            .take(6)
            .map(|h| strip_unsafe_display_chars(&h.alias))
            .collect();
        push_unique_capped(
            out,
            format!(
                "Alias connus dans la configuration active : {} (`malo ssh host list`).",
                names.join(", ")
            ),
        );
    }
    if read_only_config {
        push_unique_capped(
            out,
            "Configuration Niveau 3 système en lecture seule : seul l'administrateur peut ajouter cet hôte dans `/etc/malo/malo.toml`.".to_owned(),
        );
    } else {
        push_unique_capped(
            out,
            format!(
                "Enregistrer l'hôte : `malo ssh host add --alias {alias} --env dev --user <user> --host <ip>` ou `malo ssh host import` (ou `malo ssh exec --host {alias} -m \"<motif>\" -- <cmd>` pour ouvrir la fenêtre d'enregistrement)."
            ),
        );
    }
}

fn push_unknown_tag_alts(config: &SshConfig, out: &mut Vec<String>) {
    let mut tags: Vec<String> = Vec::new();
    for h in &config.hosts {
        for t in &h.tags {
            let clean = strip_unsafe_display_chars(t);
            if !tags.iter().any(|x| x == &clean) && tags.len() < 8 {
                tags.push(clean);
            }
        }
    }
    if tags.is_empty() {
        push_unique_capped(
            out,
            "Aucun tag SSH n'est déclaré dans la configuration active ; vérifiez les alias avec `malo ssh host list`.".to_owned(),
        );
    } else {
        push_unique_capped(
            out,
            format!(
                "Tags disponibles dans la configuration active : {} (`malo ssh host list`).",
                tags.iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

fn push_reason_pattern_alts(
    config: &SshConfig,
    alias: &str,
    lower: &str,
    commands: &[String],
    out: &mut Vec<String>,
) {
    if lower.contains("port tcp")
        || lower.contains("tunnel")
        || lower.contains("proxyjump")
        || lower.contains("rebonds ssh")
    {
        push_unique_capped(
            out,
            format!(
                "Formats `malo ssh tunnel` valides (ports 1..=65535 sans zéro initial, loopback 127.0.0.1 uniquement) : `malo ssh tunnel {alias} <port> -m \"<motif>\"`, `<local>:<distant>`, `<local>:<hôte>:<distant>` ou `<local>:[ipv6]:<distant>`."
            ),
        );
        if lower.contains("rebonds ssh") || lower.contains("proxyjump") {
            push_unique_capped(
                out,
                format!(
                    "Vérifiez la chaîne de rebonds (`jump_host`) avec `malo ssh host show {alias}`."
                ),
            );
        }
    }
    if lower.contains("distant-à-distant")
        || lower.contains("aucun hôte distant")
        || lower.contains("chemin distant scp invalide")
    {
        push_unique_capped(
            out,
            format!(
                "Format `malo ssh cp` : un chemin local et un chemin distant `{alias}:/chemin` (sans espace ni métacaractère) ; pour un fichier local contenant ':', préfixez par `./` (ex. `./mon:fichier`)."
            ),
        );
    }
    if lower.contains("commande ssh vide") || lower.contains("segment de commande vide") {
        push_unique_capped(
            out,
            format!(
                "Syntaxe de lot : `malo ssh exec --host {alias} -m \"<motif>\" -- cmd1 -- cmd2` (sans `--` initial ni final ; évitez `--` interne comme séparateur d'argument)."
            ),
        );
    }
    if lower.contains("trop de commandes")
        || lower.contains("longueur totale")
        || lower.contains("aperçu des commandes ssh trop long")
    {
        let host_env = config
            .hosts
            .iter()
            .find(|h| h.alias == alias)
            .map_or(Environment::Prod, |h| h.environment);
        let max_cmds = config.effective_max_commands(host_env);
        let max_chars = config.effective_max_total_chars(host_env);
        push_unique_capped(
            out,
            format!(
                "Découpez en plusieurs appels `malo ssh exec` (max {max_cmds} commandes, max {max_chars} caractères au total), ou transférez un script relu via `malo ssh cp <script> {alias}:/chemin -m \"<motif>\"`."
            ),
        );
    }
    push_syntax_and_network_pattern_alts(alias, lower, commands, out);
}

fn push_syntax_and_network_pattern_alts(
    alias: &str,
    lower: &str,
    commands: &[String],
    out: &mut Vec<String>,
) {
    if lower.contains("affectation d'environnement") {
        push_unique_capped(
            out,
            "Les préfixes `VAR=val cmd` sont refusés : passez des drapeaux explicites à la commande, ou utilisez `malo vault exec --secret <nom>=<VAR> -m \"<motif>\" -- <cmd>` pour un secret local.".to_owned(),
        );
    } else if lower.contains("guillemet") {
        push_unique_capped(
            out,
            "Vérifiez que tous les guillemets sont refermés et n'utilisez aucun guillemet dans le nom de la commande elle-même.".to_owned(),
        );
    } else if lower.contains("double '||'") {
        push_unique_capped(
            out,
            "Le `||` conditionnel n'est pas autorisé (note : `-- cmd1 -- cmd2` exécute `cmd1 && cmd2`, pas `||`) : lancez deux appels séparés si nécessaire.".to_owned(),
        );
    } else if lower.contains("métacaractère shell") || lower.contains("pipe") {
        push_unique_capped(
            out,
            "Métacaractères (`;`, `&&`, `>`, `<`, `$`, `~`, `*`, `?`, `[]`, `()`, `{}`) interdits même entre guillemets : enchaînez avec `-- cmd1 -- cmd2`, utilisez des chemins explicites et `grep -e a -e b` au lieu de `grep -E '(a|b)'`.".to_owned(),
        );
        push_unique_capped(
            out,
            format!(
                "Pour modifier/écrire un fichier, éditez localement puis transférez via `malo ssh cp <local> {alias}:/chemin -m \"<motif>\"`."
            ),
        );
    }
    if commands
        .iter()
        .any(|c| c.contains("/dev/tcp/") || c.to_ascii_lowercase().contains("socket"))
    {
        push_unique_capped(
            out,
            format!(
                "Test de port : utilisez `ss -tlnp` pour les ports en écoute sur '{alias}', ou `malo ssh tunnel {alias} <local>:<hôte>:<distant> -m \"<motif>\"` pour exposer un service distant."
            ),
        );
    }
}

/// Returns deterministic, policy-compliant alternatives for a blocked SSH command or error.
/// Assumes a writable configuration file; use [`suggest_ssh_alternatives_with_mode`] when
/// Level 3 system config is read-only for the caller.
#[must_use]
pub fn suggest_ssh_alternatives(
    config: &SshConfig,
    host_alias: &str,
    block_reason: &str,
    commands: &[String],
) -> Vec<String> {
    suggest_ssh_alternatives_with_mode(config, host_alias, block_reason, commands, false)
}

/// Returns deterministic, policy-compliant alternatives for a blocked SSH command or error,
/// adapting unknown-host guidance when the active config is read-only (non-root Level 3).
#[must_use]
pub fn suggest_ssh_alternatives_with_mode(
    config: &SshConfig,
    host_alias: &str,
    block_reason: &str,
    commands: &[String],
    read_only_config: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let alias = {
        let clean = strip_unsafe_display_chars(host_alias);
        if clean.trim().is_empty() {
            "<alias>".to_owned()
        } else {
            clean
        }
    };
    let lower = block_reason.to_ascii_lowercase();

    if lower.contains("hôte ssh inconnu") {
        push_unknown_host_alts(config, &alias, read_only_config, &mut out);
        return out;
    }
    if lower.contains("préfixe ssh") && lower.contains("ambigu") {
        push_unique_capped(
            &mut out,
            "Relancez avec l'un des alias exacts indiqués ci-dessus (`malo ssh host list`)."
                .to_owned(),
        );
        return out;
    }
    if lower.contains("aucun hôte ssh trouvé pour le tag") {
        push_unknown_tag_alts(config, &mut out);
        return out;
    }
    if lower.contains("prod") || lower.contains("liste blanche") {
        push_unique_capped(
            &mut out,
            "Reproduisez ou vérifiez d'abord sur un hôte `dev` ou `staging` (`malo ssh host list`).".to_owned(),
        );
        let non_allowlist_op = lower.contains("tunnel")
            || lower.contains("pivot")
            || lower.contains("scp")
            || lower.contains("ssh-copy-id");
        if lower.contains("interactive") {
            push_unique_capped(
                &mut out,
                format!(
                    "Pour ouvrir une session interactive sur PROD via la fenêtre critique rouge (timer doublé, case obligatoire, zéro TTL), activez `allow_prod_approved = true` dans `[ssh]` de `malo.toml` (ou `malo gui > Paramètres > Opérations critiques`). Commande directe : `malo ssh host show {alias}`."
                ),
            );
        } else if non_allowlist_op {
            push_unique_capped(
                &mut out,
                "Cette opération reste bloquée sur PROD même si `allow_prod_readonly = true` : confiez la commande exacte à l'opérateur humain.".to_owned(),
            );
        } else {
            let allowed = if config.prod_readonly_allowlist.is_empty() {
                "aucune".to_owned()
            } else {
                config
                    .prod_readonly_allowlist
                    .iter()
                    .take(6)
                    .map(|c| strip_unsafe_display_chars(c))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            push_unique_capped(
                &mut out,
                format!(
                    "Si la lecture seule (`RiskLevel::Lecture`) sur PROD est nécessaire, l'opérateur peut activer `allow_prod_readonly = true` (liste blanche actuelle : {allowed}). Pour une commande PROD ponctuelle sous fenêtre critique rouge (timer doublé, case de confirmation, zéro TTL), l'opérateur peut activer `allow_prod_approved = true` dans `[ssh]` de `malo.toml` (ou via `malo gui > Paramètres`)."
                ),
            );
        }
        return out;
    }

    push_reason_pattern_alts(config, &alias, &lower, commands, &mut out);
    for base in extract_blocked_cmd_names(block_reason, commands) {
        push_alternatives_for_command(&base, &alias, &mut out);
    }
    if out.is_empty() {
        push_unique_capped(
            &mut out,
            format!(
                "Options sûres disponibles : `malo ssh host list`, `malo ssh ping --host {alias} -m \"<motif>\"`, `malo ssh cp <src> <dst> -m \"<motif>\"`, `malo ssh tunnel {alias} <port> -m \"<motif>\"`, ou `malo ssh exec --dry-run --host {alias} -- <cmd>`."
            ),
        );
        push_unique_capped(
            &mut out,
            "Si l'action dépasse le périmètre filtré par `malo`, présentez la commande exacte à l'opérateur humain pour qu'il puisse l'exécuter directement.".to_owned(),
        );
    }
    if !config.allow_raw_approved && !lower.contains("même en mode raw approuvé") {
        push_unique_capped(
            &mut out,
            "Pour autoriser les commandes SSH lisibles bloquées par le filtre strict (`sudo docker`, clients SQL, `;`, `*`, `>`) sur la fenêtre critique rouge (timer doublé, case obligatoire, zéro TTL), l'opérateur peut activer `allow_raw_approved = true` dans `[ssh]` de `malo.toml` (ou via `malo gui > Paramètres > Opérations critiques`).".to_owned(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SshConfig;

    fn dev_cfg() -> SshConfig {
        let mut cfg = SshConfig::default();
        cfg.hosts.push(SshHost::simple(
            "dev".to_owned(),
            Environment::Dev,
            "dev.example.invalid".to_owned(),
        ));
        cfg.hosts.push(SshHost::simple(
            "prod".to_owned(),
            Environment::Prod,
            "prod.example.invalid".to_owned(),
        ));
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
        let b64_pipe = ["echo ZWNobyAx | ", "base64", " -d | ", "bash"].concat();
        let bypasses = [
            b64_pipe.as_str(),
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

        // Opt-in critical PROD approval unconditionally classifies commands as Dangereux.
        let mut critical_cfg = dev_cfg();
        critical_cfg.allow_prod_approved = true;
        let critical_outcome =
            evaluate_ssh_request(&critical_cfg, "prod", "restart", &["uptime".to_owned()]);
        assert!(matches!(
            critical_outcome,
            SshFilterOutcome::AllowedForApproval(prep)
                if prep.overall_risk == RiskLevel::Dangereux && prep.requires_critical_popup
        ));

        // Opt-in raw advanced SSH allows readable sudo/SQL on dev via critical popup,
        // still blocks opaque encoded payloads and still gates prod behind allow_prod_approved.
        let mut raw_cfg = dev_cfg();
        let sudo_docker = vec!["sudo docker ps -a".to_owned()];
        let sql_cmd = vec![
            r#"docker exec leo bench --site s.invalid mariadb -e "SELECT COUNT(*) FROM tabA; SELECT COUNT(*) FROM tabB WHERE x>0;""#
                .to_owned(),
        ];
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "dev", "docker", &sudo_docker),
            SshFilterOutcome::Blocked { .. }
        ));
        raw_cfg.allow_raw_approved = true;
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "dev", "docker", &sudo_docker),
            SshFilterOutcome::AllowedForApproval(prep)
                if prep.requires_critical_popup && prep.overall_risk == RiskLevel::Dangereux
        ));
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "dev", "sql", &sql_cmd),
            SshFilterOutcome::AllowedForApproval(prep) if prep.requires_critical_popup
        ));
        let obf = vec![["echo ZQ== | ", "base", "64 -d | ", "bash"].concat()];
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "dev", "obf", &obf),
            SshFilterOutcome::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "prod", "sudo prod", &sudo_docker),
            SshFilterOutcome::Blocked { .. }
        ));
        raw_cfg.allow_prod_approved = true;
        assert!(matches!(
            evaluate_ssh_request(&raw_cfg, "prod", "sudo prod", &sudo_docker),
            SshFilterOutcome::AllowedForApproval(prep) if prep.requires_critical_popup
        ));
    }

    #[test]
    fn enforces_batch_caps_and_hardened_ssh_argv() {
        let mut cfg = dev_cfg();
        cfg.allow_prod_approved = true;
        cfg.hosts.push(SshHost::simple(
            "prod".to_owned(),
            Environment::Prod,
            "ops@prod.example.invalid".to_owned(),
        ));
        let six: Vec<String> = (0..6).map(|_| "uptime".to_owned()).collect();
        let ten: Vec<String> = (0..10).map(|_| "uptime".to_owned()).collect();
        let eleven: Vec<String> = (0..11).map(|_| "uptime".to_owned()).collect();
        // Dev allows up to 10 commands (anti-click-fatigue) and blocks 11.
        assert!(matches!(
            evaluate_ssh_request(&cfg, "dev", "batch dev ok", &ten),
            SshFilterOutcome::AllowedForApproval(_)
        ));
        assert!(matches!(
            evaluate_ssh_request(&cfg, "dev", "too many dev", &eleven),
            SshFilterOutcome::Blocked { .. }
        ));
        // Prod stays strictly capped at 5 commands.
        assert!(matches!(
            evaluate_ssh_request(&cfg, "prod", "too many prod", &six),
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

    #[test]
    fn suggests_actionable_safe_alternatives_without_bypass() {
        let cfg = dev_cfg();

        let nc = suggest_ssh_alternatives(
            &cfg,
            "dev",
            "commande/interpréteur/wrapper interdit : 'nc'",
            &["nc -zv 127.0.0.1 8000".to_owned()],
        );
        assert!(nc.iter().any(|s| s.contains("ss -tlnp")));
        assert!(nc.iter().any(|s| s.contains("malo ssh tunnel dev")));

        let unknown =
            suggest_ssh_alternatives(&cfg, "missing", "hôte SSH inconnu : 'missing'", &[]);
        assert!(unknown.iter().any(|s| s.contains("malo ssh host list")));
        assert!(unknown.iter().any(|s| s.contains("dev")));

        let prod = suggest_ssh_alternatives(
            &cfg,
            "prod",
            "hôte 'prod' en environnement PROD : bloqué par défaut",
            &["uptime".to_owned()],
        );
        assert!(prod.iter().any(|s| s.contains("allow_prod_readonly")));
        assert!(prod.iter().any(|s| s.contains("allow_prod_approved")));

        let meta = suggest_ssh_alternatives(
            &cfg,
            "dev",
            "métacaractère shell interdit : ';'",
            &["uptime; ls".to_owned()],
        );
        assert!(meta.iter().any(|s| s.contains("-- cmd1 -- cmd2")));

        let tunnel = suggest_ssh_alternatives(&cfg, "dev", "port TCP 0 interdit", &[]);
        assert!(tunnel.iter().any(|s| s.contains("1..=65535")));

        let b64 = suggest_ssh_alternatives(
            &cfg,
            "dev",
            "commande/interpréteur/wrapper interdit : 'bash'",
            &["bash -c id".to_owned()],
        );
        assert!(b64.iter().any(|s| s.contains("malo ssh cp")));

        // Never emit broken `malo ssh ping dev` (must always include `--host` and `-m`).
        assert!(nc.iter().any(|s| s.contains("malo ssh ping --host dev -m")));
        assert!(nc.iter().all(|s| !s.contains("malo ssh ping dev")));

        let ro_unknown = suggest_ssh_alternatives_with_mode(
            &cfg,
            "missing",
            "hôte SSH inconnu : 'missing'",
            &[],
            true,
        );
        assert!(ro_unknown.iter().any(|s| s.contains("/etc/malo/malo.toml")));

        let prod_tunnel = suggest_ssh_alternatives(
            &cfg,
            "prod",
            "tunnel SSH persistant interdit sur l'hôte PROD 'prod'",
            &[],
        );
        assert!(
            prod_tunnel
                .iter()
                .any(|s| s.contains("même si `allow_prod_readonly = true`"))
        );

        let ambig = suggest_ssh_alternatives(&cfg, "d", "préfixe SSH 'd' ambigu (dev, db)", &[]);
        assert!(ambig.iter().all(|s| !s.contains("malo ssh ping d")));

        let sqlite = suggest_ssh_alternatives(
            &cfg,
            "dev",
            "commande/interpréteur/wrapper interdit : 'sqlite3'",
            &["sqlite3 app.db".to_owned()],
        );
        assert!(sqlite.iter().any(|s| s.contains("malo ssh cp")));
        assert!(sqlite.iter().all(|s| !s.contains("malo ssh tunnel")));

        assert!(!git_has_exec_override(&[
            "push".to_owned(),
            "-u".to_owned(),
            "origin".to_owned(),
            "main".to_owned(),
        ]));
        assert!(!git_has_exec_override(
            &["log".to_owned(), "-p".to_owned(),]
        ));
        assert!(git_has_exec_override(&[
            "-c".to_owned(),
            "core.pager=id".to_owned(),
            "log".to_owned(),
        ]));

        // Never suggest bypasses like sshpass, sudo execution, or --no-verify.
        for all in [
            nc,
            unknown,
            prod,
            meta,
            tunnel,
            b64,
            ro_unknown,
            prod_tunnel,
        ] {
            for line in all {
                let lower = line.to_ascii_lowercase();
                assert!(!lower.contains("sshpass"));
                assert!(!lower.contains("--no-verify"));
                assert!(!lower.contains("base64 -d"));
            }
        }
    }
}
