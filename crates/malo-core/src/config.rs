use std::path::Path;

use globset::Glob;
use serde::{Deserialize, Serialize};

use crate::error::{MaloError, Result};
use crate::levels::SecurityLevel;
use crate::paths::{OsPathFlavor, normalize_for_glob, validate_path_str};
use crate::sanitize::{is_strict_printable_ascii, strip_unsafe_display_chars};
use crate::ssh::{RiskLevel, classify_command_risk, validate_single_command};

pub const SCHEMA_VERSION: u32 = 1;
pub const MIN_TIMEOUT_SECONDS: u64 = 5;
pub const MAX_TIMEOUT_SECONDS: u64 = 300;
pub const DEFAULT_APPROVAL_TIMEOUT_SECONDS: u64 = 120;
pub const DEFAULT_INPUT_PROMPT_TIMEOUT_SECONDS: u64 = 180;
pub const MAX_ALLOW_TTL_SECONDS: u64 = 900;
pub const HARD_MAX_SSH_COMMANDS: usize = 5;
pub const HARD_MAX_SSH_TOTAL_CHARS: usize = 1_000;
pub const MAX_CONFIG_FILE_BYTES: u64 = 262_144; // 256 KiB cap
const MAX_RULES_COUNT: usize = 256;
const MAX_EXCLUSIONS_COUNT: usize = 128;
const MAX_HOSTS_COUNT: usize = 256;
const MAX_ALLOWLIST_COUNT: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessKind {
    Read,
    Write,
}

impl AccessKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Dev,
    Staging,
    Prod,
}

impl Environment {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Prod => "prod",
        }
    }

    #[must_use]
    pub const fn is_prod(self) -> bool {
        matches!(self, Self::Prod)
    }
}

const fn default_true() -> bool {
    true
}

const fn default_timeout() -> u64 {
    DEFAULT_APPROVAL_TIMEOUT_SECONDS
}

const fn default_ttl() -> u64 {
    300
}

fn default_actions() -> Vec<AccessKind> {
    vec![AccessKind::Read, AccessKind::Write]
}

const fn default_max_commands() -> usize {
    HARD_MAX_SSH_COMMANDS
}

const fn default_max_chars() -> usize {
    HARD_MAX_SSH_TOTAL_CHARS
}

const fn default_level() -> SecurityLevel {
    SecurityLevel::Portable
}

const fn default_schema() -> u32 {
    SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaloConfig {
    #[serde(default = "default_schema")]
    pub schema_version: u32,
    #[serde(default = "default_level")]
    pub security_level: SecurityLevel,
    #[serde(default)]
    pub guard: GuardConfig,
    #[serde(default)]
    pub ssh: SshConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub notify_before_popup: bool,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_ttl")]
    pub allow_ttl_seconds: u64,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub protected_dirs: Vec<DirRule>,
    #[serde(default = "default_file_rules")]
    pub protected_files: Vec<FileRule>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            notify_before_popup: true,
            timeout_seconds: default_timeout(),
            allow_ttl_seconds: default_ttl(),
            exclusions: Vec::new(),
            protected_dirs: Vec::new(),
            protected_files: default_file_rules(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirRule {
    pub path: String,
    #[serde(default = "default_actions")]
    pub actions: Vec<AccessKind>,
    #[serde(default = "default_true")]
    pub strict: bool,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub glob: String,
    #[serde(default = "default_actions")]
    pub actions: Vec<AccessKind>,
    #[serde(default = "default_true")]
    pub strict: bool,
    #[serde(default)]
    pub label: String,
}

fn default_prod_readonly_allowlist() -> Vec<String> {
    vec![
        "uptime".to_owned(),
        "df -h".to_owned(),
        "uname -a".to_owned(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    #[serde(default = "default_max_commands")]
    pub max_commands: usize,
    #[serde(default = "default_max_chars")]
    pub max_total_chars: usize,
    #[serde(default)]
    pub allow_prod_readonly: bool,
    #[serde(default = "default_prod_readonly_allowlist")]
    pub prod_readonly_allowlist: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<SshHost>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            max_commands: HARD_MAX_SSH_COMMANDS,
            max_total_chars: HARD_MAX_SSH_TOTAL_CHARS,
            allow_prod_readonly: false,
            prod_readonly_allowlist: default_prod_readonly_allowlist(),
            hosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHost {
    pub alias: String,
    pub environment: Environment,
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
}

impl SshHost {
    #[must_use]
    pub fn simple(alias: String, environment: Environment, target: String) -> Self {
        Self {
            alias,
            environment,
            target,
            tags: Vec::new(),
            description: String::new(),
            jump_host: None,
            identity_file: None,
        }
    }
}

impl Default for MaloConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            security_level: SecurityLevel::Portable,
            guard: GuardConfig::default(),
            ssh: SshConfig::default(),
        }
    }
}

#[must_use]
pub fn default_file_rules() -> Vec<FileRule> {
    let patterns = [
        ("**/.env", "Fichiers d'environnement"),
        ("**/.env.*", "Variantes d'environnement"),
        ("**/.envrc", "Environnement direnv"),
        ("**/site_config.json", "Configuration site"),
        ("**/.ssh/id_*", "Clés SSH privées"),
        ("**/.ssh/authorized_keys", "Clés SSH autorisées"),
        ("**/.ssh/config", "Configuration SSH"),
        ("**/*.pem", "Certificats / clés PEM"),
        ("**/*.key", "Clés privées"),
        ("**/.aws/credentials", "Identifiants AWS"),
        ("**/.kube/config", "Configuration Kubernetes"),
        ("**/.docker/config.json", "Configuration Docker"),
        ("**/.netrc", "Identifiants netrc"),
        ("**/.npmrc", "Identifiants npm"),
        ("**/.pypirc", "Identifiants PyPI"),
        ("**/vault.enc.json", "Coffre à secrets chiffré"),
        ("**/vault.key", "Clé du coffre à secrets"),
    ];
    patterns
        .into_iter()
        .map(|(glob, label)| FileRule {
            glob: glob.to_owned(),
            actions: default_actions(),
            strict: true,
            label: label.to_owned(),
        })
        .collect()
}

fn is_overly_broad_file_glob(glob: &str) -> bool {
    let trimmed = glob.trim().trim_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    trimmed
        .split('/')
        .all(|seg| matches!(seg, "*" | "**" | "." | ""))
}

fn is_overly_broad_exclusion(excl: &str, flavor: OsPathFlavor) -> bool {
    let trimmed = excl.trim();
    if matches!(trimmed, "/" | "~" | "**" | "*" | "." | "..")
        || trimmed.contains(['*', '?', '[', ']'])
    {
        return true;
    }
    let Ok(norm) = normalize_for_glob(trimmed, flavor) else {
        return true;
    };
    if matches!(
        norm.as_str(),
        "/" | "." | ".." | "~" | "/home" | "/users" | "/root" | "/etc" | "/var"
    ) {
        return true;
    }
    if norm.starts_with("../") {
        return true;
    }
    // Windows drive root (`c:/`)
    if flavor == OsPathFlavor::Windows
        && norm.len() == 3
        && norm.ends_with(":/")
        && norm.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return true;
    }
    false
}

impl MaloConfig {
    /// Parses and validates a `malo.toml` string against the strict schema.
    ///
    /// # Errors
    /// Returns an error if TOML parsing fails, unknown fields appear, or bounds are violated.
    pub fn from_toml_str(content: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(content)
            .map_err(|err| MaloError::Config(format!("échec d'analyse TOML : {err}")))?;
        cfg.validate(OsPathFlavor::current())?;
        Ok(cfg)
    }

    /// Loads and validates a `malo.toml` file from disk (rejects symlinks, non-regular files, > 256 KiB).
    /// Note: prefer `malo_os::fs_safe::read_regular_bounded` in Level 3 daemon for `O_NOFOLLOW`.
    ///
    /// # Errors
    /// Returns an error if the file is a symlink, oversized, unreadable, or fails schema validation.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let meta = std::fs::symlink_metadata(path).map_err(|err| {
            MaloError::io(
                format!(
                    "stat de {}",
                    strip_unsafe_display_chars(&path.display().to_string())
                ),
                err,
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(MaloError::SymlinkRejected(path.to_path_buf()));
        }
        if !meta.file_type().is_file() {
            return Err(MaloError::Config(format!(
                "malo.toml doit être un fichier régulier : {}",
                strip_unsafe_display_chars(&path.display().to_string())
            )));
        }
        if meta.len() > MAX_CONFIG_FILE_BYTES {
            return Err(MaloError::Config(format!(
                "malo.toml dépasse la taille maximale ({MAX_CONFIG_FILE_BYTES} octets)"
            )));
        }
        let content = std::fs::read_to_string(path).map_err(|err| {
            MaloError::io(
                format!(
                    "lecture de {}",
                    strip_unsafe_display_chars(&path.display().to_string())
                ),
                err,
            )
        })?;
        Self::from_toml_str(&content)
    }

    /// Serializes the configuration as pretty TOML.
    ///
    /// # Errors
    /// Returns an error if TOML serialization fails.
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|err| MaloError::Serialization {
            context: "malo.toml".to_owned(),
            detail: err.to_string(),
        })
    }

    /// Validates schema version, bounds, globs, exclusions, and SSH hosts.
    ///
    /// # Errors
    /// Returns an error on any invalid, overly broad, duplicate, or out-of-bounds setting.
    pub fn validate(&self, flavor: OsPathFlavor) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(MaloError::Config(format!(
                "schema_version non supporté ({}) : attendu {SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        self.validate_guard(flavor)?;
        self.validate_ssh()?;
        Ok(())
    }

    fn validate_guard(&self, flavor: OsPathFlavor) -> Result<()> {
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&self.guard.timeout_seconds) {
            return Err(MaloError::Config(format!(
                "guard.timeout_seconds ({}) hors bornes [{MIN_TIMEOUT_SECONDS}..={MAX_TIMEOUT_SECONDS}]",
                self.guard.timeout_seconds
            )));
        }
        if self.guard.allow_ttl_seconds > MAX_ALLOW_TTL_SECONDS {
            return Err(MaloError::Config(format!(
                "guard.allow_ttl_seconds ({}) dépasse le plafond ({MAX_ALLOW_TTL_SECONDS})",
                self.guard.allow_ttl_seconds
            )));
        }
        if self.guard.protected_dirs.len() > MAX_RULES_COUNT
            || self.guard.protected_files.len() > MAX_RULES_COUNT
        {
            return Err(MaloError::Config(format!(
                "nombre maximal de règles dépassé ({MAX_RULES_COUNT})"
            )));
        }
        if self.guard.exclusions.len() > MAX_EXCLUSIONS_COUNT {
            return Err(MaloError::Config(format!(
                "nombre maximal d'exclusions dépassé ({MAX_EXCLUSIONS_COUNT})"
            )));
        }

        for dir in &self.guard.protected_dirs {
            validate_path_str(&dir.path, flavor)?;
            if dir.actions.is_empty() {
                return Err(MaloError::Config(format!(
                    "protected_dirs ({}) doit définir au moins une action",
                    strip_unsafe_display_chars(&dir.path)
                )));
            }
        }
        for file in &self.guard.protected_files {
            if file.glob.is_empty() || file.glob.bytes().any(|b| b == 0) {
                return Err(MaloError::Config("glob vide ou contenant NUL".to_owned()));
            }
            if is_overly_broad_file_glob(&file.glob) {
                return Err(MaloError::Config(format!(
                    "glob trop large refusé (risque de blocage global) : '{}'",
                    strip_unsafe_display_chars(&file.glob)
                )));
            }
            Glob::new(&file.glob).map_err(|err| {
                MaloError::Config(format!(
                    "glob invalide '{}' : {err}",
                    strip_unsafe_display_chars(&file.glob)
                ))
            })?;
            if file.actions.is_empty() {
                return Err(MaloError::Config(format!(
                    "protected_files ({}) doit définir au moins une action",
                    strip_unsafe_display_chars(&file.glob)
                )));
            }
        }
        for excl in &self.guard.exclusions {
            validate_path_str(excl, flavor)?;
            if is_overly_broad_exclusion(excl, flavor) {
                return Err(MaloError::Config(format!(
                    "exclusion trop large refusée : '{}'",
                    strip_unsafe_display_chars(excl)
                )));
            }
        }
        Ok(())
    }

    fn validate_ssh(&self) -> Result<()> {
        if !(1..=HARD_MAX_SSH_COMMANDS).contains(&self.ssh.max_commands) {
            return Err(MaloError::Config(format!(
                "ssh.max_commands ({}) hors bornes [1..={HARD_MAX_SSH_COMMANDS}]",
                self.ssh.max_commands
            )));
        }
        if !(1..=HARD_MAX_SSH_TOTAL_CHARS).contains(&self.ssh.max_total_chars) {
            return Err(MaloError::Config(format!(
                "ssh.max_total_chars ({}) hors bornes [1..={HARD_MAX_SSH_TOTAL_CHARS}]",
                self.ssh.max_total_chars
            )));
        }
        if self.ssh.hosts.len() > MAX_HOSTS_COUNT {
            return Err(MaloError::Config(format!(
                "nombre maximal d'hôtes SSH dépassé ({MAX_HOSTS_COUNT})"
            )));
        }
        if self.ssh.prod_readonly_allowlist.len() > MAX_ALLOWLIST_COUNT {
            return Err(MaloError::Config(format!(
                "nombre maximal d'entrées prod_readonly_allowlist dépassé ({MAX_ALLOWLIST_COUNT})"
            )));
        }

        let mut seen_aliases = std::collections::BTreeSet::new();
        for host in &self.ssh.hosts {
            validate_ssh_alias(&host.alias)?;
            validate_ssh_target(&host.target)?;
            if host.tags.len() > 16 {
                return Err(MaloError::Config(format!(
                    "trop de tags sur l'hôte SSH '{}' (max 16)",
                    strip_unsafe_display_chars(&host.alias)
                )));
            }
            for tag in &host.tags {
                validate_ssh_tag(tag)?;
            }
            if host.description.len() > 256 {
                return Err(MaloError::Config(format!(
                    "description trop longue sur l'hôte SSH '{}' (max 256 octets)",
                    strip_unsafe_display_chars(&host.alias)
                )));
            }
            if let Some(ref jump) = host.jump_host {
                validate_ssh_jump_host(jump)?;
            }
            if let Some(ref id_file) = host.identity_file {
                validate_ssh_identity_file(id_file)?;
            }
            if !seen_aliases.insert(host.alias.as_str()) {
                return Err(MaloError::Config(format!(
                    "alias SSH dupliqué : '{}'",
                    strip_unsafe_display_chars(&host.alias)
                )));
            }
        }
        validate_ssh_jump_chains(&self.ssh.hosts)?;
        for allowed in &self.ssh.prod_readonly_allowlist {
            if !is_strict_printable_ascii(allowed) {
                return Err(MaloError::Config(format!(
                    "entrée prod_readonly_allowlist non ASCII imprimable : '{}'",
                    strip_unsafe_display_chars(allowed)
                )));
            }
            validate_single_command(allowed).map_err(|err| {
                MaloError::Config(format!(
                    "entrée prod_readonly_allowlist refusée ('{}') : {err}",
                    strip_unsafe_display_chars(allowed)
                ))
            })?;
            if classify_command_risk(allowed) != RiskLevel::Lecture {
                return Err(MaloError::Config(format!(
                    "entrée prod_readonly_allowlist non lecture-seule ('{}')",
                    strip_unsafe_display_chars(allowed)
                )));
            }
        }
        Ok(())
    }
}

/// Validates an SSH host alias (`[A-Za-z0-9._-]`, no leading `-`).
///
/// # Errors
/// Returns an error if length or characters violate policy.
pub fn validate_ssh_alias(alias: &str) -> Result<()> {
    if alias.is_empty() || alias.len() > 64 {
        return Err(MaloError::Config(
            "alias SSH invalide : longueur attendue 1..=64".to_owned(),
        ));
    }
    let valid = alias
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid || alias.starts_with('-') {
        return Err(MaloError::Config(format!(
            "alias SSH invalide '{}' : caractères [A-Za-z0-9._-] uniquement, sans '-' initial",
            strip_unsafe_display_chars(alias)
        )));
    }
    Ok(())
}

/// Validates an SSH host tag (`[A-Za-z0-9._-]`, 1..=32 chars, no leading `-`).
///
/// # Errors
/// Returns an error if the tag is empty, oversized, or contains disallowed characters.
pub fn validate_ssh_tag(tag: &str) -> Result<()> {
    if tag.is_empty() || tag.len() > 32 {
        return Err(MaloError::Config(
            "tag SSH invalide : longueur attendue 1..=32".to_owned(),
        ));
    }
    let valid = tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid || tag.starts_with('-') {
        return Err(MaloError::Config(format!(
            "tag SSH invalide '{}' : caractères [A-Za-z0-9._-] uniquement",
            strip_unsafe_display_chars(tag)
        )));
    }
    Ok(())
}

/// Validates an SSH `ProxyJump` (`-J`) specification (1..=5 comma-separated aliases or targets).
///
/// # Errors
/// Returns an error if empty, too deep, or any hop fails alias/target validation.
pub fn validate_ssh_jump_host(jump: &str) -> Result<()> {
    let trimmed = jump.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(MaloError::Config(
            "hôte de rebond (-J) vide ou trop long".to_owned(),
        ));
    }
    let hops: Vec<&str> = trimmed.split(',').collect();
    if hops.len() > 5 {
        return Err(MaloError::Config(
            "trop de rebonds SSH (-J) : maximum 5".to_owned(),
        ));
    }
    for hop in hops {
        let h = hop.trim();
        if validate_ssh_alias(h).is_err() {
            validate_ssh_target(h)?;
        }
    }
    Ok(())
}

/// Validates an optional SSH identity file path (`-i`) against option injection and control chars.
///
/// # Errors
/// Returns an error if empty, oversized, starts with `-`, or contains NUL/control characters.
pub fn validate_ssh_identity_file(path: &str) -> Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(MaloError::Config(
            "chemin IdentityFile (-i) vide ou trop long".to_owned(),
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(MaloError::Config(format!(
            "chemin IdentityFile (-i) invalide : '{}'",
            strip_unsafe_display_chars(trimmed)
        )));
    }
    Ok(())
}

fn validate_ssh_jump_chains(hosts: &[SshHost]) -> Result<()> {
    for start in hosts {
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(start.alias.as_str());
        let mut cursor = start.jump_host.as_deref();
        let mut depth = 0_usize;
        while let Some(jump_spec) = cursor {
            depth = depth.saturating_add(1);
            if depth > 5 {
                return Err(MaloError::Config(format!(
                    "chaîne de rebonds SSH trop profonde depuis '{}'",
                    strip_unsafe_display_chars(&start.alias)
                )));
            }
            let next_hop = jump_spec.split(',').next().map_or("", str::trim);
            if !visited.insert(next_hop) {
                return Err(MaloError::Config(format!(
                    "boucle de rebonds SSH (-J) détectée autour de '{}'",
                    strip_unsafe_display_chars(next_hop)
                )));
            }
            cursor = hosts
                .iter()
                .find(|h| h.alias == next_hop)
                .and_then(|h| h.jump_host.as_deref());
        }
    }
    Ok(())
}

/// Validates an SSH host target (`[user@]host[:port]` or `[user@][ipv6][:port]`).
///
/// # Errors
/// Returns an error if format or characters violate policy.
pub fn validate_ssh_target(target: &str) -> Result<()> {
    if target.is_empty() || target.len() > 255 {
        return Err(MaloError::Config(
            "cible SSH invalide : longueur attendue 1..=255".to_owned(),
        ));
    }
    if target.starts_with('-') || target.contains("..") {
        return Err(MaloError::Config(format!(
            "cible SSH invalide '{}'",
            strip_unsafe_display_chars(target)
        )));
    }
    let host_port = match target.split_once('@') {
        Some((u, rest)) => {
            if rest.contains('@')
                || u.is_empty()
                || u.starts_with('-')
                || !u
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(MaloError::Config(format!(
                    "utilisateur SSH invalide dans '{}'",
                    strip_unsafe_display_chars(target)
                )));
            }
            rest
        }
        None => target,
    };
    if host_port.is_empty() || host_port.starts_with('-') {
        return Err(MaloError::Config(format!(
            "hôte SSH invalide dans '{}'",
            strip_unsafe_display_chars(target)
        )));
    }

    let (host, port_opt) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err(MaloError::Config("adresse IPv6 SSH mal fermée".to_owned()));
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(MaloError::Config("adresse IPv6 SSH invalide".to_owned()));
        }
        if rest.is_empty() {
            (ipv6, None)
        } else if let Some(port) = rest.strip_prefix(':') {
            (ipv6, Some(port))
        } else {
            return Err(MaloError::Config(
                "suffixe invalide après ']' IPv6".to_owned(),
            ));
        }
    } else if let Some((h, port)) = host_port.split_once(':') {
        if port.contains(':') {
            return Err(MaloError::Config(format!(
                "cible SSH invalide '{}' : ':' multiples sans crochets IPv6",
                strip_unsafe_display_chars(target)
            )));
        }
        (h, Some(port))
    } else {
        (host_port, None)
    };

    if host.is_empty()
        || (!host_port.starts_with('[')
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
        return Err(MaloError::Config(format!(
            "hôte SSH invalide '{}'",
            strip_unsafe_display_chars(target)
        )));
    }

    if let Some(port) = port_opt {
        let parsed: u16 = port.parse().map_err(|_| {
            MaloError::Config(format!(
                "port SSH invalide dans '{}'",
                strip_unsafe_display_chars(target)
            ))
        })?;
        if parsed == 0 {
            return Err(MaloError::Config("port SSH 0 interdit".to_owned()));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_including_killswitch_path() {
        let toml = r#"
schema_version = 1
security_level = 1

[guard]
killswitch_path = "/etc/hosts"
"#;
        assert!(MaloConfig::from_toml_str(toml).is_err());
    }

    #[test]
    fn rejects_broad_exclusions_and_non_readonly_allowlist() {
        for bad in ["/", "//", "/.", "./", "./.", "..", "../..", "/home", "**"] {
            let mut cfg = MaloConfig::default();
            cfg.guard.exclusions.push(bad.to_owned());
            assert!(
                cfg.validate(OsPathFlavor::Linux).is_err(),
                "aurait dû rejeter : {bad}"
            );
        }
        let mut win_cfg = MaloConfig::default();
        win_cfg.guard.exclusions.push(r"C:\".to_owned());
        assert!(win_cfg.validate(OsPathFlavor::Windows).is_err());

        let mut ssh_cfg = MaloConfig::default();
        ssh_cfg
            .ssh
            .prod_readonly_allowlist
            .push("printenv".to_owned());
        assert!(ssh_cfg.validate(OsPathFlavor::Linux).is_err());
    }

    #[test]
    fn validates_ssh_host_targets() {
        assert!(validate_ssh_target("-oProxyCommand=id").is_err());
        assert!(validate_ssh_target("user@-host").is_err());
        assert!(validate_ssh_target("user@:22").is_err());
        assert!(validate_ssh_target("host:notaport").is_err());
        assert!(validate_ssh_target("a:b:c:d").is_err());
        assert!(validate_ssh_target("user@host;id").is_err());
        assert!(validate_ssh_target("a@b@c").is_err());
        assert!(validate_ssh_target("user@dev.example.invalid:2222").is_ok());
        assert!(validate_ssh_target("user@[::1]:22").is_ok());
    }

    #[test]
    fn strict_defaults_to_true_when_omitted() {
        let toml = r#"
schema_version = 1
security_level = 1

[[guard.protected_dirs]]
path = "./secrets"
"#;
        let cfg = MaloConfig::from_toml_str(toml).ok();
        assert_eq!(
            cfg.as_ref()
                .and_then(|c| c.guard.protected_dirs.first())
                .map(|d| d.strict),
            Some(true)
        );
    }
}
