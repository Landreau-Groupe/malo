use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::config::{
    DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, Environment, HARD_MAX_DEV_SSH_COMMANDS,
    HARD_MAX_DEV_SSH_TOTAL_CHARS, HARD_MAX_SSH_COMMANDS, HARD_MAX_SSH_TOTAL_CHARS,
    MAX_ALLOW_TTL_SECONDS, MAX_CRITICAL_TIMEOUT_SECONDS, MAX_DEV_GRANT_COOLDOWN_SECONDS,
    MAX_TIMEOUT_SECONDS, MIN_DEV_GRANT_COOLDOWN_SECONDS, MIN_TIMEOUT_SECONDS, validate_ssh_alias,
    validate_ssh_target,
};
use crate::error::{MaloError, Result};
use crate::hex::{ct_eq_hex, is_valid_nonce_hex, is_valid_sha256_hex};
use crate::levels::SecurityLevel;
use crate::ssh::RiskLevel;
use crate::vault::{
    SecretKind, validate_env_var_name, validate_secret_name, validate_secret_value,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MAX_IPC_FRAME_BYTES: usize = 65_536;
pub const MAX_JSON_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    FileAccess,
    SshExec,
    /// Only a single, validated read on one exact development alias may offer persistence.
    DevSshRead,
    /// MariaDB diagnostics keep the critical warning, acknowledgement and timer.
    DevSqlRead,
    /// Human-approved PROD SSH execution (opt-in `ssh.allow_prod_approved`, critical red UI,
    /// doubled countdown, mandatory checkbox, strictly zero TTL).
    ProdSshExec,
    /// Human-approved advanced SSH command bypassing the strict lexical filter (opt-in
    /// `ssh.allow_raw_approved`, critical red UI, doubled countdown, mandatory checkbox,
    /// strictly zero TTL; still blocks non-ASCII/ANSI/bidi and opaque encoded payloads).
    RawSshExec,
    /// Human-approved local `sudo -A -k` execution (opt-in `sudo.allow_sudo_approved`, critical
    /// red UI, doubled countdown, mandatory checkbox, strictly zero TTL, blind vault askpass).
    SudoExec,
    /// Non-exec SSH operations (`connect`, `ping`, `cp`, `tunnel`, `copy-id`) whose summary lines
    /// may contain localized French labels or UTF-8 local filenames while still banning ANSI/bidi.
    SshOp,
    VaultExec,
}

impl ApprovalKind {
    #[must_use]
    pub const fn is_critical(self) -> bool {
        matches!(
            self,
            Self::ProdSshExec | Self::RawSshExec | Self::DevSqlRead | Self::SudoExec
        )
    }

    #[must_use]
    pub const fn offers_dev_grant(self) -> bool {
        matches!(self, Self::DevSshRead | Self::DevSqlRead)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Deny,
    AllowOnce,
    AllowTtl,
    /// Separate explicit consent, never interchangeable with a TTL.
    RememberDev,
    /// Explicit human session consent valid strictly until the next OS reboot.
    AllowUntilReboot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub version: u32,
    pub id: String,
    /// Per-request CSPRNG lowercase hex nonce (>= 32 hex chars) bound to the anonymous socketpair.
    pub nonce: String,
    pub kind: ApprovalKind,
    pub target: String,
    pub action: String,
    pub risk: RiskLevel,
    pub caller_pid: u32,
    pub caller_ppid: u32,
    /// Always displayed as untrusted (`argv[0]`/`PR_SET_NAME` spoofable).
    pub caller_cmd_untrusted: String,
    /// Always quarantined as "Déclaration de l'appelant — non vérifiée".
    pub reason_unverified: String,
    pub timeout_seconds: u64,
    pub allow_ttl_seconds: u64,
    /// Minimum spacing in seconds displayed for a rememberable `dev` SSH grant (`0` -> default 60 s).
    #[serde(default)]
    pub dev_grant_cooldown_seconds: u64,
    /// Whether the pop-up offers the explicit "Autoriser jusqu'au redémarrage" session toggle.
    #[serde(default)]
    pub allow_until_reboot: bool,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalResponse {
    pub version: u32,
    pub id: String,
    pub nonce: String,
    pub decision: ApprovalDecision,
    pub human_reason: String,
}

impl ApprovalRequest {
    #[must_use]
    pub fn can_remember_dev(&self) -> bool {
        self.kind.offers_dev_grant()
            && self.action == "ssh [dev]"
            && self.allow_ttl_seconds == 0
            && matches!(self.commands.as_slice(), [one] if crate::ssh_grants::can_remember_command(one, self.kind.is_critical()))
    }

    #[must_use]
    pub const fn effective_dev_grant_cooldown_seconds(&self) -> u64 {
        if self.dev_grant_cooldown_seconds == 0 {
            DEFAULT_DEV_GRANT_COOLDOWN_SECONDS
        } else {
            self.dev_grant_cooldown_seconds
        }
    }
}

impl ApprovalResponse {
    #[must_use]
    pub fn matches_request(&self, req: &ApprovalRequest) -> bool {
        !req.id.is_empty()
            && (self.decision != ApprovalDecision::RememberDev || req.can_remember_dev())
            && (self.decision != ApprovalDecision::AllowUntilReboot || req.allow_until_reboot)
            && is_valid_nonce_hex(&req.nonce)
            && is_valid_nonce_hex(&self.nonce)
            && req.version == IPC_PROTOCOL_VERSION
            && self.version == IPC_PROTOCOL_VERSION
            && self.id == req.id
            && ct_eq_hex(&self.nonce, &req.nonce)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPromptDecision {
    Deny,
    UseOnce,
    SaveAndUse,
}

/// Request sent exclusively over anonymous inherited stdin/stdout pipes to prompt the human
/// to paste a missing secret (password / API key / token) into a masked native window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretPromptRequest {
    pub version: u32,
    pub id: String,
    pub nonce: String,
    pub secret_name: String,
    pub kind: SecretKind,
    pub env_var: String,
    pub allow_save: bool,
    pub allow_use_once: bool,
    pub command_preview: String,
    pub caller_pid: u32,
    pub caller_ppid: u32,
    pub caller_cmd_untrusted: String,
    pub reason_unverified: String,
    pub timeout_seconds: u64,
}

/// Response returned exclusively over anonymous inherited stdout pipe; wipes `secret_value` on Drop
/// and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SecretPromptResponse {
    #[zeroize(skip)]
    pub version: u32,
    #[zeroize(skip)]
    pub id: String,
    #[zeroize(skip)]
    pub nonce: String,
    #[zeroize(skip)]
    pub decision: SecretPromptDecision,
    pub secret_value: String,
    #[zeroize(skip)]
    pub human_reason: String,
}

impl std::fmt::Debug for SecretPromptResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPromptResponse")
            .field("version", &self.version)
            .field("id", &crate::sanitize::strip_unsafe_display_chars(&self.id))
            .field("nonce", &"<redacted>")
            .field("decision", &self.decision)
            .field("secret_value", &"<redacted>")
            .field(
                "human_reason",
                &crate::sanitize::strip_unsafe_display_chars(&self.human_reason),
            )
            .finish()
    }
}

impl SecretPromptResponse {
    #[must_use]
    pub fn matches_request(&self, req: &SecretPromptRequest) -> bool {
        !req.id.is_empty()
            && is_valid_nonce_hex(&req.nonce)
            && is_valid_nonce_hex(&self.nonce)
            && req.version == IPC_PROTOCOL_VERSION
            && self.version == IPC_PROTOCOL_VERSION
            && self.id == req.id
            && ct_eq_hex(&self.nonce, &req.nonce)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshHostPromptDecision {
    Deny,
    SaveHost,
}

/// Request sent exclusively over anonymous inherited stdin/stdout pipes to prompt the human
/// to register an unknown SSH host alias before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostPromptRequest {
    pub version: u32,
    pub id: String,
    pub nonce: String,
    pub alias: String,
    pub suggested_env: Environment,
    pub suggested_target: String,
    pub command_preview: String,
    pub caller_pid: u32,
    pub caller_ppid: u32,
    pub caller_cmd_untrusted: String,
    pub reason_unverified: String,
    pub timeout_seconds: u64,
}

/// Response returned exclusively over anonymous inherited stdout pipe for SSH host registration;
/// wipes `ssh_password` on Drop and redacts `nonce` and `ssh_password` in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshHostPromptResponse {
    #[zeroize(skip)]
    pub version: u32,
    #[zeroize(skip)]
    pub id: String,
    #[zeroize(skip)]
    pub nonce: String,
    #[zeroize(skip)]
    pub decision: SshHostPromptDecision,
    #[zeroize(skip)]
    pub alias: String,
    #[zeroize(skip)]
    pub environment: Environment,
    #[zeroize(skip)]
    pub target: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Optional SSH password sent ONLY over the anonymous inherited pipe to be encrypted
    /// immediately in the Malo vault (NEVER written to `malo.toml`, logs, or argv).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_password: String,
    #[zeroize(skip)]
    pub human_reason: String,
}

impl std::fmt::Debug for SshHostPromptResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshHostPromptResponse")
            .field("version", &self.version)
            .field("id", &crate::sanitize::strip_unsafe_display_chars(&self.id))
            .field("nonce", &"<redacted>")
            .field("decision", &self.decision)
            .field(
                "alias",
                &crate::sanitize::strip_unsafe_display_chars(&self.alias),
            )
            .field("environment", &self.environment)
            .field(
                "target",
                &crate::sanitize::strip_unsafe_display_chars(&self.target),
            )
            .field(
                "identity_file",
                &self
                    .identity_file
                    .as_deref()
                    .map(crate::sanitize::strip_unsafe_display_chars),
            )
            .field("ssh_password", &"<redacted>")
            .field(
                "human_reason",
                &crate::sanitize::strip_unsafe_display_chars(&self.human_reason),
            )
            .finish()
    }
}

impl SshHostPromptResponse {
    #[must_use]
    pub fn matches_request(&self, req: &SshHostPromptRequest) -> bool {
        !req.id.is_empty()
            && is_valid_nonce_hex(&req.nonce)
            && is_valid_nonce_hex(&self.nonce)
            && req.version == IPC_PROTOCOL_VERSION
            && self.version == IPC_PROTOCOL_VERSION
            && self.id == req.id
            && ct_eq_hex(&self.nonce, &req.nonce)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcMessage {
    Ping {
        version: u32,
    },
    Pong {
        version: u32,
        security_level: SecurityLevel,
        pid: u32,
    },
    StatusRequest {
        version: u32,
    },
    StatusResponse {
        version: u32,
        security_level: SecurityLevel,
        daemon_running: bool,
        rules_count: usize,
        audit_head: String,
        killswitch_active: bool,
    },
    ReloadConfig {
        version: u32,
    },
    Ack {
        version: u32,
        ok: bool,
        message: String,
    },
    /// Transmitted ONLY over an anonymous inherited `socketpair` / anonymous pipe!
    ApprovalRequest(Box<ApprovalRequest>),
    /// Strictly forbidden on any filesystem-exposed IPC socket.
    ApprovalResponse(ApprovalResponse),
    /// Transmitted ONLY over an anonymous inherited pipe for missing-secret prompts!
    SecretPromptRequest(Box<SecretPromptRequest>),
    /// Strictly forbidden on any filesystem-exposed IPC socket (carries pasted secret).
    SecretPromptResponse(Box<SecretPromptResponse>),
    /// Transmitted ONLY over an anonymous inherited pipe for unknown SSH host registration!
    SshHostPromptRequest(Box<SshHostPromptRequest>),
    /// Strictly forbidden on any filesystem-exposed IPC socket.
    SshHostPromptResponse(Box<SshHostPromptResponse>),
}

impl IpcMessage {
    /// Returns true for messages that must NEVER be accepted on a filesystem socket/named pipe.
    #[must_use]
    pub const fn is_forbidden_on_fs_socket(&self) -> bool {
        matches!(
            self,
            Self::ApprovalResponse(_)
                | Self::ApprovalRequest(_)
                | Self::SecretPromptRequest(_)
                | Self::SecretPromptResponse(_)
                | Self::SshHostPromptRequest(_)
                | Self::SshHostPromptResponse(_)
        )
    }

    #[must_use]
    pub const fn version(&self) -> u32 {
        match self {
            Self::Ping { version }
            | Self::Pong { version, .. }
            | Self::StatusRequest { version }
            | Self::StatusResponse { version, .. }
            | Self::ReloadConfig { version }
            | Self::Ack { version, .. } => *version,
            Self::ApprovalRequest(req) => req.version,
            Self::ApprovalResponse(resp) => resp.version,
            Self::SecretPromptRequest(req) => req.version,
            Self::SecretPromptResponse(resp) => resp.version,
            Self::SshHostPromptRequest(req) => req.version,
            Self::SshHostPromptResponse(resp) => resp.version,
        }
    }
}

/// Encodes a message into a length-prefixed frame (`u32` big-endian + UTF-8 JSON).
///
/// # Errors
/// Returns an error if serialization fails or payload size exceeds `MAX_IPC_FRAME_BYTES`.
pub fn encode_frame(msg: &IpcMessage) -> Result<Vec<u8>> {
    if msg.version() != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(format!(
            "version IPC non supportée à l'encodage ({})",
            msg.version()
        )));
    }
    let payload =
        Zeroizing::new(
            serde_json::to_vec(msg).map_err(|err| MaloError::Serialization {
                context: "encodage trame IPC".to_owned(),
                detail: err.to_string(),
            })?,
        );
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(MaloError::Ipc(format!(
            "taille de trame hors bornes ({} octets, max {MAX_IPC_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| MaloError::Ipc("taille de trame invalide".to_owned()))?;
    let mut frame = Vec::with_capacity(4_usize.saturating_add(payload.len()));
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Validates JSON nesting depth and rejects duplicate object keys before deserializing.
fn check_json_structure(bytes: &[u8]) -> Result<()> {
    let mut depth = 0_usize;
    let mut key_sets: Vec<Option<BTreeSet<Vec<u8>>>> = Vec::new();
    let mut expect_key: Vec<bool> = Vec::new();
    let mut i = 0_usize;

    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                let start = i.saturating_add(1);
                let mut j = start;
                let mut escaped = false;
                let closed = loop {
                    let Some(&sb) = bytes.get(j) else {
                        break false;
                    };
                    if escaped {
                        escaped = false;
                    } else if sb == b'\\' {
                        escaped = true;
                    } else if sb == b'"' {
                        break true;
                    }
                    j = j.saturating_add(1);
                };
                if !closed {
                    return Err(MaloError::Ipc("chaîne JSON non fermée".to_owned()));
                }
                if expect_key.last().copied() == Some(true) {
                    let raw_key = bytes.get(start..j).unwrap_or(&[]);
                    // Reject backslash escapes in JSON object keys to prevent `\u0069` duplicate-key bypasses.
                    if raw_key.contains(&b'\\') {
                        return Err(MaloError::Ipc(
                            "échappement interdit dans une clé JSON IPC".to_owned(),
                        ));
                    }
                    if let Some(Some(set)) = key_sets.last_mut()
                        && !set.insert(raw_key.to_vec())
                    {
                        return Err(MaloError::Ipc("clé JSON dupliquée refusée".to_owned()));
                    }
                    if let Some(flag) = expect_key.last_mut() {
                        *flag = false;
                    }
                }
                i = j.saturating_add(1);
            }
            b'{' => {
                depth = depth.saturating_add(1);
                if depth > MAX_JSON_DEPTH {
                    return Err(MaloError::Ipc(format!(
                        "profondeur JSON excessive (> {MAX_JSON_DEPTH})"
                    )));
                }
                key_sets.push(Some(BTreeSet::new()));
                expect_key.push(true);
                i = i.saturating_add(1);
            }
            b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_JSON_DEPTH {
                    return Err(MaloError::Ipc(format!(
                        "profondeur JSON excessive (> {MAX_JSON_DEPTH})"
                    )));
                }
                key_sets.push(None);
                expect_key.push(false);
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                let _ = key_sets.pop();
                let _ = expect_key.pop();
                i = i.saturating_add(1);
            }
            b',' => {
                if matches!(key_sets.last(), Some(Some(_)))
                    && let Some(flag) = expect_key.last_mut()
                {
                    *flag = true;
                }
                i = i.saturating_add(1);
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Decodes and validates an IPC JSON payload (without the 4-byte length prefix).
///
/// # Errors
/// Returns an error if empty, oversized, deeply nested, containing duplicate keys, malformed,
/// using an unsupported version, or violating message field bounds.
pub fn decode_payload(payload: &[u8]) -> Result<IpcMessage> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(MaloError::Ipc(format!(
            "taille de payload IPC refusée ({} octets)",
            payload.len()
        )));
    }
    check_json_structure(payload)?;
    let msg: IpcMessage = serde_json::from_slice(payload)
        .map_err(|err| MaloError::Ipc(format!("message IPC JSON invalide : {err}")))?;
    if msg.version() != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(format!(
            "version IPC non supportée ({})",
            msg.version()
        )));
    }
    validate_message_bounds(&msg)?;
    Ok(msg)
}

fn validate_ipc_id(id: &str, ctx: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(MaloError::Ipc(format!(
            "id {ctx} invalide (caractères [A-Za-z0-9._:-] requis, 1..=128 octets)"
        )));
    }
    Ok(())
}

fn validate_safe_ipc_text(text: &str, ctx: &str) -> Result<()> {
    if text
        .chars()
        .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
    {
        return Err(MaloError::Ipc(format!(
            "caractère de contrôle/ANSI/Unicode invisible interdit dans {ctx}"
        )));
    }
    Ok(())
}

fn validate_message_bounds(msg: &IpcMessage) -> Result<()> {
    match msg {
        IpcMessage::StatusResponse { audit_head, .. }
            if !audit_head.is_empty() && !is_valid_sha256_hex(audit_head) =>
        {
            Err(MaloError::Ipc(
                "audit_head invalide dans StatusResponse".to_owned(),
            ))
        }
        IpcMessage::Ack { message, .. } => validate_safe_ipc_text(message, "message dans Ack"),
        IpcMessage::ApprovalRequest(req) => validate_approval_request(req),
        IpcMessage::ApprovalResponse(resp) => {
            validate_ipc_id(&resp.id, "ApprovalResponse")?;
            if !is_valid_nonce_hex(&resp.nonce) {
                return Err(MaloError::Ipc(
                    "nonce invalide dans ApprovalResponse".to_owned(),
                ));
            }
            validate_safe_ipc_text(&resp.human_reason, "human_reason dans ApprovalResponse")?;
            Ok(())
        }
        IpcMessage::SecretPromptRequest(req) => validate_secret_prompt_request(req),
        IpcMessage::SecretPromptResponse(resp) => {
            validate_ipc_id(&resp.id, "SecretPromptResponse")?;
            if !is_valid_nonce_hex(&resp.nonce) {
                return Err(MaloError::Ipc(
                    "nonce invalide dans SecretPromptResponse".to_owned(),
                ));
            }
            validate_safe_ipc_text(&resp.human_reason, "human_reason dans SecretPromptResponse")?;
            if resp.decision == SecretPromptDecision::Deny {
                if !resp.secret_value.is_empty() {
                    return Err(MaloError::Ipc(
                        "secret_value non vide interdit sur décision Deny".to_owned(),
                    ));
                }
            } else {
                validate_secret_value(&resp.secret_value)
                    .map_err(|err| MaloError::Ipc(err.to_string()))?;
            }
            Ok(())
        }
        IpcMessage::SshHostPromptRequest(req) => validate_ssh_host_prompt_request(req),
        IpcMessage::SshHostPromptResponse(resp) => {
            validate_ipc_id(&resp.id, "SshHostPromptResponse")?;
            if !is_valid_nonce_hex(&resp.nonce) {
                return Err(MaloError::Ipc(
                    "nonce invalide dans SshHostPromptResponse".to_owned(),
                ));
            }
            validate_safe_ipc_text(
                &resp.human_reason,
                "human_reason dans SshHostPromptResponse",
            )?;
            if resp.decision == SshHostPromptDecision::Deny {
                if !resp.target.is_empty()
                    || resp.identity_file.is_some()
                    || !resp.ssh_password.is_empty()
                {
                    return Err(MaloError::Ipc(
                        "champs target/identity_file/ssh_password non vides interdits sur décision Deny"
                            .to_owned(),
                    ));
                }
            } else {
                validate_ssh_alias(&resp.alias).map_err(|err| MaloError::Ipc(err.to_string()))?;
                validate_ssh_target(&resp.target).map_err(|err| MaloError::Ipc(err.to_string()))?;
                if let Some(ref id_file) = resp.identity_file {
                    crate::config::validate_ssh_identity_file(id_file)
                        .map_err(|err| MaloError::Ipc(err.to_string()))?;
                }
                if !resp.ssh_password.is_empty() {
                    validate_secret_value(&resp.ssh_password)
                        .map_err(|err| MaloError::Ipc(err.to_string()))?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validates every authoritative field of `ApprovalRequest`.
///
/// # Errors
/// Returns `MaloError::Ipc` if any field violates bounds or contains control/ANSI/bidi chars.
pub fn validate_approval_request(req: &ApprovalRequest) -> Result<()> {
    if req.version != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(
            "version ApprovalRequest invalide".to_owned(),
        ));
    }
    validate_ipc_id(&req.id, "ApprovalRequest")?;
    if !is_valid_nonce_hex(&req.nonce) {
        return Err(MaloError::Ipc(
            "nonce CSPRNG invalide dans ApprovalRequest".to_owned(),
        ));
    }
    let max_timeout = if req.kind.is_critical() {
        MAX_CRITICAL_TIMEOUT_SECONDS
    } else {
        MAX_TIMEOUT_SECONDS
    };
    if !(MIN_TIMEOUT_SECONDS..=max_timeout).contains(&req.timeout_seconds) {
        return Err(MaloError::Ipc(
            "timeout_seconds hors bornes dans ApprovalRequest".to_owned(),
        ));
    }
    if req.kind.offers_dev_grant() && !req.can_remember_dev() {
        return Err(MaloError::Ipc(
            "hors périmètre de mémorisation SSH dev".into(),
        ));
    }
    if req.kind.is_critical() && req.allow_ttl_seconds != 0 {
        return Err(MaloError::Ipc(
            "allow_ttl_seconds doit être 0 pour une action critique (PROD/SUDO)".to_owned(),
        ));
    }
    if req.allow_ttl_seconds > MAX_ALLOW_TTL_SECONDS {
        return Err(MaloError::Ipc(
            "allow_ttl_seconds hors bornes dans ApprovalRequest".to_owned(),
        ));
    }
    if req.dev_grant_cooldown_seconds != 0
        && !(MIN_DEV_GRANT_COOLDOWN_SECONDS..=MAX_DEV_GRANT_COOLDOWN_SECONDS)
            .contains(&req.dev_grant_cooldown_seconds)
    {
        return Err(MaloError::Ipc(
            "dev_grant_cooldown_seconds hors bornes dans ApprovalRequest".to_owned(),
        ));
    }
    if matches!(
        req.kind,
        ApprovalKind::SshExec
            | ApprovalKind::DevSshRead
            | ApprovalKind::DevSqlRead
            | ApprovalKind::ProdSshExec
            | ApprovalKind::RawSshExec
            | ApprovalKind::SudoExec
            | ApprovalKind::SshOp
            | ApprovalKind::VaultExec
    ) && req.commands.is_empty()
    {
        return Err(MaloError::Ipc(
            "commands vide interdit dans ApprovalRequest pour une exécution SSH/SUDO/Vault"
                .to_owned(),
        ));
    }
    let is_dev_ssh = matches!(
        req.kind,
        ApprovalKind::SshExec
            | ApprovalKind::RawSshExec
            | ApprovalKind::DevSshRead
            | ApprovalKind::DevSqlRead
    ) && req.action == "ssh [dev]";
    let max_cmds = if is_dev_ssh {
        HARD_MAX_DEV_SSH_COMMANDS
    } else {
        HARD_MAX_SSH_COMMANDS
    };
    if req.commands.len() > max_cmds {
        return Err(MaloError::Ipc(
            "trop de commandes dans ApprovalRequest".to_owned(),
        ));
    }
    if req.target.is_empty()
        || req.target.len() > 4_096
        || req.action.is_empty()
        || req.action.len() > 128
    {
        return Err(MaloError::Ipc(
            "target ou action hors bornes dans ApprovalRequest".to_owned(),
        ));
    }
    for field in [req.target.as_str(), req.action.as_str()] {
        validate_safe_ipc_text(field, "target/action")?;
    }
    for field in [
        req.caller_cmd_untrusted.as_str(),
        req.reason_unverified.as_str(),
    ] {
        validate_safe_ipc_text(field, "caller_cmd_untrusted/reason_unverified")?;
    }
    validate_approval_commands(req)
}

fn validate_approval_commands(req: &ApprovalRequest) -> Result<()> {
    let total_cmd_bytes: usize = req.commands.iter().map(String::len).sum();
    let is_dev_ssh = matches!(
        req.kind,
        ApprovalKind::SshExec
            | ApprovalKind::RawSshExec
            | ApprovalKind::DevSshRead
            | ApprovalKind::DevSqlRead
    ) && req.action == "ssh [dev]";
    let max_total_bytes = if is_dev_ssh {
        HARD_MAX_DEV_SSH_TOTAL_CHARS
    } else {
        HARD_MAX_SSH_TOTAL_CHARS
    };
    if matches!(
        req.kind,
        ApprovalKind::SshExec
            | ApprovalKind::DevSshRead
            | ApprovalKind::DevSqlRead
            | ApprovalKind::ProdSshExec
            | ApprovalKind::RawSshExec
            | ApprovalKind::SudoExec
            | ApprovalKind::SshOp
    ) && total_cmd_bytes > max_total_bytes
    {
        return Err(MaloError::Ipc(
            "longueur cumulée des commandes SSH/SUDO dépassée dans ApprovalRequest".to_owned(),
        ));
    }
    if req.kind == ApprovalKind::VaultExec
        && total_cmd_bytes > crate::vault::MAX_EXEC_TOTAL_CMD_BYTES
    {
        return Err(MaloError::Ipc(
            "longueur cumulée des commandes Vault dépassée dans ApprovalRequest".to_owned(),
        ));
    }
    for cmd in &req.commands {
        if cmd.is_empty()
            || cmd.len() > max_total_bytes
            || cmd
                .chars()
                .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
        {
            return Err(MaloError::Ipc(
                "commande invalide ou contenant des caractères cachés dans ApprovalRequest"
                    .to_owned(),
            ));
        }
        if matches!(
            req.kind,
            ApprovalKind::SshExec
                | ApprovalKind::DevSshRead
                | ApprovalKind::DevSqlRead
                | ApprovalKind::ProdSshExec
                | ApprovalKind::RawSshExec
                | ApprovalKind::SudoExec
        ) && !crate::sanitize::is_strict_printable_ascii(cmd)
        {
            return Err(MaloError::Ipc(
                "commande SSH/SUDO non ASCII imprimable refusée dans ApprovalRequest".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates every authoritative field of `SecretPromptRequest` against injection/bounds.
///
/// # Errors
/// Returns `MaloError::Ipc` if any field fails validation.
pub fn validate_secret_prompt_request(req: &SecretPromptRequest) -> Result<()> {
    if req.version != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(
            "version SecretPromptRequest invalide".to_owned(),
        ));
    }
    validate_ipc_id(&req.id, "SecretPromptRequest")?;
    if !is_valid_nonce_hex(&req.nonce) {
        return Err(MaloError::Ipc(
            "nonce invalide dans SecretPromptRequest".to_owned(),
        ));
    }
    validate_secret_name(&req.secret_name).map_err(|err| MaloError::Ipc(err.to_string()))?;
    validate_env_var_name(&req.env_var).map_err(|err| MaloError::Ipc(err.to_string()))?;
    if !req.allow_save && !req.allow_use_once {
        return Err(MaloError::Ipc(
            "SecretPromptRequest sans aucune option d'acceptation".to_owned(),
        ));
    }
    if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&req.timeout_seconds) {
        return Err(MaloError::Ipc(
            "timeout_seconds hors bornes dans SecretPromptRequest".to_owned(),
        ));
    }
    if req.command_preview.len() > crate::vault::MAX_EXEC_TOTAL_CMD_BYTES
        || req
            .command_preview
            .chars()
            .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
    {
        return Err(MaloError::Ipc(
            "aperçu commande invalide ou contenant des caractères cachés dans SecretPromptRequest"
                .to_owned(),
        ));
    }
    for field in [
        req.caller_cmd_untrusted.as_str(),
        req.reason_unverified.as_str(),
    ] {
        if field
            .chars()
            .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
        {
            return Err(MaloError::Ipc(
                "caractère de contrôle/ANSI/Unicode invisible interdit dans caller_cmd_untrusted/reason_unverified de SecretPromptRequest"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates every authoritative field of `SshHostPromptRequest` against injection/bounds.
///
/// # Errors
/// Returns `MaloError::Ipc` if any field fails validation.
pub fn validate_ssh_host_prompt_request(req: &SshHostPromptRequest) -> Result<()> {
    if req.version != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(
            "version SshHostPromptRequest invalide".to_owned(),
        ));
    }
    validate_ipc_id(&req.id, "SshHostPromptRequest")?;
    if !is_valid_nonce_hex(&req.nonce) {
        return Err(MaloError::Ipc(
            "nonce invalide dans SshHostPromptRequest".to_owned(),
        ));
    }
    validate_ssh_alias(&req.alias).map_err(|err| MaloError::Ipc(err.to_string()))?;
    if !req.suggested_target.is_empty() {
        validate_ssh_target(&req.suggested_target)
            .map_err(|err| MaloError::Ipc(err.to_string()))?;
    }
    if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&req.timeout_seconds) {
        return Err(MaloError::Ipc(
            "timeout_seconds hors bornes dans SshHostPromptRequest".to_owned(),
        ));
    }
    if req.command_preview.len() > HARD_MAX_SSH_TOTAL_CHARS
        || req
            .command_preview
            .chars()
            .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
    {
        return Err(MaloError::Ipc(
            "aperçu commande invalide ou contenant des caractères cachés dans SshHostPromptRequest"
                .to_owned(),
        ));
    }
    for field in [
        req.caller_cmd_untrusted.as_str(),
        req.reason_unverified.as_str(),
    ] {
        if field
            .chars()
            .any(|c| c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c))
        {
            return Err(MaloError::Ipc(
                "caractère de contrôle/ANSI/Unicode invisible interdit dans caller_cmd_untrusted/reason_unverified de SshHostPromptRequest"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
    const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn roundtrips_ping_and_rejects_unknown_fields_and_duplicates() -> TestResult {
        let frame = encode_frame(&IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        })?;
        let payload = frame.get(4..).unwrap_or(&[]);
        assert!(matches!(
            decode_payload(payload)?,
            IpcMessage::Ping { version: 1 }
        ));

        assert!(decode_payload(br#"{"type":"ping","version":1,"extra":true}"#).is_err());
        assert!(decode_payload(br#"{"type":"ping","version":2,"version":1}"#).is_err());
        assert!(decode_payload(br#"{"type":"ping","version":2,"vers\u0069on":1}"#).is_err());
        Ok(())
    }

    #[test]
    fn validates_approval_nonce_bounds_and_version() -> TestResult {
        let req = ApprovalRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "req-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            kind: ApprovalKind::FileAccess,
            target: "/vault/.env".to_owned(),
            action: "read".to_owned(),
            risk: RiskLevel::Dangereux,
            caller_pid: 42,
            caller_ppid: 1,
            caller_cmd_untrusted: "cat".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 30,
            allow_ttl_seconds: 0,
            dev_grant_cooldown_seconds: 0,
            allow_until_reboot: false,
            commands: Vec::new(),
        };
        let ok_resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "req-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        };
        assert!(ok_resp.matches_request(&req));
        assert!(IpcMessage::ApprovalResponse(ok_resp.clone()).is_forbidden_on_fs_socket());

        let mut empty_nonce = ok_resp.clone();
        empty_nonce.nonce = String::new();
        let mut empty_req = req.clone();
        empty_req.nonce = String::new();
        assert!(!empty_nonce.matches_request(&empty_req));

        let mut bad_req = req;
        bad_req.timeout_seconds = u64::MAX;
        let bad_bytes = serde_json::to_vec(&IpcMessage::ApprovalRequest(Box::new(bad_req)))?;
        assert!(decode_payload(&bad_bytes).is_err());
        Ok(())
    }

    #[test]
    fn rejects_empty_oversized_and_deep_json() {
        assert!(decode_payload(b"").is_err());
        let deep = format!("{}1{}", "[".repeat(12), "]".repeat(12));
        assert!(decode_payload(deep.as_bytes()).is_err());
        let big = vec![b'a'; MAX_IPC_FRAME_BYTES + 1];
        assert!(decode_payload(&big).is_err());
    }

    #[test]
    fn validates_secret_prompt_messages_and_redacts_debug() -> TestResult {
        let req = SecretPromptRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "sec-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            secret_name: "stripe-dev".to_owned(),
            kind: SecretKind::ApiKey,
            env_var: "STRIPE_DEV".to_owned(),
            allow_save: true,
            allow_use_once: true,
            command_preview: "curl https://api.example.invalid".to_owned(),
            caller_pid: 42,
            caller_ppid: 1,
            caller_cmd_untrusted: "malo vault".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 30,
        };
        assert!(IpcMessage::SecretPromptRequest(Box::new(req.clone())).is_forbidden_on_fs_socket());
        let frame = encode_frame(&IpcMessage::SecretPromptRequest(Box::new(req.clone())))?;
        let decoded = decode_payload(frame.get(4..).unwrap_or(&[]))?;
        assert!(matches!(decoded, IpcMessage::SecretPromptRequest(_)));

        let resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "sec-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: SecretPromptDecision::UseOnce,
            secret_value: "sk_secret_NeverShowInDebug!".to_owned(),
            human_reason: String::new(),
        };
        assert!(resp.matches_request(&req));
        assert!(
            IpcMessage::SecretPromptResponse(Box::new(resp.clone())).is_forbidden_on_fs_socket()
        );
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("sk_secret_NeverShowInDebug!"));
        assert!(!dbg.contains(VALID_NONCE));
        assert!(dbg.contains("<redacted>"));

        let mut bad_deny = resp;
        bad_deny.decision = SecretPromptDecision::Deny;
        let bad_deny_bytes =
            serde_json::to_vec(&IpcMessage::SecretPromptResponse(Box::new(bad_deny)))?;
        assert!(decode_payload(&bad_deny_bytes).is_err());

        let mut bad_req = req.clone();
        bad_req.env_var = "LD_PRELOAD".to_owned();
        assert!(validate_secret_prompt_request(&bad_req).is_err());

        let mut oversized = req;
        oversized.command_preview = "a".repeat(crate::vault::MAX_EXEC_TOTAL_CMD_BYTES + 1);
        assert!(validate_secret_prompt_request(&oversized).is_err());
        Ok(())
    }

    #[test]
    fn validates_ssh_host_prompt_messages_and_forbids_on_fs_socket() -> TestResult {
        let req = SshHostPromptRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "ssh-host-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            alias: "dev-api".to_owned(),
            suggested_env: Environment::Dev,
            suggested_target: "deploy@dev.example.invalid:2222".to_owned(),
            command_preview: "uptime && df -h".to_owned(),
            caller_pid: 99,
            caller_ppid: 1,
            caller_cmd_untrusted: "malo ssh exec".to_owned(),
            reason_unverified: "Enregistrer hôte dev".to_owned(),
            timeout_seconds: 60,
        };
        assert!(
            IpcMessage::SshHostPromptRequest(Box::new(req.clone())).is_forbidden_on_fs_socket()
        );
        let frame = encode_frame(&IpcMessage::SshHostPromptRequest(Box::new(req.clone())))?;
        let decoded = decode_payload(frame.get(4..).unwrap_or(&[]))?;
        assert!(matches!(decoded, IpcMessage::SshHostPromptRequest(_)));

        let synth_pw = ["synth_pw_", "DebugRedacted"].concat();
        let resp = SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "ssh-host-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: SshHostPromptDecision::SaveHost,
            alias: "dev-api".to_owned(),
            environment: Environment::Dev,
            target: "deploy@dev.example.invalid:2222".to_owned(),
            identity_file: Some("~/.ssh/id_ed25519".to_owned()),
            ssh_password: synth_pw.clone(),
            human_reason: String::new(),
        };
        assert!(resp.matches_request(&req));
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains(&synth_pw));
        assert!(!dbg.contains(VALID_NONCE));
        assert!(dbg.contains("<redacted>"));
        assert!(
            IpcMessage::SshHostPromptResponse(Box::new(resp.clone())).is_forbidden_on_fs_socket()
        );

        let mut bad_deny = resp;
        bad_deny.decision = SshHostPromptDecision::Deny;
        let bad_bytes = serde_json::to_vec(&IpcMessage::SshHostPromptResponse(Box::new(bad_deny)))?;
        assert!(decode_payload(&bad_bytes).is_err());

        let mut bad_target = req;
        bad_target.suggested_target = "-oProxyCommand=id".to_owned();
        assert!(validate_ssh_host_prompt_request(&bad_target).is_err());
        Ok(())
    }

    #[test]
    fn validates_critical_approval_requests_zero_ttl_and_doubled_timeout() -> TestResult {
        for kind in [
            ApprovalKind::ProdSshExec,
            ApprovalKind::RawSshExec,
            ApprovalKind::SudoExec,
        ] {
            let ok_req = ApprovalRequest {
                version: IPC_PROTOCOL_VERSION,
                id: "crit-1".to_owned(),
                nonce: VALID_NONCE.to_owned(),
                kind,
                target: "prod-or-sudo".to_owned(),
                action: "exec".to_owned(),
                risk: RiskLevel::Dangereux,
                caller_pid: 42,
                caller_ppid: 1,
                caller_cmd_untrusted: "malo".to_owned(),
                reason_unverified: "test critique".to_owned(),
                timeout_seconds: MAX_CRITICAL_TIMEOUT_SECONDS,
                allow_ttl_seconds: 0,
                dev_grant_cooldown_seconds: 0,
                allow_until_reboot: false,
                commands: vec!["systemctl status malo-guard.service".to_owned()],
            };
            assert!(ok_req.kind.is_critical());
            let frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(ok_req.clone())))?;
            assert!(decode_payload(frame.get(4..).unwrap_or(&[])).is_ok());

            let mut with_ttl = ok_req.clone();
            with_ttl.allow_ttl_seconds = 60;
            assert!(validate_approval_request(&with_ttl).is_err());

            let mut too_long = ok_req.clone();
            too_long.timeout_seconds = MAX_CRITICAL_TIMEOUT_SECONDS + 1;
            assert!(validate_approval_request(&too_long).is_err());

            let mut empty_cmds = ok_req.clone();
            empty_cmds.commands.clear();
            assert!(validate_approval_request(&empty_cmds).is_err());

            let mut non_ascii = ok_req;
            non_ascii.commands = vec!["echo café".to_owned()];
            assert!(validate_approval_request(&non_ascii).is_err());
        }
        Ok(())
    }
}
