use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::config::{
    HARD_MAX_SSH_COMMANDS, MAX_ALLOW_TTL_SECONDS, MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS,
};
use crate::error::{MaloError, Result};
use crate::hex::{ct_eq_hex, is_valid_nonce_hex, is_valid_sha256_hex};
use crate::levels::SecurityLevel;
use crate::ssh::RiskLevel;

pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const MAX_IPC_FRAME_BYTES: usize = 65_536;
pub const MAX_JSON_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    FileAccess,
    SshExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Deny,
    AllowOnce,
    AllowTtl,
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

impl ApprovalResponse {
    #[must_use]
    pub fn matches_request(&self, req: &ApprovalRequest) -> bool {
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
}

impl IpcMessage {
    /// Returns true for messages that must NEVER be accepted on a filesystem socket/named pipe.
    #[must_use]
    pub const fn is_forbidden_on_fs_socket(&self) -> bool {
        matches!(self, Self::ApprovalResponse(_) | Self::ApprovalRequest(_))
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
    let payload = serde_json::to_vec(msg).map_err(|err| MaloError::Serialization {
        context: "encodage trame IPC".to_owned(),
        detail: err.to_string(),
    })?;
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

fn validate_message_bounds(msg: &IpcMessage) -> Result<()> {
    match msg {
        IpcMessage::StatusResponse { audit_head, .. } if !is_valid_sha256_hex(audit_head) => {
            Err(MaloError::Ipc(
                "audit_head invalide dans StatusResponse".to_owned(),
            ))
        }
        IpcMessage::ApprovalRequest(req) => {
            if req.id.is_empty() || req.id.len() > 128 {
                return Err(MaloError::Ipc("id ApprovalRequest invalide".to_owned()));
            }
            if !is_valid_nonce_hex(&req.nonce) {
                return Err(MaloError::Ipc(
                    "nonce CSPRNG invalide dans ApprovalRequest".to_owned(),
                ));
            }
            if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&req.timeout_seconds) {
                return Err(MaloError::Ipc(
                    "timeout_seconds hors bornes dans ApprovalRequest".to_owned(),
                ));
            }
            if req.allow_ttl_seconds > MAX_ALLOW_TTL_SECONDS {
                return Err(MaloError::Ipc(
                    "allow_ttl_seconds hors bornes dans ApprovalRequest".to_owned(),
                ));
            }
            if req.commands.len() > HARD_MAX_SSH_COMMANDS {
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
            // Reject ANSI/control/bidi characters in authoritative approval fields so display
            // sanitization can never silently truncate what the operator thinks they approve.
            for field in [req.target.as_str(), req.action.as_str()] {
                if field.chars().any(|c| {
                    c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c)
                }) {
                    return Err(MaloError::Ipc(
                        "caractère de contrôle/ANSI/Unicode invisible interdit dans target/action"
                            .to_owned(),
                    ));
                }
            }
            for cmd in &req.commands {
                if cmd.is_empty()
                    || cmd.len() > 1_000
                    || cmd.chars().any(|c| {
                        c == '\u{001B}' || crate::sanitize::is_dangerous_unicode(c)
                    })
                {
                    return Err(MaloError::Ipc(
                        "commande invalide ou contenant des caractères cachés dans ApprovalRequest"
                            .to_owned(),
                    ));
                }
                if req.kind == ApprovalKind::SshExec
                    && !crate::sanitize::is_strict_printable_ascii(cmd)
                {
                    return Err(MaloError::Ipc(
                        "commande SSH non ASCII imprimable refusée dans ApprovalRequest"
                            .to_owned(),
                    ));
                }
            }
            Ok(())
        }
        IpcMessage::ApprovalResponse(resp) => {
            if resp.id.is_empty() || resp.id.len() > 128 {
                return Err(MaloError::Ipc("id ApprovalResponse invalide".to_owned()));
            }
            if !is_valid_nonce_hex(&resp.nonce) {
                return Err(MaloError::Ipc(
                    "nonce invalide dans ApprovalResponse".to_owned(),
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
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
}
