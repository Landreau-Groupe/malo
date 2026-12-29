use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::{MaloError, Result};
use crate::hex::{ct_eq_hex, is_valid_sha256_hex, sha256_hex_pair};
use crate::sanitize::{push_csv_safe_cell, sanitize_log_field};
use crate::time::now_rfc3339;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_AUDIT_FILE_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB rotation threshold
const MAX_TARGET_BYTES: usize = 1_024;
const MAX_ACTOR_BYTES: usize = 256;
const MAX_DETAIL_BYTES: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditCategory {
    Guard,
    Ssh,
    Vault,
    Level,
    Check,
    Init,
    System,
}

impl AuditCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Ssh => "ssh",
            Self::Vault => "vault",
            Self::Level => "level",
            Self::Check => "check",
            Self::Init => "init",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditDecision {
    Allow,
    Deny,
    Alert,
    Info,
}

impl AuditDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Alert => "alert",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditRisk {
    Low,
    Medium,
    High,
}

impl AuditRisk {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Canonical ordered struct hashed into `entry_hash`.
#[derive(Debug, Clone, Serialize)]
struct AuditPayload<'a> {
    seq: u64,
    timestamp: &'a str,
    category: AuditCategory,
    action: &'a str,
    decision: AuditDecision,
    target: &'a str,
    actor: &'a str,
    risk: AuditRisk,
    detail: &'a str,
    prev_hash: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub category: AuditCategory,
    pub action: String,
    pub decision: AuditDecision,
    pub target: String,
    pub actor: String,
    pub risk: AuditRisk,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditVerifyReport {
    pub ok: bool,
    pub entries_checked: usize,
    pub head_hash: String,
    pub error_line: Option<usize>,
    pub reason: Option<String>,
}

pub struct AuditEventInput<'a> {
    pub category: AuditCategory,
    pub action: &'a str,
    pub decision: AuditDecision,
    pub target: &'a str,
    pub actor: &'a str,
    pub risk: AuditRisk,
    pub detail: &'a str,
}

/// Computes `SHA-256(prev_hash_hex || "\n" || compact_ordered_json_without_entry_hash)`.
///
/// # Errors
/// Returns an error if the canonical payload cannot be serialized to JSON.
pub fn compute_entry_hash(entry: &AuditEntry) -> Result<String> {
    let payload = AuditPayload {
        seq: entry.seq,
        timestamp: &entry.timestamp,
        category: entry.category,
        action: &entry.action,
        decision: entry.decision,
        target: &entry.target,
        actor: &entry.actor,
        risk: entry.risk,
        detail: &entry.detail,
        prev_hash: &entry.prev_hash,
    };
    let canonical_json =
        serde_json::to_string(&payload).map_err(|err| MaloError::Serialization {
            context: "audit payload".to_owned(),
            detail: err.to_string(),
        })?;
    Ok(sha256_hex_pair(
        entry.prev_hash.as_bytes(),
        b"\n",
        canonical_json.as_bytes(),
    ))
}

/// Builds a sanitized, chained `AuditEntry` ready to append.
///
/// # Errors
/// Returns an error if `seq == 0`, `prev_hash` is not a valid lowercase SHA-256 hex digest, or serialization fails.
pub fn build_entry(seq: u64, prev_hash: &str, input: &AuditEventInput<'_>) -> Result<AuditEntry> {
    if seq == 0 {
        return Err(MaloError::Audit("seq doit être >= 1".to_owned()));
    }
    if !is_valid_sha256_hex(prev_hash) {
        return Err(MaloError::Audit("prev_hash invalide".to_owned()));
    }
    let mut entry = AuditEntry {
        seq,
        timestamp: now_rfc3339(),
        category: input.category,
        action: sanitize_log_field(input.action, 64),
        decision: input.decision,
        target: sanitize_log_field(input.target, MAX_TARGET_BYTES),
        actor: sanitize_log_field(input.actor, MAX_ACTOR_BYTES),
        risk: input.risk,
        detail: sanitize_log_field(input.detail, MAX_DETAIL_BYTES),
        prev_hash: prev_hash.to_owned(),
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_entry_hash(&entry)?;
    Ok(entry)
}

/// Verifies every link, sequence number, genesis hash, and entry hash in a JSONL audit log.
#[must_use]
pub fn verify_jsonl(content: &str) -> AuditVerifyReport {
    verify_jsonl_from(content, 1, GENESIS_HASH)
}

/// Verifies a JSONL audit segment starting from an explicit `(start_seq, start_prev_hash)`
/// (used for chained verification across rotated 10 MiB segments).
#[must_use]
pub fn verify_jsonl_from(
    content: &str,
    start_seq: u64,
    start_prev_hash: &str,
) -> AuditVerifyReport {
    let mut expected_prev = start_prev_hash.to_owned();
    let mut expected_seq = Some(start_seq);
    let mut checked = 0_usize;

    if !is_valid_sha256_hex(start_prev_hash) {
        return AuditVerifyReport {
            ok: false,
            entries_checked: 0,
            head_hash: expected_prev,
            error_line: None,
            reason: Some("start_prev_hash invalide".to_owned()),
        };
    }

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = match serde_json::from_str(trimmed) {
            Ok(e) => e,
            Err(err) => {
                return AuditVerifyReport {
                    ok: false,
                    entries_checked: checked,
                    head_hash: expected_prev,
                    error_line: Some(line_no),
                    reason: Some(format!("ligne JSON corrompue ou champ inconnu : {err}")),
                };
            }
        };
        let Some(seq_expected) = expected_seq else {
            return AuditVerifyReport {
                ok: false,
                entries_checked: checked,
                head_hash: expected_prev,
                error_line: Some(line_no),
                reason: Some(format!(
                    "dépassement de séquence (reçu {}, maximum u64 atteint)",
                    entry.seq
                )),
            };
        };
        if entry.seq != seq_expected {
            return AuditVerifyReport {
                ok: false,
                entries_checked: checked,
                head_hash: expected_prev,
                error_line: Some(line_no),
                reason: Some(format!(
                    "séquence invalide (reçu {}, attendu {seq_expected})",
                    entry.seq
                )),
            };
        }
        if !ct_eq_hex(&entry.prev_hash, &expected_prev) {
            return AuditVerifyReport {
                ok: false,
                entries_checked: checked,
                head_hash: expected_prev,
                error_line: Some(line_no),
                reason: Some("rupture de chaîne SHA-256 (prev_hash incohérent)".to_owned()),
            };
        }
        let recomputed = match compute_entry_hash(&entry) {
            Ok(h) => h,
            Err(err) => {
                return AuditVerifyReport {
                    ok: false,
                    entries_checked: checked,
                    head_hash: expected_prev,
                    error_line: Some(line_no),
                    reason: Some(err.to_string()),
                };
            }
        };
        if !ct_eq_hex(&entry.entry_hash, &recomputed) {
            return AuditVerifyReport {
                ok: false,
                entries_checked: checked,
                head_hash: expected_prev,
                error_line: Some(line_no),
                reason: Some("altération détectée (entry_hash invalide)".to_owned()),
            };
        }
        expected_prev = entry.entry_hash;
        expected_seq = seq_expected.checked_add(1);
        checked = checked.saturating_add(1);
    }

    AuditVerifyReport {
        ok: true,
        entries_checked: checked,
        head_hash: expected_prev,
        error_line: None,
        reason: None,
    }
}

/// Verifies JSONL chain integrity AND checks against an external trusted anchor hash (e.g. Level 3).
#[must_use]
pub fn verify_with_anchor(content: &str, expected_head: &str) -> AuditVerifyReport {
    let mut report = verify_jsonl(content);
    if report.ok && !ct_eq_hex(&report.head_hash, expected_head) {
        report.ok = false;
        report.reason = Some(
            "tête de chaîne divergente de l'ancre externe (troncature ou réécriture suspectée)"
                .to_owned(),
        );
    }
    report
}

/// Parses the last `limit` JSONL entries with bounded memory (`VecDeque`).
/// Note: does not verify the SHA-256 chain; call `verify_jsonl` when integrity must be asserted.
///
/// # Errors
/// Returns an error if any non-empty JSONL line fails deserialization.
pub fn tail_entries(content: &str, limit: usize) -> Result<Vec<AuditEntry>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut ring: VecDeque<AuditEntry> = VecDeque::with_capacity(limit.min(1_024));
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(trimmed)
            .map_err(|err| MaloError::Audit(format!("ligne d'audit corrompue : {err}")))?;
        if ring.len() == limit {
            let _ = ring.pop_front();
        }
        ring.push_back(entry);
    }
    Ok(ring.into_iter().collect())
}

/// Reads the next `(seq, prev_hash)` tuple from an existing JSONL buffer.
///
/// # Errors
/// Returns an error if the existing chain fails integrity verification.
pub fn next_chain_state(content: &str) -> Result<(u64, String)> {
    let report = verify_jsonl(content);
    if !report.ok {
        return Err(MaloError::Audit(format!(
            "impossible d'étendre un journal corrompu (ligne {:?}) : {}",
            report.error_line,
            report.reason.unwrap_or_default()
        )));
    }
    let next_seq = u64::try_from(report.entries_checked)
        .unwrap_or(0)
        .saturating_add(1);
    Ok((next_seq, report.head_hash))
}

#[must_use]
pub const fn should_rotate(file_size_bytes: u64) -> bool {
    file_size_bytes >= MAX_AUDIT_FILE_BYTES
}

/// Serializes a single `AuditEntry` as a compact JSONL line (terminated by `\n`).
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn serialize_entry_jsonl(entry: &AuditEntry) -> Result<String> {
    let mut line = serde_json::to_string(entry).map_err(|err| MaloError::Serialization {
        context: "entrée audit JSONL".to_owned(),
        detail: err.to_string(),
    })?;
    line.push('\n');
    Ok(line)
}

/// Deserializes a single `AuditEntry` from a JSONL line (strict `deny_unknown_fields`).
///
/// # Errors
/// Returns an error if the line is malformed or contains unknown fields.
pub fn deserialize_entry_jsonl(line: &str) -> Result<AuditEntry> {
    serde_json::from_str(line)
        .map_err(|err| MaloError::Audit(format!("ligne d'audit corrompue : {err}")))
}

/// Serializes audit entries as formatted JSON.
///
/// # Errors
/// Returns an error if JSON serialization fails.
pub fn export_json(entries: &[AuditEntry]) -> Result<String> {
    let mut out =
        serde_json::to_string_pretty(entries).map_err(|err| MaloError::Serialization {
            context: "export audit JSON".to_owned(),
            detail: err.to_string(),
        })?;
    out.push('\n');
    Ok(out)
}

#[must_use]
pub fn export_csv(entries: &[AuditEntry]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(85_usize.saturating_add(entries.len().saturating_mul(256)));
    out.push_str(
        "seq,timestamp,category,action,decision,target,actor,risk,detail,prev_hash,entry_hash\n",
    );
    let mut seq_buf = String::with_capacity(20);
    for e in entries {
        seq_buf.clear();
        let _ = write!(&mut seq_buf, "{}", e.seq);
        let cols: [&str; 11] = [
            &seq_buf,
            &e.timestamp,
            e.category.as_str(),
            &e.action,
            e.decision.as_str(),
            &e.target,
            &e.actor,
            e.risk.as_str(),
            &e.detail,
            &e.prev_hash,
            &e.entry_hash,
        ];
        for (i, col) in cols.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_csv_safe_cell(&mut out, col);
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample_entries() -> Result<(AuditEntry, AuditEntry)> {
        let e1 = build_entry(
            1,
            GENESIS_HASH,
            &AuditEventInput {
                category: AuditCategory::Guard,
                action: "file_read",
                decision: AuditDecision::Deny,
                target: "/vault/.env",
                actor: "pid:42",
                risk: AuditRisk::High,
                detail: "refusé par timeout",
            },
        )?;
        let e2 = build_entry(
            2,
            &e1.entry_hash,
            &AuditEventInput {
                category: AuditCategory::Ssh,
                action: "ssh_exec",
                decision: AuditDecision::Allow,
                target: "dev",
                actor: "cli",
                risk: AuditRisk::Low,
                detail: "=SUM(1,2) note",
            },
        )?;
        Ok((e1, e2))
    }

    #[test]
    fn verifies_intact_chain_detects_tampering_unknown_fields_and_rotation() -> TestResult {
        let (e1, e2) = sample_entries()?;
        let line1 = serde_json::to_string(&e1)?;
        let line2 = serde_json::to_string(&e2)?;
        let log = format!("{line1}\n{line2}\n");

        let ok = verify_jsonl(&log);
        assert!(ok.ok);
        assert_eq!(ok.entries_checked, 2);

        // Tamper a single character
        let tampered = log.replace("dev", "prd");
        let bad = verify_jsonl(&tampered);
        assert!(!bad.ok);
        assert_eq!(bad.error_line, Some(2));

        // Inject unhashed extra JSON field -> rejected by deny_unknown_fields!
        let injected = line1.replacen('{', r#"{"approved_by":"admin","#, 1);
        assert!(!verify_jsonl(&injected).ok);

        // Reject seq == 0
        assert!(
            build_entry(
                0,
                GENESIS_HASH,
                &AuditEventInput {
                    category: AuditCategory::System,
                    action: "x",
                    decision: AuditDecision::Info,
                    target: "t",
                    actor: "a",
                    risk: AuditRisk::Low,
                    detail: "",
                },
            )
            .is_err()
        );

        // Truncate last line -> caught by external anchor
        assert!(verify_jsonl(&line1).ok);
        assert!(!verify_with_anchor(&line1, &ok.head_hash).ok);

        // Rotated segment continuation check
        let seg_ok = verify_jsonl_from(&line2, 2, &e1.entry_hash);
        assert!(seg_ok.ok);
        Ok(())
    }

    #[test]
    fn exports_formula_safe_csv_and_bounded_tail() -> TestResult {
        let (e1, e2) = sample_entries()?;
        let log = format!(
            "{}\n{}\n",
            serde_json::to_string(&e1)?,
            serde_json::to_string(&e2)?
        );
        let tail = tail_entries(&log, 1)?;
        assert_eq!(tail.len(), 1);
        assert_eq!(tail.first().map(|e| e.seq), Some(2));
        let csv = export_csv(&tail);
        assert!(csv.contains("\"'=SUM(1,2) note\""));
        Ok(())
    }
}
