use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditRisk, GENESIS_HASH, compute_entry_hash,
    serialize_entry_jsonl, tail_entries, verify_jsonl, verify_jsonl_from,
};
use malo_core::error::MaloError;

use crate::common::TestResult;

fn make_entry(seq: u64, prev_hash: &str) -> Result<AuditEntry, MaloError> {
    let mut entry = AuditEntry {
        seq,
        timestamp: "2024-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::System,
        action: "test_event".to_owned(),
        decision: AuditDecision::Info,
        target: "node".to_owned(),
        actor: "cli".to_owned(),
        risk: AuditRisk::Low,
        detail: "ok".to_owned(),
        prev_hash: prev_hash.to_owned(),
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_entry_hash(&entry)?;
    Ok(entry)
}

/// QUARANTINE: crates/malo-core/src/audit.rs:202 | verify_jsonl_from accepts start_seq == 0 and a hash-valid seq == 0 entry while build_entry rejects seq == 0 | Should verify_jsonl_from reject seq == 0 (noting audit_level.rs:299 passes start_seq = 0 for empty archives)?
#[test]
#[ignore = "QUARANTINE_PREPROD: start_seq=0 contract mismatch between build_entry and verify_jsonl_from (audit_level.rs:299 passes 0 on empty archives)"]
fn verify_jsonl_from_start_seq_zero_policy() -> TestResult {
    let zero_entry = make_entry(0, GENESIS_HASH)?;
    let line = serialize_entry_jsonl(&zero_entry)?;
    let report = verify_jsonl_from(&line, 0, GENESIS_HASH);
    assert!(!report.ok);
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/audit.rs:224 | verify_jsonl_from skips blank/whitespace-only lines and trims leading/trailing whitespace around JSONL lines | Should blank or whitespace-padded lines in audit.jsonl be rejected as format tampering?
#[test]
#[ignore = "QUARANTINE_PREPROD: blank and whitespace-padded JSONL lines are silently accepted by verify_jsonl_from"]
fn verify_jsonl_blank_and_padded_lines_policy() -> TestResult {
    let entry = make_entry(1, GENESIS_HASH)?;
    let line = serde_json::to_string(&entry)?;
    let padded = format!("  \n  {line}  \n\n");
    assert!(!verify_jsonl(&padded).ok);
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/audit.rs:311 | tail_entries(content, 0) returns Ok(vec![]) immediately without checking corrupted lines despite its Errors doc comment | Should limit == 0 still validate JSONL syntax or keep short-circuiting?
#[test]
#[ignore = "QUARANTINE_PREPROD: tail_entries(content, 0) skips syntax validation despite Errors doc comment"]
fn tail_entries_limit_zero_validation_policy() -> TestResult {
    assert!(tail_entries("{corrupted}\n", 0).is_err());
    Ok(())
}
