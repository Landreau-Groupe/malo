use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditRisk, GENESIS_HASH, compute_entry_hash,
    serialize_entry_jsonl, verify_jsonl_from,
};
use malo_core::error::MaloError;

use crate::common::TestResult;

fn make_max_seq_entry(prev_hash: &str, detail: &str) -> Result<AuditEntry, MaloError> {
    let mut entry = AuditEntry {
        seq: u64::MAX,
        timestamp: "2024-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::System,
        action: "test_event".to_owned(),
        decision: AuditDecision::Info,
        target: "node".to_owned(),
        actor: "cli".to_owned(),
        risk: AuditRisk::Low,
        detail: detail.to_owned(),
        prev_hash: prev_hash.to_owned(),
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_entry_hash(&entry)?;
    Ok(entry)
}

/// HARDENING-ID: shard_022-H01 | RISK: Overflow | TARGET: crates/malo-core/src/audit.rs:276 verify_jsonl_from
#[test]
fn verify_jsonl_from_rejects_duplicate_seq_at_u64_max() -> TestResult {
    let e1 = make_max_seq_entry(GENESIS_HASH, "first")?;
    let e2 = make_max_seq_entry(&e1.entry_hash, "duplicate-seq")?;
    let log = format!(
        "{}{}",
        serialize_entry_jsonl(&e1)?,
        serialize_entry_jsonl(&e2)?
    );

    let report = verify_jsonl_from(&log, u64::MAX, GENESIS_HASH);
    assert!(
        !report.ok,
        "verify_jsonl_from must reject a second entry after seq == u64::MAX instead of saturating"
    );
    assert_eq!(report.entries_checked, 1);
    assert_eq!(report.error_line, Some(2));
    Ok(())
}
