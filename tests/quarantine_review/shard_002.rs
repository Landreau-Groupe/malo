use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditEventInput, AuditRisk, GENESIS_HASH,
    compute_entry_hash, serialize_entry_jsonl,
};
use malo_os::fs_safe::{append_audit_entry, append_audit_entry_with_limit};

use crate::common::{TestResult, run_malo, stderr_str, stdout_str};

fn ev(detail: &str) -> AuditEventInput<'_> {
    AuditEventInput {
        category: AuditCategory::Guard,
        action: "read",
        decision: AuditDecision::Deny,
        target: "/vault/.env",
        actor: "cli",
        risk: AuditRisk::High,
        detail,
    }
}

/// QUARANTINE: crates/malo-cli/src/commands/audit_level.rs:74 | `malo audit verify` only verifies the active segment (`audit.jsonl`) and ignores tampered archived segments (`audit.<ts>.<seq>.jsonl`) except for counting them | Should `malo audit verify` also cryptographically verify archived segments and their inter-segment chain?
#[test]
#[ignore = "QUARANTINE_PREPROD: active-only vs full-archive audit verify scope"]
fn audit_verify_should_check_tampered_archived_segments() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let state_file = tmp.path().join("audit.state");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry_with_limit(&audit_file, &state_file, &anchor_file, &ev("one"), 50)?;
    let _ =
        append_audit_entry_with_limit(&audit_file, &state_file, &anchor_file, &ev("two"), 10_000)?;
    for entry in std::fs::read_dir(tmp.path())? {
        let p = entry?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("audit.") && name.ends_with(".jsonl") && name != "audit.jsonl" {
            let tampered = std::fs::read_to_string(&p)?.replace("one", "tampered");
            std::fs::write(&p, tampered)?;
        }
    }

    let out = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(out.status.code(), Some(1));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/audit_level.rs:319 | `read_all_audit_entries_forensic` computes `expected_prev` from the last archive segment but never checks it against the first entry of active `audit.jsonl`, so a deleted archive or forged restart emits no warning during export | Should `malo audit export` warn when active `audit.jsonl` does not continue the last archived segment?
#[test]
#[ignore = "QUARANTINE_PREPROD: missing archive-to-active continuity warning in audit export"]
fn audit_export_should_warn_on_gap_between_last_archive_and_active_segment() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let state_file = tmp.path().join("audit.state");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry_with_limit(&audit_file, &state_file, &anchor_file, &ev("one"), 50)?;
    let _ =
        append_audit_entry_with_limit(&audit_file, &state_file, &anchor_file, &ev("two"), 10_000)?;

    // Rewrite audit.state/jsonl/head as an internally consistent chain jumping to seq=99.
    let fake_prev = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut jumped = AuditEntry {
        seq: 99,
        timestamp: "2026-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::Guard,
        action: "read".to_owned(),
        decision: AuditDecision::Deny,
        target: "t".to_owned(),
        actor: "a".to_owned(),
        risk: AuditRisk::Low,
        detail: "gap".to_owned(),
        prev_hash: fake_prev.to_owned(),
        entry_hash: String::new(),
    };
    jumped.entry_hash = compute_entry_hash(&jumped)?;
    std::fs::write(&state_file, format!("99 {fake_prev}\n"))?;
    std::fs::write(&audit_file, serialize_entry_jsonl(&jumped)?)?;
    std::fs::write(&anchor_file, format!("{}\n", jumped.entry_hash))?;

    let out = run_malo(&cfg, &["audit", "export", "--format", "json"])?;
    assert!(stderr_str(&out).contains("AVERTISSEMENT"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/audit_level.rs:74 | Invalid UTF-8 bytes in `audit.jsonl` fail `read_regular_bounded` and return exit 2 (config/IO error) instead of exit 1 (audit alert) in `malo audit verify` and prevent line-level forensic export | Should invalid UTF-8 in `audit.jsonl` produce exit 1 in `audit verify` and per-line skipping in forensic `audit export`?
#[test]
#[ignore = "QUARANTINE_PREPROD: exit code and forensic recovery policy for non-UTF-8 audit.jsonl"]
fn audit_verify_should_return_alert_on_invalid_utf8_bytes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry(&audit_file, &anchor_file, &ev("ok"))?;
    let mut bytes = std::fs::read(&audit_file)?;
    bytes.extend_from_slice(&[0xff, 0xfe, b'\n']);
    std::fs::write(&audit_file, bytes)?;

    let out = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(out.status.code(), Some(1));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/audit_level.rs:150 | `export_json` preserves Unicode bidi override chars verbatim if `audit.jsonl` was tampered, unlike `audit tail` and `export_csv` which strip them | Should forensic JSON export escape/strip Unicode bidi/invisible characters or preserve tampered evidence verbatim?
#[test]
#[ignore = "QUARANTINE_PREPROD: forensic fidelity vs terminal bidi safety in JSON audit export"]
fn audit_export_json_should_not_emit_raw_bidi_chars_from_tampered_log() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let mut forged = AuditEntry {
        seq: 1,
        timestamp: "2026-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::Guard,
        action: "read".to_owned(),
        decision: AuditDecision::Deny,
        target: "t".to_owned(),
        actor: "a".to_owned(),
        risk: AuditRisk::Low,
        detail: "abc\u{202E}def".to_owned(),
        prev_hash: GENESIS_HASH.to_owned(),
        entry_hash: String::new(),
    };
    forged.entry_hash = compute_entry_hash(&forged)?;
    std::fs::write(
        tmp.path().join("audit.jsonl"),
        serialize_entry_jsonl(&forged)?,
    )?;

    let out = run_malo(&cfg, &["audit", "export", "--format", "json"])?;
    assert!(!stdout_str(&out).contains('\u{202E}'));
    Ok(())
}
