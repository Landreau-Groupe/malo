use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditEventInput, AuditRisk, GENESIS_HASH,
    MAX_AUDIT_FILE_BYTES, build_entry, compute_entry_hash, deserialize_entry_jsonl, export_csv,
    export_json, next_chain_state, serialize_entry_jsonl, should_rotate, tail_entries,
    verify_jsonl, verify_jsonl_from, verify_with_anchor,
};
use malo_core::error::MaloError;
use malo_core::hex::encode_lower;
use sha2::{Digest, Sha256};

use crate::common::TestResult;

fn sample_input<'a>(action: &'a str, target: &'a str, detail: &'a str) -> AuditEventInput<'a> {
    AuditEventInput {
        category: AuditCategory::Guard,
        action,
        decision: AuditDecision::Deny,
        target,
        actor: "pid:42",
        risk: AuditRisk::High,
        detail,
    }
}

fn fixed_entry(seq: u64, prev_hash: &str, target: &str, detail: &str) -> Result<AuditEntry, MaloError> {
    let mut entry = AuditEntry {
        seq,
        timestamp: "2024-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::Ssh,
        action: "ssh_exec".to_owned(),
        decision: AuditDecision::Allow,
        target: target.to_owned(),
        actor: "cli".to_owned(),
        risk: AuditRisk::Low,
        detail: detail.to_owned(),
        prev_hash: prev_hash.to_owned(),
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_entry_hash(&entry)?;
    Ok(entry)
}

#[test]
fn audit_constants_and_enum_as_str_and_serde() -> TestResult {
    assert_eq!(GENESIS_HASH.len(), 64);
    assert!(GENESIS_HASH.bytes().all(|b| b == b'0'));
    assert_eq!(MAX_AUDIT_FILE_BYTES, 10 * 1024 * 1024);

    assert!(!should_rotate(0));
    assert!(!should_rotate(MAX_AUDIT_FILE_BYTES - 1));
    assert!(should_rotate(MAX_AUDIT_FILE_BYTES));
    assert!(should_rotate(u64::MAX));

    for (cat, expected) in [
        (AuditCategory::Guard, "guard"),
        (AuditCategory::Ssh, "ssh"),
        (AuditCategory::Vault, "vault"),
        (AuditCategory::Level, "level"),
        (AuditCategory::Check, "check"),
        (AuditCategory::Init, "init"),
        (AuditCategory::System, "system"),
    ] {
        assert_eq!(cat.as_str(), expected);
        let json = serde_json::to_string(&cat)?;
        assert_eq!(json, format!("\"{expected}\""));
        assert_eq!(serde_json::from_str::<AuditCategory>(&json)?, cat);
    }
    assert!(serde_json::from_str::<AuditCategory>("\"Guard\"").is_err());

    for (dec, expected) in [
        (AuditDecision::Allow, "allow"),
        (AuditDecision::Deny, "deny"),
        (AuditDecision::Alert, "alert"),
        (AuditDecision::Info, "info"),
    ] {
        assert_eq!(dec.as_str(), expected);
        let json = serde_json::to_string(&dec)?;
        assert_eq!(json, format!("\"{expected}\""));
        assert_eq!(serde_json::from_str::<AuditDecision>(&json)?, dec);
    }
    assert!(serde_json::from_str::<AuditDecision>("\"Allow\"").is_err());

    for (risk, expected) in [
        (AuditRisk::Low, "low"),
        (AuditRisk::Medium, "medium"),
        (AuditRisk::High, "high"),
    ] {
        assert_eq!(risk.as_str(), expected);
        let json = serde_json::to_string(&risk)?;
        assert_eq!(json, format!("\"{expected}\""));
        assert_eq!(serde_json::from_str::<AuditRisk>(&json)?, risk);
    }
    assert!(serde_json::from_str::<AuditRisk>("\"High\"").is_err());
    Ok(())
}

#[test]
fn build_entry_validates_inputs_and_sanitizes_fields() -> TestResult {
    let err_zero = build_entry(0, GENESIS_HASH, &sample_input("a", "t", "d"))
        .err()
        .ok_or("expected seq==0 error")?;
    assert!(matches!(err_zero, MaloError::Audit(msg) if msg == "seq doit être >= 1"));

    let upper_genesis = "A".repeat(64);
    for bad_prev in ["", "deadbeef", upper_genesis.as_str()] {
        let err_prev = build_entry(1, bad_prev, &sample_input("a", "t", "d"))
            .err()
            .ok_or("expected invalid prev_hash error")?;
        assert!(matches!(err_prev, MaloError::Audit(msg) if msg == "prev_hash invalide"));
    }

    let gh_tok = ["ghp_", "SyntheticToken1234567890"].concat();
    let secret_val = ["Super", "SecretValue99"].concat();
    let dirty_action = format!("  \u{001B}[31mfile_read\u{001B}[0m\n\0\u{202E}  ");
    let dirty_detail = format!("tok={gh_tok} password={secret_val}\tline2\r\n");
    let long_utf8 = "é".repeat(700); // 1400 bytes, 2 bytes per char
    let entry = build_entry(
        1,
        GENESIS_HASH,
        &AuditEventInput {
            category: AuditCategory::Vault,
            action: &dirty_action,
            decision: AuditDecision::Alert,
            target: &long_utf8,
            actor: &long_utf8,
            risk: AuditRisk::Medium,
            detail: &dirty_detail,
        },
    )?;

    assert_eq!(entry.seq, 1);
    assert_eq!(entry.timestamp.len(), 20);
    assert!(entry.timestamp.ends_with('Z'));
    assert_eq!(entry.action, "file_read");
    assert_eq!(entry.target.len(), 1_024);
    assert_eq!(entry.actor.len(), 256);
    assert!(!entry.detail.contains(&gh_tok));
    assert!(!entry.detail.contains(&secret_val));
    assert!(!entry.detail.contains('\n'));
    assert!(!entry.detail.contains('\r'));
    assert!(!entry.detail.contains('\t'));
    assert!(entry.detail.contains("[REDACTED"));
    assert_eq!(entry.prev_hash, GENESIS_HASH);
    assert_eq!(entry.entry_hash, compute_entry_hash(&entry)?);

    let long_action = "é".repeat(40); // 80 bytes -> capped at 64
    let long_detail = "é".repeat(700); // 1400 bytes -> capped at 1024
    let capped = build_entry(1, GENESIS_HASH, &sample_input(&long_action, "", &long_detail))?;
    assert_eq!(capped.action.len(), 64);
    assert_eq!(capped.target, "");
    assert_eq!(capped.detail.len(), 1_024);
    Ok(())
}

#[test]
fn compute_entry_hash_matches_canonical_sha256_formula() -> TestResult {
    let mut entry = fixed_entry(7, GENESIS_HASH, "dev-box", "note")?;
    let expected_json = format!(
        r#"{{"seq":7,"timestamp":"2024-01-01T00:00:00Z","category":"ssh","action":"ssh_exec","decision":"allow","target":"dev-box","actor":"cli","risk":"low","detail":"note","prev_hash":"{GENESIS_HASH}"}}"#
    );
    let mut hasher = Sha256::new();
    hasher.update(GENESIS_HASH.as_bytes());
    hasher.update(b"\n");
    hasher.update(expected_json.as_bytes());
    let expected_hex = encode_lower(hasher.finalize().as_slice());

    assert_eq!(entry.entry_hash, expected_hex);
    entry.entry_hash = "f".repeat(64);
    assert_eq!(compute_entry_hash(&entry)?, expected_hex);

    entry.target = "other".to_owned();
    assert_ne!(compute_entry_hash(&entry)?, expected_hex);
    Ok(())
}

#[test]
fn verify_jsonl_and_from_and_anchor_contracts() -> TestResult {
    let empty_report = verify_jsonl("");
    assert!(empty_report.ok);
    assert_eq!(empty_report.entries_checked, 0);
    assert_eq!(empty_report.head_hash, GENESIS_HASH);
    assert_eq!(empty_report.error_line, None);
    assert_eq!(empty_report.reason, None);

    let ws_report = verify_jsonl("   \n\t\r\n");
    assert!(ws_report.ok);
    assert_eq!(ws_report.entries_checked, 0);
    assert_eq!(ws_report.head_hash, GENESIS_HASH);

    let bad_start = verify_jsonl_from("", 1, "NOT_A_HASH");
    assert!(!bad_start.ok);
    assert_eq!(bad_start.entries_checked, 0);
    assert_eq!(bad_start.head_hash, "NOT_A_HASH");
    assert_eq!(bad_start.error_line, None);
    assert_eq!(bad_start.reason.as_deref(), Some("start_prev_hash invalide"));

    let e1 = fixed_entry(1, GENESIS_HASH, "alpha", "first")?;
    let e2 = fixed_entry(2, &e1.entry_hash, "beta", "second")?;
    let l1 = serde_json::to_string(&e1)?;
    let l2 = serde_json::to_string(&e2)?;
    let log = format!("{l1}\r\n\r\n{l2}\r\n");

    let ok = verify_jsonl(&log);
    assert!(ok.ok);
    assert_eq!(ok.entries_checked, 2);
    assert_eq!(ok.head_hash, e2.entry_hash);

    // Corrupted JSON after blank line reports 1-based line 3
    let bad_json = verify_jsonl(&format!("{l1}\n\n{{broken}}\n"));
    assert!(!bad_json.ok);
    assert_eq!(bad_json.entries_checked, 1);
    assert_eq!(bad_json.head_hash, e1.entry_hash);
    assert_eq!(bad_json.error_line, Some(3));
    assert!(
        bad_json
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with("ligne JSON corrompue ou champ inconnu"))
    );

    // Unknown field rejected by deny_unknown_fields
    let extra = l1.replacen('{', r#"{"extra":1,"#, 1);
    assert!(!verify_jsonl(&extra).ok);

    // Duplicate JSON field rejected by serde derived Deserialize
    let dup = l1.replacen(r#""target":"alpha""#, r#""target":"alpha","target":"evil""#, 1);
    assert!(!verify_jsonl(&dup).ok);

    // Sequence mismatch
    let bad_seq = verify_jsonl_from(&l1, 2, GENESIS_HASH);
    assert!(!bad_seq.ok);
    assert_eq!(bad_seq.error_line, Some(1));
    assert_eq!(
        bad_seq.reason.as_deref(),
        Some("séquence invalide (reçu 1, attendu 2)")
    );

    // Broken prev_hash (including uppercase hex of expected hash)
    let bad_prev = verify_jsonl_from(&l2, 2, GENESIS_HASH);
    assert!(!bad_prev.ok);
    assert_eq!(bad_prev.error_line, Some(1));
    assert_eq!(
        bad_prev.reason.as_deref(),
        Some("rupture de chaîne SHA-256 (prev_hash incohérent)")
    );

    // Tampered entry_hash (uppercase valid digest rejected)
    let upper_hash = l1.replace(&e1.entry_hash, &e1.entry_hash.to_ascii_uppercase());
    let bad_hash = verify_jsonl(&upper_hash);
    assert!(!bad_hash.ok);
    assert_eq!(bad_hash.error_line, Some(1));
    assert_eq!(
        bad_hash.reason.as_deref(),
        Some("altération détectée (entry_hash invalide)")
    );

    // Segment continuation
    let seg = verify_jsonl_from(&l2, 2, &e1.entry_hash);
    assert!(seg.ok);
    assert_eq!(seg.entries_checked, 1);
    assert_eq!(seg.head_hash, e2.entry_hash);

    // Single entry at u64::MAX succeeds
    let max_entry = fixed_entry(u64::MAX, GENESIS_HASH, "max", "single")?;
    let max_line = serde_json::to_string(&max_entry)?;
    let max_ok = verify_jsonl_from(&max_line, u64::MAX, GENESIS_HASH);
    assert!(max_ok.ok);
    assert_eq!(max_ok.entries_checked, 1);
    assert_eq!(max_ok.head_hash, max_entry.entry_hash);

    // Anchor verification
    assert!(verify_with_anchor("", GENESIS_HASH).ok);
    assert!(verify_with_anchor(&log, &e2.entry_hash).ok);
    let truncated = verify_with_anchor(&l1, &e2.entry_hash);
    assert!(!truncated.ok);
    assert_eq!(truncated.error_line, None);
    assert!(
        truncated
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("ancre externe"))
    );
    assert!(!verify_with_anchor("", &e1.entry_hash).ok);
    assert!(!verify_with_anchor(&log, &e2.entry_hash.to_ascii_uppercase()).ok);
    let broken_chain_anchor = verify_with_anchor(&upper_hash, &e1.entry_hash);
    assert!(!broken_chain_anchor.ok);
    assert_eq!(broken_chain_anchor.error_line, Some(1));
    Ok(())
}

#[test]
fn tail_entries_next_chain_state_and_jsonl_roundtrip() -> TestResult {
    let e1 = fixed_entry(1, GENESIS_HASH, "one", "d1")?;
    let e2 = fixed_entry(2, &e1.entry_hash, "two", "d2")?;
    let line1 = serialize_entry_jsonl(&e1)?;
    let line2 = serialize_entry_jsonl(&e2)?;
    assert!(line1.ends_with('\n'));
    assert_eq!(line1.matches('\n').count(), 1);
    assert_eq!(deserialize_entry_jsonl(&line1)?, e1);
    assert_eq!(deserialize_entry_jsonl(line1.trim())?, e1);
    assert!(matches!(
        deserialize_entry_jsonl(r#"{"bad":true}"#),
        Err(MaloError::Audit(msg)) if msg.starts_with("ligne d'audit corrompue")
    ));

    let log = format!("{line1}\n{line2}");
    assert!(tail_entries("{corrupted}", 0)?.is_empty());
    assert_eq!(tail_entries(&log, 1)?, vec![e2.clone()]);
    assert_eq!(tail_entries(&log, 10)?, vec![e1.clone(), e2.clone()]);
    assert_eq!(tail_entries(&log, usize::MAX)?, vec![e1.clone(), e2.clone()]);
    assert!(matches!(
        tail_entries(&format!("bad-line\n{line2}"), 1),
        Err(MaloError::Audit(msg)) if msg.starts_with("ligne d'audit corrompue")
    ));

    // tail_entries intentionally does not verify entry_hash
    let mut forged = e1.clone();
    forged.entry_hash = "0".repeat(64);
    let forged_line = serialize_entry_jsonl(&forged)?;
    assert_eq!(tail_entries(&forged_line, 1)?, vec![forged]);

    assert_eq!(next_chain_state("")?, (1, GENESIS_HASH.to_owned()));
    assert_eq!(next_chain_state(&log)?, (3, e2.entry_hash));
    let err_ext = next_chain_state("{bad}")
        .err()
        .ok_or("expected error for corrupted log")?;
    assert!(
        matches!(err_ext, MaloError::Audit(msg) if msg.contains("impossible d'étendre un journal corrompu"))
    );
    Ok(())
}

#[test]
fn export_json_and_export_csv_contracts() -> TestResult {
    assert_eq!(export_json(&[])?, "[]\n");
    let header = "seq,timestamp,category,action,decision,target,actor,risk,detail,prev_hash,entry_hash\n";
    assert_eq!(export_csv(&[]), header);

    let e1 = fixed_entry(
        1,
        GENESIS_HASH,
        "-target",
        " \u{00A0}=CMD|'/C x'!A0 \"q\"\n\u{001B}[31m\u{202E}end",
    )?;
    let e2 = fixed_entry(2, &e1.entry_hash, "+plus", "@at")?;

    let json = export_json(&[e1.clone(), e2.clone()])?;
    assert!(json.ends_with('\n'));
    let parsed: Vec<AuditEntry> = serde_json::from_str(&json)?;
    assert_eq!(parsed, vec![e1.clone(), e2.clone()]);

    let csv = export_csv(&[e1, e2]);
    let mut lines = csv.lines();
    assert_eq!(lines.next(), Some(header.trim_end()));
    let row1 = lines.next().ok_or("missing csv row 1")?;
    let row2 = lines.next().ok_or("missing csv row 2")?;
    assert_eq!(lines.next(), None);

    assert!(row1.starts_with(r#""1","2024-01-01T00:00:00Z","ssh","ssh_exec","allow","'-target","cli","low","#));
    assert!(row1.contains("\"' \u{00A0}=CMD|'/C x'!A0 \"\"q\"\" end\""));
    assert!(!row2.contains(r#""+plus""#));
    assert!(row2.contains(r#""'+plus","cli","low","'@at""#));
    Ok(())
}
