use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEventInput, AuditRisk, GENESIS_HASH, build_entry,
    serialize_entry_jsonl,
};
use malo_core::error::MaloError;
use malo_core::time::now_epoch_secs;
use malo_os::fs_safe::{
    append_audit_entry, append_audit_entry_with_limit, verify_audit_files, write_atomic_nofollow,
};

use crate::common::TestResult;

fn ev(detail: &str) -> AuditEventInput<'_> {
    AuditEventInput {
        category: AuditCategory::Guard,
        action: "read",
        decision: AuditDecision::Deny,
        target: "/workspace/sample.txt",
        actor: "pid:42",
        risk: AuditRisk::High,
        detail,
    }
}

#[cfg(unix)]
#[test]
fn bind_unix_socket_0600_enforces_modes_live_check_and_non_socket_rejection() -> TestResult {
    use malo_os::fs_safe::bind_unix_socket_0600;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let priv_dir = tmp.path().join("ipc");
    let sock = priv_dir.join("malo.sock");

    let listener = bind_unix_socket_0600(&sock)?;
    let dir_mode = std::fs::symlink_metadata(&priv_dir)?.permissions().mode() & 0o777;
    let sock_mode = std::fs::symlink_metadata(&sock)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    match bind_unix_socket_0600(&sock) {
        Err(MaloError::Ipc(msg)) => assert!(msg.contains("déjà actif"), "unexpected msg: {msg}"),
        other => return Err(format!("expected live-socket Ipc error, got {other:?}").into()),
    }

    // Dropping listener leaves a stale socket entry that rebind must replace cleanly.
    drop(listener);
    let _rebound = bind_unix_socket_0600(&sock)?;
    assert_eq!(
        std::fs::symlink_metadata(&sock)?.permissions().mode() & 0o777,
        0o600
    );

    let reg = priv_dir.join("regular.txt");
    std::fs::write(&reg, "not-a-socket")?;
    match bind_unix_socket_0600(&reg) {
        Err(MaloError::Ipc(msg)) => assert!(msg.contains("non-socket"), "unexpected msg: {msg}"),
        other => return Err(format!("expected non-socket Ipc error, got {other:?}").into()),
    }
    assert!(reg.exists());

    let sym_to_reg = priv_dir.join("sym-reg.sock");
    std::os::unix::fs::symlink(&reg, &sym_to_reg)?;
    assert!(matches!(
        bind_unix_socket_0600(&sym_to_reg),
        Err(MaloError::Ipc(_))
    ));
    assert!(std::fs::symlink_metadata(&sym_to_reg)?.file_type().is_symlink());
    assert!(reg.exists());

    let dangling = priv_dir.join("dangling.sock");
    std::os::unix::fs::symlink(priv_dir.join("missing"), &dangling)?;
    assert!(matches!(
        bind_unix_socket_0600(&dangling),
        Err(MaloError::Ipc(_))
    ));
    assert!(std::fs::symlink_metadata(&dangling)?.file_type().is_symlink());

    assert!(matches!(
        bind_unix_socket_0600(std::path::Path::new("/")),
        Err(MaloError::Ipc(_))
    ));
    Ok(())
}

#[test]
fn append_and_verify_audit_chain_nominal_empty_and_state_placement() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("audit");
    let audit_path = dir.join("custom.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("custom.head");

    let empty = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(empty.ok);
    assert_eq!(empty.entries_checked, 0);
    assert_eq!(empty.head_hash, GENESIS_HASH);
    assert_eq!(empty.error_line, None);
    assert_eq!(empty.reason, None);

    let e1 = append_audit_entry(&audit_path, &anchor_path, &ev("first"))?;
    let e2 = append_audit_entry(&audit_path, &anchor_path, &ev("second"))?;

    assert_eq!(e1.seq, 1);
    assert_eq!(e1.prev_hash, GENESIS_HASH);
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    // `append_audit_entry` always derives `audit.state` as a sibling of `audit_path`.
    assert!(state_path.exists());
    assert!(!dir.join("custom.state").exists());
    assert_eq!(
        std::fs::read_to_string(&state_path)?,
        format!("1 {GENESIS_HASH}\n")
    );
    assert_eq!(
        std::fs::read_to_string(&anchor_path)?,
        format!("{}\n", e2.entry_hash)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&audit_path, &state_path, &anchor_path, &dir.join(".audit.lock")] {
            let mode = std::fs::symlink_metadata(p)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
        }
    }

    let report = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(report.ok);
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.head_hash, e2.entry_hash);

    assert!(matches!(
        append_audit_entry(std::path::Path::new("/"), &anchor_path, &ev("root")),
        Err(MaloError::Audit(_))
    ));
    Ok(())
}

#[test]
fn append_audit_entry_with_limit_rotates_skips_zero_and_refuses_overwrite() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("rot");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    let e1 = append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("e1"), 10_000)?;
    let e2 = append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("e2"), 50)?;
    assert_eq!((e1.seq, e2.seq), (1, 2));
    assert_eq!(e2.prev_hash, e1.entry_hash);
    assert_eq!(
        std::fs::read_to_string(&state_path)?,
        format!("2 {}\n", e1.entry_hash)
    );

    let mut archived_names = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("audit.") && name.ends_with(".1.jsonl") {
            archived_names.push(name);
        }
    }
    assert_eq!(archived_names.len(), 1);
    let first_archive = archived_names
        .first()
        .ok_or("expected exactly one archived audit segment")?;
    let archived_content = std::fs::read_to_string(dir.join(first_archive))?;
    assert!(archived_content.contains(&e1.entry_hash));

    let rep = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(rep.ok);
    assert_eq!(rep.entries_checked, 1);
    assert_eq!(rep.head_hash, e2.entry_hash);

    // `max_bytes == 0` disables rotation.
    let e3 = append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("e3"), 0)?;
    assert_eq!(e3.seq, 3);
    let rep2 = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(rep2.ok);
    assert_eq!(rep2.entries_checked, 2);
    assert_eq!(rep2.head_hash, e3.entry_hash);

    // Pre-create candidate archive names across a small timestamp window to guarantee collision.
    let ts = now_epoch_secs();
    for t in ts..=ts.saturating_add(2) {
        std::fs::write(dir.join(format!("audit.{t}.3.jsonl")), "existing")?;
    }
    match append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("e4"), 50) {
        Err(MaloError::Audit(msg)) => {
            assert!(msg.contains("refus d'écraser"), "unexpected msg: {msg}");
        }
        other => return Err(format!("expected overwrite-refusal Audit error, got {other:?}").into()),
    }
    let rep_after = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(rep_after.ok);
    assert_eq!(rep_after.head_hash, e3.entry_hash);
    Ok(())
}

#[test]
fn audit_detects_anchor_mismatch_truncation_missing_head_and_invalid_state() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("tamper");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    let e1 = append_audit_entry(&audit_path, &anchor_path, &ev("one"))?;
    let e2 = append_audit_entry(&audit_path, &anchor_path, &ev("two"))?;
    assert_eq!((e1.seq, e2.seq), (1, 2));

    // Wrong valid SHA-256 anchor hash.
    let fake_hash = "f".repeat(64);
    write_atomic_nofollow(&anchor_path, &format!("{fake_hash}\n"), false)?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("x")),
        Err(MaloError::Audit(_))
    ));
    let bad_anchor_rep = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(!bad_anchor_rep.ok);

    // Non-hex anchor hash.
    write_atomic_nofollow(&anchor_path, "not-a-sha256-hash\n", false)?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("x")),
        Err(MaloError::Audit(_))
    ));
    assert!(!verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);

    // Restore valid anchor, then truncate `audit.jsonl` to empty.
    write_atomic_nofollow(&anchor_path, &format!("{}\n", e2.entry_hash), false)?;
    write_atomic_nofollow(&audit_path, "", false)?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("x")),
        Err(MaloError::Audit(_))
    ));
    assert!(!verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);

    // Deleting `audit.head` while only `audit.state` exists must fail closed.
    std::fs::remove_file(&anchor_path)?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("x")),
        Err(MaloError::Audit(_))
    ));
    assert!(!verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);

    // Invalid `audit.state` payloads.
    write_atomic_nofollow(&anchor_path, &format!("{GENESIS_HASH}\n"), false)?;
    for bad_state in [
        "",
        "1\n",
        &format!("0 {GENESIS_HASH}\n"),
        &format!("abc {GENESIS_HASH}\n"),
        "1 not-hex\n",
    ] {
        write_atomic_nofollow(&state_path, bad_state, false)?;
        assert!(
            matches!(
                append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("x"), 10_000),
                Err(MaloError::Audit(_))
            ),
            "expected Audit error for state {bad_state:?}"
        );
        assert!(
            matches!(
                verify_audit_files(&audit_path, &state_path, &anchor_path),
                Err(MaloError::Audit(_))
            ),
            "expected verify Audit error for state {bad_state:?}"
        );
    }

    // Fresh log: `append_audit_entry` performs O(1) tail lineage check against `audit.head`
    // without recomputing SHA-256 of the last entry, while `verify_audit_files` catches tampering.
    let o1_dir = tmp.path().join("o1");
    let o1_audit = o1_dir.join("audit.jsonl");
    let o1_state = o1_dir.join("audit.state");
    let o1_head = o1_dir.join("audit.head");
    let o1_e1 = append_audit_entry(&o1_audit, &o1_head, &ev("orig"))?;
    let tampered_line = serialize_entry_jsonl(&o1_e1)?.replace("orig", "edit");
    write_atomic_nofollow(&o1_audit, &tampered_line, false)?;
    let o1_e2 = append_audit_entry(&o1_audit, &o1_head, &ev("next"))?;
    assert_eq!(o1_e2.seq, 2);
    assert_eq!(o1_e2.prev_hash, o1_e1.entry_hash);
    let o1_rep = verify_audit_files(&o1_audit, &o1_state, &o1_head)?;
    assert!(!o1_rep.ok);
    assert_eq!(o1_rep.error_line, Some(1));
    Ok(())
}

#[test]
fn tail_reader_handles_crlf_trailing_blanks_and_multibyte_utf8() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("tail");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    let e1 = build_entry(1, GENESIS_HASH, &ev("éàç-crlf"))?;
    let json1 = serde_json::to_string(&e1)?;
    write_atomic_nofollow(&audit_path, &format!("{json1}\r\n   \r\n\n"), false)?;
    write_atomic_nofollow(&state_path, &format!("1 {GENESIS_HASH}\n"), false)?;
    write_atomic_nofollow(&anchor_path, &format!("{}\n", e1.entry_hash), false)?;

    let e2 = append_audit_entry(&audit_path, &anchor_path, &ev("after-crlf"))?;
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let rep = verify_audit_files(&audit_path, &state_path, &anchor_path)?;
    assert!(rep.ok);
    assert_eq!(rep.entries_checked, 2);
    assert_eq!(rep.head_hash, e2.entry_hash);

    // Cross the 16 KiB tail seek boundary with multi-byte UTF-8 payloads.
    let utf8_dir = tmp.path().join("utf8_16k");
    let u_audit = utf8_dir.join("audit.jsonl");
    let u_state = utf8_dir.join("audit.state");
    let u_head = utf8_dir.join("audit.head");
    let detail = "éàç—vérification sécurité ".repeat(8);
    let mut last_seq = 0_u64;
    for _ in 0..80 {
        last_seq = append_audit_entry(&u_audit, &u_head, &ev(&detail))?.seq;
    }
    assert!(std::fs::metadata(&u_audit)?.len() > 16_384);
    assert_eq!(last_seq, 80);
    assert!(verify_audit_files(&u_audit, &u_state, &u_head)?.ok);
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_rejects_permissive_modes_hardlinks_and_symlinks() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("sec");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");
    let _ = append_audit_entry(&audit_path, &anchor_path, &ev("init"))?;

    // Permissive `audit.jsonl` (0644).
    std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("bad-mode")),
        Err(MaloError::Audit(_))
    ));
    std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o600))?;

    // Hard-linked `audit.jsonl` (`nlink == 2`).
    let link_copy = dir.join("audit.hardlink");
    std::fs::hard_link(&audit_path, &link_copy)?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("hardlink")),
        Err(MaloError::Audit(_))
    ));
    std::fs::remove_file(&link_copy)?;

    // Permissive `.audit.lock` (0644).
    let lock_path = dir.join(".audit.lock");
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        append_audit_entry(&audit_path, &anchor_path, &ev("bad-lock")),
        Err(MaloError::Audit(_))
    ));
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))?;

    // Symlinked `audit.jsonl`.
    let real_file = tmp.path().join("real.txt");
    std::fs::write(&real_file, "")?;
    let sym_audit_dir = tmp.path().join("sym_audit");
    std::fs::create_dir(&sym_audit_dir)?;
    std::os::unix::fs::symlink(&real_file, sym_audit_dir.join("audit.jsonl"))?;
    assert!(append_audit_entry(&sym_audit_dir.join("audit.jsonl"), &sym_audit_dir.join("audit.head"), &ev("s")).is_err());
    assert!(verify_audit_files(&sym_audit_dir.join("audit.jsonl"), &sym_audit_dir.join("audit.state"), &sym_audit_dir.join("audit.head")).is_err());

    // Symlinked `audit.state`.
    let sym_state_dir = tmp.path().join("sym_state");
    std::fs::create_dir(&sym_state_dir)?;
    std::os::unix::fs::symlink(&real_file, sym_state_dir.join("audit.state"))?;
    assert!(append_audit_entry_with_limit(&sym_state_dir.join("audit.jsonl"), &sym_state_dir.join("audit.state"), &sym_state_dir.join("audit.head"), &ev("s"), 10_000).is_err());
    assert!(verify_audit_files(&sym_state_dir.join("audit.jsonl"), &sym_state_dir.join("audit.state"), &sym_state_dir.join("audit.head")).is_err());

    // Symlinked `audit.head`.
    let sym_head_dir = tmp.path().join("sym_head");
    std::fs::create_dir(&sym_head_dir)?;
    std::os::unix::fs::symlink(&real_file, sym_head_dir.join("audit.head"))?;
    assert!(append_audit_entry(&sym_head_dir.join("audit.jsonl"), &sym_head_dir.join("audit.head"), &ev("s")).is_err());
    assert!(verify_audit_files(&sym_head_dir.join("audit.jsonl"), &sym_head_dir.join("audit.state"), &sym_head_dir.join("audit.head")).is_err());

    // Original directory remains valid.
    assert!(verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);
    Ok(())
}
