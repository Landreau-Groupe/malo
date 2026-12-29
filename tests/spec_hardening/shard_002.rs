use crate::common::{TestResult, path_str, run_malo};

/// HARDENING-ID: shard_002-H01 | RISK: IO | TARGET: crates/malo-cli/src/commands/audit_level.rs:186 reject_protected_state_overwrite
#[test]
fn audit_export_rejects_reserved_nonexistent_archive_segment_name_in_state_dir() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let fake_archive = tmp.path().join("audit.100.1.jsonl");

    // `audit.100.1.jsonl` does not exist yet, so `list_archived_audit_segments` omits it.
    // Allowing `malo audit export --output` to write a JSON array (or CSV) into this reserved
    // archive filename in `state_dir` corrupts subsequent `malo audit tail` invocations.
    let export_out = run_malo(
        &cfg,
        &[
            "audit",
            "export",
            "--format",
            "json",
            "--output",
            path_str(&fake_archive)?,
        ],
    )?;
    assert_ne!(
        export_out.status.code(),
        Some(0),
        "malo audit export must refuse writing to reserved archive name inside state_dir"
    );
    assert!(
        !fake_archive.exists(),
        "reserved archive path must not be created by audit export"
    );

    let tail_out = run_malo(&cfg, &["audit", "tail", "-n", "10"])?;
    assert_eq!(tail_out.status.code(), Some(0));
    Ok(())
}
