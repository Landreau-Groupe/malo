use malo_os::AppPaths;
use malo_os::boot_grants;

use crate::common::TestResult;

fn temp_paths() -> Result<(tempfile::TempDir, AppPaths), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir: root.clone(),
        config_file: root.join("malo.toml"),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file: root.join("malo.sock"),
    };
    Ok((tmp, paths))
}

/// QUARANTINE: crates/malo-os/src/boot_grants.rs:42 | compute_id uses NUL-byte concatenation instead of length-prefixed framing, so embedded NUL in scope collides with canonical_material | Should compute_id switch to length-prefixed v2 framing (changing existing deterministic digests)?
#[test]
#[ignore = "QUARANTINE_PREPROD: changing compute_id framing alters deterministic v1 SHA-256 digests"]
fn quarantine_compute_id_nul_delimiter_collision() {
    let a = boot_grants::compute_id("ssh_exec", "a\0b", "c");
    let b = boot_grants::compute_id("ssh_exec", "a", "b\0c");
    assert_ne!(a, b);
}

/// QUARANTINE: crates/malo-os/src/boot_grants.rs:408 | has_all increments use_count once per element in ids, so duplicate IDs in a single call increment use_count multiple times | Should has_all deduplicate ids before incrementing use_count?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous whether duplicate ids in has_all should count once or per occurrence"]
fn quarantine_has_all_duplicate_ids_double_count_uses() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "pwd");
    boot_grants::record_batch(&p, &[(id.clone(), "ssh_exec", "leo", "pwd")])?;
    assert!(boot_grants::has_all(&p, &[id.clone(), id])?);
    let rows = boot_grants::list(&p)?;
    assert_eq!(rows[0].use_count, 2);
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/boot_grants.rs:431 | record_batch increments use_count on an existing ID without verifying category, scope, or label match the stored row | Should record_batch reject metadata mismatches for an existing grant ID?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous whether existing-ID re-record should validate stored metadata equality"]
fn quarantine_record_batch_existing_id_ignores_metadata_mismatch() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "pwd");
    boot_grants::record_batch(&p, &[(id.clone(), "ssh_exec", "leo", "pwd")])?;
    let res = boot_grants::record_batch(&p, &[(id, "vault_exec", "other", "different")]);
    assert!(res.is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/boot_grants.rs:455 | revoke accepts malformed non-SHA-256 IDs and returns Ok(false) rather than returning Err like record_batch | Should revoke reject malformed IDs with Err?
#[test]
#[ignore = "QUARANTINE_PREPROD: API contract choice between Ok(false) and Err on malformed ID in revoke"]
fn quarantine_revoke_accepts_non_sha256_id_silently() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    assert!(boot_grants::revoke(&p, "not-a-sha256").is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/boot_grants.rs:254 | private() is a no-op on non-Unix platforms (Windows) and relies on inherited parent ACLs instead of explicit DACL/owner verification | Should boot_grants enforce explicit Windows owner/DACL checks?
#[cfg(not(unix))]
#[test]
#[ignore = "QUARANTINE_PREPROD: platform policy tradeoff for explicit Windows DACL verification in boot_grants"]
fn quarantine_private_noop_on_non_unix() -> TestResult {
    let (_tmp, p) = temp_paths()?;
    let id = boot_grants::compute_id("ssh_exec", "leo", "pwd");
    boot_grants::record_batch(&p, &[(id, "ssh_exec", "leo", "pwd")])?;
    assert!(boot_grants::list(&p)?.len() == 1);
    Ok(())
}
