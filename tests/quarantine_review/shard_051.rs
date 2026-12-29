use malo_core::audit::{AuditCategory, AuditDecision, AuditEventInput, AuditRisk, GENESIS_HASH};
use malo_os::fs_safe::{append_audit_entry_with_limit, verify_audit_files, write_atomic_nofollow};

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

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:724 | `read_segment_state` ignores trailing extra whitespace-separated tokens in `audit.state` | Should `read_segment_state` reject `audit.state` files containing more than two tokens?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether trailing tokens in audit.state should be rejected or reserved for future fields"]
fn read_segment_state_ignores_trailing_extra_tokens() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("state_extra");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    write_atomic_nofollow(
        &state_path,
        &format!("1 {GENESIS_HASH} extra_garbage\n"),
        false,
    )?;
    write_atomic_nofollow(&anchor_path, &format!("{GENESIS_HASH}\n"), false)?;

    assert!(verify_audit_files(&audit_path, &state_path, &anchor_path).is_err());
    assert!(
        append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("x"), 10_000)
            .is_err()
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:812 | `check_audit_file_security` rejects `mode & 0o077 != 0` with message `0600 strict requis` but allows owner execute `0o700` and setuid/setgid bits | Should `check_audit_file_security` also reject `0o100` and `0o6000` mode bits?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: clarify whether audit.jsonl and .audit.lock should forbid owner +x / setuid / setgid bits"]
fn check_audit_file_security_allows_mode_0700() -> TestResult {
    use malo_os::fs_safe::append_audit_entry;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("exec_mode");
    let audit_path = dir.join("audit.jsonl");
    let anchor_path = dir.join("audit.head");
    let _ = append_audit_entry(&audit_path, &anchor_path, &ev("init"))?;

    std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o700))?;
    assert!(append_audit_entry(&audit_path, &anchor_path, &ev("after-0700")).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:1098 | `verify_audit_files` treats a whitespace-only `audit.jsonl` without `audit.head` as `ok: true` (`!content.trim().is_empty()`), while `resolve_next_audit_state` (line 965) rejects it (`file_len > 0`) | Should `verify_audit_files` fail closed on whitespace-only `audit.jsonl` without `audit.head` to match `append_audit_entry`?
#[test]
#[ignore = "QUARANTINE_PREPROD: align whitespace-only audit.jsonl handling between verify_audit_files and resolve_next_audit_state"]
fn verify_audit_files_differs_from_append_on_whitespace_only_log() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("ws_only");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");

    write_atomic_nofollow(&audit_path, "   \n", false)?;
    assert!(!verify_audit_files(&audit_path, &state_path, &anchor_path)?.ok);
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:723 | `read_segment_state` uses `read_regular_bounded` without checking `nlink == 1`, `mode & 0o077 == 0`, or owner UID on `audit.state` | Should `audit.state` enforce the same `check_audit_file_security` constraints as `audit.jsonl` and `.audit.lock`?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether audit.state should enforce 0600, nlink == 1, and owner UID checks"]
fn read_segment_state_accepts_permissive_mode_and_hardlink() -> TestResult {
    use malo_os::fs_safe::append_audit_entry;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("state_sec");
    let audit_path = dir.join("audit.jsonl");
    let state_path = dir.join("audit.state");
    let anchor_path = dir.join("audit.head");
    let _ = append_audit_entry(&audit_path, &anchor_path, &ev("init"))?;

    std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(verify_audit_files(&audit_path, &state_path, &anchor_path).is_err());

    std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600))?;
    let hardlink = dir.join("audit.state.link");
    std::fs::hard_link(&state_path, &hardlink)?;
    assert!(
        append_audit_entry_with_limit(&audit_path, &state_path, &anchor_path, &ev("hl"), 10_000)
            .is_err()
    );
    Ok(())
}
