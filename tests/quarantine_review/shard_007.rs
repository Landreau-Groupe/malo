use std::path::Path;

use crate::common::{TestResult, repo_root};

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:149-151 | `complete()` logs `"lecture unique approuvée ; aucun droit persistant"` even when `response.decision == ApprovalDecision::AllowUntilReboot` and `local()` subsequently persists a `guard_read` boot grant | Should `complete()` log a distinct audit detail when `AllowUntilReboot` is selected?
#[test]
#[ignore = "QUARANTINE_PREPROD: audit detail claims no persistent right on AllowUntilReboot"]
fn q01_allow_until_reboot_audit_detail_says_no_persistent_right() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        !src.contains("aucun droit persistant"),
        "expected distinct audit detail for AllowUntilReboot vs AllowOnce"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:174-191 | In `local()`, when `boot_grants::has_all` succeeds (and increments `use_count`), `pending.finish()?` runs before `append_audit_entry`, so a file modified or removed mid-flight returns `Err` with no `Deny` audit entry | Should the boot-grant auto-allow branch log a `Deny` audit entry when `pending.finish()` fails, matching `complete()`?
#[test]
#[ignore = "QUARANTINE_PREPROD: boot-auto read failure skips Deny audit after bumping use_count"]
fn q02_boot_grant_auto_read_finish_failure_skips_audit_and_bumps_use_count() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        !src.contains("let data = pending.finish()?;"),
        "expected audit logging even when boot-auto pending.finish() fails"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:218-224 | In `local()`, `boot_grants::record_batch` failing after `complete()` already logged `AuditDecision::Allow` discards the approved read bytes and returns `EXIT_ALERT` | Should `record_batch` failure abort the already-approved one-shot read or return the bytes with a warning?
#[test]
#[ignore = "QUARANTINE_PREPROD: record_batch failure discards already-approved and audited read"]
fn q03_record_batch_failure_discards_approved_read_after_allow_audit() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        src.contains("record_batch"),
        "review whether record_batch failure should discard Outcome::Read after Allow audit"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:106 | `approval()` hardcodes `allow_until_reboot: true` even when called from Level 3 `broker.rs`, which accepts `AllowUntilReboot` in `complete()` without ever persisting or reusing `boot_grants` | Should `approval()` accept an `allow_until_reboot: bool` parameter so Level 3 N3 does not offer an unpersisted boot grant?
#[test]
#[ignore = "QUARANTINE_PREPROD: N3 broker offers AllowUntilReboot without persisting boot grants"]
fn q04_approval_sets_allow_until_reboot_true_for_n3_broker() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        !src.contains("allow_until_reboot: true"),
        "expected caller-controlled allow_until_reboot flag"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:173 | `boot_grants::compute_id("guard_read", target, target)` binds a boot-scoped read grant only to the path string, not to file `(dev, ino)` identity, so replacing the file at the same path reuses the grant until reboot | Should `guard_read` boot grants remain path-bound or also bind to file identity?
#[test]
#[ignore = "QUARANTINE_PREPROD: guard_read boot grant binds to path string rather than (dev, ino)"]
fn q05_boot_grant_id_binds_only_to_path_not_file_identity() {
    let id_a = malo_os::boot_grants::compute_id("guard_read", "/tmp/a", "/tmp/a");
    let id_b = malo_os::boot_grants::compute_id("guard_read", "/tmp/a", "/tmp/a");
    assert_eq!(id_a, id_b);
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:33 | `explain()` checks `reserved_read_target(path)` on the raw uncanonicalized path passed by `guard test-rule`, so a symlink targeting `.env` prints `INSTRUCTIONS` instead of `VAULT_ONLY` (though `guard request` still blocks it via `canonical_path`) | Should `explain()` check the canonicalized path returned by `GuardPolicy::evaluate`?
#[test]
#[ignore = "QUARANTINE_PREPROD: explain() inspects raw path rather than canonical_path"]
fn q06_explain_checks_raw_path_instead_of_canonical_path() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        src.contains("if reserved_read_target(path)"),
        "review whether explain() should take canonical_path from GuardPolicy::evaluate"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:71 | `validate()` and `protected()` rely on `malo_core::policy::reserved_read_target`, which blocks `.ssh` and `ssh-grants` but not `boot-grants` | Should `boot-grants` be added to `reserved_read_target` alongside `ssh-grants`?
#[test]
#[ignore = "QUARANTINE_PREPROD: reserved_read_target blocks ssh-grants but not boot-grants"]
fn q07_reserved_read_target_excludes_boot_grants() {
    assert!(malo_core::policy::reserved_read_target(Path::new(
        "/home/user/.config/malo/boot-grants/abc/rules"
    )));
}

/// QUARANTINE: crates/malo-cli/src/commands/guard/request.rs:253 | When writing approved bytes to `stdout` fails (e.g. `BrokenPipe`), `run()` returns `Err(MaloError::io(...))` and exits `2` (`EXIT_CONFIG_ERROR`) | Should a broken stdout pipe on `Outcome::Read` remain exit code `2`?
#[test]
#[ignore = "QUARANTINE_PREPROD: stdout BrokenPipe during approved read exits with code 2"]
fn q08_broken_stdout_pipe_on_approved_read_exits_2() -> TestResult {
    let src = std::fs::read_to_string(
        repo_root().join("crates/malo-cli/src/commands/guard/request.rs"),
    )?;
    assert!(
        src.contains("sortie de lecture unique"),
        "review exit code for BrokenPipe when writing approved bytes"
    );
    Ok(())
}
