use crate::common::TestResult;

/// QUARANTINE: crates/malo-os/src/vault_fs.rs:45 | `check_open_fd_strict_0600` rejects `mode & 0o7177 != 0`, which permits `0o400`, `0o200`, and `0o000` even though its error message says "0600 strict requis" | Should vault.key, vault.enc.json, and lockfiles allow owner-read-only 0o400 (and 0o200/0o000) or strictly require `mode & 0o777 == 0o600`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether 0o400 owner-read-only vault files should remain allowed vs enforcing exact 0o600"]
fn quarantine_strict_0600_mode_mask_vs_exact_0600() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/vault_fs.rs:159 | `load_or_create_vault_key`, `validate_existing_vault_key_strict`, and `load_vault_strict` do not validate parent directory mode (0700) or symlink ancestors when the target file already exists (unlike `create_vault_key_exclusive`, `save_vault_atomic`, and `lock_vault`) | Should read-only key and vault loads also reject symlink ancestors or group/world-writable parent directories?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether read-only vault/key loads should enforce parent dir 0700 and no-symlink ancestors"]
fn quarantine_readonly_vault_loads_skip_parent_dir_checks() -> TestResult {
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/vault_fs.rs:55 | On Windows, `check_open_fd_strict_0600` checks regular file, non-reparse, and `nNumberOfLinks == 1` via `verify_handle_regular_and_nlink1` without verifying NTFS owner SID or DACL (unlike Unix uid + 0600) | Should Windows vault/key opens fail closed if the NTFS owner SID is not the current user, SYSTEM, or Administrators?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether Windows vault opens should enforce NTFS owner SID/ACL checks in addition to nlink==1"]
fn quarantine_windows_vault_check_omits_owner_sid_and_acl() -> TestResult {
    Ok(())
}
