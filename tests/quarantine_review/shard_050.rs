#[cfg(unix)]
use crate::common::TestResult;

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:28 | `validate_secure_dir` and `validate_secure_regular_file` check only the leaf via `symlink_metadata`, not symlinked ancestors | Should both validators also call `ensure_no_symlink_ancestors` (potentially breaking callers under symlinked user directories)?
#[test]
#[ignore = "QUARANTINE_PREPROD: Clarify whether leaf-only symlink validation is intentional for config/repo paths"]
#[cfg(unix)]
fn q01_validate_secure_dir_and_file_symlink_ancestors() -> TestResult {
    use malo_os::fs_safe::{validate_secure_dir, validate_secure_regular_file};
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let real = tmp.path().join("real");
    let sub = real.join("sub");
    std::fs::create_dir_all(&sub)?;
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700))?;
    let file = real.join("f.txt");
    std::fs::write(&file, "x")?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&real, &sym)?;

    assert!(validate_secure_dir(&sym.join("sub")).is_err());
    assert!(validate_secure_regular_file(&sym.join("f.txt")).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:55 | `validate_secure_dir` and `validate_secure_regular_file` only reject `0o022` (group/world write), permitting group/world read (`0o755`/`0o644`) and setuid/setgid (`0o6000`) | Should `validate_secure_regular_file` also reject `0o6000` special bits or `0o044` read bits?
#[test]
#[ignore = "QUARANTINE_PREPROD: Confirm whether permissive read and setuid/setgid bits remain allowed outside vault/audit"]
#[cfg(unix)]
fn q02_validate_secure_regular_file_special_and_read_bits() -> TestResult {
    use malo_os::fs_safe::validate_secure_regular_file;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("f.txt");
    std::fs::write(&file, "x")?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o4600))?;
    assert!(validate_secure_regular_file(&file).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:435 | `read_regular_bounded` enforces `nlink == 1` on Windows via `verify_handle_regular_and_nlink1`, but skips `nlink == 1` on Unix | Should Unix `read_regular_bounded` match Windows and reject hard links (`nlink > 1`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: Clarify Unix vs Windows nlink==1 asymmetry in read_regular_bounded"]
#[cfg(unix)]
fn q03_read_regular_bounded_unix_nlink_asymmetry() -> TestResult {
    use malo_os::fs_safe::read_regular_bounded;

    let tmp = tempfile::tempdir()?;
    let a = tmp.path().join("a.txt");
    let b = tmp.path().join("b.txt");
    std::fs::write(&a, "data")?;
    std::fs::hard_link(&a, &b)?;
    assert!(read_regular_bounded(&a, 64).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:268 | `chmod_private_dir` uses `O_DIRECTORY | O_NOFOLLOW` on the leaf only without checking `ensure_no_symlink_ancestors` | Should `chmod_private_dir` refuse to `fchmod` directories accessed through a symlinked ancestor?
#[test]
#[ignore = "QUARANTINE_PREPROD: Confirm whether chmod_private_dir should reject symlinked ancestor directories"]
#[cfg(unix)]
fn q04_chmod_private_dir_symlink_ancestor() -> TestResult {
    use malo_os::fs_safe::chmod_private_dir;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let real = tmp.path().join("real");
    let nested = real.join("nested");
    std::fs::create_dir_all(&nested)?;
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755))?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&real, &sym)?;

    assert!(chmod_private_dir(&sym.join("nested")).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:315 | `validate_unix_killswitch` returns `Inactive` immediately on `NotFound` without inspecting existing parent components for symlinks or unsafe ownership/modes | Should existing parent components be audited even when the kill-switch leaf is absent?
#[test]
#[ignore = "QUARANTINE_PREPROD: Clarify whether missing kill-switch inside a symlinked/tampered parent should return TamperedOrInvalid"]
#[cfg(unix)]
fn q05_validate_unix_killswitch_missing_leaf_with_symlink_parent() -> TestResult {
    use malo_os::KillswitchStatus;
    use malo_os::current_euid;
    use malo_os::fs_safe::validate_unix_killswitch;

    let tmp = tempfile::tempdir()?;
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty)?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&empty, &sym)?;

    let status = validate_unix_killswitch(&sym.join("disable"), current_euid());
    assert!(matches!(status, KillswitchStatus::TamperedOrInvalid { .. }));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/fs_safe.rs:307 | `validate_unix_killswitch` does not reject relative paths, so ancestors above the current working directory are never checked | Should `validate_unix_killswitch` reject relative paths as `TamperedOrInvalid`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Confirm whether validate_unix_killswitch should enforce absolute paths"]
#[cfg(unix)]
fn q06_validate_unix_killswitch_relative_path() -> TestResult {
    use malo_os::KillswitchStatus;
    use malo_os::current_euid;
    use malo_os::fs_safe::validate_unix_killswitch;
    use std::path::Path;

    let status = validate_unix_killswitch(Path::new("relative/disable"), current_euid());
    assert!(matches!(status, KillswitchStatus::TamperedOrInvalid { .. }));
    Ok(())
}
