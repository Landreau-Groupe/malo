use malo_os::fs_safe::{read_regular_bounded, write_atomic_nofollow};

use crate::common::TestResult;

/// HARDENING-ID: shard_050-H01 | RISK: Injection | TARGET: crates/malo-os/src/fs_safe.rs:136 ensure_no_symlink_ancestors
#[test]
#[cfg(unix)]
fn h01_ensure_no_symlink_ancestors_must_not_bypass_via_nonexistent_parent_dir() -> TestResult {
    use malo_os::fs_safe::ensure_no_symlink_ancestors;

    let tmp = tempfile::tempdir()?;
    let target = tmp.path().join("target");
    std::fs::create_dir(&target)?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&target, &sym)?;

    // Because `nonexistent` returns ENOENT, subsequent `..` and `sym` are skipped today.
    let bypass = tmp
        .path()
        .join("nonexistent")
        .join("..")
        .join("sym")
        .join("sub");
    assert!(
        ensure_no_symlink_ancestors(&bypass).is_err(),
        "ensure_no_symlink_ancestors must reject symlink traversal via nonexistent/../sym"
    );
    Ok(())
}

/// HARDENING-ID: shard_050-H02 | RISK: Injection | TARGET: crates/malo-os/src/fs_safe.rs:164 validate_nearest_existing_ancestor
#[test]
#[cfg(unix)]
fn h02_validate_nearest_existing_ancestor_must_not_bypass_world_writable_via_parent_dir()
-> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use malo_os::fs_safe::validate_nearest_existing_ancestor;

    let tmp = tempfile::tempdir()?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    let world_dir = tmp.path().join("world_dir");
    std::fs::create_dir(&world_dir)?;
    std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777))?;

    // Lexical `cur.pop()` unwinds `world_dir`, `..`, and `nonexistent` down to `tmp.path()`.
    let bypass = tmp.path().join("nonexistent").join("..").join("world_dir");
    assert!(
        validate_nearest_existing_ancestor(&bypass).is_err(),
        "validate_nearest_existing_ancestor must reject traversal into a 0777 dir via nonexistent/.."
    );
    Ok(())
}

/// HARDENING-ID: shard_050-H03 | RISK: Injection | TARGET: crates/malo-os/src/fs_safe.rs:230 ensure_private_dir
#[test]
#[cfg(unix)]
fn h03_ensure_private_dir_must_not_create_dir_through_symlink_via_parent_dir() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use malo_os::fs_safe::ensure_private_dir;

    let tmp = tempfile::tempdir()?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    let target = tmp.path().join("target");
    std::fs::create_dir(&target)?;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&target, &sym)?;

    let bypass = tmp
        .path()
        .join("nonexistent")
        .join("..")
        .join("sym")
        .join("created");
    let res = ensure_private_dir(&bypass);
    assert!(
        res.is_err(),
        "ensure_private_dir must reject symlink traversal via nonexistent/../sym"
    );
    assert!(
        !target.join("created").exists(),
        "ensure_private_dir must not create directories inside a symlink target"
    );
    Ok(())
}

/// HARDENING-ID: shard_050-H04 | RISK: Injection | TARGET: crates/malo-os/src/fs_safe.rs:489 write_atomic_nofollow_inner
#[test]
#[cfg(unix)]
fn h04_write_atomic_nofollow_must_not_write_through_symlink_via_parent_dir() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    let target = tmp.path().join("target");
    std::fs::create_dir(&target)?;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))?;
    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&target, &sym)?;

    let bypass = tmp
        .path()
        .join("nonexistent")
        .join("..")
        .join("sym")
        .join("sub")
        .join("pwned.txt");
    let res = write_atomic_nofollow(&bypass, "payload", false);
    assert!(
        res.is_err(),
        "write_atomic_nofollow must reject symlink traversal via nonexistent/../sym/sub"
    );
    assert!(
        !target.join("sub").join("pwned.txt").exists(),
        "write_atomic_nofollow must not write files inside a symlink target"
    );
    Ok(())
}

/// HARDENING-ID: shard_050-H05 | RISK: IO | TARGET: crates/malo-os/src/fs_safe.rs:513 write_atomic_nofollow_inner
#[test]
fn h05_write_atomic_nofollow_handles_valid_245_byte_filename() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let long_name = "a".repeat(245);
    let target = tmp.path().join(long_name);

    // Skip cleanly on exotic filesystems with NAME_MAX < 245.
    if std::fs::write(&target, "probe").is_err() {
        return Ok(());
    }
    std::fs::remove_file(&target)?;

    // Temp suffix `.{file_name}.{pid}.{seq}.{nanos}.tmp` exceeds NAME_MAX=255 today (ENAMETOOLONG).
    write_atomic_nofollow(&target, "ok", false)?;
    assert_eq!(read_regular_bounded(&target, 64)?, "ok");
    Ok(())
}
