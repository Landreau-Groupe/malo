use malo_core::error::MaloError;
use malo_os::guard_read::{MAX_READ_BYTES, PendingRead};
use std::path::Path;

const DENIED_MSG: &str = "lecture stricte impossible ou fichier modifié";

fn assert_denied<T>(res: malo_core::error::Result<T>) {
    let err = res.err();
    assert!(
        matches!(err, Some(MaloError::Policy(ref msg)) if msg == DENIED_MSG),
        "expected MaloError::Policy({DENIED_MSG:?}), got: {err:?}"
    );
}

#[test]
fn guard_read_constant_and_policy_error_shape() {
    assert_eq!(MAX_READ_BYTES, 1_048_576);
    let err = PendingRead::local(Path::new("relative/path")).err();
    assert!(
        matches!(err, Some(MaloError::Policy(ref msg)) if msg == DENIED_MSG),
        "expected MaloError::Policy({DENIED_MSG:?}), got: {err:?}"
    );
    if let Some(err) = err {
        assert_eq!(err.to_string(), format!("politique d'accès refusée : {DENIED_MSG}"));
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn guard_read_refused_outside_linux() {
    assert_denied(PendingRead::local(Path::new("/etc/hosts")));
}

#[cfg(target_os = "linux")]
#[test]
fn guard_read_local_nominal_empty_max_and_filenames() -> crate::common::TestResult {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir()?;
    let base = dir.path();

    let empty = base.join("empty");
    fs::write(&empty, b"")?;
    assert_eq!(PendingRead::local(&empty)?.finish()?.as_slice(), b"");

    let small = base.join("small.txt");
    fs::write(&small, b"hello malo")?;
    assert_eq!(PendingRead::local(&small)?.finish()?.as_slice(), b"hello malo");

    let exact_max = base.join("exact_max.bin");
    let payload = vec![0x5a_u8; MAX_READ_BYTES];
    fs::write(&exact_max, &payload)?;
    let read_back = PendingRead::local(&exact_max)?.finish()?;
    assert_eq!(read_back.len(), MAX_READ_BYTES);
    assert_eq!(read_back.as_slice(), payload.as_slice());

    let over_max = base.join("over_max.bin");
    fs::File::create(&over_max)?.set_len(MAX_READ_BYTES as u64 + 1)?;
    assert_denied(PendingRead::local(&over_max));

    let unicode = base.join("donnée_日本語_é.txt");
    fs::write(&unicode, b"utf8-name")?;
    assert_eq!(PendingRead::local(&unicode)?.finish()?.as_slice(), b"utf8-name");

    let non_utf8 = base.join(OsStr::from_bytes(b"raw_\xff.bin"));
    fs::write(&non_utf8, b"non-utf8-name")?;
    assert_eq!(
        PendingRead::local(&non_utf8)?.finish()?.as_slice(),
        b"non-utf8-name"
    );

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn guard_read_local_rejects_invalid_paths_and_special_files() -> crate::common::TestResult {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let base = dir.path();
    let file = base.join("a");
    fs::write(&file, b"abc")?;

    for bad in ["", "/", "a", "./a", "../a"] {
        assert_denied(PendingRead::local(Path::new(bad)));
    }
    for rel in ["./a", "../a", "a/", "a//a", "a\0", "a\0b", "missing"] {
        assert_denied(PendingRead::local(&base.join(rel)));
    }
    assert_denied(PendingRead::local(base));

    let alias = base.join("alias");
    symlink(base, &alias)?;
    assert_denied(PendingRead::local(&alias.join("a")));

    let sym = base.join("sym");
    symlink(&file, &sym)?;
    assert_denied(PendingRead::local(&sym));

    let hard = base.join("hard");
    fs::hard_link(&file, &hard)?;
    assert_denied(PendingRead::local(&file));
    assert_denied(PendingRead::local(&hard));
    fs::remove_file(&hard)?;
    assert_eq!(PendingRead::local(&file)?.finish()?.as_slice(), b"abc");

    let fifo = base.join("pipe");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes())?;
    // SAFETY: `c_fifo` is a valid NUL-terminated path created by `CString::new`.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert_denied(PendingRead::local(&fifo));

    assert_denied(PendingRead::local(Path::new("/proc/self/environ")));

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn guard_read_local_detects_modifications_before_finish() -> crate::common::TestResult {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    let dir = tempfile::tempdir()?;
    let base = dir.path();
    let file = base.join("target");
    let other = base.join("other");

    // Content rewrite (different length avoids coarse timestamp granularity flakiness).
    fs::write(&file, b"abc")?;
    let held = PendingRead::local(&file)?;
    fs::write(&file, b"wxyz")?;
    assert_denied(held.finish());

    // Atomic rename replacement changes inode.
    fs::write(&file, b"abc")?;
    let held = PendingRead::local(&file)?;
    fs::write(&other, b"abc")?;
    fs::rename(&other, &file)?;
    assert_denied(held.finish());

    // Unlink before finish.
    let held = PendingRead::local(&file)?;
    fs::remove_file(&file)?;
    assert_denied(held.finish());

    // Adding a hardlink raises nlink above 1.
    fs::write(&file, b"abc")?;
    let held = PendingRead::local(&file)?;
    fs::hard_link(&file, &other)?;
    assert_denied(held.finish());
    fs::remove_file(&other)?;

    // Permission change updates ctime (sleep clears coarse kernel timer ticks).
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    let held = PendingRead::local(&file)?;
    std::thread::sleep(Duration::from_millis(25));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640))?;
    assert_denied(held.finish());

    // Replacing file with symlink.
    let held = PendingRead::local(&file)?;
    fs::remove_file(&file)?;
    symlink(&other, &file)?;
    assert_denied(held.finish());
    fs::remove_file(&file)?;

    // Renaming parent directory breaks path re-pinning.
    let sub = base.join("sub");
    let sub_moved = base.join("sub_moved");
    fs::create_dir(&sub)?;
    let nested = sub.join("nested");
    fs::write(&nested, b"data")?;
    let held = PendingRead::local(&nested)?;
    fs::rename(&sub, &sub_moved)?;
    assert_denied(held.finish());

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn guard_read_for_peer_rejects_sentinels_and_non_root() -> crate::common::TestResult {
    use std::fs;

    let dir = tempfile::tempdir()?;
    let file = dir.path().join("a");
    fs::write(&file, b"abc")?;

    for (uid, gid) in [
        (0, 0),
        (0, 1),
        (1, 0),
        (u32::MAX, 1),
        (1, u32::MAX),
        (u32::MAX, u32::MAX),
    ] {
        assert_denied(PendingRead::for_peer(&file, uid, gid));
    }

    // SAFETY: `getuid()` takes no arguments and is thread-safe.
    if unsafe { libc::getuid() } != 0 {
        assert_denied(PendingRead::for_peer(&file, 65_534, 65_534));
    }

    Ok(())
}
