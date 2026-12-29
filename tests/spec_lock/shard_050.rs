use std::path::Path;

use malo_core::error::MaloError;
use malo_os::fs_safe::{
    chmod_private_dir, ensure_private_dir, read_regular_bounded,
    validate_nearest_existing_ancestor, validate_secure_dir, validate_secure_regular_file,
    write_atomic_nofollow, write_repo_file_atomic_nofollow,
};

use crate::common::TestResult;

#[cfg(unix)]
fn make_fifo(path: &Path) -> TestResult {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `c_path` is a valid NUL-terminated path buffer borrowed for this call.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if rc != 0 {
        return Err(Box::new(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[test]
fn validate_secure_dir_locks_path_type_mode_and_symlink_checks() -> TestResult {
    assert!(matches!(
        validate_secure_dir(Path::new("")),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_secure_dir(Path::new("relative/dir")),
        Err(MaloError::InvalidPath { .. })
    ));

    let tmp = tempfile::tempdir()?;
    let missing = tmp.path().join("does-not-exist");
    assert!(matches!(
        validate_secure_dir(&missing),
        Err(MaloError::Io { .. })
    ));

    let reg = tmp.path().join("file.txt");
    std::fs::write(&reg, "x")?;
    assert!(matches!(
        validate_secure_dir(&reg),
        Err(MaloError::InvalidPath { .. })
    ));

    let ok_dir = tmp.path().join("ok_dir");
    std::fs::create_dir(&ok_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ok_dir, std::fs::Permissions::from_mode(0o700))?;
        validate_secure_dir(&ok_dir)?;

        // Group/world-readable (not writable) directories are currently accepted.
        std::fs::set_permissions(&ok_dir, std::fs::Permissions::from_mode(0o755))?;
        validate_secure_dir(&ok_dir)?;

        for bad_mode in [0o775, 0o720, 0o702, 0o777] {
            std::fs::set_permissions(&ok_dir, std::fs::Permissions::from_mode(bad_mode))?;
            assert!(matches!(
                validate_secure_dir(&ok_dir),
                Err(MaloError::Policy(_))
            ));
        }

        let link = tmp.path().join("dir_link");
        std::os::unix::fs::symlink(&ok_dir, &link)?;
        match validate_secure_dir(&link) {
            Err(MaloError::SymlinkRejected(rejected)) => assert_eq!(rejected, link),
            other => return Err(format!("expected SymlinkRejected, got {other:?}").into()),
        }

        let nul_path = tmp.path().join("bad\0dir");
        assert!(matches!(
            validate_secure_dir(&nul_path),
            Err(MaloError::Io { .. })
        ));
    }
    #[cfg(not(unix))]
    {
        validate_secure_dir(&ok_dir)?;
    }
    Ok(())
}

#[test]
fn validate_secure_regular_file_locks_type_nlink_mode_and_symlink() -> TestResult {
    assert!(matches!(
        validate_secure_regular_file(Path::new("")),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_secure_regular_file(Path::new("rel.txt")),
        Err(MaloError::InvalidPath { .. })
    ));

    let tmp = tempfile::tempdir()?;
    assert!(matches!(
        validate_secure_regular_file(&tmp.path().join("missing")),
        Err(MaloError::Io { .. })
    ));
    assert!(matches!(
        validate_secure_regular_file(tmp.path()),
        Err(MaloError::InvalidPath { .. })
    ));

    let file = tmp.path().join("item.txt");
    std::fs::write(&file, "content")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        validate_secure_regular_file(&file)?;

        // World-readable non-writable regular files are currently accepted.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
        validate_secure_regular_file(&file)?;

        for bad_mode in [0o660, 0o620, 0o602, 0o666] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(bad_mode))?;
            assert!(matches!(
                validate_secure_regular_file(&file),
                Err(MaloError::Policy(_))
            ));
        }

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        let hard = tmp.path().join("hard.txt");
        std::fs::hard_link(&file, &hard)?;
        assert!(matches!(
            validate_secure_regular_file(&file),
            Err(MaloError::Policy(_))
        ));
        std::fs::remove_file(&hard)?;
        validate_secure_regular_file(&file)?;

        let link = tmp.path().join("file_link");
        std::os::unix::fs::symlink(&file, &link)?;
        match validate_secure_regular_file(&link) {
            Err(MaloError::SymlinkRejected(rejected)) => assert_eq!(rejected, link),
            other => return Err(format!("expected SymlinkRejected, got {other:?}").into()),
        }

        let fifo = tmp.path().join("pipe");
        make_fifo(&fifo)?;
        assert!(matches!(
            validate_secure_regular_file(&fifo),
            Err(MaloError::InvalidPath { .. })
        ));
    }
    #[cfg(not(unix))]
    {
        validate_secure_regular_file(&file)?;
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn ensure_no_symlink_ancestors_rejects_leaf_parent_and_dangling_symlinks() -> TestResult {
    use malo_os::fs_safe::ensure_no_symlink_ancestors;

    let tmp = tempfile::tempdir()?;
    let real = tmp.path().join("real");
    std::fs::create_dir(&real)?;
    ensure_no_symlink_ancestors(&real.join("sub").join("deep"))?;

    let sym = tmp.path().join("sym");
    std::os::unix::fs::symlink(&real, &sym)?;
    match ensure_no_symlink_ancestors(&sym) {
        Err(MaloError::SymlinkRejected(p)) => assert_eq!(p, sym),
        other => return Err(format!("expected SymlinkRejected on leaf, got {other:?}").into()),
    }
    match ensure_no_symlink_ancestors(&sym.join("sub").join("missing")) {
        Err(MaloError::SymlinkRejected(p)) => assert_eq!(p, sym),
        other => return Err(format!("expected SymlinkRejected on parent, got {other:?}").into()),
    }

    let dangling = tmp.path().join("dangling");
    std::os::unix::fs::symlink(tmp.path().join("nope"), &dangling)?;
    match ensure_no_symlink_ancestors(&dangling) {
        Err(MaloError::SymlinkRejected(p)) => assert_eq!(p, dangling),
        other => {
            return Err(format!("expected SymlinkRejected on dangling, got {other:?}").into());
        }
    }
    Ok(())
}

#[test]
fn validate_nearest_existing_ancestor_locks_existing_ancestor_rules() -> TestResult {
    assert!(matches!(
        validate_nearest_existing_ancestor(Path::new("rel/sub")),
        Err(MaloError::InvalidPath { .. })
    ));

    let tmp = tempfile::tempdir()?;
    let reg = tmp.path().join("reg");
    std::fs::write(&reg, "x")?;
    assert!(matches!(
        validate_nearest_existing_ancestor(&reg),
        Err(MaloError::InvalidPath { .. })
    ));

    let priv_dir = tmp.path().join("priv");
    std::fs::create_dir(&priv_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&priv_dir, std::fs::Permissions::from_mode(0o700))?;
        validate_nearest_existing_ancestor(&priv_dir.join("a").join("b"))?;

        let open_dir = tmp.path().join("open");
        std::fs::create_dir(&open_dir)?;
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777))?;
        assert!(matches!(
            validate_nearest_existing_ancestor(&open_dir.join("missing")),
            Err(MaloError::Policy(_))
        ));

        // Only the nearest existing ancestor is validated.
        let nested_priv = open_dir.join("nested_priv");
        std::fs::create_dir(&nested_priv)?;
        std::fs::set_permissions(&nested_priv, std::fs::Permissions::from_mode(0o700))?;
        validate_nearest_existing_ancestor(&nested_priv.join("future_child"))?;

        let sym = tmp.path().join("sym");
        std::os::unix::fs::symlink(&priv_dir, &sym)?;
        assert!(matches!(
            validate_nearest_existing_ancestor(&sym.join("future_child")),
            Err(MaloError::SymlinkRejected(_))
        ));

        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::symlink_metadata("/tmp")
            && meta.uid() == 0
            && (meta.mode() & 0o1000 != 0)
            && (meta.mode() & 0o022 != 0)
        {
            validate_nearest_existing_ancestor(Path::new("/tmp/malo-nonexistent-spec-lock"))?;
        }
    }
    #[cfg(not(unix))]
    {
        validate_nearest_existing_ancestor(&priv_dir.join("a").join("b"))?;
    }
    Ok(())
}

#[test]
fn ensure_private_dir_and_chmod_private_dir_lock_modes_and_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let nested = tmp.path().join("nested").join("dir");
    ensure_private_dir(&nested)?;
    assert!(nested.is_dir());

    let reg = tmp.path().join("regular");
    std::fs::write(&reg, "keep")?;
    assert!(ensure_private_dir(&reg).is_err());
    assert_eq!(std::fs::read_to_string(&reg)?, "keep");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let nested_mode = std::fs::symlink_metadata(&nested)?.permissions().mode() & 0o777;
        assert_eq!(nested_mode, 0o700);

        // Existing 0777 directory owned by current user is tightened to 0700.
        let wide = tmp.path().join("wide");
        std::fs::create_dir(&wide)?;
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777))?;
        ensure_private_dir(&wide)?;
        assert_eq!(
            std::fs::symlink_metadata(&wide)?.permissions().mode() & 0o777,
            0o700
        );

        let sym = tmp.path().join("sym");
        std::os::unix::fs::symlink(&wide, &sym)?;
        assert!(matches!(
            ensure_private_dir(&sym),
            Err(MaloError::SymlinkRejected(_))
        ));
        assert!(matches!(
            ensure_private_dir(&sym.join("child")),
            Err(MaloError::SymlinkRejected(_))
        ));

        let loose = tmp.path().join("loose");
        std::fs::create_dir(&loose)?;
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755))?;
        chmod_private_dir(&loose)?;
        assert_eq!(
            std::fs::symlink_metadata(&loose)?.permissions().mode() & 0o777,
            0o700
        );
        assert!(chmod_private_dir(&sym).is_err());
        assert!(chmod_private_dir(&reg).is_err());
    }
    #[cfg(not(unix))]
    {
        assert!(matches!(
            chmod_private_dir(&nested),
            Err(MaloError::LevelUnavailable(_))
        ));
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn validate_unix_killswitch_locks_inactive_restricted_and_tampered() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    use malo_os::fs_safe::validate_unix_killswitch;
    use malo_os::{KillswitchStatus, current_euid};

    let tmp = tempfile::tempdir()?;
    let euid = current_euid();

    assert_eq!(
        validate_unix_killswitch(&tmp.path().join("missing"), euid),
        KillswitchStatus::Inactive
    );

    let wide = tmp.path().join("wide");
    std::fs::create_dir(&wide)?;
    std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777))?;
    let ks_wide = wide.join("disable");
    std::fs::write(&ks_wide, "1")?;
    assert!(matches!(
        validate_unix_killswitch(&ks_wide, euid),
        KillswitchStatus::TamperedOrInvalid { .. }
    ));

    let real = tmp.path().join("real");
    std::fs::create_dir(&real)?;
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))?;
    let ks_real = real.join("disable");
    std::fs::write(&ks_real, "1")?;
    let sym_parent = tmp.path().join("sym_parent");
    std::os::unix::fs::symlink(&real, &sym_parent)?;
    assert!(matches!(
        validate_unix_killswitch(&sym_parent.join("disable"), euid),
        KillswitchStatus::TamperedOrInvalid { .. }
    ));

    let dangling = tmp.path().join("dangling_ks");
    std::os::unix::fs::symlink(tmp.path().join("nowhere"), &dangling)?;
    assert!(matches!(
        validate_unix_killswitch(&dangling, euid),
        KillswitchStatus::TamperedOrInvalid { .. }
    ));

    let dir_leaf = tmp.path().join("dir_ks");
    std::fs::create_dir(&dir_leaf)?;
    assert!(matches!(
        validate_unix_killswitch(&dir_leaf, euid),
        KillswitchStatus::TamperedOrInvalid { .. }
    ));

    let fifo_leaf = tmp.path().join("fifo_ks");
    make_fifo(&fifo_leaf)?;
    assert!(matches!(
        validate_unix_killswitch(&fifo_leaf, euid),
        KillswitchStatus::TamperedOrInvalid { .. }
    ));

    let ansi_leaf = wide.join("bad\u{001B}[31mname");
    std::fs::write(&ansi_leaf, "1")?;
    match validate_unix_killswitch(&ansi_leaf, euid) {
        KillswitchStatus::TamperedOrInvalid { path, .. } => {
            assert!(!path.contains('\u{001B}'));
        }
        other => return Err(format!("expected TamperedOrInvalid, got {other:?}").into()),
    }

    if euid != 0 {
        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked)?;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))?;
        let status = validate_unix_killswitch(&locked.join("disable"), euid);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))?;
        assert!(matches!(status, KillswitchStatus::Restricted { .. }));
    }
    Ok(())
}

#[test]
fn read_regular_bounded_locks_limits_utf8_types_and_sanitization() -> TestResult {
    let tmp = tempfile::tempdir()?;

    let empty = tmp.path().join("empty.txt");
    std::fs::write(&empty, "")?;
    assert_eq!(read_regular_bounded(&empty, 0)?, "");

    let data_file = tmp.path().join("data.txt");
    std::fs::write(&data_file, "hello")?;
    assert_eq!(read_regular_bounded(&data_file, 5)?, "hello");
    assert_eq!(read_regular_bounded(&data_file, u64::MAX)?, "hello");
    assert!(matches!(
        read_regular_bounded(&data_file, 4),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        read_regular_bounded(&data_file, 0),
        Err(MaloError::InvalidPath { .. })
    ));

    let bad_utf8 = tmp.path().join("bad.bin");
    std::fs::write(&bad_utf8, [0xFF_u8, 0xFE_u8])?;
    assert!(matches!(
        read_regular_bounded(&bad_utf8, 16),
        Err(MaloError::Io { .. })
    ));

    assert!(matches!(
        read_regular_bounded(tmp.path(), 64),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        read_regular_bounded(&tmp.path().join("missing"), 64),
        Err(MaloError::Io { .. })
    ));

    #[cfg(unix)]
    {
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&data_file, &link)?;
        match read_regular_bounded(&link, 64) {
            Err(MaloError::SymlinkRejected(p)) => assert_eq!(p, link),
            other => return Err(format!("expected SymlinkRejected, got {other:?}").into()),
        }

        let fifo = tmp.path().join("pipe");
        make_fifo(&fifo)?;
        assert!(matches!(
            read_regular_bounded(&fifo, 64),
            Err(MaloError::InvalidPath { .. })
        ));

        let ansi_dir = tmp.path().join("dir\u{001B}[31mred");
        std::fs::create_dir(&ansi_dir)?;
        match read_regular_bounded(&ansi_dir, 64) {
            Err(MaloError::InvalidPath { path, .. }) => assert!(!path.contains('\u{001B}')),
            other => return Err(format!("expected InvalidPath, got {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn write_atomic_nofollow_and_repo_mode_lock_permissions_and_cleanup() -> TestResult {
    assert!(matches!(
        write_atomic_nofollow(Path::new(""), "x", false),
        Err(MaloError::InvalidPath { .. })
    ));
    assert!(matches!(
        write_atomic_nofollow(Path::new("/"), "x", false),
        Err(MaloError::InvalidPath { .. })
    ));

    let tmp = tempfile::tempdir()?;
    let priv_dir = tmp.path().join("priv_new");
    let priv_file = priv_dir.join("secret.txt");
    let priv_exec = priv_dir.join("run.sh");
    write_atomic_nofollow(&priv_file, "héllo\0world", false)?;
    write_atomic_nofollow(&priv_exec, "#!/bin/sh\n", true)?;
    assert_eq!(read_regular_bounded(&priv_file, 128)?, "héllo\0world");

    let repo_dir = tmp.path().join("repo_new");
    let repo_file = repo_dir.join("AGENTS.md");
    let repo_exec = repo_dir.join("hook");
    write_repo_file_atomic_nofollow(&repo_file, "", false)?;
    write_repo_file_atomic_nofollow(&repo_exec, "#!/bin/sh\n", true)?;
    assert_eq!(read_regular_bounded(&repo_file, 16)?, "");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&priv_dir)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&priv_file)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(&priv_exec)?.permissions().mode() & 0o777,
            0o700
        );
        let repo_dir_mode = std::fs::symlink_metadata(&repo_dir)?.permissions().mode() & 0o777;
        assert_eq!(repo_dir_mode & 0o700, 0o700);
        assert_eq!(repo_dir_mode & 0o022, 0);
        assert_eq!(
            std::fs::symlink_metadata(&repo_file)?.permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::symlink_metadata(&repo_exec)?.permissions().mode() & 0o777,
            0o755
        );

        let target = tmp.path().join("target.txt");
        std::fs::write(&target, "orig")?;
        let sym = tmp.path().join("sym.txt");
        std::os::unix::fs::symlink(&target, &sym)?;
        assert!(matches!(
            write_atomic_nofollow(&sym, "overwrite", false),
            Err(MaloError::SymlinkRejected(_))
        ));
        assert_eq!(std::fs::read_to_string(&target)?, "orig");

        let sym_dir = tmp.path().join("sym_dir");
        std::os::unix::fs::symlink(&priv_dir, &sym_dir)?;
        assert!(matches!(
            write_atomic_nofollow(&sym_dir.join("via_sym.txt"), "x", false),
            Err(MaloError::SymlinkRejected(_))
        ));
        assert!(!priv_dir.join("via_sym.txt").exists());

        // Atomic rename replaces only the target entry, leaving sibling hard links intact.
        let orig = tmp.path().join("hl_orig.txt");
        let sibling = tmp.path().join("hl_sibling.txt");
        std::fs::write(&orig, "before")?;
        std::fs::hard_link(&orig, &sibling)?;
        write_atomic_nofollow(&orig, "after", false)?;
        assert_eq!(std::fs::read_to_string(&orig)?, "after");
        assert_eq!(std::fs::read_to_string(&sibling)?, "before");
    }

    // Rename failure against an existing directory cleans up its temporary file.
    let dir_target_parent = tmp.path().join("cleanup_test");
    let dir_target = dir_target_parent.join("existing_dir");
    std::fs::create_dir_all(&dir_target)?;
    assert!(matches!(
        write_atomic_nofollow(&dir_target, "data", false),
        Err(MaloError::Io { .. })
    ));
    let remaining: Vec<_> =
        std::fs::read_dir(&dir_target_parent)?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(remaining.len(), 1);

    // Concurrent multi-thread writes leave no stray `.tmp` files and never corrupt content.
    let conc_dir = tmp.path().join("concurrent");
    std::fs::create_dir(&conc_dir)?;
    #[cfg(unix)]
    {
        let shared = conc_dir.join("shared.txt");
        let payloads = [
            "alpha-payload-11111",
            "bravo-payload-22222",
            "charlie-payload-33333",
            "delta-payload-44444",
        ];
        std::thread::scope(|scope| -> TestResult {
            let mut handles = Vec::new();
            for payload in payloads {
                let path_ref = shared.as_path();
                handles.push(scope.spawn(move || -> malo_core::error::Result<()> {
                    for _ in 0..8 {
                        write_atomic_nofollow(path_ref, payload, false)?;
                    }
                    Ok(())
                }));
            }
            for handle in handles {
                let res = handle.join().map_err(|_| "worker thread panicked")?;
                res?;
            }
            Ok(())
        })?;
        let final_text = read_regular_bounded(&shared, 128)?;
        assert!(payloads.contains(&final_text.as_str()));
        let entries: Vec<_> =
            std::fs::read_dir(&conc_dir)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 1);
    }
    #[cfg(not(unix))]
    {
        std::thread::scope(|scope| -> TestResult {
            let mut handles = Vec::new();
            for idx in 0..4_usize {
                let out_path = conc_dir.join(format!("item-{idx}.txt"));
                handles.push(scope.spawn(move || -> malo_core::error::Result<()> {
                    write_atomic_nofollow(&out_path, &format!("payload-{idx}"), false)
                }));
            }
            for handle in handles {
                let res = handle.join().map_err(|_| "worker thread panicked")?;
                res?;
            }
            Ok(())
        })?;
        let entries: Vec<_> =
            std::fs::read_dir(&conc_dir)?.collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(entries.len(), 4);
    }
    Ok(())
}
