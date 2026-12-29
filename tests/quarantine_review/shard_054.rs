use crate::common::TestResult;

/// QUARANTINE: crates/malo-os/src/lib.rs:614 | Non-UTF-8 XDG_CONFIG_HOME, XDG_STATE_HOME, XDG_RUNTIME_DIR (and Windows LOCALAPPDATA at line 674) silently fall back to default directories instead of failing closed. | Should non-UTF-8 values in XDG_*/LOCALAPPDATA return an error (fail-closed) instead of falling back to defaults?
#[cfg(target_os = "linux")]
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether non-UTF-8 XDG_* env vars should fail closed or fall back to defaults"]
fn non_utf8_xdg_config_home_should_fail_closed() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;

    use crate::common::malo_bin;

    let bad_xdg = OsStr::from_bytes(b"/tmp/malo-\xff");
    let out = Command::new(malo_bin())
        .arg("doctor")
        .env("HOME", "/nonexistent/malo-shard054-home")
        .env("XDG_CONFIG_HOME", bad_xdg)
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/lib.rs:610 | resolve_standard_os_paths() reads caller-supplied $HOME (validated against /tmp etc.) rather than authoritative_user_home() from getpwuid_r(geteuid()). | Should Levels 1/2 path discovery keep honoring $HOME overrides or cross-check/prefer authoritative_user_home()?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether Levels 1/2 path discovery should keep trusting $HOME overrides"]
fn standard_os_paths_home_override_vs_getpwuid_policy() -> TestResult {
    let _ = malo_os::resolve_level3_system_paths()?;
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/lib.rs:325 | is_executable_regular_file follows symlinks via std::fs::metadata and accepts any regular file with mode & 0o111 != 0, including group/world-writable binaries (mode & 0o022 != 0). | Should trusted system binary resolution reject group/world-writable executable targets while keeping symlink and Homebrew compatibility?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether is_executable_regular_file should reject 0o022 writable binaries"]
fn trusted_binary_resolution_writable_bit_policy() {
    let _ = malo_os::trusted_system_binary_candidates("ssh");
}

/// QUARANTINE: crates/malo-os/src/lib.rs:215 | authoritative_user_home() calls fs_safe::validate_secure_dir(&canon), which permits root-owned directories (meta.uid() == 0) even for non-root callers. | For non-root callers, should authoritative_user_home() require meta.uid() == current_euid() strictly?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether non-root authoritative_user_home() should reject root-owned home dirs"]
fn authoritative_user_home_root_owned_dir_for_non_root() {
    #[cfg(unix)]
    {
        let _ = malo_os::authoritative_user_home();
    }
}

/// QUARANTINE: crates/malo-os/src/lib.rs:567 | resolve_app_paths() in portable mode validates exe_dir with validate_secure_dir() without applying validate_xdg_abs_path()'s /tmp, /var/tmp, and /dev/shm ban. | Should portable mode also refuse executable directories under /tmp, /var/tmp, or /dev/shm?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether portable mode should forbid user-owned 0700 dirs under /tmp"]
fn portable_mode_under_tmp_policy() {
    let _ = malo_os::current_platform_info();
}
