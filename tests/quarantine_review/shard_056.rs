#[cfg(target_os = "linux")]
use crate::common::TestResult;

/// QUARANTINE: crates/malo-os/src/linux.rs:1181 | When non-root calls `spawn_popup_mode_stdio` with `target_uid_gid: Some((uid, gid))`, `validate_popup_spawn_params` returns `drop_ids = None`, yet `filter_validated_display_env` still validates `XDG_RUNTIME_DIR`/`XAUTHORITY` against the original `target_uid_gid` instead of `drop_ids` (`current_euid()`). | Should non-root reject mismatched `target_uid_gid` fail-closed or pass `drop_ids` consistently?
#[cfg(target_os = "linux")]
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous contract for non-root target_uid_gid passed to spawn_popup_mode_stdio"]
fn quarantine_non_root_target_uid_gid_display_env_consistency() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    use malo_os::linux::{
        PopupStdioMode, get_euid, is_root, read_process_info, spawn_popup_mode_stdio,
    };

    if is_root() {
        return Ok(());
    }

    let other_uid = get_euid().saturating_add(1);
    let other_gid = read_process_info(std::process::id())
        .gid
        .unwrap_or(other_uid)
        .saturating_add(1);
    let other_rt = format!("/run/user/{other_uid}");

    let tmp = tempfile::tempdir()?;
    let script = tmp.path().join("rt_dump.sh");
    std::fs::write(&script, "#!/bin/sh\nprintf '%s' \"$XDG_RUNTIME_DIR\"\n")?;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;

    if let Ok(reply) = spawn_popup_mode_stdio(
        &script,
        PopupStdioMode::Approval,
        Some((other_uid, other_gid)),
        &[("DISPLAY", ":0"), ("XDG_RUNTIME_DIR", other_rt.as_str())],
        b"",
        5,
        |_, _| {},
    ) {
        assert_ne!(
            std::str::from_utf8(&reply)?,
            other_rt,
            "non-root popup received another UID's XDG_RUNTIME_DIR without dropping privileges"
        );
    }
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:1009 | `validate_popup_spawn_params` checks `symlink_metadata(malo_exe)` only on the leaf file when running as root before calling `Command::new(malo_exe)`. | Should root popup execution also validate parent directories and execute via `fexecve` on an `O_NOFOLLOW` descriptor?
#[cfg(target_os = "linux")]
#[test]
#[ignore = "QUARANTINE_PREPROD: Policy decision on ancestor-dir checks and fexecve for root-spawned popup binary"]
fn quarantine_root_popup_binary_parent_dirs_and_fexecve() -> TestResult {
    let src = std::fs::read_to_string(
        crate::common::repo_root().join("crates/malo-os/src/linux.rs"),
    )?;
    assert!(
        src.contains("fexecve"),
        "validate_popup_spawn_params relies on path-based Command::new rather than fexecve"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/linux.rs:976 | `drop_privileges_ordered` ignores the return values of `prctl(PR_SET_NO_NEW_PRIVS, 1)` and `prctl(PR_SET_DUMPABLE, 0)`. | Should `prctl` failure abort popup execution fail-closed?
#[cfg(target_os = "linux")]
#[test]
#[ignore = "QUARANTINE_PREPROD: Policy decision on failing closed if PR_SET_NO_NEW_PRIVS or PR_SET_DUMPABLE returns an error"]
fn quarantine_drop_privileges_checks_prctl_return_values() -> TestResult {
    let src = std::fs::read_to_string(
        crate::common::repo_root().join("crates/malo-os/src/linux.rs"),
    )?;
    assert!(
        !src.contains("let _ = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS"),
        "drop_privileges_ordered ignores prctl(PR_SET_NO_NEW_PRIVS) return value"
    );
    Ok(())
}
