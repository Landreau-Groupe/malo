/// QUARANTINE: crates/malo-os/src/macos.rs:11,158-160 | `LEVEL3_KILLSWITCH_PATH` (`/private/var/run/malo/disable`) is validated by `validate_unix_killswitch(..., 0)`, which rejects any ancestor with `mode & 0o022 != 0`; on stock macOS `/private/var/run` is typically `0775` (`root:daemon`), causing `check_killswitch_level3()` to fail closed with `TamperedOrInvalid` even for a legitimate root-owned kill-switch file | Should `LEVEL3_KILLSWITCH_PATH` move under a `0755 root:wheel` macOS parent (or keep rejecting `/private/var/run` `0775` so the guard never disables)?
#[cfg(target_os = "macos")]
#[test]
#[ignore = "QUARANTINE_PREPROD: stock macOS /private/var/run is typically 0775 (root:daemon), incompatible with strict mode & 0o022 == 0 ancestor check"]
fn macos_level3_killswitch_parent_var_run_mode_tradeoff() -> crate::common::TestResult {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata("/private/var/run")?;
    assert_eq!(
        meta.mode() & 0o022,
        0,
        "/private/var/run mode {:o} is group/world-writable; validate_unix_killswitch rejects it as TamperedOrInvalid",
        meta.mode() & 0o777
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/macos.rs:39-52 | `ipc_peer_creds` calls `libc::getpeereid` and always returns `pid: None` on macOS (unlike Linux `SO_PEERCRED`); current macOS callers only check `uid`, while peer-PID callers fail closed when `pid` is `None` | Should `macos::ipc_peer_creds` also query `LOCAL_PEERPID` via `getsockopt` to populate `PeerCreds.pid` on macOS?
#[cfg(target_os = "macos")]
#[test]
#[ignore = "QUARANTINE_PREPROD: macOS ipc_peer_creds uses getpeereid only and always returns pid: None"]
fn macos_ipc_peer_creds_does_not_populate_pid() -> crate::common::TestResult {
    let (a, _b) = std::os::unix::net::UnixStream::pair()?;
    let creds = malo_os::macos::ipc_peer_creds(&a)?;
    assert!(
        creds.pid.is_some(),
        "expected peer PID via LOCAL_PEERPID on macOS"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-os/src/macos.rs:25-33 | `has_gui_session` relies on `__CF_USER_TEXT_ENCODING` and `SSH_TTY`/`SSH_CONNECTION`/`SSH_CLIENT` environment variables rather than querying the WindowServer/CoreGraphics session state; any non-whitespace `__CF_USER_TEXT_ENCODING` value without `SSH_*` evaluates to `true` | Should `macos::has_gui_session` keep the conservative env-var heuristic or query native macOS session APIs?
#[test]
#[ignore = "QUARANTINE_PREPROD: env-var GUI session heuristic accepts any non-empty __CF_USER_TEXT_ENCODING when SSH_* vars are unset"]
fn macos_has_gui_session_env_heuristic_question() {
    assert!(
        !malo_core::paths::macos_has_gui_session(Some("arbitrary-non-aqua-value"), false),
        "heuristic currently treats any non-whitespace __CF_USER_TEXT_ENCODING without SSH_* as a GUI session"
    );
}
