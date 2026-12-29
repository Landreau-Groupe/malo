/// QUARANTINE: crates/malo-os/src/windows.rs:617 | `check_killswitch_level3` returns `TamperedOrInvalid` instead of `Restricted` on `PermissionDenied` when opening `%ProgramData%\Malo` or `disable` | Should non-admin `ERROR_ACCESS_DENIED` on the kill-switch path map to `KillswitchStatus::Restricted` like Linux/macOS?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous Restricted vs TamperedOrInvalid mapping on Windows ACCESS_DENIED"]
fn quarantine_windows_killswitch_access_denied_status_variant() {
    #[cfg(windows)]
    {
        let _ = malo_os::windows::check_killswitch_level3();
    }
}

/// QUARANTINE: crates/malo-os/src/windows.rs:644 | `check_killswitch_level3` checks owner SID (`SYSTEM`/`Administrators`), non-reparse, regular file, and `nNumberOfLinks == 1`, but does not verify NTFS DACLs against non-admin write ACEs or keep the parent directory handle pinned across `opts.open(path)` | Should Windows kill-switch verification also reject permissive DACLs on `Malo` / `disable` and/or check `%ProgramData%` itself?
#[test]
#[ignore = "QUARANTINE_PREPROD: Policy decision on strict NTFS DACL and grandparent checks for Level 3 kill-switch"]
fn quarantine_windows_killswitch_dacl_and_parent_pinning() {
    #[cfg(windows)]
    {
        let _ = malo_os::windows::check_killswitch_level3();
    }
}

/// QUARANTINE: crates/malo-os/src/windows.rs:988 | `verify_named_pipe_server_identity` accepts `BUILTIN\Administrators` (`S-1-5-32-544`) as pipe owner and treats the `server_pid` token user SID check as best-effort (skipped if `OpenProcess`, `OpenProcessToken`, or `token_user_sid_string` fails) | Should client verification fail closed when a `BUILTIN\Administrators`-owned pipe server's token SID cannot be confirmed as `expected_user_sid` or `LOCAL_SYSTEM_SID`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Trust-model tradeoff for elevated admin-owned Named Pipes when OpenProcess fails"]
fn quarantine_windows_named_pipe_admin_owner_best_effort_proc_sid() {
    #[cfg(windows)]
    {
        let _ = malo_os::windows::current_user_sid_string();
    }
}

/// QUARANTINE: crates/malo-os/src/windows.rs:1121 | `build_icacls_preview` accepts relative paths, `..` traversal, and `-`/`/`-prefixed paths and writes backup to relative `"malo-acl-backup.txt"` | Should `build_icacls_preview` require an absolute canonical directory path and an explicit absolute backup file path?
#[test]
#[ignore = "QUARANTINE_PREPROD: Soft validation and relative backup path UX decision in build_icacls_preview"]
fn quarantine_windows_build_icacls_preview_relative_paths() {
    #[cfg(windows)]
    {
        let _ = malo_os::windows::build_icacls_preview(std::path::Path::new("malo-rel"));
    }
}
