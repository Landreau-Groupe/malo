use malo_os::level3::{
    linux_systemd_unit, macos_launch_daemon_plist, windows_scheduled_task_script,
};

/// QUARANTINE: crates/malo-os/src/level3.rs:14 | validate_bin_path accepts unnormalized ".." traversal segments, trailing slashes, and root paths ("/", "C:\\") in generated root-privilege service scripts | Should level3 script generators reject ".." segments and directory/root paths?
#[test]
#[ignore = "QUARANTINE_PREPROD: rejecting '..' or trailing '/' changes which --bin paths callers can pass"]
fn reject_parent_traversal_and_directory_paths_in_level3_generators() {
    assert!(linux_systemd_unit("/usr/local/bin/../../tmp/malo").is_err());
    assert!(linux_systemd_unit("/").is_err());
    assert!(linux_systemd_unit("/usr/local/bin/").is_err());
    assert!(macos_launch_daemon_plist("/usr/local/bin/../../tmp/malo").is_err());
    assert!(windows_scheduled_task_script(r"C:\Program Files\Malo\..\..\Temp\malo.exe").is_err());
    assert!(windows_scheduled_task_script(r"C:\").is_err());
}

/// QUARANTINE: crates/malo-os/src/level3.rs:118 | windows_scheduled_task_script stores acl-backup.txt inside %ProgramData%\Malo and runs icacls /grant:r without /t (pre-existing children keep explicit ACEs) | Should acl-backup.txt live outside %ProgramData%\Malo and should icacls /grant:r apply recursively with /t?
#[test]
#[ignore = "QUARANTINE_PREPROD: changing Windows NTFS ACL script semantics requires admin review"]
fn windows_icacls_hardening_scope_and_backup_location() {
    let script = windows_scheduled_task_script(r"C:\Program Files\Malo\malo.exe")
        .expect("nominal Windows path should succeed");
    assert!(!script.contains("(Join-Path $ProgramDataMalo 'acl-backup.txt')"));
    assert!(script.contains("/grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" /t"));
}

/// QUARANTINE: crates/malo-os/src/level3.rs:19 | validate_bin_path allows NTFS-illegal filename characters ('<', '>', '*', '?') in Windows paths (safe inside PowerShell single quotes, invalid on NTFS) | Should Windows script generation reject '<', '>', '*', and '?' in malo_bin_path?
#[test]
#[ignore = "QUARANTINE_PREPROD: tightening Windows character allowlist alters accepted --bin inputs"]
fn windows_reject_ntfs_invalid_filename_chars() {
    for ch in ['<', '>', '*', '?'] {
        let candidate = format!(r"C:\Malo{ch}Dir\malo.exe");
        assert!(windows_scheduled_task_script(&candidate).is_err());
    }
}

/// QUARANTINE: crates/malo-os/src/level3.rs:164 | macos_launch_daemon_plist sets <KeepAlive><false/> whereas linux_systemd_unit sets Restart=on-failure | Should the macOS LaunchDaemon template enable KeepAlive once real-time Level 3 interception is supported on macOS?
#[test]
#[ignore = "QUARANTINE_PREPROD: LaunchDaemon restart behavior is a platform design choice"]
fn macos_launch_daemon_keep_alive_policy() {
    let plist = macos_launch_daemon_plist("/usr/local/bin/malo")
        .expect("nominal macOS path should succeed");
    assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
}
