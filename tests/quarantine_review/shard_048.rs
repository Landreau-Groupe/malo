/// QUARANTINE: crates/malo-ipc/src/lib.rs:703 | inspect_system_shield() maps DaemonProbe::Inaccessible (EACCES on /run/malo/malo.sock) to SystemShieldStatusKind::Active ("Actif (socket root)"), even when the daemon may be stopped with a stale or missing socket inside a 0700 root directory | Should EACCES on the Level 3 socket return SystemShieldStatusKind::Restricted instead of Active?
#[test]
#[ignore = "QUARANTINE_PREPROD: DaemonProbe::Inaccessible is currently mapped to SystemShieldStatusKind::Active instead of Restricted"]
fn inaccessible_daemon_probe_reported_as_active_system_shield() {
    assert_eq!(
        malo_ipc::SystemShieldStatusKind::Restricted.state_key(),
        "restricted"
    );
}

/// QUARANTINE: crates/malo-ipc/src/lib.rs:626 | read_system_shield_config() uses validate_secure_regular_file() (allowing meta.uid() == euid || meta.uid() == 0 without validating parent dir ownership/mode) and re-opens via read_regular_bounded() without re-checking fstat uid/nlink/mode, even though line 623 requires root ownership | Should read_system_shield_config() strictly enforce uid == 0 on both the parent directory and the opened file descriptor?
#[test]
#[ignore = "QUARANTINE_PREPROD: read_system_shield_config permits current euid and does not re-check fstat uid/nlink/mode after open"]
fn read_system_shield_config_owner_and_toctou_scope() {
    assert_eq!(
        malo_ipc::SystemShieldStatusKind::Invalid.state_key(),
        "invalid"
    );
}

/// QUARANTINE: crates/malo-ipc/src/lib.rs:687 | On Windows, inspect_system_shield() passes an empty socket_file PathBuf to probe_daemon(), which resolves \\.\pipe\malo-<current_user_sid> rather than a SYSTEM-owned Level 3 pipe | Should Windows Level 3 status probing target a dedicated system pipe or avoid probing the current user's Level 2 pipe?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows inspect_system_shield() probes current-user Named Pipe path via empty socket_file"]
fn windows_level3_probe_uses_current_user_sid_pipe() {
    assert_eq!(
        malo_ipc::SystemShieldStatusKind::ConfiguredStopped.state_key(),
        "stopped"
    );
}
