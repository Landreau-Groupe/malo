use crate::common::{TestResult, repo_root};

#[test]
fn macos_has_gui_session_heuristic_requires_encoding_and_no_ssh() {
    assert!(malo_core::paths::macos_has_gui_session(
        Some("0x1F5:0:0"),
        false
    ));
    assert!(malo_core::paths::macos_has_gui_session(
        Some("  0x1F6:0:0  "),
        false
    ));
    assert!(!malo_core::paths::macos_has_gui_session(Some(""), false));
    assert!(!malo_core::paths::macos_has_gui_session(
        Some("   \t\n "),
        false
    ));
    assert!(!malo_core::paths::macos_has_gui_session(None, false));
    assert!(!malo_core::paths::macos_has_gui_session(
        Some("0x1F5:0:0"),
        true
    ));
    assert!(!malo_core::paths::macos_has_gui_session(None, true));
}

#[test]
fn macos_source_preserves_killswitch_and_platform_contract() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-os/src/macos.rs"))?;
    for expected in [
        "pub const LEVEL3_KILLSWITCH_PATH: &str = \"/private/var/run/malo/disable\";",
        "__CF_USER_TEXT_ENCODING",
        "SSH_TTY",
        "SSH_CONNECTION",
        "SSH_CLIENT",
        "malo_core::paths::macos_has_gui_session",
        "libc::getpeereid",
        "pid: None",
        "vec![0_u8; 4_096]",
        "libc::proc_pidpath",
        "libc::proc_pidinfo",
        "libc::PROC_PIDTBSDINFO",
        "\"processus macOS\"",
        "\"inconnu\"",
        "validate_unix_killswitch",
        "LEVEL3_KILLSWITCH_PATH",
    ] {
        assert!(
            src.contains(expected),
            "expected macos.rs contract token missing: {expected}"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_level3_killswitch_path_avoids_var_run_symlink() {
    assert_eq!(
        malo_os::macos::LEVEL3_KILLSWITCH_PATH,
        "/private/var/run/malo/disable"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_euid_and_is_root_match_current_effective_uid() {
    let euid = malo_os::macos::get_euid();
    assert_eq!(Some(euid), malo_os::current_effective_uid());
    assert_eq!(malo_os::macos::is_root(), euid == 0);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_ipc_peer_creds_returns_uid_and_none_pid() -> TestResult {
    let (a, _b) = std::os::unix::net::UnixStream::pair()?;
    let creds = malo_os::macos::ipc_peer_creds(&a)?;
    assert_eq!(creds.uid, malo_os::macos::get_euid());
    assert_ne!(creds.gid, u32::MAX);
    assert_eq!(creds.pid, None);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_read_process_info_self_and_overflow_pid() {
    let self_pid = std::process::id();
    let info = malo_os::macos::read_process_info(self_pid);
    assert_eq!(info.pid, self_pid);
    assert_eq!(info.uid, Some(malo_os::macos::get_euid()));
    assert!(info.gid.is_some());
    assert!(!info.name.is_empty());
    assert_ne!(info.name, "processus macOS");
    assert!(info.cmdline_untrusted.starts_with('/'));

    for overflow_pid in [1_u32 << 31, u32::MAX] {
        let fallback = malo_os::macos::read_process_info(overflow_pid);
        assert_eq!(fallback.pid, overflow_pid);
        assert_eq!(fallback.ppid, 0);
        assert_eq!(fallback.uid, None);
        assert_eq!(fallback.gid, None);
        assert_eq!(fallback.name, "processus macOS");
        assert!(fallback.cmdline_untrusted.is_empty());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_check_killswitch_level3_reports_canonical_path() {
    match malo_os::macos::check_killswitch_level3() {
        malo_os::KillswitchStatus::Inactive => {}
        malo_os::KillswitchStatus::Active { path }
        | malo_os::KillswitchStatus::Restricted { path, .. }
        | malo_os::KillswitchStatus::TamperedOrInvalid { path, .. } => {
            assert_eq!(path, malo_os::macos::LEVEL3_KILLSWITCH_PATH);
        }
    }
}
