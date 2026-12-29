use crate::common::TestResult;

#[cfg(target_os = "linux")]
struct ChildGuard(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
fn wait_fd_readable(fd: std::os::fd::RawFd, timeout_ms: i32) -> std::io::Result<()> {
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_millis(u64::try_from(timeout_ms.max(0)).unwrap_or(0));
    loop {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pipe ready timeout",
            ));
        }
        let rem_ms = i32::try_from(rem.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` references a single valid `pollfd` entry for the open descriptor `fd`.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, rem_ms) };
        if rc > 0 {
            return Ok(());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pipe ready timeout",
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_env_holder(envs: &[(&str, &str)]) -> std::result::Result<ChildGuard, Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "echo R; read _"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for &(key, val) in envs {
        cmd.env(key, val);
    }
    let mut child = ChildGuard(cmd.spawn()?);
    let stdout = child
        .0
        .stdout
        .as_mut()
        .ok_or("missing stdout pipe on helper child")?;
    wait_fd_readable(stdout.as_raw_fd(), 2_000)?;
    let mut ready = [0_u8; 1];
    stdout.read_exact(&mut ready)?;
    if ready[0] != b'R' {
        return Err(format!("unexpected helper ready byte: {:?}", ready[0]).into());
    }
    Ok(child)
}

#[test]
fn linux_has_gui_session_preserves_ssh_forwarded_display_and_trims_whitespace() {
    assert!(!malo_core::paths::linux_has_gui_session(None, None));
    assert!(!malo_core::paths::linux_has_gui_session(
        Some("   "),
        Some("")
    ));
    assert!(malo_core::paths::linux_has_gui_session(
        Some("wayland-0"),
        None
    ));
    // Intentional behavior documented in `crates/malo-os/src/linux.rs:66-67`.
    assert!(malo_core::paths::linux_has_gui_session(
        None,
        Some("localhost:10.0")
    ));
}

#[test]
#[cfg(target_os = "linux")]
fn level3_killswitch_path_is_immutable_run_malo_disable() {
    assert_eq!(malo_os::linux::LEVEL3_KILLSWITCH_PATH, "/run/malo/disable");
}

#[test]
#[cfg(target_os = "linux")]
fn detect_wsl2_matches_proc_osrelease_heuristic() {
    let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let lower = osrelease.to_ascii_lowercase();
    let expected = lower.contains("microsoft") || lower.contains("wsl");
    assert_eq!(malo_os::linux::detect_wsl2(), expected);
}

#[test]
#[cfg(target_os = "linux")]
fn get_euid_and_is_root_match_libc_geteuid() {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    let expected = unsafe { libc::geteuid() };
    assert_eq!(malo_os::linux::get_euid(), expected);
    assert_eq!(malo_os::linux::is_root(), expected == 0);
}

#[test]
#[cfg(target_os = "linux")]
fn has_gui_session_matches_process_environment() {
    let wayland = std::env::var("WAYLAND_DISPLAY").ok();
    let display = std::env::var("DISPLAY").ok();
    let expected =
        malo_core::paths::linux_has_gui_session(wayland.as_deref(), display.as_deref());
    assert_eq!(malo_os::linux::has_gui_session(), expected);
}

#[test]
#[cfg(target_os = "linux")]
fn detect_linux_gui_backend_and_prereqs_are_consistent() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::linux::{LinuxGuiBackend, check_gui_runtime_prereqs, detect_linux_gui_backend};

    let backend_copy = LinuxGuiBackend::DefaultSlint;
    assert_eq!(backend_copy, LinuxGuiBackend::DefaultSlint);
    assert_ne!(
        LinuxGuiBackend::DefaultSlint,
        LinuxGuiBackend::WaylandFallback
    );

    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    let backend_res = detect_linux_gui_backend();
    let prereq_res = check_gui_runtime_prereqs();

    match (backend_res, prereq_res) {
        (Ok(_), Ok(())) => {
            assert!(has_wayland || has_x11);
        }
        (Err(MaloError::LevelUnavailable(msg)), Err(MaloError::LevelUnavailable(msg2))) => {
            assert_eq!(msg, msg2);
            if !has_wayland && !has_x11 {
                assert!(msg.contains("aucune session graphique"));
            }
        }
        (other_b, other_p) => {
            return Err(format!("inconsistent results: {other_b:?} vs {other_p:?}").into());
        }
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn ipc_peer_creds_socketpair_matches_current_euid_egid_and_pid() -> TestResult {
    use std::os::unix::net::UnixStream;

    let (a, _b) = UnixStream::pair()?;
    let creds = malo_os::linux::ipc_peer_creds(&a)?;
    // SAFETY: `getegid` takes no arguments and cannot fail.
    let expected_egid = unsafe { libc::getegid() };
    assert_eq!(creds.uid, malo_os::linux::get_euid());
    assert_eq!(creds.gid, expected_egid);
    assert_eq!(creds.pid, Some(std::process::id()));
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn read_process_info_reads_self_and_handles_missing_pid() -> TestResult {
    let self_pid = std::process::id();
    let info = malo_os::linux::read_process_info(self_pid);
    // SAFETY: `getuid`, `getgid`, and `getppid` take no arguments and cannot fail.
    let (real_uid, real_gid, parent_pid) =
        unsafe { (libc::getuid(), libc::getgid(), libc::getppid()) };

    assert_eq!(info.pid, self_pid);
    assert_eq!(info.ppid, u32::try_from(parent_pid)?);
    assert_eq!(info.uid, Some(real_uid));
    assert_eq!(info.gid, Some(real_gid));
    assert!(!info.name.is_empty());
    assert_ne!(info.name, "inconnu");

    let missing = malo_os::linux::read_process_info(u32::MAX);
    assert_eq!(missing.pid, u32::MAX);
    assert_eq!(missing.ppid, 0);
    assert_eq!(missing.uid, None);
    assert_eq!(missing.gid, None);
    assert_eq!(missing.name, "inconnu");
    assert_eq!(missing.cmdline_untrusted, "");
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn extract_safe_display_env_enforces_allowlist_and_display_bounds() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    use crate::common::path_str;
    use malo_os::linux::{extract_safe_display_env, get_euid};

    let euid = get_euid();
    let tmp = tempfile::tempdir()?;
    let xauth_600 = tmp.path().join("xauth_600");
    std::fs::write(&xauth_600, "dummy-auth")?;
    std::fs::set_permissions(&xauth_600, std::fs::Permissions::from_mode(0o600))?;

    let xauth_400 = tmp.path().join("xauth_400");
    std::fs::write(&xauth_400, "dummy-auth")?;
    std::fs::set_permissions(&xauth_400, std::fs::Permissions::from_mode(0o400))?;

    let xauth_640 = tmp.path().join("xauth_640");
    std::fs::write(&xauth_640, "dummy-auth")?;
    std::fs::set_permissions(&xauth_640, std::fs::Permissions::from_mode(0o640))?;

    let xauth_700 = tmp.path().join("xauth_700");
    std::fs::write(&xauth_700, "dummy-auth")?;
    std::fs::set_permissions(&xauth_700, std::fs::Permissions::from_mode(0o700))?;

    let xauth_link = tmp.path().join("xauth_symlink");
    std::os::unix::fs::symlink(&xauth_600, &xauth_link)?;

    let hard_a = tmp.path().join("xauth_hard_a");
    let hard_b = tmp.path().join("xauth_hard_b");
    std::fs::write(&hard_a, "dummy-auth")?;
    std::fs::set_permissions(&hard_a, std::fs::Permissions::from_mode(0o600))?;
    std::fs::hard_link(&hard_a, &hard_b)?;

    let xauth_dir = tmp.path().join("xauth_dir");
    std::fs::create_dir(&xauth_dir)?;
    std::fs::set_permissions(&xauth_dir, std::fs::Permissions::from_mode(0o600))?;

    let run_user = format!("/run/user/{euid}");
    let run_other = format!("/run/user/{}", euid.wrapping_add(1));
    let wl_64 = "w".repeat(64);
    let wl_65 = "w".repeat(65);

    // Valid allowlisted set (including exact boundary lengths: DISPLAY=16, WAYLAND_DISPLAY=64).
    let valid_child = spawn_env_holder(&[
        ("DISPLAY", ":42.1"),
        ("WAYLAND_DISPLAY", "wayland-7"),
        ("XDG_RUNTIME_DIR", &run_user),
        ("XAUTHORITY", path_str(&xauth_600)?),
        ("UNRELATED_VAR", "must-not-appear"),
    ])?;
    let parsed = extract_safe_display_env(valid_child.0.id(), euid);
    assert_eq!(
        parsed,
        vec![
            ("DISPLAY".to_owned(), ":42.1".to_owned()),
            ("WAYLAND_DISPLAY".to_owned(), "wayland-7".to_owned()),
            ("XAUTHORITY".to_owned(), path_str(&xauth_600)?.to_owned()),
            ("XDG_RUNTIME_DIR".to_owned(), run_user),
        ]
    );
    // Mismatched caller UID must fail closed with an empty vector.
    assert!(extract_safe_display_env(valid_child.0.id(), euid.wrapping_add(1)).is_empty());
    drop(valid_child);

    // Exact upper length bounds and mode 0400 XAUTHORITY accepted.
    let bound_ok = spawn_env_holder(&[
        ("DISPLAY", ":123456789012345"),
        ("WAYLAND_DISPLAY", &wl_64),
        ("XAUTHORITY", path_str(&xauth_400)?),
    ])?;
    assert_eq!(
        extract_safe_display_env(bound_ok.0.id(), euid),
        vec![
            ("DISPLAY".to_owned(), ":123456789012345".to_owned()),
            ("WAYLAND_DISPLAY".to_owned(), wl_64),
            ("XAUTHORITY".to_owned(), path_str(&xauth_400)?.to_owned()),
        ]
    );
    drop(bound_ok);

    // Invalid display formats, lengths, and runtime dirs rejected.
    for (key, bad_val) in [
        ("DISPLAY", "localhost:10.0"),
        ("DISPLAY", ":1234567890123456"),
        ("DISPLAY", ":0."),
        ("DISPLAY", ":.0"),
        ("DISPLAY", ":0.1.2"),
        ("DISPLAY", ":"),
        ("WAYLAND_DISPLAY", &wl_65),
        ("WAYLAND_DISPLAY", "../bad"),
        ("WAYLAND_DISPLAY", "."),
        ("WAYLAND_DISPLAY", ".."),
        ("XDG_RUNTIME_DIR", "/tmp"),
        ("XDG_RUNTIME_DIR", &run_other),
        ("XAUTHORITY", "relative/.Xauthority"),
        ("XAUTHORITY", path_str(&xauth_640)?),
        ("XAUTHORITY", path_str(&xauth_700)?),
        ("XAUTHORITY", path_str(&xauth_link)?),
        ("XAUTHORITY", path_str(&hard_a)?),
        ("XAUTHORITY", path_str(&xauth_dir)?),
    ] {
        let child = spawn_env_holder(&[(key, bad_val)])?;
        let env = extract_safe_display_env(child.0.id(), euid);
        assert!(
            env.is_empty(),
            "expected {key}={bad_val:?} to be rejected, got {env:?}"
        );
    }

    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn extract_safe_display_env_gates_wslg_runtime_dir_on_wsl2_and_metadata() -> TestResult {
    use std::os::unix::fs::MetadataExt;

    use malo_os::linux::{detect_wsl2, extract_safe_display_env, get_euid};

    let euid = get_euid();
    let child = spawn_env_holder(&[("XDG_RUNTIME_DIR", "/mnt/wslg/runtime-dir")])?;
    let env = extract_safe_display_env(child.0.id(), euid);
    let accepted = env
        .iter()
        .any(|(k, v)| k == "XDG_RUNTIME_DIR" && v == "/mnt/wslg/runtime-dir");

    let wslg_meta_ok = ["/mnt", "/mnt/wslg"].into_iter().all(|p| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
    }) && std::fs::symlink_metadata("/mnt/wslg/runtime-dir").is_ok_and(|m| {
        m.file_type().is_dir()
            && !m.file_type().is_symlink()
            && (m.uid() == euid || m.uid() == 0)
    });

    assert_eq!(accepted, detect_wsl2() && wslg_meta_ok);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn probe_fanotify_support_reports_expected_shape() {
    let sysctl_present =
        std::path::Path::new("/proc/sys/fs/fanotify/max_queued_events").is_file();
    let probe = malo_os::linux::probe_fanotify_support();
    if sysctl_present {
        assert!(probe.supported);
        assert_eq!(probe.access_permissions_enabled, None);
        assert!(probe.detail.contains("fanotify détecté"));
        assert!(probe.detail.contains("CONFIG_FANOTIFY_ACCESS_PERMISSIONS"));
        if malo_os::linux::is_root() {
            assert!(probe.detail.contains("processus privilégié actif"));
        } else {
            assert!(probe.detail.contains("CAP_SYS_ADMIN requis"));
        }
    } else {
        assert!(!probe.supported);
        assert_eq!(probe.access_permissions_enabled, Some(false));
        assert!(probe.detail.contains("/proc/sys/fs/fanotify"));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn check_killswitch_level3_returns_consistent_status_for_run_malo_disable() -> TestResult {
    use std::io::ErrorKind;

    use malo_os::KillswitchStatus;
    use malo_os::linux::{LEVEL3_KILLSWITCH_PATH, check_killswitch_level3};

    let meta_res = std::fs::symlink_metadata(LEVEL3_KILLSWITCH_PATH);
    let status = check_killswitch_level3();
    match (meta_res, status) {
        (Err(err), KillswitchStatus::Inactive) if err.kind() == ErrorKind::NotFound => {}
        (Err(err), KillswitchStatus::Restricted { path, .. })
            if err.kind() == ErrorKind::PermissionDenied =>
        {
            assert_eq!(path, LEVEL3_KILLSWITCH_PATH);
        }
        (
            _,
            KillswitchStatus::Active { path }
            | KillswitchStatus::Restricted { path, .. }
            | KillswitchStatus::TamperedOrInvalid { path, .. },
        ) => {
            assert_eq!(path, LEVEL3_KILLSWITCH_PATH);
        }
        (other_meta, other_status) => {
            return Err(format!("unexpected killswitch state: {other_meta:?} vs {other_status:?}").into());
        }
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn is_procfs_path_performs_component_lexical_check() {
    use std::path::Path;

    use malo_os::linux::is_procfs_path;

    assert!(is_procfs_path(Path::new("/proc")));
    assert!(is_procfs_path(Path::new("/proc/self/environ")));
    assert!(is_procfs_path(Path::new("/proc/1/status")));
    assert!(!is_procfs_path(Path::new("/proc_fake")));
    assert!(!is_procfs_path(Path::new("/tmp/proc")));
    assert!(!is_procfs_path(Path::new("/tmp/../proc/version")));
    assert!(!is_procfs_path(Path::new("proc/self")));
}

#[test]
#[cfg(target_os = "linux")]
fn fanotify_guard_init_matches_privilege_or_fails_closed() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::linux::FanotifyGuard;

    match FanotifyGuard::init() {
        Ok(_guard) => {}
        Err(MaloError::LevelUnavailable(msg)) => {
            assert!(msg.contains("fanotify_init"));
        }
        Err(other) => {
            return Err(format!("unexpected fanotify_init error variant: {other:?}").into());
        }
    }
    Ok(())
}
