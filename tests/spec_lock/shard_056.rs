#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::common::TestResult;

#[cfg(target_os = "linux")]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, body)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[cfg(target_os = "linux")]
#[test]
fn popup_stdio_mode_cli_flags_match_contract() {
    use malo_os::linux::PopupStdioMode;

    assert_eq!(PopupStdioMode::Approval.cli_flag(), "--stdio-approval");
    assert_eq!(
        PopupStdioMode::ApprovalNotify.cli_flag(),
        "--stdio-approval-notify"
    );
    assert_eq!(
        PopupStdioMode::SecretPrompt.cli_flag(),
        "--stdio-secret-prompt"
    );
    assert_eq!(
        PopupStdioMode::SshHostPrompt.cli_flag(),
        "--stdio-ssh-host-prompt"
    );
    assert_ne!(PopupStdioMode::Approval, PopupStdioMode::ApprovalNotify);
    assert_ne!(PopupStdioMode::SecretPrompt, PopupStdioMode::SshHostPrompt);
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_mode_stdio_rejects_missing_or_invalid_display_env() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let missing_bin = Path::new("/nonexistent/malo-popup-spec-lock");
    let too_long_wayland = "a".repeat(65);
    let too_long_display = ":0123456789012345";
    let invalid_envs: &[&[(&str, &str)]] = &[
        &[],
        &[("DISPLAY", "")],
        &[("DISPLAY", ":")],
        &[("DISPLAY", ":0.")],
        &[("DISPLAY", ":.0")],
        &[("DISPLAY", "localhost:10.0")],
        &[("DISPLAY", ":0;id")],
        &[("DISPLAY", ":0\n")],
        &[("DISPLAY", too_long_display)],
        &[("WAYLAND_DISPLAY", "")],
        &[("WAYLAND_DISPLAY", ".")],
        &[("WAYLAND_DISPLAY", "..")],
        &[("WAYLAND_DISPLAY", "../wayland-0")],
        &[("WAYLAND_DISPLAY", "/run/user/1000/wayland-0")],
        &[("WAYLAND_DISPLAY", "wayland-0\n")],
        &[("WAYLAND_DISPLAY", too_long_wayland.as_str())],
        &[
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bus"),
        ],
    ];

    for env in invalid_envs {
        let res = spawn_popup_mode_stdio(
            missing_bin,
            PopupStdioMode::Approval,
            None,
            env,
            b"",
            5,
            |_, _| {},
        );
        assert!(
            matches!(res, Err(MaloError::LevelUnavailable(_))),
            "expected LevelUnavailable for env {env:?}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_mode_stdio_rejects_oversized_request_frame() -> TestResult {
    use malo_core::error::MaloError;
    use malo_core::ipc_proto::MAX_IPC_FRAME_BYTES;
    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let oversized = vec![b'x'; MAX_IPC_FRAME_BYTES.saturating_add(5)];
    let res = spawn_popup_mode_stdio(
        Path::new("/nonexistent/malo-popup-spec-lock"),
        PopupStdioMode::SecretPrompt,
        None,
        &[("DISPLAY", ":0")],
        &oversized,
        5,
        |_, _| {},
    );
    assert!(matches!(res, Err(MaloError::Ipc(_))));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_mode_stdio_sanitizes_env_xauthority_and_tracks_pid() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let script = write_exec_script(
        tmp.path(),
        "env_dump.sh",
        "#!/bin/sh\n\
         printf 'ARGS=%s|%s\\n' \"$1\" \"$2\"\n\
         printf 'DISPLAY=%s\\n' \"$DISPLAY\"\n\
         printf 'WAYLAND_DISPLAY=%s\\n' \"$WAYLAND_DISPLAY\"\n\
         printf 'PATH=%s\\n' \"$PATH\"\n\
         printf 'LD_PRELOAD=%s\\n' \"$LD_PRELOAD\"\n\
         printf 'DBUS_SESSION_BUS_ADDRESS=%s\\n' \"$DBUS_SESSION_BUS_ADDRESS\"\n\
         printf 'HOME=%s\\n' \"$HOME\"\n\
         printf 'XDG_RUNTIME_DIR=%s\\n' \"$XDG_RUNTIME_DIR\"\n\
         printf 'XAUTHORITY=%s\\n' \"$XAUTHORITY\"\n\
         exit 0\n",
    )?;

    let xauth_open = tmp.path().join("xauth_open");
    std::fs::write(&xauth_open, "synth")?;
    std::fs::set_permissions(&xauth_open, std::fs::Permissions::from_mode(0o644))?;

    let xauth_hl1 = tmp.path().join("xauth_hl1");
    let xauth_hl2 = tmp.path().join("xauth_hl2");
    std::fs::write(&xauth_hl1, "synth")?;
    std::fs::set_permissions(&xauth_hl1, std::fs::Permissions::from_mode(0o600))?;
    std::fs::hard_link(&xauth_hl1, &xauth_hl2)?;

    let xauth_ok = tmp.path().join("xauth_ok");
    std::fs::write(&xauth_ok, "synth")?;
    std::fs::set_permissions(&xauth_ok, std::fs::Permissions::from_mode(0o600))?;

    let xauth_sym = tmp.path().join("xauth_sym");
    std::os::unix::fs::symlink(&xauth_ok, &xauth_sym)?;

    let xauth_open_s = crate::common::path_str(&xauth_open)?;
    let xauth_hl1_s = crate::common::path_str(&xauth_hl1)?;
    let xauth_sym_s = crate::common::path_str(&xauth_sym)?;
    let xauth_ok_s = crate::common::path_str(&xauth_ok)?;

    let mut pid_events = Vec::new();
    let reply = spawn_popup_mode_stdio(
        &script,
        PopupStdioMode::SecretPrompt,
        None,
        &[
            ("DISPLAY", "evil"),
            ("DISPLAY", ":7.1"),
            ("DISPLAY", ":8"),
            ("WAYLAND_DISPLAY", "../bad"),
            ("WAYLAND_DISPLAY", "wayland-1"),
            ("WAYLAND_DISPLAY", "wayland-2"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bus"),
            ("HOME", "/tmp/evil-home"),
            ("PATH", "/tmp/evil-bin"),
            ("XDG_RUNTIME_DIR", "/tmp/evil-rt"),
            ("XAUTHORITY", xauth_open_s),
            ("XAUTHORITY", xauth_hl1_s),
            ("XAUTHORITY", xauth_sym_s),
            ("XAUTHORITY", xauth_ok_s),
        ],
        b"",
        5,
        |pid, active| pid_events.push((pid, active)),
    )?;

    let text = std::str::from_utf8(&reply)?;
    assert!(text.contains("ARGS=popup|--stdio-secret-prompt\n"));
    assert!(text.contains("DISPLAY=:7.1\n"));
    assert!(text.contains("WAYLAND_DISPLAY=wayland-1\n"));
    assert!(text.contains("PATH=/usr/bin:/bin\n"));
    assert!(text.contains("LD_PRELOAD=\n"));
    assert!(text.contains("DBUS_SESSION_BUS_ADDRESS=\n"));
    assert!(text.contains("HOME=\n"));
    assert!(text.contains("XDG_RUNTIME_DIR=\n"));
    assert!(text.contains(&format!("XAUTHORITY={xauth_ok_s}\n")));

    assert_eq!(pid_events.len(), 2);
    assert!(pid_events[0].0 > 0);
    assert!(pid_events[0].1);
    assert_eq!(pid_events[1], (pid_events[0].0, false));

    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR")
        && malo_core::paths::validate_xdg_abs_path(&rt, malo_core::paths::OsPathFlavor::Linux)
            .is_ok()
        && malo_os::fs_safe::validate_secure_dir(Path::new(&rt)).is_ok()
    {
        let rt_reply = spawn_popup_mode_stdio(
            &script,
            PopupStdioMode::SshHostPrompt,
            None,
            &[("DISPLAY", ":0"), ("XDG_RUNTIME_DIR", rt.as_str())],
            b"",
            5,
            |_, _| {},
        )?;
        let rt_text = std::str::from_utf8(&rt_reply)?;
        assert!(rt_text.contains("ARGS=popup|--stdio-ssh-host-prompt\n"));
        assert!(rt_text.contains(&format!("XDG_RUNTIME_DIR={rt}\n")));
    }

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_mode_stdio_approval_notify_never_inherits_caller_dbus() -> TestResult {
    use malo_os::linux::{PopupStdioMode, get_euid, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let script = write_exec_script(
        tmp.path(),
        "dbus_dump.sh",
        "#!/bin/sh\n\
         printf '%s|%s\\n' \"$1\" \"$2\"\n\
         printf 'DBUS=%s\\n' \"$DBUS_SESSION_BUS_ADDRESS\"\n\
         exit 0\n",
    )?;

    let reply = spawn_popup_mode_stdio(
        &script,
        PopupStdioMode::ApprovalNotify,
        None,
        &[
            ("DISPLAY", ":0"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-bus"),
        ],
        b"",
        5,
        |_, _| {},
    )?;
    let text = std::str::from_utf8(&reply)?;
    assert!(text.starts_with("popup|--stdio-approval-notify\n"));
    assert!(!text.contains("/tmp/fake-bus"));
    let expected_bus = format!("DBUS=unix:path=/run/user/{}/bus\n", get_euid());
    assert!(text.ends_with("DBUS=\n") || text.ends_with(&expected_bus));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_stdio_roundtrips_max_frame_and_caps_reply() -> TestResult {
    use malo_core::ipc_proto::MAX_IPC_FRAME_BYTES;
    use malo_os::linux::{is_root, spawn_popup_stdio};

    if is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let echo = write_exec_script(
        tmp.path(),
        "echo.sh",
        "#!/bin/sh\nprintf '%s %s:' \"$1\" \"$2\"\ncat\n",
    )?;
    let out = spawn_popup_stdio(&echo, None, &[("DISPLAY", ":0")], b"hello-frame", 5, |_, _| {})?;
    assert_eq!(out, b"popup --stdio-approval:hello-frame");

    let drain = write_exec_script(
        tmp.path(),
        "drain.sh",
        "#!/bin/sh\ncat >/dev/null\nprintf 'ok'\nexit 0\n",
    )?;
    let max_frame = vec![b'x'; MAX_IPC_FRAME_BYTES.saturating_add(4)];
    let max_out = spawn_popup_stdio(&drain, None, &[("DISPLAY", ":0")], &max_frame, 5, |_, _| {})?;
    assert_eq!(max_out, b"ok");

    let flood = write_exec_script(
        tmp.path(),
        "flood.sh",
        "#!/bin/sh\ndd if=/dev/zero bs=1000 count=70 2>/dev/null || true\nexit 0\n",
    )?;
    let capped = spawn_popup_stdio(&flood, None, &[("DISPLAY", ":0")], b"", 5, |_, _| {})?;
    assert_eq!(capped.len(), MAX_IPC_FRAME_BYTES.saturating_add(4));
    assert!(capped.iter().all(|&b| b == 0));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn spawn_popup_mode_stdio_fails_closed_on_nonzero_exit_and_deadline_overflow() -> TestResult {
    use malo_core::error::MaloError;
    use malo_os::linux::{PopupStdioMode, is_root, spawn_popup_mode_stdio};

    if is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let fail_script = write_exec_script(tmp.path(), "fail.sh", "#!/bin/sh\nexit 1\n")?;
    let res = spawn_popup_mode_stdio(
        &fail_script,
        PopupStdioMode::Approval,
        None,
        &[("DISPLAY", ":0")],
        b"",
        5,
        |_, _| {},
    );
    assert!(matches!(res, Err(MaloError::Policy(_))));

    let ok_script = write_exec_script(tmp.path(), "ok.sh", "#!/bin/sh\nexit 0\n")?;
    let overflow_res = spawn_popup_mode_stdio(
        &ok_script,
        PopupStdioMode::Approval,
        None,
        &[("DISPLAY", ":0")],
        b"",
        u64::MAX,
        |_, _| {},
    );
    assert!(matches!(overflow_res, Err(MaloError::Policy(_))));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn fanotify_guard_contract_unprivileged_or_privileged() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use malo_core::error::MaloError;
    use malo_os::linux::{FanotifyGuard, PollOutcome};

    match FanotifyGuard::init() {
        Err(err) => {
            assert!(matches!(err, MaloError::LevelUnavailable(_)));
        }
        Ok(guard) => {
            assert_eq!(guard.mark_mounts(&[], &[])?, 0);
            assert!(matches!(guard.poll_next(0)?, PollOutcome::Timeout));

            let tmp = tempfile::tempdir()?;
            let regular = tmp.path().join("file.txt");
            std::fs::write(&regular, "synth")?;
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&regular, &link)?;

            assert!(matches!(
                guard.mark_mounts(&[link], &[]),
                Err(MaloError::SymlinkRejected(_))
            ));
            assert!(matches!(
                guard.mark_mounts(&[regular], &[]),
                Err(MaloError::Policy(_))
            ));
            assert!(matches!(
                guard.mark_mounts(&[PathBuf::from("/")], &[]),
                Err(MaloError::Policy(_))
            ));
            assert!(matches!(
                guard.mark_mounts(&[PathBuf::from("/proc")], &[]),
                Err(MaloError::Policy(_))
            ));
            let nul_path = PathBuf::from(OsStr::from_bytes(b"/tmp/bad\0dir"));
            assert!(matches!(
                guard.mark_mounts(&[nul_path], &[]),
                Err(MaloError::InvalidPath { .. })
            ));
        }
    }
    Ok(())
}
