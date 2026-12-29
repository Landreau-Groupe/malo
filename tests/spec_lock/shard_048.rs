use malo_ipc::{
    DaemonProbe, SystemShieldOverview, SystemShieldStatusKind, inspect_system_shield, ping_daemon,
    probe_daemon,
};

#[test]
fn system_shield_status_kind_state_keys_and_badges_are_locked() {
    let cases = [
        (SystemShieldStatusKind::Inactive, "inactive", "Inactif"),
        (SystemShieldStatusKind::Active, "active", "Actif"),
        (
            SystemShieldStatusKind::ConfiguredStopped,
            "stopped",
            "Configuré",
        ),
        (
            SystemShieldStatusKind::Restricted,
            "restricted",
            "Restreint",
        ),
        (SystemShieldStatusKind::Invalid, "invalid", "Erreur"),
    ];
    for (kind, expected_key, expected_badge) in cases {
        let copied: SystemShieldStatusKind = kind;
        assert_eq!(copied, kind);
        assert_eq!(kind.state_key(), expected_key);
        assert_eq!(kind.badge_fr(), expected_badge);
        assert!(!format!("{kind:?}").is_empty());
    }

    for probe in [
        DaemonProbe::Running,
        DaemonProbe::Stopped,
        DaemonProbe::Inaccessible,
    ] {
        let copied: DaemonProbe = probe;
        assert_eq!(copied, probe);
        assert!(!format!("{probe:?}").is_empty());
    }
}

#[test]
fn system_shield_overview_shape_and_inspect_invariants() {
    let sample = SystemShieldOverview {
        kind: SystemShieldStatusKind::ConfiguredStopped,
        config_path: "/etc/malo/malo.toml".to_owned(),
        dirs_count: 2,
        files_count: 19,
        killswitch_label: "inactif".to_owned(),
        summary: "summary".to_owned(),
        detail: "detail".to_owned(),
    };
    let cloned = sample.clone();
    assert_eq!(cloned, sample);
    assert_eq!(sample.kind, SystemShieldStatusKind::ConfiguredStopped);
    assert_eq!(sample.config_path, "/etc/malo/malo.toml");
    assert_eq!(sample.dirs_count, 2);
    assert_eq!(sample.files_count, 19);
    assert_eq!(sample.killswitch_label, "inactif");
    assert_eq!(sample.summary, "summary");
    assert_eq!(sample.detail, "detail");
    assert!(!format!("{sample:?}").is_empty());

    let overview = inspect_system_shield();
    assert!(
        [
            "inactif",
            "ACTIF (protection suspendue)",
            "réservé à root",
            "suspect (ignoré)",
        ]
        .contains(&overview.killswitch_label.as_str())
    );
    assert!(!overview.summary.is_empty());
    assert!(!overview.detail.is_empty());
    assert!(!overview.kind.state_key().is_empty());
    assert!(!overview.kind.badge_fr().is_empty());
    #[cfg(target_os = "linux")]
    assert_eq!(overview.config_path, "/etc/malo/malo.toml");
    #[cfg(target_os = "macos")]
    assert_eq!(
        overview.config_path,
        "/Library/Application Support/Malo/malo.toml"
    );
}

#[cfg(unix)]
#[test]
fn unix_probe_and_ping_daemon_distinguish_running_and_stopped() -> crate::common::TestResult {
    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};
    use malo_core::levels::SecurityLevel;
    use malo_ipc::LocalIpcServer;

    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("rt").join("malo.sock");

    assert_eq!(probe_daemon(&sock), DaemonProbe::Stopped);
    assert!(!ping_daemon(&sock));

    let server = LocalIpcServer::bind(&sock)?;

    fn pong_handler(msg: IpcMessage) -> IpcMessage {
        match msg {
            IpcMessage::Ping { version } => IpcMessage::Pong {
                version,
                security_level: SecurityLevel::Hardened,
                pid: std::process::id(),
            },
            _ => IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message: "unexpected".to_owned(),
            },
        }
    }
    fn ack_handler(_: IpcMessage) -> IpcMessage {
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            message: "not-a-pong".to_owned(),
        }
    }

    let sock_a = sock.clone();
    let t1 = std::thread::spawn(move || probe_daemon(&sock_a));
    server.serve_one(pong_handler)?;
    let probe_ok = t1
        .join()
        .map_err(|_| std::io::Error::other("client thread panicked"))?;
    assert_eq!(probe_ok, DaemonProbe::Running);

    let sock_b = sock.clone();
    let t2 = std::thread::spawn(move || ping_daemon(&sock_b));
    server.serve_one(pong_handler)?;
    let ping_ok = t2
        .join()
        .map_err(|_| std::io::Error::other("client thread panicked"))?;
    assert!(ping_ok);

    let sock_c = sock.clone();
    let t3 = std::thread::spawn(move || probe_daemon(&sock_c));
    server.serve_one(ack_handler)?;
    let probe_non_pong = t3
        .join()
        .map_err(|_| std::io::Error::other("client thread panicked"))?;
    assert_eq!(probe_non_pong, DaemonProbe::Stopped);

    let sock_d = sock.clone();
    let t4 = std::thread::spawn(move || ping_daemon(&sock_d));
    server.serve_one(ack_handler)?;
    let ping_non_pong = t4
        .join()
        .map_err(|_| std::io::Error::other("client thread panicked"))?;
    assert!(!ping_non_pong);

    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_probe_daemon_policy_errors_return_stopped() -> crate::common::TestResult {
    use std::os::unix::fs::PermissionsExt;

    use malo_ipc::LocalIpcServer;

    let tmp = tempfile::tempdir()?;
    let rt = tmp.path().join("rt");
    std::fs::create_dir(&rt)?;
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700))?;

    let regular = rt.join("regular.sock");
    std::fs::write(&regular, b"")?;
    std::fs::set_permissions(&regular, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(probe_daemon(&regular), DaemonProbe::Stopped);
    assert!(!ping_daemon(&regular));

    let link = rt.join("link.sock");
    std::os::unix::fs::symlink(tmp.path().join("missing-target"), &link)?;
    assert_eq!(probe_daemon(&link), DaemonProbe::Stopped);
    assert!(!ping_daemon(&link));

    let loose_dir = tmp.path().join("loose");
    std::fs::create_dir(&loose_dir)?;
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o775))?;
    assert_eq!(
        probe_daemon(&loose_dir.join("malo.sock")),
        DaemonProbe::Stopped
    );

    let sock = rt.join("live.sock");
    let _server = LocalIpcServer::bind(&sock)?;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o644))?;
    assert_eq!(probe_daemon(&sock), DaemonProbe::Stopped);
    assert!(!ping_daemon(&sock));
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;

    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_probe_daemon_maps_permission_denied_to_inaccessible() -> crate::common::TestResult {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirMode(std::path::PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    if malo_os::current_euid() == 0 {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let locked_dir = tmp.path().join("locked");
    std::fs::create_dir(&locked_dir)?;
    let _restore = RestoreDirMode(locked_dir.clone());
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000))?;

    let sock = locked_dir.join("malo.sock");
    assert_eq!(probe_daemon(&sock), DaemonProbe::Inaccessible);
    assert!(!ping_daemon(&sock));

    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_local_ipc_probe_ping_and_blocks_forbidden_messages() -> crate::common::TestResult {
    use malo_core::error::MaloError;
    use malo_core::ipc_proto::{
        ApprovalDecision, ApprovalResponse, IPC_PROTOCOL_VERSION, IpcMessage,
    };
    use malo_core::levels::SecurityLevel;
    use malo_ipc::{LocalIpcServer, send_control_request};

    let tmp = tempfile::tempdir()?;
    let hint = tmp.path().join("pipe-shard048.hint");

    assert_eq!(probe_daemon(&hint), DaemonProbe::Stopped);
    assert!(!ping_daemon(&hint));

    let server = LocalIpcServer::bind(&hint)?;

    fn pong_handler(msg: IpcMessage) -> IpcMessage {
        match msg {
            IpcMessage::Ping { version } => IpcMessage::Pong {
                version,
                security_level: SecurityLevel::Hardened,
                pid: std::process::id(),
            },
            _ => IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message: "unexpected".to_owned(),
            },
        }
    }
    fn ack_handler(_: IpcMessage) -> IpcMessage {
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            message: "not-a-pong".to_owned(),
        }
    }

    let hint_a = hint.clone();
    let t1 = std::thread::spawn(move || probe_daemon(&hint_a));
    server.serve_one(pong_handler)?;
    assert_eq!(
        t1.join()
            .map_err(|_| std::io::Error::other("client thread panicked"))?,
        DaemonProbe::Running
    );

    let hint_b = hint.clone();
    let t2 = std::thread::spawn(move || ping_daemon(&hint_b));
    server.serve_one(pong_handler)?;
    assert!(
        t2.join()
            .map_err(|_| std::io::Error::other("client thread panicked"))?
    );

    let hint_c = hint.clone();
    let t3 = std::thread::spawn(move || probe_daemon(&hint_c));
    server.serve_one(ack_handler)?;
    assert_eq!(
        t3.join()
            .map_err(|_| std::io::Error::other("client thread panicked"))?,
        DaemonProbe::Stopped
    );

    let forged = IpcMessage::ApprovalResponse(ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "r1".to_owned(),
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        decision: ApprovalDecision::AllowOnce,
        human_reason: String::new(),
    });
    assert!(matches!(
        send_control_request(&hint, &forged),
        Err(MaloError::Policy(_))
    ));

    Ok(())
}

#[cfg(not(any(unix, windows)))]
#[test]
fn unsupported_platform_probe_and_ping_fail_closed() {
    let p = std::path::Path::new("malo.sock");
    assert_eq!(probe_daemon(p), DaemonProbe::Stopped);
    assert!(!ping_daemon(p));
}
