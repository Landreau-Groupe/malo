#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use crate::common::{TestResult, malo_bin, path_str};
#[cfg(unix)]
use malo_core::config::{AccessKind, DirRule, FileRule, MaloConfig};
#[cfg(unix)]
use malo_core::hex::sha256_hex;
#[cfg(unix)]
use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};
#[cfg(unix)]
use malo_core::levels::SecurityLevel;
#[cfg(unix)]
use malo_ipc::send_control_request;
#[cfg(unix)]
use malo_os::fs_safe::write_atomic_nofollow;

#[cfg(unix)]
struct ChildGuard {
    child: Option<Child>,
}

#[cfg(unix)]
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    fn take_stderr_after_exit(&mut self) -> String {
        let mut buf = String::new();
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
            if let Some(mut err) = c.stderr.take() {
                let _ = err.read_to_string(&mut buf);
            }
        }
        buf
    }

    fn wait_exit_bounded(&mut self, timeout: Duration) -> Result<std::process::ExitStatus, String> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    return Ok(status);
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => return Err("démon Niveau 2 toujours actif après délai".to_owned()),
                Err(err) => return Err(format!("échec try_wait démon Niveau 2 : {err}")),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(unix)]
fn socket_path_for(cfg_dir: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        cfg_dir.join("runtime").join("m.sock")
    }
    #[cfg(not(target_os = "macos"))]
    {
        cfg_dir.join("runtime").join("malo.sock")
    }
}

#[cfg(unix)]
enum DaemonStart {
    Ready(ChildGuard),
    SkippedSystemLevel3,
}

#[cfg(unix)]
fn spawn_level2_daemon(
    cfg_path: &Path,
    socket_path: &Path,
    max_requests: usize,
) -> Result<DaemonStart, Box<dyn std::error::Error>> {
    let limit = max_requests.to_string();
    let child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(["guard", "daemon", "--max-requests", &limit])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = ChildGuard::new(child);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if std::fs::symlink_metadata(socket_path).is_ok_and(|m| m.mode() & 0o7177 == 0) {
            return Ok(DaemonStart::Ready(guard));
        }
        if let Some(status) = guard.try_wait()? {
            let stderr = guard.take_stderr_after_exit();
            if status.code() == Some(2) && stderr.contains("Niveau 3 système") {
                return Ok(DaemonStart::SkippedSystemLevel3);
            }
            return Err(format!("démon Niveau 2 arrêté tôt ({status}) : {stderr}").into());
        }
        if Instant::now() >= deadline {
            return Err("timeout attente socket IPC Niveau 2".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn file_rule(glob: &str) -> FileRule {
    FileRule {
        glob: glob.to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: glob.to_owned(),
    }
}

#[cfg(unix)]
#[test]
fn level2_daemon_ping_status_anchor_and_rules_count() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);
    let anchor_path = cfg_dir.join("audit.head");

    let prot_dir = base.join("secret_dir");
    let excl_dir = base.join("other_excl");
    std::fs::create_dir_all(&prot_dir)?;
    std::fs::create_dir_all(&excl_dir)?;

    let mut cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_dirs = vec![DirRule {
        path: path_str(&prot_dir)?.to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "secret".to_owned(),
    }];
    cfg.guard.protected_files = vec![file_rule("**/.env")];
    cfg.guard.exclusions = vec![path_str(&excl_dir)?.to_owned()];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let expected_anchor = sha256_hex(b"shard_005-anchor");
    write_atomic_nofollow(&anchor_path, &format!("{expected_anchor}\n"), false)?;

    let DaemonStart::Ready(mut daemon) = spawn_level2_daemon(&cfg_path, &socket_path, 2)? else {
        return Ok(());
    };

    let pong = send_control_request(
        &socket_path,
        &IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        pong,
        IpcMessage::Pong {
            version: IPC_PROTOCOL_VERSION,
            security_level: SecurityLevel::Hardened,
            pid,
        } if pid > 0
    ));

    let status = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        status,
        IpcMessage::StatusResponse {
            version: IPC_PROTOCOL_VERSION,
            security_level: SecurityLevel::Hardened,
            daemon_running: true,
            rules_count: 2,
            ref audit_head,
            ..
        } if audit_head == &expected_anchor
    ));

    let exit_status = daemon.wait_exit_bounded(Duration::from_secs(3))?;
    assert_eq!(exit_status.code(), Some(0));
    Ok(())
}

#[cfg(unix)]
#[test]
fn level2_daemon_status_rejects_invalid_uppercase_oversized_and_symlink_audit_anchor() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);
    let anchor_path = cfg_dir.join("audit.head");

    let cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let DaemonStart::Ready(mut daemon) = spawn_level2_daemon(&cfg_path, &socket_path, 4)? else {
        return Ok(());
    };

    let ask_head = || -> Result<String, Box<dyn std::error::Error>> {
        let resp = send_control_request(
            &socket_path,
            &IpcMessage::StatusRequest {
                version: IPC_PROTOCOL_VERSION,
            },
        )?;
        match resp {
            IpcMessage::StatusResponse { audit_head, .. } => Ok(audit_head),
            other => Err(format!("réponse inattendue : {other:?}").into()),
        }
    };

    // 1. Missing anchor file.
    assert_eq!(ask_head()?, "");

    // 2. Uppercase SHA-256 hex digest.
    let upper = sha256_hex(b"shard_005-upper").to_ascii_uppercase();
    write_atomic_nofollow(&anchor_path, &upper, false)?;
    assert_eq!(ask_head()?, "");

    // 3. Oversized anchor file (> 128 bytes).
    let oversized = format!("{}{}", sha256_hex(b"shard_005-wide"), " ".repeat(100));
    write_atomic_nofollow(&anchor_path, &oversized, false)?;
    assert_eq!(ask_head()?, "");

    // 4. Symlink pointing to a valid anchor file.
    let real_anchor = base.join("real_anchor");
    write_atomic_nofollow(&real_anchor, &sha256_hex(b"shard_005-symlink"), false)?;
    std::fs::remove_file(&anchor_path)?;
    std::os::unix::fs::symlink(&real_anchor, &anchor_path)?;
    assert_eq!(ask_head()?, "");

    let exit_status = daemon.wait_exit_bounded(Duration::from_secs(3))?;
    assert_eq!(exit_status.code(), Some(0));
    Ok(())
}

#[cfg(unix)]
#[test]
fn level2_reload_accepts_valid_update_and_preserves_state_on_rejected_reloads() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);

    let mut cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files = vec![file_rule("**/.env")];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let DaemonStart::Ready(mut daemon) = spawn_level2_daemon(&cfg_path, &socket_path, 10)? else {
        return Ok(());
    };

    let reload = || {
        send_control_request(
            &socket_path,
            &IpcMessage::ReloadConfig {
                version: IPC_PROTOCOL_VERSION,
            },
        )
    };
    let rules_count = || -> Result<usize, Box<dyn std::error::Error>> {
        let resp = send_control_request(
            &socket_path,
            &IpcMessage::StatusRequest {
                version: IPC_PROTOCOL_VERSION,
            },
        )?;
        match resp {
            IpcMessage::StatusResponse { rules_count, .. } => Ok(rules_count),
            other => Err(format!("réponse inattendue : {other:?}").into()),
        }
    };

    // 1-2. Valid reload clearing protected_files.
    cfg.guard.protected_files.clear();
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;
    assert_eq!(
        reload()?,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            message: "configuration rechargée".to_owned(),
        }
    );
    assert_eq!(rules_count()?, 0);

    // 3-4. Valid reload installing 2 rules.
    cfg.guard.protected_files = vec![file_rule("**/.env"), file_rule("**/*.key")];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;
    assert_eq!(
        reload()?,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            message: "configuration rechargée".to_owned(),
        }
    );
    assert_eq!(rules_count()?, 2);

    // 5. Invalid policy (overlapping protected_dir and exclusion).
    let prot_dir = base.join("prot_dir");
    std::fs::create_dir_all(&prot_dir)?;
    let prot_str = path_str(&prot_dir)?.to_owned();
    let mut bad_policy = cfg.clone();
    bad_policy.guard.protected_dirs = vec![DirRule {
        path: prot_str.clone(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "overlap-test".to_owned(),
    }];
    bad_policy.guard.exclusions = vec![prot_str];
    write_atomic_nofollow(&cfg_path, &bad_policy.to_toml_string()?, false)?;
    match reload()? {
        IpcMessage::Ack {
            version,
            ok,
            message,
        } => {
            assert_eq!(version, IPC_PROTOCOL_VERSION);
            assert!(!ok);
            assert!(message.starts_with("rechargement refusé (politique invalide) : "));
        }
        other => return Err(format!("réponse inattendue : {other:?}").into()),
    }

    // 6. Level downgrade to Portable refused on hot reload.
    let mut downgraded = cfg.clone();
    downgraded.security_level = SecurityLevel::Portable;
    write_atomic_nofollow(&cfg_path, &downgraded.to_toml_string()?, false)?;
    assert_eq!(
        reload()?,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            message: "rechargement refusé : changement de niveau ou de socket non autorisé à chaud"
                .to_owned(),
        }
    );

    // 7. Deleted config falls back to Portable inside AppContext::load and is refused.
    std::fs::remove_file(&cfg_path)?;
    assert_eq!(
        reload()?,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            message: "rechargement refusé : changement de niveau ou de socket non autorisé à chaud"
                .to_owned(),
        }
    );

    // 8. Malformed TOML fails AppContext::load.
    write_atomic_nofollow(&cfg_path, "[broken =", false)?;
    match reload()? {
        IpcMessage::Ack {
            version,
            ok,
            message,
        } => {
            assert_eq!(version, IPC_PROTOCOL_VERSION);
            assert!(!ok);
            assert!(message.starts_with("échec rechargement : "));
        }
        other => return Err(format!("réponse inattendue : {other:?}").into()),
    }

    // 9. Symlink config fails AppContext::load.
    let target_cfg = base.join("other_malo.toml");
    write_atomic_nofollow(&target_cfg, &cfg.to_toml_string()?, false)?;
    std::fs::remove_file(&cfg_path)?;
    std::os::unix::fs::symlink(&target_cfg, &cfg_path)?;
    match reload()? {
        IpcMessage::Ack {
            version,
            ok,
            message,
        } => {
            assert_eq!(version, IPC_PROTOCOL_VERSION);
            assert!(!ok);
            assert!(message.starts_with("échec rechargement : "));
        }
        other => return Err(format!("réponse inattendue : {other:?}").into()),
    }

    // 10. Previous valid state (2 rules) preserved after all rejected reloads.
    assert_eq!(rules_count()?, 2);

    let exit_status = daemon.wait_exit_bounded(Duration::from_secs(3))?;
    assert_eq!(exit_status.code(), Some(0));
    Ok(())
}

#[cfg(unix)]
#[test]
fn level2_reload_rejects_level3_system_shield_in_user_config() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);

    let mut cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files = vec![file_rule("**/.env")];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let DaemonStart::Ready(mut daemon) = spawn_level2_daemon(&cfg_path, &socket_path, 3)? else {
        return Ok(());
    };

    let initial = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        initial,
        IpcMessage::StatusResponse { rules_count: 1, .. }
    ));

    cfg.security_level = SecurityLevel::SystemShield;
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;
    match send_control_request(
        &socket_path,
        &IpcMessage::ReloadConfig {
            version: IPC_PROTOCOL_VERSION,
        },
    )? {
        IpcMessage::Ack {
            version,
            ok,
            message,
        } => {
            assert_eq!(version, IPC_PROTOCOL_VERSION);
            assert!(!ok);
            assert!(message.starts_with("échec rechargement : "));
        }
        other => return Err(format!("réponse inattendue : {other:?}").into()),
    }

    let after = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        after,
        IpcMessage::StatusResponse {
            security_level: SecurityLevel::Hardened,
            rules_count: 1,
            ..
        }
    ));

    let exit_status = daemon.wait_exit_bounded(Duration::from_secs(3))?;
    assert_eq!(exit_status.code(), Some(0));
    Ok(())
}
