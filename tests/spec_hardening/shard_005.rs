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
fn spawn_level2_daemon(
    cfg_path: &Path,
    socket_path: &Path,
    max_requests: usize,
) -> Result<ChildGuard, Box<dyn std::error::Error>> {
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
            return Ok(guard);
        }
        if let Some(status) = guard.try_wait()? {
            let stderr = guard.take_stderr_after_exit();
            return Err(format!("démon Niveau 2 arrêté tôt ({status}) : {stderr}").into());
        }
        if Instant::now() >= deadline {
            return Err("timeout attente socket IPC Niveau 2".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// HARDENING-ID: shard_005-H01 | RISK: DoS | TARGET: crates/malo-cli/src/commands/guard.rs:595 handle_level2_reload
#[cfg(unix)]
#[test]
fn level2_reload_oversized_policy_compile_error_must_return_ack_frame() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);

    let mut cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files.clear();
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let _daemon = spawn_level2_daemon(&cfg_path, &socket_path, 3)?;

    let initial = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        initial,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));

    // DirRule::label is unbounded in MaloConfig::validate, and MAX_CONFIG_FILE_BYTES is 256 KiB,
    // so a 70 KiB label inside a valid TOML file triggers a > 64 KiB GuardPolicy::compile error
    // that exceeds MAX_IPC_FRAME_BYTES when handle_level2_reload embeds safe_err(&err) verbatim.
    let prot_dir = base.join("prot_dir");
    std::fs::create_dir_all(&prot_dir)?;
    let prot_str = path_str(&prot_dir)?.to_owned();
    cfg.guard.protected_dirs = vec![DirRule {
        path: prot_str.clone(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "L".repeat(70_000),
    }];
    cfg.guard.exclusions = vec![prot_str];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let reply = send_control_request(
        &socket_path,
        &IpcMessage::ReloadConfig {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(
        matches!(
            reply,
            IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                ..
            }
        ),
        "expected bounded Ack(ok: false) for oversized policy compile error, got {reply:?}"
    );

    let after = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        after,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));
    Ok(())
}

/// HARDENING-ID: shard_005-H02 | RISK: DoS | TARGET: crates/malo-cli/src/commands/guard.rs:609 handle_level2_reload
#[cfg(unix)]
#[test]
fn level2_reload_oversized_config_load_error_must_return_ack_frame() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let cfg_dir = base.join("local");
    let cfg_path = cfg_dir.join("malo.toml");
    let socket_path = socket_path_for(&cfg_dir);

    let mut cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..Default::default()
    };
    cfg.guard.protected_files.clear();
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let _daemon = spawn_level2_daemon(&cfg_path, &socket_path, 3)?;

    let initial = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        initial,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));

    // A 70 KiB invalid glob stays under MAX_CONFIG_FILE_BYTES (256 KiB), causing AppContext::load
    // to return a > 64 KiB MaloError::Config that handle_level2_reload copies verbatim into Ack.
    cfg.guard.protected_files = vec![FileRule {
        glob: format!("[{}", "a".repeat(70_000)),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    }];
    write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;

    let reply = send_control_request(
        &socket_path,
        &IpcMessage::ReloadConfig {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(
        matches!(
            reply,
            IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                ..
            }
        ),
        "expected bounded Ack(ok: false) for oversized config load error, got {reply:?}"
    );

    let after = send_control_request(
        &socket_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        after,
        IpcMessage::StatusResponse { rules_count: 0, .. }
    ));
    Ok(())
}
