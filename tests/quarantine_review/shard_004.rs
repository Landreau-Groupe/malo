use malo_core::config::MaloConfig;

use crate::common::{TestResult, path_str, run_malo, stderr_str};

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:344 | `remove-dir`/`remove-file` do not call `require_existing_config_override`, so running `guard remove-file <default_glob>` against a non-existent `--config` path materializes a new `malo.toml` with that default protection rule silently removed | Should `remove-dir`/`remove-file` fail closed (exit 2) when an explicit `--config` path does not exist, matching `list`/`status`/`check-config`/`test-rule`?
#[test]
#[ignore = "QUARANTINE_PREPROD: remove-file on missing --config creates a new file without the default rule"]
fn q01_remove_file_on_missing_config_override_materializes_default_without_rule() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let missing_cfg = tmp.path().join("absent.toml");
    let default_glob = format!("**/.{}", "env");

    let out = run_malo(&missing_cfg, &["guard", "remove-file", &default_glob])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected rc=2 on missing --config, stderr={}",
        stderr_str(&out)
    );
    assert!(!missing_cfg.exists());
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:284 | `run_add_rule` checks duplicates by raw string equality (`d.path == value`), allowing `/dir` and `/dir/` to coexist as separate entries | Should `add-dir` deduplicate by normalized/canonical path instead of exact raw string?
#[test]
#[ignore = "QUARANTINE_PREPROD: duplicate check uses raw string equality instead of canonical path"]
fn q02_add_dir_accepts_non_canonical_duplicate_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let target = tmp.path().join("vault_dir");
    std::fs::create_dir_all(&target)?;
    std::fs::write(&cfg_path, MaloConfig::default().to_toml_string()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let raw = path_str(&target)?;
    let with_slash = format!("{raw}/");
    let first = run_malo(&cfg_path, &["guard", "add-dir", raw])?;
    assert_eq!(first.status.code(), Some(0));

    let second = run_malo(&cfg_path, &["guard", "add-dir", &with_slash])?;
    assert_eq!(
        second.status.code(),
        Some(2),
        "expected canonical duplicate rejection, stderr={}",
        stderr_str(&second)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:291 | `run_add_rule` warns on missing directories using `Path::new(value).exists()` relative to process CWD, whereas `GuardPolicy::compile` resolves relative paths against `ctx.paths.config_dir` | Should `add-dir` resolve relative paths against `config_dir` for the existence check or reject relative paths outright?
#[test]
#[ignore = "QUARANTINE_PREPROD: relative add-dir existence warning checks CWD instead of config_dir"]
fn q03_add_dir_relative_path_exists_warning_uses_cwd_not_config_dir() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    std::fs::create_dir_all(tmp.path().join("exists_only_in_cfg_dir"))?;
    std::fs::write(&cfg_path, MaloConfig::default().to_toml_string()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let out = run_malo(&cfg_path, &["guard", "add-dir", "exists_only_in_cfg_dir"])?;
    assert_eq!(out.status.code(), Some(0));
    assert!(
        !stderr_str(&out).contains("n'existe pas encore"),
        "spurious CWD-based warning: {}",
        stderr_str(&out)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/guard.rs:559 | `run_level2_ipc_daemon` only increments `handled_count` on `Ok(())`, so repeated invalid/rejected IPC frames keep a `--max-requests N` daemon running indefinitely | Should `--max-requests` count rejected IPC connection attempts toward the limit or only successful requests?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: --max-requests only counts succeeded IPC calls, not rejected frames"]
fn q04_level2_daemon_max_requests_ignores_failed_ipc_requests() -> TestResult {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use malo_core::levels::SecurityLevel;

    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let mut cfg = MaloConfig::default();
    cfg.security_level = SecurityLevel::Hardened;
    std::fs::write(&cfg_path, cfg.to_toml_string()?)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let sock_name = if cfg!(target_os = "macos") {
        "m.sock"
    } else {
        "malo.sock"
    };
    let sock_path = tmp.path().join("runtime").join(sock_name);

    let mut child = Command::new(crate::common::malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["guard", "daemon", "--max-requests", "1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let start = Instant::now();
    while !sock_path.exists() {
        if start.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("timed out waiting for level2 daemon socket".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut stream = UnixStream::connect(&sock_path)?;
    stream.write_all(&0_u32.to_be_bytes())?;
    drop(stream);

    let wait_start = Instant::now();
    let exited = loop {
        if child.try_wait()?.is_some() {
            break true;
        }
        if wait_start.elapsed() > Duration::from_millis(500) {
            let _ = child.kill();
            let _ = child.wait();
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(exited, "daemon stayed alive after rejected request despite --max-requests 1");
    Ok(())
}
