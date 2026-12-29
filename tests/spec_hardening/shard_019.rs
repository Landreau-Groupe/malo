#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use malo_core::config::MaloConfig;
#[cfg(unix)]
use malo_core::vault::format_command_preview;
#[cfg(unix)]
use malo_os::AppPaths;

#[cfg(unix)]
use crate::common::{TestResult, malo_bin, path_str, stderr_str, stdout_str};

#[cfg(unix)]
fn write_default_config(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cfg_path = dir.join("malo.toml");
    let toml = MaloConfig::default().to_toml_string()?;
    std::fs::write(&cfg_path, toml)?;
    Ok(cfg_path)
}

#[cfg(unix)]
fn app_paths_for_override(root: &Path, cfg_path: &Path) -> AppPaths {
    let runtime_dir = root.join("runtime");
    #[cfg(target_os = "macos")]
    let socket_file = runtime_dir.join("m.sock");
    #[cfg(all(unix, not(target_os = "macos")))]
    let socket_file = runtime_dir.join("malo.sock");
    #[cfg(windows)]
    let socket_file = runtime_dir.join("malo.pipe");
    #[cfg(not(any(unix, windows)))]
    let socket_file = PathBuf::new();

    AppPaths {
        portable: false,
        config_dir: root.to_path_buf(),
        state_dir: root.to_path_buf(),
        runtime_dir,
        config_file: cfg_path.to_path_buf(),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file,
    }
}

#[cfg(unix)]
fn vault_set_from_stdin(cfg_path: &Path, name: &str, value: &str) -> TestResult {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(["vault", "set", name, "--from-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "vault set failed: stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    Ok(())
}

#[cfg(unix)]
fn resolve_safe_python3() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let euid = malo_os::current_effective_uid();
    for dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join("python3");
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            continue;
        }
        let Ok(canon) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        let Ok(cmeta) = std::fs::symlink_metadata(&canon) else {
            continue;
        };
        if cmeta.file_type().is_file()
            && cmeta.mode() & 0o6022 == 0
            && cmeta.mode() & 0o111 != 0
            && (cmeta.uid() == 0 || Some(cmeta.uid()) == euid)
        {
            return Some(canon);
        }
    }
    None
}

#[cfg(unix)]
fn record_vault_exec_boot_grant(
    paths: &AppPaths,
    secret_name: &str,
    env_var: &str,
    argv: &[String],
) -> TestResult {
    let cmd_preview = format_command_preview(argv);
    let material = format!("{secret_name}={env_var}\0{cmd_preview}");
    let id = malo_os::boot_grants::compute_id("vault_exec", secret_name, &material);
    let label = format!("{secret_name} · {cmd_preview}");
    malo_os::boot_grants::record_batch(paths, &[(id, "vault_exec", secret_name, label.as_str())])?;
    Ok(())
}

#[cfg(unix)]
fn kill_pid_file(pid_file: &Path) {
    if let Ok(raw) = std::fs::read_to_string(pid_file)
        && let Ok(pid) = raw.trim().parse::<u32>()
        && pid > 1
        && pid != std::process::id()
    {
        let pid_s = pid.to_string();
        for kill_bin in ["/bin/kill", "/usr/bin/kill"] {
            if Path::new(kill_bin).is_file() {
                let _ = Command::new(kill_bin)
                    .args(["-KILL", &pid_s])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                break;
            }
        }
    }
}

#[cfg(unix)]
fn wait_child_bounded(
    child: &mut std::process::Child,
    limit: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// HARDENING-ID: shard_019-H01 | RISK: IO | TARGET: crates/malo-cli/src/commands/vault.rs:1264 materialize_approved_injections
#[test]
#[cfg(unix)]
fn materialize_must_not_create_stray_vault_key_when_decrypting_existing_secret() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_misskey", "Shard019_7777");
    vault_set_from_stdin(&cfg_path, "existing-sec", &secret_val)?;
    assert!(paths.vault_file.exists());
    std::fs::remove_file(&paths.vault_key_file)?;
    assert!(!paths.vault_key_file.exists());

    let probe = root.join("noop.py");
    std::fs::write(&probe, "pass\n")?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "existing-sec",
        "EXISTING_SEC",
        &[python_s.clone(), probe_s.clone()],
    )?;

    let out = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "vault",
            "exec",
            "--secret",
            "existing-sec",
            "-m",
            "hardening missing key",
            "--",
            &python_s,
            &probe_s,
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("XAUTHORITY")
        .output()?;

    assert_ne!(out.status.code(), Some(0));
    assert!(
        !paths.vault_key_file.exists(),
        "materialize_approved_injections created a brand-new mismatched vault.key while failing to decrypt an existing vault entry"
    );
    Ok(())
}

/// HARDENING-ID: shard_019-H02 | RISK: Leak | TARGET: crates/malo-cli/src/commands/vault.rs:1493 wait_blind_child_with_pipes
#[test]
#[cfg(unix)]
fn wait_blind_child_must_kill_process_group_on_stdout_overflow_error() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_ovf_gc", "Shard019_8888");
    vault_set_from_stdin(&cfg_path, "ovf-sec", &secret_val)?;

    let gc_pid = root.join("gc.pid");
    let gc_ready = root.join("gc.ready");
    let survived = root.join("gc.survived");
    let probe = root.join("ovf_grandchild.py");
    std::fs::write(
        &probe,
        "import os, pathlib, signal, subprocess, sys, time\n\
         signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n\
         gc_code = (\n\
             'import os, pathlib, sys, time\\n'\n\
             'pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\\n'\n\
             'pathlib.Path(sys.argv[2]).write_text(\"ready\")\\n'\n\
             'time.sleep(1.2)\\n'\n\
             'pathlib.Path(sys.argv[3]).write_text(\"survived\")\\n'\n\
         )\n\
         subprocess.Popen(\n\
             [sys.executable, '-c', gc_code, sys.argv[1], sys.argv[2], sys.argv[3]],\n\
             stdin=subprocess.DEVNULL,\n\
             stdout=subprocess.DEVNULL,\n\
             stderr=None,\n\
         )\n\
         deadline = time.monotonic() + 2.0\n\
         while not os.path.exists(sys.argv[2]) and time.monotonic() < deadline:\n\
             time.sleep(0.01)\n\
         chunk = b'A' * 65536\n\
         total = 0\n\
         target = 16 * 1024 * 1024 + 65536\n\
         while total < target:\n\
             try:\n\
                 n = os.write(1, chunk)\n\
                 if n <= 0:\n\
                     break\n\
                 total += n\n\
             except OSError:\n\
                 break\n\
         os._exit(0)\n",
    )?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    let gc_pid_s = path_str(&gc_pid)?.to_owned();
    let gc_ready_s = path_str(&gc_ready)?.to_owned();
    let survived_s = path_str(&survived)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "ovf-sec",
        "OVF_SEC",
        &[
            python_s.clone(),
            probe_s.clone(),
            gc_pid_s.clone(),
            gc_ready_s.clone(),
            survived_s.clone(),
        ],
    )?;

    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "vault",
            "exec",
            "--secret",
            "ovf-sec",
            "-m",
            "hardening overflow grandchild",
            "--",
            &python_s,
            &probe_s,
            &gc_pid_s,
            &gc_ready_s,
            &survived_s,
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("XAUTHORITY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let status = wait_child_bounded(&mut child, Duration::from_secs(10))?;
    let mut err_buf = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.take(16_384).read_to_string(&mut err_buf);
    }
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "expected overflow error exit 2, stderr={err_buf}"
    );
    assert!(
        err_buf.contains("supérieure à 16 Mio"),
        "unexpected stderr={err_buf}"
    );

    std::thread::sleep(Duration::from_millis(1500));
    let gc_survived = survived.exists();
    kill_pid_file(&gc_pid);
    assert!(
        !gc_survived,
        "grandchild in child process group survived after stdout > 16 MiB early `res?` return skipped kill_process_group_id"
    );
    Ok(())
}

/// HARDENING-ID: shard_019-H03 | RISK: Timeout | TARGET: crates/malo-cli/src/commands/vault.rs:1496 wait_blind_child_with_pipes
#[test]
#[cfg(unix)]
fn wait_blind_child_must_not_block_past_pipe_grace_on_setsid_grandchild() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_setsid", "Shard019_9999");
    vault_set_from_stdin(&cfg_path, "setsid-sec", &secret_val)?;

    let gc_pid = root.join("setsid_gc.pid");
    let gc_ready = root.join("setsid_gc.ready");
    let probe = root.join("setsid_grandchild.py");
    std::fs::write(
        &probe,
        "import os, subprocess, sys, time\n\
         gc_code = (\n\
             'import os, pathlib, sys, time\\n'\n\
             'pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\\n'\n\
             'pathlib.Path(sys.argv[2]).write_text(\"ready\")\\n'\n\
             'time.sleep(4.0)\\n'\n\
         )\n\
         subprocess.Popen(\n\
             [sys.executable, '-c', gc_code, sys.argv[1], sys.argv[2]],\n\
             stdin=subprocess.DEVNULL,\n\
             stdout=None,\n\
             stderr=subprocess.DEVNULL,\n\
             start_new_session=True,\n\
         )\n\
         deadline = time.monotonic() + 2.0\n\
         while not os.path.exists(sys.argv[2]) and time.monotonic() < deadline:\n\
             time.sleep(0.01)\n\
         os._exit(0)\n",
    )?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    let gc_pid_s = path_str(&gc_pid)?.to_owned();
    let gc_ready_s = path_str(&gc_ready)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "setsid-sec",
        "SETSID_SEC",
        &[
            python_s.clone(),
            probe_s.clone(),
            gc_pid_s.clone(),
            gc_ready_s.clone(),
        ],
    )?;

    let start = Instant::now();
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "vault",
            "exec",
            "--secret",
            "setsid-sec",
            "-m",
            "hardening setsid pipe grace",
            "--",
            &python_s,
            &probe_s,
            &gc_pid_s,
            &gc_ready_s,
        ])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("XAUTHORITY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let status = wait_child_bounded(&mut child, Duration::from_secs(6))?;
    let elapsed = start.elapsed();
    let mut err_buf = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.take(16_384).read_to_string(&mut err_buf);
    }
    kill_pid_file(&gc_pid);

    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "expected fail-closed exit 2, elapsed={elapsed:?}, stderr={err_buf}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "out_reader.join() blocked for {elapsed:?} past the 500ms pipe_grace after a setsid grandchild kept stdout open"
    );
    Ok(())
}
