use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use malo_core::config::MaloConfig;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, SecretPromptDecision, SecretPromptRequest, SecretPromptResponse, encode_frame,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
#[cfg(unix)]
use malo_core::vault::format_command_preview;
#[cfg(unix)]
use malo_os::AppPaths;

use crate::common::{TestResult, malo_bin, path_str, stderr_str, stdout_str};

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

fn run_malo_headless(cfg_path: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("XAUTHORITY")
        .output()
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
fn encode_b64_std(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let Some(&r0) = chunk.first() else {
            continue;
        };
        let b0 = u32::from(r0);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        for shift in [18_u32, 12] {
            let idx = usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            if let Some(&ch) = ALPHA.get(idx) {
                out.push(char::from(ch));
            }
        }
        if chunk.len() >= 2 {
            let idx = usize::try_from((n >> 6) & 0x3f).unwrap_or(0);
            if let Some(&ch) = ALPHA.get(idx) {
                out.push(char::from(ch));
            }
        } else {
            out.push('=');
        }
        if chunk.len() == 3 {
            let idx = usize::try_from(n & 0x3f).unwrap_or(0);
            if let Some(&ch) = ALPHA.get(idx) {
                out.push(char::from(ch));
            }
        } else {
            out.push('=');
        }
    }
    out
}

#[test]
#[cfg(unix)]
fn vault_exec_boot_grant_injects_scrubs_audits_and_increments_use_count() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_name = "openai-dev";
    let secret_val = format!("{}_{}+/", "tok_syn", "Shard019_2026");
    vault_set_from_stdin(&cfg_path, secret_name, &secret_val)?;

    let probe = root.join("probe.py");
    std::fs::write(
        &probe,
        "import base64, os, sys\n\
         v = os.environ.get('OPENAI_DEV', '')\n\
         assert v != ''\n\
         assert os.environ.get('PATH') == '/usr/local/bin:/usr/bin:/bin'\n\
         assert 'HTTPS_PROXY' not in os.environ\n\
         assert 'CURL_HOME' not in os.environ\n\
         assert 'MALO_TEST_PARENT' not in os.environ\n\
         print('INJECTION_AND_ENV_CLEAN_OK')\n\
         print('RAW=' + v)\n\
         print('B64=' + base64.b64encode(v.encode()).decode())\n\
         print('HEX=' + v.encode().hex())\n\
         print('REV=' + v[::-1])\n\
         sys.stderr.write('ERR=' + v + '\\n')\n",
    )?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    let argv = vec![python_s.clone(), probe_s.clone()];
    record_vault_exec_boot_grant(&paths, secret_name, "OPENAI_DEV", &argv)?;

    let out = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "vault",
            "exec",
            "--secret",
            secret_name,
            "-m",
            "spec lock blind exec",
            "--",
            &python_s,
            &probe_s,
        ])
        .env("HTTPS_PROXY", "http://127.0.0.1:9999")
        .env("CURL_HOME", "/nonexistent")
        .env("MALO_TEST_PARENT", "should_be_cleared")
        .output()?;

    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    let out_txt = stdout_str(&out);
    let err_txt = stderr_str(&out);
    assert!(out_txt.contains("INJECTION_AND_ENV_CLEAN_OK"));
    assert!(out_txt.contains("[MALO-SECRET-MASQUÉ:openai-dev]"));
    assert!(err_txt.contains("[MALO-SECRET-MASQUÉ:openai-dev]"));
    assert!(err_txt.contains(
        "[malo] ALERTE : exposition d'un secret détectée et masquée dans la sortie (openai-dev)."
    ));

    let b64 = encode_b64_std(secret_val.as_bytes());
    let hex = malo_core::hex::encode_lower(secret_val.as_bytes());
    let rev: String = secret_val.chars().rev().collect();
    for leaked in [
        secret_val.as_str(),
        b64.as_str(),
        hex.as_str(),
        rev.as_str(),
    ] {
        assert!(!out_txt.contains(leaked), "stdout leaked {leaked}");
        assert!(!err_txt.contains(leaked), "stderr leaked {leaked}");
    }

    let list_out = run_malo_headless(&cfg_path, &["vault", "list"])?;
    assert_eq!(list_out.status.code(), Some(0));
    assert!(
        stdout_str(&list_out).contains("1 utilisation(s)"),
        "list={}",
        stdout_str(&list_out)
    );

    let audit_txt = std::fs::read_to_string(paths.audit_file)?;
    let vault_exec_line = audit_txt
        .lines()
        .find(|line| line.contains("\"vault_exec\""))
        .ok_or("missing vault_exec audit entry")?;
    assert!(vault_exec_line.contains("cmd sha256:"));
    assert!(!vault_exec_line.contains(&probe_s));
    assert!(audit_txt.contains("\"secret_output_redacted\""));
    Ok(())
}

#[test]
#[cfg(unix)]
fn vault_exec_propagates_child_exit_code_and_clean_output_without_alert() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_clean", "Shard019_9876");
    vault_set_from_stdin(&cfg_path, "clean-sec", &secret_val)?;

    let probe = root.join("exit42.py");
    std::fs::write(
        &probe,
        "import sys\n\
         sys.stdout.write('clean-out\\n')\n\
         sys.stderr.write('clean-err\\n')\n\
         sys.exit(42)\n",
    )?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "clean-sec",
        "CLEAN_SEC",
        &[python_s.clone(), probe_s.clone()],
    )?;

    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "clean-sec",
            "-m",
            "spec lock exit code",
            "--",
            &python_s,
            &probe_s,
        ],
    )?;
    assert_eq!(out.status.code(), Some(42));
    assert_eq!(stdout_str(&out), "clean-out\n");
    assert_eq!(stderr_str(&out), "clean-err\n");
    let audit_txt = std::fs::read_to_string(paths.audit_file)?;
    assert!(audit_txt.contains("\"vault_exec\""));
    assert!(!audit_txt.contains("\"secret_output_redacted\""));
    Ok(())
}

#[test]
#[cfg(unix)]
fn vault_exec_signal_terminated_child_returns_exit_alert_1() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_sig", "Shard019_5432");
    vault_set_from_stdin(&cfg_path, "sig-sec", &secret_val)?;

    let probe = root.join("sigkill.py");
    std::fs::write(&probe, "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "sig-sec",
        "SIG_SEC",
        &[python_s.clone(), probe_s.clone()],
    )?;

    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "sig-sec",
            "-m",
            "spec lock signal exit",
            "--",
            &python_s,
            &probe_s,
        ],
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    Ok(())
}

#[test]
#[cfg(unix)]
fn vault_exec_stdout_over_16_mib_fails_closed_with_zero_output() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let paths = app_paths_for_override(&root, &cfg_path);

    let secret_val = format!("{}_{}", "val_big", "Shard019_1616");
    vault_set_from_stdin(&cfg_path, "big-sec", &secret_val)?;

    let probe = root.join("big_stdout.py");
    std::fs::write(
        &probe,
        concat!(
            "import os, signal\n",
            "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n",
            "chunk = b'B' * 65536\n",
            "total = 0\n",
            "target = 16 * 1024 * 1024 + 65536\n",
            "while total < target:\n",
            "    try:\n",
            "        n = os.write(1, chunk)\n",
            "        if n <= 0:\n",
            "            break\n",
            "        total += n\n",
            "    except OSError:\n",
            "        break\n",
            "os._exit(0)\n",
        ),
    )?;
    let python_s = path_str(&python)?.to_owned();
    let probe_s = path_str(&probe)?.to_owned();
    record_vault_exec_boot_grant(
        &paths,
        "big-sec",
        "BIG_SEC",
        &[python_s.clone(), probe_s.clone()],
    )?;

    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "big-sec",
            "-m",
            "spec lock 16 mib cap",
            "--",
            &python_s,
            &probe_s,
        ],
    )?;
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr_str(&out));
    assert!(out.stdout.is_empty(), "expected zero stdout on overflow");
    assert!(
        stderr_str(&out).contains("supérieure à 16 Mio"),
        "stderr={}",
        stderr_str(&out)
    );
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn vault_exec_without_gui_or_grant_fails_closed_exit_3() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let secret_val = format!("{}_{}", "val_nogui", "Shard019_1111");
    vault_set_from_stdin(&cfg_path, "nogui-sec", &secret_val)?;

    let sentinel = root.join("ran.flag");
    let probe = root.join("touch.py");
    std::fs::write(
        &probe,
        format!(
            "import pathlib\npathlib.Path({:?}).write_text('ran')\n",
            path_str(&sentinel)?
        ),
    )?;
    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "nogui-sec",
            "-m",
            "spec lock headless deny",
            "--",
            path_str(&python)?,
            path_str(&probe)?,
        ],
    )?;
    assert_eq!(out.status.code(), Some(3), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(err.contains("Refus humain"));
    assert!(err.contains("pop-up indisponible ou en erreur (fail-closed)"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    assert!(!sentinel.exists());
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn vault_exec_missing_secret_without_gui_fails_closed_exit_3_without_creating_key() -> TestResult {
    let Some(python) = resolve_safe_python3() else {
        return Ok(());
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let probe = root.join("noop.py");
    std::fs::write(&probe, "pass\n")?;

    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "missing-sec",
            "-m",
            "spec lock missing headless deny",
            "--",
            path_str(&python)?,
            path_str(&probe)?,
        ],
    )?;
    assert_eq!(out.status.code(), Some(3), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(err.contains("pop-up secret indisponible ou en erreur (fail-closed)"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    assert!(!root.join("vault.key").exists());
    Ok(())
}

#[test]
fn vault_exec_mock_allow_never_creates_key_or_decrypts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_path = write_default_config(&root)?;
    let secret_val = format!("{}_{}", "val_mock", "Shard019_2222");
    vault_set_from_stdin(&cfg_path, "mock-sec", &secret_val)?;
    std::fs::remove_file(root.join("vault.key"))?;

    let out = run_malo_headless(
        &cfg_path,
        &[
            "vault",
            "exec",
            "--secret",
            "mock-sec",
            "-m",
            "spec lock mock allow",
            "--mock-decision",
            "allow",
            "--",
            "curl",
            "https://example.invalid/ping",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    assert!(stdout_str(&out).contains("aucun secret déchiffré ni commande exécutée"));
    assert!(!root.join("vault.key").exists());
    Ok(())
}

#[test]
fn vault_exec_and_secret_prompt_ipc_contracts_lock() -> TestResult {
    let nonce = "0123456789abcdef0123456789abcdef".to_owned();
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "vault-01234567-1700000000".to_owned(),
        nonce: nonce.clone(),
        kind: ApprovalKind::VaultExec,
        target: "api-dev ($API_DEV)".to_owned(),
        action: "injection_aveugle".to_owned(),
        risk: RiskLevel::Ecriture,
        caller_pid: 1234,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 120,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: vec!["/usr/bin/true".to_owned()],
    };
    malo_core::ipc_proto::validate_approval_request(&req)?;

    let ok_boot = encode_frame(&IpcMessage::ApprovalResponse(ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: nonce.clone(),
        decision: ApprovalDecision::AllowUntilReboot,
        human_reason: String::new(),
    }))?;
    assert_eq!(
        malo_ipc::validate_anonymous_approval_reply(&req, &ok_boot).decision,
        ApprovalDecision::AllowUntilReboot
    );

    let bad_ttl = encode_frame(&IpcMessage::ApprovalResponse(ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: nonce.clone(),
        decision: ApprovalDecision::AllowTtl,
        human_reason: String::new(),
    }))?;
    assert_eq!(
        malo_ipc::validate_anonymous_approval_reply(&req, &bad_ttl).decision,
        ApprovalDecision::Deny
    );

    let sreq = SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-01234567-1700000000".to_owned(),
        nonce: nonce.clone(),
        secret_name: "api-dev".to_owned(),
        kind: SecretKind::Generic,
        env_var: "API_DEV".to_owned(),
        allow_save: true,
        allow_use_once: false,
        command_preview: String::new(),
        caller_pid: 1234,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 180,
    };
    malo_core::ipc_proto::validate_secret_prompt_request(&sreq)?;

    let disallowed_once = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(
        SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: sreq.id.clone(),
            nonce: nonce.clone(),
            decision: SecretPromptDecision::UseOnce,
            secret_value: format!("{}_{}", "val_ipc", "12345"),
            human_reason: String::new(),
        },
    )))?;
    assert_eq!(
        malo_ipc::validate_anonymous_secret_prompt_reply(&sreq, &disallowed_once).decision,
        SecretPromptDecision::Deny
    );

    let ok_save = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(
        SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: sreq.id.clone(),
            nonce,
            decision: SecretPromptDecision::SaveAndUse,
            secret_value: format!("{}_{}", "val_ipc", "12345"),
            human_reason: String::new(),
        },
    )))?;
    assert_eq!(
        malo_ipc::validate_anonymous_secret_prompt_reply(&sreq, &ok_save).decision,
        SecretPromptDecision::SaveAndUse
    );
    Ok(())
}
