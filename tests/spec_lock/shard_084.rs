use malo_core::config::Environment;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, IPC_PROTOCOL_VERSION, SecretPromptDecision,
    SshHostPromptDecision,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use malo_ui::popup::{demo_popup_request, format_ttl_label, run_popup_request};
use malo_ui::secret_popup::{demo_secret_prompt_request, run_secret_prompt_request};
use malo_ui::ssh_host_popup::{demo_ssh_host_prompt_request, run_ssh_host_prompt_request};

use crate::common::TestResult;

fn is_lower_hex_nonce_32(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[test]
fn demo_popup_request_shape_and_headless_fail_closed() -> TestResult {
    let req = demo_popup_request()?;
    assert_eq!(req.version, IPC_PROTOCOL_VERSION);
    assert_eq!(req.id, "demo-preview");
    assert!(is_lower_hex_nonce_32(&req.nonce));
    assert_eq!(req.kind, ApprovalKind::DevSqlRead);
    assert_eq!(req.target, "dev · demo@dev.example.test:22");
    assert_eq!(req.action, "ssh [dev]");
    assert_eq!(req.risk, RiskLevel::Dangereux);
    assert_eq!(req.caller_pid, std::process::id());
    assert_eq!(req.caller_ppid, 0);
    assert_eq!(req.caller_cmd_untrusted, "malo gui (simulation locale)");
    assert_eq!(
        req.reason_unverified,
        "Vérifier que MariaDB répond sur le serveur de développement."
    );
    assert_eq!(req.timeout_seconds, 180);
    assert_eq!(req.allow_ttl_seconds, 0);
    assert_eq!(req.dev_grant_cooldown_seconds, 60);
    assert!(req.allow_until_reboot);
    assert_eq!(req.commands, vec!["mariadb -e 'SELECT 1'".to_owned()]);
    assert!(req.can_remember_dev());
    assert!(req.kind.is_critical());
    assert!(req.kind.offers_dev_grant());

    let resp = run_popup_request(&req, false);
    assert_eq!(resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(resp.id, req.id);
    assert_eq!(resp.nonce, req.nonce);
    assert_eq!(resp.decision, ApprovalDecision::Deny);
    assert!(resp.matches_request(&req));
    assert_eq!(
        resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );
    Ok(())
}

#[test]
fn popup_request_rejects_invalid_version_fields_and_formats_ttl() -> TestResult {
    assert_eq!(format_ttl_label(0), "");
    assert_eq!(format_ttl_label(30), "Autoriser 30 s");
    assert_eq!(format_ttl_label(60), "Autoriser 1 min");
    assert_eq!(format_ttl_label(150), "Autoriser 2 min 30 s");
    assert_eq!(format_ttl_label(300), "Autoriser 5 min");
    assert_eq!(format_ttl_label(900), "Autoriser 15 min");

    let req = demo_popup_request()?;

    for bad_version in [0_u32, 2_u32] {
        let mut bad_ver = req.clone();
        bad_ver.version = bad_version;
        let resp = run_popup_request(&bad_ver, true);
        assert_eq!(resp.version, IPC_PROTOCOL_VERSION);
        assert_eq!(resp.decision, ApprovalDecision::Deny);
        assert!(!resp.matches_request(&bad_ver));
        assert_eq!(resp.human_reason, "trame IPC invalide : version IPC invalide (fail-closed)");
    }

    let mut osc_target = req.clone();
    osc_target.target = "safe.txt\u{001B}]0;hidden-evil".to_owned();
    let osc_resp = run_popup_request(&osc_target, true);
    assert_eq!(osc_resp.decision, ApprovalDecision::Deny);
    assert!(!osc_resp.human_reason.contains('\u{001B}'));
    assert!(osc_resp.human_reason.contains("caractère de contrôle"));
    assert!(osc_resp.human_reason.len() <= 512);

    let mut bidi_cmd = req.clone();
    bidi_cmd.kind = ApprovalKind::SshExec;
    bidi_cmd.commands = vec!["uptime\u{202E}bad".to_owned()];
    assert_eq!(
        run_popup_request(&bidi_cmd, true).decision,
        ApprovalDecision::Deny
    );

    let mut crit_ttl = req.clone();
    crit_ttl.allow_ttl_seconds = 1;
    assert_eq!(
        run_popup_request(&crit_ttl, true).decision,
        ApprovalDecision::Deny
    );

    let mut short_timeout = req.clone();
    short_timeout.timeout_seconds = 4;
    assert_eq!(
        run_popup_request(&short_timeout, true).decision,
        ApprovalDecision::Deny
    );

    // Critical PROD request with max critical timeout (600 s) passes validation and only hits headless deny.
    let mut prod_valid = req;
    prod_valid.kind = ApprovalKind::ProdSshExec;
    prod_valid.action = "ssh [prod]".to_owned();
    prod_valid.timeout_seconds = 600;
    prod_valid.allow_ttl_seconds = 0;
    prod_valid.allow_until_reboot = false;
    prod_valid.commands = vec!["uptime".to_owned()];
    let prod_resp = run_popup_request(&prod_valid, false);
    assert_eq!(prod_resp.decision, ApprovalDecision::Deny);
    assert_eq!(
        prod_resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );
    Ok(())
}

#[test]
fn demo_secret_prompt_request_shape_and_fail_closed() -> TestResult {
    let req = demo_secret_prompt_request()?;
    assert_eq!(req.version, IPC_PROTOCOL_VERSION);
    assert_eq!(req.id, "demo-secret-prompt");
    assert!(is_lower_hex_nonce_32(&req.nonce));
    assert_eq!(req.secret_name, "stripe-api-key");
    assert_eq!(req.kind, SecretKind::ApiKey);
    assert_eq!(req.env_var, "STRIPE_API_KEY");
    assert!(req.allow_save);
    assert!(req.allow_use_once);
    assert_eq!(
        req.command_preview,
        "curl -sS https://api.stripe.com/v1/balance"
    );
    assert_eq!(req.caller_pid, std::process::id());
    assert_eq!(req.caller_ppid, 0);
    assert_eq!(
        req.caller_cmd_untrusted,
        "malo gui (simulation demande de secret)"
    );
    assert_eq!(req.reason_unverified, "Vérifier le solde API (simulation).");
    assert_eq!(req.timeout_seconds, 180);

    let resp = run_secret_prompt_request(&req, false);
    assert_eq!(resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(resp.decision, SecretPromptDecision::Deny);
    assert!(resp.secret_value.is_empty());
    assert!(resp.matches_request(&req));
    assert_eq!(
        resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );

    let mut bad_ver = req.clone();
    bad_ver.version = 0;
    let ver_resp = run_secret_prompt_request(&bad_ver, true);
    assert_eq!(ver_resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(ver_resp.decision, SecretPromptDecision::Deny);
    assert!(ver_resp.secret_value.is_empty());
    assert!(!ver_resp.matches_request(&bad_ver));

    let mut bad_env = req.clone();
    bad_env.env_var = "LD_PRELOAD".to_owned();
    let env_resp = run_secret_prompt_request(&bad_env, true);
    assert_eq!(env_resp.decision, SecretPromptDecision::Deny);
    assert!(env_resp.secret_value.is_empty());
    assert!(env_resp.matches_request(&bad_env));

    let mut no_opts = req.clone();
    no_opts.allow_save = false;
    no_opts.allow_use_once = false;
    let no_opts_resp = run_secret_prompt_request(&no_opts, true);
    assert_eq!(no_opts_resp.decision, SecretPromptDecision::Deny);
    assert!(no_opts_resp.secret_value.is_empty());
    assert!(no_opts_resp.human_reason.contains("sans aucune option"));

    let mut bad_cmd = req.clone();
    bad_cmd.command_preview = "curl \u{001B}]0;evil".to_owned();
    let cmd_resp = run_secret_prompt_request(&bad_cmd, true);
    assert_eq!(cmd_resp.decision, SecretPromptDecision::Deny);
    assert!(cmd_resp.secret_value.is_empty());
    assert!(!cmd_resp.human_reason.contains('\u{001B}'));

    let mut save_only = req.clone();
    save_only.allow_use_once = false;
    assert_eq!(
        run_secret_prompt_request(&save_only, false).human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );

    let mut use_once_only = req;
    use_once_only.allow_save = false;
    assert_eq!(
        run_secret_prompt_request(&use_once_only, false).human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );
    Ok(())
}

#[test]
fn demo_ssh_host_prompt_request_shape_and_fail_closed() -> TestResult {
    let req = demo_ssh_host_prompt_request()?;
    assert_eq!(req.version, IPC_PROTOCOL_VERSION);
    assert_eq!(req.id, "demo-ssh-host-prompt");
    assert!(is_lower_hex_nonce_32(&req.nonce));
    assert_eq!(req.alias, "dev-backend");
    assert_eq!(req.suggested_env, Environment::Dev);
    assert_eq!(
        req.suggested_target,
        "deploy@dev-backend.example.invalid:2222"
    );
    assert_eq!(req.command_preview, "uptime && df -h");
    assert_eq!(req.caller_pid, std::process::id());
    assert_eq!(req.caller_ppid, 0);
    assert_eq!(
        req.caller_cmd_untrusted,
        "malo gui (simulation demande d'hôte SSH)"
    );
    assert_eq!(
        req.reason_unverified,
        "Enregistrer l'hôte dev-backend (simulation)."
    );
    assert_eq!(req.timeout_seconds, 180);

    let resp = run_ssh_host_prompt_request(&req, false);
    assert_eq!(resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(resp.decision, SshHostPromptDecision::Deny);
    assert_eq!(resp.alias, req.alias);
    assert_eq!(resp.environment, Environment::Dev);
    assert!(resp.target.is_empty());
    assert!(resp.identity_file.is_none());
    assert!(resp.ssh_password.is_empty());
    assert!(resp.matches_request(&req));
    assert_eq!(
        resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );

    let mut empty_target = req.clone();
    empty_target.suggested_target = String::new();
    let empty_resp = run_ssh_host_prompt_request(&empty_target, false);
    assert_eq!(empty_resp.decision, SshHostPromptDecision::Deny);
    assert_eq!(
        empty_resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );

    let mut bad_ver = req.clone();
    bad_ver.version = 0;
    let ver_resp = run_ssh_host_prompt_request(&bad_ver, true);
    assert_eq!(ver_resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(ver_resp.decision, SshHostPromptDecision::Deny);
    assert!(ver_resp.target.is_empty());
    assert!(ver_resp.identity_file.is_none());
    assert!(ver_resp.ssh_password.is_empty());
    assert!(!ver_resp.matches_request(&bad_ver));

    let mut bad_alias = req.clone();
    bad_alias.alias = "-bad".to_owned();
    let alias_resp = run_ssh_host_prompt_request(&bad_alias, true);
    assert_eq!(alias_resp.decision, SshHostPromptDecision::Deny);
    assert!(alias_resp.target.is_empty());
    assert!(alias_resp.ssh_password.is_empty());

    let mut bad_target = req.clone();
    bad_target.suggested_target = "-oProxyCommand=id".to_owned();
    let target_resp = run_ssh_host_prompt_request(&bad_target, true);
    assert_eq!(target_resp.decision, SshHostPromptDecision::Deny);
    assert!(target_resp.target.is_empty());
    assert!(target_resp.ssh_password.is_empty());

    let mut bad_cmd = req;
    bad_cmd.command_preview = "uptime\u{202E}".to_owned();
    let cmd_resp = run_ssh_host_prompt_request(&bad_cmd, true);
    assert_eq!(cmd_resp.decision, SshHostPromptDecision::Deny);
    assert!(cmd_resp.target.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_headless_malo(
    args: &[&str],
    input: Option<&[u8]>,
) -> std::result::Result<std::process::Output, Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(crate::common::malo_bin())
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let writer = input.map(|data| {
        let payload = data.to_vec();
        let stdin_opt = child.stdin.take();
        std::thread::spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(&payload);
            }
        })
    });
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let stderr = child.stderr.take().ok_or("missing child stderr")?;
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(1_048_576).read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.take(1_048_576).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("timed out waiting for malo subprocess".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    if let Some(handle) = writer {
        let _ = handle.join();
    }
    let stdout_bytes = out_reader.join().map_err(|_| "stdout reader panicked")?;
    let stderr_bytes = err_reader.join().map_err(|_| "stderr reader panicked")?;

    Ok(Output {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    })
}

#[cfg(target_os = "linux")]
#[test]
fn popup_stdio_cli_roundtrip_and_framing_guards() -> TestResult {
    use malo_core::ipc_proto::{IpcMessage, MAX_IPC_FRAME_BYTES, encode_frame};
    use malo_ipc::read_frame;

    use crate::common::stderr_str;

    // Approval headless roundtrip
    let approval_req = demo_popup_request()?;
    let approval_frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(approval_req.clone())))?;
    let out = run_headless_malo(&["popup", "--stdio-approval"], Some(&approval_frame))?;
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    let mut cursor = std::io::Cursor::new(out.stdout.as_slice());
    let IpcMessage::ApprovalResponse(approval_resp) = read_frame(&mut cursor)? else {
        return Err("expected ApprovalResponse frame on stdout".into());
    };
    assert_eq!(cursor.position(), u64::try_from(out.stdout.len())?);
    assert_eq!(approval_resp.decision, ApprovalDecision::Deny);
    assert!(approval_resp.matches_request(&approval_req));
    assert_eq!(
        approval_resp.human_reason,
        "session graphique indisponible : refus automatique (fail-closed)"
    );

    // Approval with notification gate in headless mode
    let notify_out =
        run_headless_malo(&["popup", "--stdio-approval-notify"], Some(&approval_frame))?;
    assert_eq!(
        notify_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&notify_out)
    );
    let mut notify_cursor = std::io::Cursor::new(notify_out.stdout.as_slice());
    let IpcMessage::ApprovalResponse(notify_resp) = read_frame(&mut notify_cursor)? else {
        return Err("expected ApprovalResponse frame on stdout".into());
    };
    assert_eq!(notify_cursor.position(), u64::try_from(notify_out.stdout.len())?);
    assert_eq!(notify_resp.decision, ApprovalDecision::Deny);
    assert!(notify_resp.matches_request(&approval_req));
    assert_eq!(
        notify_resp.human_reason,
        "session graphique indisponible ; lecture refusée"
    );

    // Secret prompt headless roundtrip
    let secret_req = demo_secret_prompt_request()?;
    let secret_frame =
        encode_frame(&IpcMessage::SecretPromptRequest(Box::new(secret_req.clone())))?;
    let secret_out = run_headless_malo(&["popup", "--stdio-secret-prompt"], Some(&secret_frame))?;
    assert_eq!(
        secret_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&secret_out)
    );
    let mut secret_cursor = std::io::Cursor::new(secret_out.stdout.as_slice());
    let IpcMessage::SecretPromptResponse(secret_resp) = read_frame(&mut secret_cursor)? else {
        return Err("expected SecretPromptResponse frame on stdout".into());
    };
    assert_eq!(secret_cursor.position(), u64::try_from(secret_out.stdout.len())?);
    assert_eq!(secret_resp.decision, SecretPromptDecision::Deny);
    assert!(secret_resp.secret_value.is_empty());
    assert!(secret_resp.matches_request(&secret_req));

    // SSH host prompt headless roundtrip
    let host_req = demo_ssh_host_prompt_request()?;
    let host_frame =
        encode_frame(&IpcMessage::SshHostPromptRequest(Box::new(host_req.clone())))?;
    let host_out = run_headless_malo(&["popup", "--stdio-ssh-host-prompt"], Some(&host_frame))?;
    assert_eq!(
        host_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&host_out)
    );
    let mut host_cursor = std::io::Cursor::new(host_out.stdout.as_slice());
    let IpcMessage::SshHostPromptResponse(host_resp) = read_frame(&mut host_cursor)? else {
        return Err("expected SshHostPromptResponse frame on stdout".into());
    };
    assert_eq!(host_cursor.position(), u64::try_from(host_out.stdout.len())?);
    assert_eq!(host_resp.decision, SshHostPromptDecision::Deny);
    assert!(host_resp.target.is_empty());
    assert!(host_resp.identity_file.is_none());
    assert!(host_resp.ssh_password.is_empty());
    assert!(host_resp.matches_request(&host_req));

    // Wrong message variants rejected with rc=2
    let ping_frame = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    for (flag, expected) in [
        ("--stdio-approval", "ApprovalRequest attendu"),
        ("--stdio-secret-prompt", "SecretPromptRequest attendu"),
        ("--stdio-ssh-host-prompt", "SshHostPromptRequest attendu"),
    ] {
        let wrong = run_headless_malo(&["popup", flag], Some(&ping_frame))?;
        assert_eq!(wrong.status.code(), Some(2));
        assert!(
            stderr_str(&wrong).contains(expected),
            "flag={flag} stderr={}",
            stderr_str(&wrong)
        );
    }

    // Trailing byte rejected with rc=2
    let mut with_trailing = approval_frame;
    with_trailing.push(b'\n');
    let trailing_out = run_headless_malo(&["popup", "--stdio-approval"], Some(&with_trailing))?;
    assert_eq!(trailing_out.status.code(), Some(2));
    assert!(stderr_str(&trailing_out).contains("octets résiduels"));

    // Oversized stdin rejected with rc=2
    let oversized = vec![0_u8; 4_usize + MAX_IPC_FRAME_BYTES + 1];
    let oversized_out = run_headless_malo(&["popup", "--stdio-approval"], Some(&oversized))?;
    assert_eq!(oversized_out.status.code(), Some(2));
    assert!(stderr_str(&oversized_out).contains("trop volumineuse"));

    // Length prefix exceeding MAX_IPC_FRAME_BYTES rejected with rc=2
    let mut bad_len_prefix = u32::try_from(MAX_IPC_FRAME_BYTES + 1)?.to_be_bytes().to_vec();
    bad_len_prefix.extend_from_slice(b"{}");
    let bad_len_out = run_headless_malo(&["popup", "--stdio-approval"], Some(&bad_len_prefix))?;
    assert_eq!(bad_len_out.status.code(), Some(2));

    // Empty stdin rejected with rc=2
    let empty_out = run_headless_malo(&["popup", "--stdio-approval"], Some(&[]))?;
    assert_eq!(empty_out.status.code(), Some(2));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn gui_cli_fails_lazily_without_display_session() -> TestResult {
    use crate::common::{path_str, stderr_str};

    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    std::fs::write(&cfg_path, "")?;
    let out = run_headless_malo(&["--config", path_str(&cfg_path)?, "gui"], None)?;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_str(&out).contains("aucune session graphique interactive détectée sur linux"),
        "stderr={}",
        stderr_str(&out)
    );
    Ok(())
}
