use std::path::{Path, PathBuf};

use malo_core::config::{AccessKind, DirRule, MAX_TIMEOUT_SECONDS, MaloConfig};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, encode_frame, validate_approval_request,
};
use malo_core::paths::OsPathFlavor;
use malo_core::policy::{GuardPolicy, PolicyDecision, reserved_read_target};
use malo_core::sanitize::{is_dangerous_unicode, strip_unsafe_display_chars};
use malo_core::ssh::{MAX_CALLER_REASON_BYTES, RiskLevel};
use malo_ipc::validate_anonymous_approval_reply;
use malo_os::guard_read::MAX_READ_BYTES;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn write_temp_config(
    base: &Path,
    cfg: &MaloConfig,
) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let cfg_dir = base.join("cfg");
    std::fs::create_dir_all(&cfg_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg_file = cfg_dir.join("malo.toml");
    std::fs::write(&cfg_file, cfg.to_toml_string()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(cfg_file)
}

fn sample_broker_approval_request(
    target: &str,
    timeout_seconds: u64,
) -> std::result::Result<ApprovalRequest, Box<dyn std::error::Error>> {
    let nonce = malo_os::generate_nonce_hex()?;
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("read-{}", nonce.get(..16).unwrap_or(&nonce)),
        nonce,
        kind: ApprovalKind::FileAccess,
        target: target.to_owned(),
        action: "read".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: std::process::id(),
        caller_ppid: 1,
        caller_cmd_untrusted: "malo guard request · UID 1000 · lecture unique".to_owned(),
        reason_unverified: "verification spec".to_owned(),
        timeout_seconds,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: Vec::new(),
    };
    validate_approval_request(&req)?;
    Ok(req)
}

#[test]
fn broker_protocol_bounds_and_timeouts_stay_aligned() {
    assert_eq!(MAX_TIMEOUT_SECONDS, 300);
    assert_eq!(MAX_CALLER_REASON_BYTES, 512);
    assert_eq!(MAX_READ_BYTES, 1_048_576);
    let broker_approval_wait = 2 * MAX_TIMEOUT_SECONDS + 30;
    let popup_max_wait = MAX_TIMEOUT_SECONDS.saturating_mul(2).saturating_add(15);
    assert!(broker_approval_wait > popup_max_wait);
}

#[test]
fn broker_evaluate_any_action_and_reserved_targets_contract() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let write_only_dir = tmp.path().join("write_only");
    let public_dir = tmp.path().join("public");
    std::fs::create_dir(&write_only_dir)?;
    std::fs::create_dir(&public_dir)?;

    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: path_str(&write_only_dir)?.to_owned(),
        actions: vec![AccessKind::Write],
        strict: true,
        label: "ecriture-seule".to_owned(),
    });
    let policy = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::current())?;

    // Matches Broker::serve() probing via evaluate_any_action while read() checks AccessKind::Read.
    assert!(matches!(
        policy.evaluate_any_action(&write_only_dir.join("report.txt")),
        PolicyDecision::Protected { strict: true, .. }
    ));
    assert!(matches!(
        policy.evaluate(&write_only_dir.join("report.txt"), AccessKind::Read),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate_any_action(&public_dir.join("note.txt")),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate_any_action(Path::new("relative/report.txt")),
        PolicyDecision::DenyError { .. }
    ));

    for sensitive in [
        "/.env",
        "/app/.ENV.dev",
        "/tmp/.ssh/custom",
        "/x/vault.key",
        "/x/ssh-grants/id/rules",
    ] {
        assert!(reserved_read_target(Path::new(sensitive)), "{sensitive}");
    }
    assert!(!reserved_read_target(Path::new("/tmp/public/note.txt")));
    Ok(())
}

#[test]
fn broker_unicode_and_denied_reason_sanitization_contract() {
    for bad in ['\0', '\n', '\r', '\u{001B}', '\u{007F}', '\u{202E}', '\u{E0041}'] {
        assert!(is_dangerous_unicode(bad), "U+{:04X}", bad as u32);
    }
    for ok in ['/', '.', '-', '_', ' ', 'é'] {
        assert!(!is_dangerous_unicode(ok), "{ok}");
    }
    let dirty = "refus\u{001B}[31m!\u{001B}[0m\u{202E}\nfin";
    assert_eq!(strip_unsafe_display_chars(dirty), "refus! fin");
}

#[test]
fn broker_approval_reply_validation_fails_closed_for_one_shot_reads() -> TestResult {
    let req = sample_broker_approval_request("/protected/report.txt", 120)?;
    assert!(!req.can_remember_dev());

    let reply_for = |decision: ApprovalDecision, nonce: &str| -> TestResult<Vec<u8>> {
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: req.id.clone(),
            nonce: nonce.to_owned(),
            decision,
            human_reason: "motif".to_owned(),
        };
        Ok(encode_frame(&IpcMessage::ApprovalResponse(resp))?)
    };

    let allow_once = validate_anonymous_approval_reply(&req, &reply_for(ApprovalDecision::AllowOnce, &req.nonce)?);
    assert_eq!(allow_once.decision, ApprovalDecision::AllowOnce);

    // Current request::approval() used by Broker::read() sets allow_until_reboot = true.
    let allow_reboot = validate_anonymous_approval_reply(
        &req,
        &reply_for(ApprovalDecision::AllowUntilReboot, &req.nonce)?,
    );
    assert_eq!(allow_reboot.decision, ApprovalDecision::AllowUntilReboot);

    let allow_ttl = validate_anonymous_approval_reply(&req, &reply_for(ApprovalDecision::AllowTtl, &req.nonce)?);
    assert_eq!(allow_ttl.decision, ApprovalDecision::Deny);

    let remember_resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::RememberDev,
        human_reason: String::new(),
    };
    assert!(!remember_resp.matches_request(&req));

    let wrong_nonce = malo_os::generate_nonce_hex()?;
    let bad_nonce = validate_anonymous_approval_reply(&req, &reply_for(ApprovalDecision::AllowOnce, &wrong_nonce)?);
    assert_eq!(bad_nonce.decision, ApprovalDecision::Deny);

    let mut trailing = reply_for(ApprovalDecision::AllowOnce, &req.nonce)?;
    trailing.push(0);
    assert_eq!(
        validate_anonymous_approval_reply(&req, &trailing).decision,
        ApprovalDecision::Deny
    );

    let wrong_type = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    assert_eq!(
        validate_anonymous_approval_reply(&req, &wrong_type).decision,
        ApprovalDecision::Deny
    );
    assert_eq!(
        validate_anonymous_approval_reply(&req, b"corrupted").decision,
        ApprovalDecision::Deny
    );
    Ok(())
}

#[test]
fn cli_guard_request_rejects_invalid_inputs_and_missing_config_without_stdout() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = MaloConfig::default();
    let cfg_path = write_temp_config(tmp.path(), &cfg)?;

    let missing_cfg = tmp.path().join("cfg").join("missing.toml");
    let out_missing = run_malo(&missing_cfg, &["guard", "request", "/report.txt", "-m", "ok"])?;
    assert_eq!(out_missing.status.code(), Some(2));

    let too_long_reason = "x".repeat(MAX_CALLER_REASON_BYTES + 1);
    let bad_cases = [
        ("relative.txt", "motif"),
        ("/tmp/../evil.txt", "motif"),
        ("/tmp/line\nbreak", "motif"),
        ("/tmp/space ", "motif"),
        ("/.env", "motif"),
        ("/app/.ENV.dev", "motif"),
        ("/tmp/.ssh/custom", "motif"),
        ("/x/vault.key", "motif"),
        ("/x/ssh-grants/id/rules", "motif"),
        ("/report.txt", " "),
        ("/report.txt", "motif\nligne"),
        ("/report.txt", "\u{202e}hidden"),
        ("/report.txt", too_long_reason.as_str()),
    ];
    for (target, reason) in bad_cases {
        let out = run_malo(&cfg_path, &["guard", "request", target, "-m", reason])?;
        assert_eq!(out.status.code(), Some(1), "case=({target:?}, {reason:?})");
        assert!(stdout_str(&out).is_empty(), "stdout must stay empty for {target:?}");
        let err = stderr_str(&out);
        assert!(err.contains("BLOQUÉ"), "stderr missing BLOQUÉ: {err}");
        assert!(
            err.contains("[DIRECTIVE AGENT IA]"),
            "stderr missing directive: {err}"
        );
    }

    let public_file = tmp.path().join("public_note.txt");
    std::fs::write(&public_file, b"synthetic")?;
    let out_unprotected = run_malo(
        &cfg_path,
        &["guard", "request", path_str(&public_file)?, "-m", "audit check"],
    )?;
    assert_eq!(out_unprotected.status.code(), Some(1));
    assert!(stdout_str(&out_unprotected).is_empty());
    let err = stderr_str(&out_unprotected);
    assert!(err.contains("BLOQUÉ"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    Ok(())
}

#[test]
fn cli_guard_test_rule_matches_protected_and_unprotected_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let protected_dir = tmp.path().join("protected");
    let public_dir = tmp.path().join("public");
    std::fs::create_dir(&protected_dir)?;
    std::fs::create_dir(&public_dir)?;
    let protected_file = protected_dir.join("report.txt");
    let public_file = public_dir.join("note.txt");
    std::fs::write(&protected_file, b"synthetic-protected")?;
    std::fs::write(&public_file, b"synthetic-public")?;

    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: path_str(&protected_dir)?.to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "Dossier test".to_owned(),
    });
    let cfg_path = write_temp_config(tmp.path(), &cfg)?;

    let out_prot = run_malo(
        &cfg_path,
        &["guard", "test-rule", path_str(&protected_file)?, "read"],
    )?;
    assert_eq!(out_prot.status.code(), Some(1));
    assert!(stdout_str(&out_prot).contains("PROTÉGÉ"));
    let err_prot = stderr_str(&out_prot);
    assert!(err_prot.contains("[DIRECTIVE AGENT IA]"));
    assert!(err_prot.contains("malo guard request"));

    let out_pub = run_malo(
        &cfg_path,
        &["guard", "test-rule", path_str(&public_file)?, "read"],
    )?;
    assert_eq!(out_pub.status.code(), Some(0));
    assert!(stdout_str(&out_pub).contains("AUTORISÉ"));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_broker_peer_creds_and_pending_read_primitives() -> TestResult {
    use std::os::unix::net::UnixStream;

    use malo_os::guard_read::PendingRead;
    use malo_os::linux::{get_euid, ipc_peer_creds};

    let (a, _b) = UnixStream::pair()?;
    let creds = ipc_peer_creds(&a)?;
    assert_eq!(creds.uid, get_euid());
    assert!(creds.pid.is_some());

    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("report.txt");
    let copy = tmp.path().join("copy.txt");
    std::fs::write(&file, b"broker-synth")?;

    // Privileged and sentinel peer IDs are always refused, matching Broker::serve().
    for (uid, gid) in [(0, 1), (1, 0), (u32::MAX, 1), (1, u32::MAX)] {
        assert!(PendingRead::for_peer(&file, uid, gid).is_err());
    }

    let held = PendingRead::local(&file)?;
    assert_eq!(held.finish()?.as_slice(), b"broker-synth");

    let stale = PendingRead::local(&file)?;
    std::fs::write(&copy, b"replaced")?;
    std::fs::rename(&copy, &file)?;
    assert!(stale.finish().is_err());

    let hard = tmp.path().join("hard.txt");
    std::fs::hard_link(&file, &hard)?;
    assert!(PendingRead::local(&file).is_err());
    Ok(())
}
