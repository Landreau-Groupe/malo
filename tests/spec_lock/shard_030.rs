use crate::common::TestResult;
use malo_core::config::{DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, Environment};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, MAX_IPC_FRAME_BYTES, MAX_JSON_DEPTH, SecretPromptDecision, SecretPromptRequest,
    SecretPromptResponse, SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse,
    decode_payload, encode_frame,
};
use malo_core::levels::SecurityLevel;
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use zeroize::Zeroize;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_NONCE: &str = "fedcba9876543210fedcba9876543210";

fn sample_approval_request(kind: ApprovalKind) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "dev-api".to_owned(),
        action: "ssh [dev]".to_owned(),
        risk: RiskLevel::Lecture,
        caller_pid: 100,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "verification".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: vec!["pwd".to_owned()],
    }
}

fn sample_secret_request() -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "demo-secret".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "DEMO_SECRET".to_owned(),
        allow_save: true,
        allow_use_once: true,
        command_preview: "env".to_owned(),
        caller_pid: 101,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
    }
}

fn sample_ssh_host_request() -> SshHostPromptRequest {
    SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "ssh-host-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        alias: "dev-api".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev.example.invalid:2222".to_owned(),
        command_preview: "uptime".to_owned(),
        caller_pid: 102,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "register".to_owned(),
        timeout_seconds: 60,
    }
}

#[test]
fn protocol_constants_and_approval_kind_flags() {
    assert_eq!(IPC_PROTOCOL_VERSION, 1);
    assert_eq!(MAX_IPC_FRAME_BYTES, 65_536);
    assert_eq!(MAX_JSON_DEPTH, 8);

    let critical_cases = [
        (ApprovalKind::FileAccess, false),
        (ApprovalKind::SshExec, false),
        (ApprovalKind::DevSshRead, false),
        (ApprovalKind::DevSqlRead, true),
        (ApprovalKind::ProdSshExec, true),
        (ApprovalKind::RawSshExec, true),
        (ApprovalKind::SudoExec, true),
        (ApprovalKind::SshOp, false),
        (ApprovalKind::VaultExec, false),
    ];
    for (kind, expected) in critical_cases {
        assert_eq!(kind.is_critical(), expected, "is_critical({kind:?})");
    }

    let dev_grant_cases = [
        (ApprovalKind::FileAccess, false),
        (ApprovalKind::SshExec, false),
        (ApprovalKind::DevSshRead, true),
        (ApprovalKind::DevSqlRead, true),
        (ApprovalKind::ProdSshExec, false),
        (ApprovalKind::RawSshExec, false),
        (ApprovalKind::SudoExec, false),
        (ApprovalKind::SshOp, false),
        (ApprovalKind::VaultExec, false),
    ];
    for (kind, expected) in dev_grant_cases {
        assert_eq!(
            kind.offers_dev_grant(),
            expected,
            "offers_dev_grant({kind:?})"
        );
    }
}

#[test]
fn enums_serialize_as_snake_case() -> TestResult {
    let kinds = [
        (ApprovalKind::FileAccess, "\"file_access\""),
        (ApprovalKind::SshExec, "\"ssh_exec\""),
        (ApprovalKind::DevSshRead, "\"dev_ssh_read\""),
        (ApprovalKind::DevSqlRead, "\"dev_sql_read\""),
        (ApprovalKind::ProdSshExec, "\"prod_ssh_exec\""),
        (ApprovalKind::RawSshExec, "\"raw_ssh_exec\""),
        (ApprovalKind::SudoExec, "\"sudo_exec\""),
        (ApprovalKind::SshOp, "\"ssh_op\""),
        (ApprovalKind::VaultExec, "\"vault_exec\""),
    ];
    for (variant, expected) in kinds {
        let json = serde_json::to_string(&variant)?;
        assert_eq!(json, expected);
        let back: ApprovalKind = serde_json::from_str(&json)?;
        assert_eq!(back, variant);
    }

    let decisions = [
        (ApprovalDecision::Deny, "\"deny\""),
        (ApprovalDecision::AllowOnce, "\"allow_once\""),
        (ApprovalDecision::AllowTtl, "\"allow_ttl\""),
        (ApprovalDecision::RememberDev, "\"remember_dev\""),
        (ApprovalDecision::AllowUntilReboot, "\"allow_until_reboot\""),
    ];
    for (variant, expected) in decisions {
        let json = serde_json::to_string(&variant)?;
        assert_eq!(json, expected);
        let back: ApprovalDecision = serde_json::from_str(&json)?;
        assert_eq!(back, variant);
    }

    let secret_decisions = [
        (SecretPromptDecision::Deny, "\"deny\""),
        (SecretPromptDecision::UseOnce, "\"use_once\""),
        (SecretPromptDecision::SaveAndUse, "\"save_and_use\""),
    ];
    for (variant, expected) in secret_decisions {
        let json = serde_json::to_string(&variant)?;
        assert_eq!(json, expected);
        let back: SecretPromptDecision = serde_json::from_str(&json)?;
        assert_eq!(back, variant);
    }

    let host_decisions = [
        (SshHostPromptDecision::Deny, "\"deny\""),
        (SshHostPromptDecision::SaveHost, "\"save_host\""),
    ];
    for (variant, expected) in host_decisions {
        let json = serde_json::to_string(&variant)?;
        assert_eq!(json, expected);
        let back: SshHostPromptDecision = serde_json::from_str(&json)?;
        assert_eq!(back, variant);
    }
    Ok(())
}

#[test]
fn approval_request_defaults_cooldown_and_can_remember_dev() -> TestResult {
    let raw = serde_json::json!({
        "version": 1,
        "id": "req-default",
        "nonce": VALID_NONCE,
        "kind": "file_access",
        "target": "/tmp/a",
        "action": "read",
        "risk": "lecture",
        "caller_pid": 10,
        "caller_ppid": 1,
        "caller_cmd_untrusted": "cat",
        "reason_unverified": "r",
        "timeout_seconds": 30,
        "allow_ttl_seconds": 0,
        "commands": []
    });
    let parsed: ApprovalRequest = serde_json::from_value(raw)?;
    assert_eq!(parsed.dev_grant_cooldown_seconds, 0);
    assert!(!parsed.allow_until_reboot);
    assert_eq!(
        parsed.effective_dev_grant_cooldown_seconds(),
        DEFAULT_DEV_GRANT_COOLDOWN_SECONDS
    );

    let mut custom_cd = parsed;
    custom_cd.dev_grant_cooldown_seconds = 120;
    assert_eq!(custom_cd.effective_dev_grant_cooldown_seconds(), 120);

    let dev_read = sample_approval_request(ApprovalKind::DevSshRead);
    assert!(dev_read.can_remember_dev());

    let mut dev_sql = sample_approval_request(ApprovalKind::DevSqlRead);
    dev_sql.commands = vec!["mariadb -e 'SELECT 1'".to_owned()];
    assert!(dev_sql.can_remember_dev());

    let mut dev_compose = sample_approval_request(ApprovalKind::DevSqlRead);
    dev_compose.commands = vec!["docker compose ps".to_owned()];
    assert!(dev_compose.can_remember_dev());

    let mut wrong_crit_sql = sample_approval_request(ApprovalKind::DevSshRead);
    wrong_crit_sql.commands = vec!["mariadb -e 'SELECT 1'".to_owned()];
    assert!(!wrong_crit_sql.can_remember_dev());

    let mut wrong_crit_pwd = sample_approval_request(ApprovalKind::DevSqlRead);
    wrong_crit_pwd.commands = vec!["pwd".to_owned()];
    assert!(!wrong_crit_pwd.can_remember_dev());

    let mut wrong_action = dev_read.clone();
    wrong_action.action = "ssh [staging]".to_owned();
    assert!(!wrong_action.can_remember_dev());

    let mut with_ttl = dev_read.clone();
    with_ttl.allow_ttl_seconds = 60;
    assert!(!with_ttl.can_remember_dev());

    let mut two_cmds = dev_read;
    two_cmds.commands = vec!["pwd".to_owned(), "whoami".to_owned()];
    assert!(!two_cmds.can_remember_dev());

    for non_dev in [
        ApprovalKind::FileAccess,
        ApprovalKind::SshExec,
        ApprovalKind::ProdSshExec,
        ApprovalKind::RawSshExec,
        ApprovalKind::SudoExec,
        ApprovalKind::SshOp,
        ApprovalKind::VaultExec,
    ] {
        assert!(!sample_approval_request(non_dev).can_remember_dev());
    }
    Ok(())
}

#[test]
fn approval_response_matches_request_rules() {
    let mut req = sample_approval_request(ApprovalKind::DevSshRead);
    let make_resp = |target_req: &ApprovalRequest, decision: ApprovalDecision| ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: target_req.id.clone(),
        nonce: target_req.nonce.clone(),
        decision,
        human_reason: String::new(),
    };

    assert!(make_resp(&req, ApprovalDecision::Deny).matches_request(&req));
    assert!(make_resp(&req, ApprovalDecision::AllowOnce).matches_request(&req));
    assert!(make_resp(&req, ApprovalDecision::RememberDev).matches_request(&req));
    assert!(!make_resp(&req, ApprovalDecision::AllowUntilReboot).matches_request(&req));

    req.allow_until_reboot = true;
    assert!(make_resp(&req, ApprovalDecision::AllowUntilReboot).matches_request(&req));

    let non_rememberable = sample_approval_request(ApprovalKind::SshExec);
    let rem_resp = make_resp(&non_rememberable, ApprovalDecision::RememberDev);
    assert!(!rem_resp.matches_request(&non_rememberable));

    let mut bad_nonce = make_resp(&req, ApprovalDecision::AllowOnce);
    bad_nonce.nonce = OTHER_NONCE.to_owned();
    assert!(!bad_nonce.matches_request(&req));

    let mut upper_nonce = make_resp(&req, ApprovalDecision::AllowOnce);
    upper_nonce.nonce = VALID_NONCE.to_ascii_uppercase();
    assert!(!upper_nonce.matches_request(&req));

    let mut bad_id = make_resp(&req, ApprovalDecision::AllowOnce);
    bad_id.id = "other".to_owned();
    assert!(!bad_id.matches_request(&req));

    let mut bad_ver = make_resp(&req, ApprovalDecision::AllowOnce);
    bad_ver.version = 2;
    assert!(!bad_ver.matches_request(&req));

    let mut empty_id_req = req.clone();
    empty_id_req.id.clear();
    let mut empty_id_resp = make_resp(&req, ApprovalDecision::AllowOnce);
    empty_id_resp.id.clear();
    assert!(!empty_id_resp.matches_request(&empty_id_req));
}

#[test]
fn prompt_responses_redact_debug_zeroize_and_omit_optional_fields() -> TestResult {
    let secret_req = sample_secret_request();
    let synth_secret = ["synth_", "tok_", "redact_me"].concat();
    let mut secret_resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-1\u{202E}bad\u{001B}[31m".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SecretPromptDecision::UseOnce,
        secret_value: synth_secret.clone(),
        human_reason: "ok\n\u{202E}spoof\u{001B}[31m".to_owned(),
    };
    let secret_dbg = format!("{secret_resp:?}");
    assert!(!secret_dbg.contains(&synth_secret));
    assert!(!secret_dbg.contains(VALID_NONCE));
    assert!(!secret_dbg.contains('\u{202E}'));
    assert!(!secret_dbg.contains('\u{001B}'));
    assert!(!secret_dbg.contains("[31m"));
    assert!(secret_dbg.contains("<redacted>"));

    secret_resp.id = secret_req.id.clone();
    assert!(secret_resp.matches_request(&secret_req));
    let mut bad_sec_resp = secret_resp.clone();
    bad_sec_resp.nonce = OTHER_NONCE.to_owned();
    assert!(!bad_sec_resp.matches_request(&secret_req));

    secret_resp.zeroize();
    assert!(secret_resp.secret_value.is_empty());
    assert_eq!(secret_resp.id, secret_req.id);

    let host_req = sample_ssh_host_request();
    let synth_pw = ["synth_", "pw_", "redact_me"].concat();
    let mut host_resp = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "ssh-host-1\u{202E}\u{001B}[31m".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SshHostPromptDecision::SaveHost,
        alias: "dev-api\u{202E}".to_owned(),
        environment: Environment::Dev,
        target: "deploy@dev.example.invalid\u{001B}[32m".to_owned(),
        identity_file: Some("~/.ssh/id_ed25519\u{202E}".to_owned()),
        ssh_password: synth_pw.clone(),
        human_reason: "note\u{202E}".to_owned(),
    };
    let host_dbg = format!("{host_resp:?}");
    assert!(!host_dbg.contains(&synth_pw));
    assert!(!host_dbg.contains(VALID_NONCE));
    assert!(!host_dbg.contains('\u{202E}'));
    assert!(!host_dbg.contains('\u{001B}'));
    assert!(!host_dbg.contains("[31m"));
    assert!(!host_dbg.contains("[32m"));
    assert!(host_dbg.contains("<redacted>"));

    host_resp.id = host_req.id.clone();
    host_resp.alias = host_req.alias.clone();
    host_resp.target = host_req.suggested_target.clone();
    host_resp.identity_file = Some("~/.ssh/id_ed25519".to_owned());
    assert!(host_resp.matches_request(&host_req));
    host_resp.zeroize();
    assert!(host_resp.ssh_password.is_empty());
    assert_eq!(host_resp.alias, host_req.alias);
    assert_eq!(host_resp.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));

    let minimal_host = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: host_req.id,
        nonce: VALID_NONCE.to_owned(),
        decision: SshHostPromptDecision::Deny,
        alias: "dev-api".to_owned(),
        environment: Environment::Dev,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: String::new(),
    };
    let val = serde_json::to_value(&minimal_host)?;
    let obj = val.as_object().ok_or("expected JSON object")?;
    assert!(!obj.contains_key("identity_file"));
    assert!(!obj.contains_key("ssh_password"));
    let back: SshHostPromptResponse = serde_json::from_value(val)?;
    assert_eq!(back, minimal_host);
    Ok(())
}

#[test]
fn ipc_message_fs_socket_policy_version_and_all_variant_roundtrips() -> TestResult {
    let synth_secret = ["synth_", "val_", "01234"].concat();
    let messages: Vec<(IpcMessage, bool, &str)> = vec![
        (
            IpcMessage::Ping {
                version: IPC_PROTOCOL_VERSION,
            },
            false,
            "ping",
        ),
        (
            IpcMessage::Pong {
                version: IPC_PROTOCOL_VERSION,
                security_level: SecurityLevel::Hardened,
                pid: 4242,
            },
            false,
            "pong",
        ),
        (
            IpcMessage::StatusRequest {
                version: IPC_PROTOCOL_VERSION,
            },
            false,
            "status_request",
        ),
        (
            IpcMessage::StatusResponse {
                version: IPC_PROTOCOL_VERSION,
                security_level: SecurityLevel::Portable,
                daemon_running: true,
                rules_count: 19,
                audit_head: "a".repeat(64),
                killswitch_active: false,
            },
            false,
            "status_response",
        ),
        (
            IpcMessage::ReloadConfig {
                version: IPC_PROTOCOL_VERSION,
            },
            false,
            "reload_config",
        ),
        (
            IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: true,
                message: "ok".to_owned(),
            },
            false,
            "ack",
        ),
        (
            IpcMessage::ApprovalRequest(Box::new(sample_approval_request(ApprovalKind::SshExec))),
            true,
            "approval_request",
        ),
        (
            IpcMessage::ApprovalResponse(ApprovalResponse {
                version: IPC_PROTOCOL_VERSION,
                id: "req-1".to_owned(),
                nonce: VALID_NONCE.to_owned(),
                decision: ApprovalDecision::AllowOnce,
                human_reason: String::new(),
            }),
            true,
            "approval_response",
        ),
        (
            IpcMessage::SecretPromptRequest(Box::new(sample_secret_request())),
            true,
            "secret_prompt_request",
        ),
        (
            IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: "sec-1".to_owned(),
                nonce: VALID_NONCE.to_owned(),
                decision: SecretPromptDecision::UseOnce,
                secret_value: synth_secret,
                human_reason: String::new(),
            })),
            true,
            "secret_prompt_response",
        ),
        (
            IpcMessage::SshHostPromptRequest(Box::new(sample_ssh_host_request())),
            true,
            "ssh_host_prompt_request",
        ),
        (
            IpcMessage::SshHostPromptResponse(Box::new(SshHostPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: "ssh-host-1".to_owned(),
                nonce: VALID_NONCE.to_owned(),
                decision: SshHostPromptDecision::SaveHost,
                alias: "dev-api".to_owned(),
                environment: Environment::Dev,
                target: "deploy@dev.example.invalid:2222".to_owned(),
                identity_file: Some("~/.ssh/id_ed25519".to_owned()),
                ssh_password: String::new(),
                human_reason: String::new(),
            })),
            true,
            "ssh_host_prompt_response",
        ),
    ];

    for (msg, expected_forbidden, expected_tag) in messages {
        assert_eq!(msg.is_forbidden_on_fs_socket(), expected_forbidden);
        assert_eq!(msg.version(), IPC_PROTOCOL_VERSION);

        let frame = encode_frame(&msg)?;
        let len_bytes: [u8; 4] = frame
            .get(..4)
            .ok_or("missing prefix")?
            .try_into()
            .map_err(|_| "invalid prefix")?;
        let payload = frame.get(4..).ok_or("missing payload")?;
        assert_eq!(u32::from_be_bytes(len_bytes) as usize, payload.len());

        let json_val: serde_json::Value = serde_json::from_slice(payload)?;
        assert_eq!(json_val.get("type").and_then(|v| v.as_str()), Some(expected_tag));

        let decoded = decode_payload(payload)?;
        assert_eq!(decoded, msg);
    }

    let wrong_ver = IpcMessage::Ping { version: 2 };
    assert_eq!(wrong_ver.version(), 2);
    assert!(encode_frame(&wrong_ver).is_err());
    Ok(())
}

#[test]
fn frame_size_bounds_and_json_structure_checks() -> TestResult {
    let base = serde_json::to_vec(&IpcMessage::Ack {
        version: IPC_PROTOCOL_VERSION,
        ok: true,
        message: String::new(),
    })?;
    let pad = MAX_IPC_FRAME_BYTES - base.len();
    let exact = IpcMessage::Ack {
        version: IPC_PROTOCOL_VERSION,
        ok: true,
        message: "a".repeat(pad),
    };
    let exact_frame = encode_frame(&exact)?;
    assert_eq!(exact_frame.len(), 4 + MAX_IPC_FRAME_BYTES);
    let exact_payload = exact_frame.get(4..).ok_or("missing payload")?;
    assert_eq!(decode_payload(exact_payload)?, exact);

    let over = IpcMessage::Ack {
        version: IPC_PROTOCOL_VERSION,
        ok: true,
        message: "a".repeat(pad + 1),
    };
    assert!(encode_frame(&over).is_err());

    let quoted = IpcMessage::Ack {
        version: IPC_PROTOCOL_VERSION,
        ok: true,
        message: r#"{"a":[1,2],"b":"\"x\\"}"#.to_owned(),
    };
    let quoted_frame = encode_frame(&quoted)?;
    let quoted_payload = quoted_frame.get(4..).ok_or("missing payload")?;
    assert_eq!(decode_payload(quoted_payload)?, quoted);

    assert!(decode_payload(br#"{"version":1,"type":"ping"}"#).is_ok());

    assert!(decode_payload(b"").is_err());
    assert!(decode_payload(br#"{"type":"ping","version":1,"msg":"unterminated"#).is_err());
    assert!(decode_payload(br#"{"ty\u0070e":"ping","version":1}"#).is_err());
    assert!(decode_payload(br#"{"type":"ping","vers\u0069on":1}"#).is_err());
    assert!(decode_payload(br#"{"type":"ping","type":"ping","version":1}"#).is_err());
    assert!(decode_payload(br#"{"type":"ping","version":1,"extra":1}"#).is_err());
    assert!(decode_payload(br#"{"type":"ping","version":1}{}"#).is_err());

    let deep_arrays = format!("{}1{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1));
    assert!(decode_payload(deep_arrays.as_bytes()).is_err());
    let deep_objs = format!("{}{}", "{".repeat(MAX_JSON_DEPTH + 1), "}".repeat(MAX_JSON_DEPTH + 1));
    assert!(decode_payload(deep_objs.as_bytes()).is_err());
    Ok(())
}
