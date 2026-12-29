use crate::common::TestResult;
use malo_core::config::{
    Environment, HARD_MAX_DEV_SSH_COMMANDS, HARD_MAX_DEV_SSH_TOTAL_CHARS, HARD_MAX_SSH_COMMANDS,
    HARD_MAX_SSH_TOTAL_CHARS, MAX_ALLOW_TTL_SECONDS, MAX_CRITICAL_TIMEOUT_SECONDS,
    MAX_DEV_GRANT_COOLDOWN_SECONDS, MAX_TIMEOUT_SECONDS, MIN_DEV_GRANT_COOLDOWN_SECONDS,
    MIN_TIMEOUT_SECONDS,
};
use malo_core::error::MaloError;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, MAX_IPC_FRAME_BYTES, MAX_JSON_DEPTH, SecretPromptDecision, SecretPromptRequest,
    SecretPromptResponse, SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse,
    decode_payload, encode_frame, validate_approval_request, validate_secret_prompt_request,
    validate_ssh_host_prompt_request,
};
use malo_core::levels::SecurityLevel;
use malo_core::ssh::RiskLevel;
use malo_core::vault::{MAX_EXEC_TOTAL_CMD_BYTES, MAX_SECRET_VALUE_BYTES, SecretKind};

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn base_approval_request(kind: ApprovalKind) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req_01.a:b-c".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "/srv/atelier/data.txt".to_owned(),
        action: "exec".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 123,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "verification spec_lock".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: if kind == ApprovalKind::FileAccess {
            Vec::new()
        } else {
            vec!["uptime".to_owned()]
        },
    }
}

fn base_secret_prompt_request() -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "api-dev".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "API_DEV".to_owned(),
        allow_save: true,
        allow_use_once: true,
        command_preview: "curl https://example.invalid/api".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "test spec_lock".to_owned(),
        timeout_seconds: 60,
    }
}

fn base_ssh_host_prompt_request() -> SshHostPromptRequest {
    SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "host-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        alias: "dev-api".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev.example.invalid:2222".to_owned(),
        command_preview: "uptime".to_owned(),
        caller_pid: 77,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh".to_owned(),
        reason_unverified: "test spec_lock".to_owned(),
        timeout_seconds: 60,
    }
}

fn assert_ipc_err<T: std::fmt::Debug>(res: malo_core::error::Result<T>, ctx: &str) {
    assert!(
        matches!(res, Err(MaloError::Ipc(_))),
        "expected MaloError::Ipc for {ctx}, got {res:?}"
    );
}

#[test]
fn decode_payload_enforces_size_json_structure_and_version() -> TestResult {
    assert_ipc_err(decode_payload(b""), "empty payload");

    let mut exact_max = br#"{"type":"ping","version":1}"#.to_vec();
    exact_max.resize(MAX_IPC_FRAME_BYTES, b' ');
    assert!(matches!(
        decode_payload(&exact_max)?,
        IpcMessage::Ping { version: 1 }
    ));

    let mut over_max = exact_max;
    over_max.push(b' ');
    assert_ipc_err(decode_payload(&over_max), "MAX_IPC_FRAME_BYTES + 1");

    assert_ipc_err(
        decode_payload(br#"{"type":"ping","version":1} trailing"#),
        "trailing tokens",
    );
    assert_ipc_err(decode_payload(&[0xff, 0xfe]), "invalid utf-8");
    assert_ipc_err(
        decode_payload(br#"{"type":"ping","version":1,"extra":1}"#),
        "unknown field",
    );
    assert_ipc_err(
        decode_payload(br#"{"type":"ping","version":2,"version":1}"#),
        "duplicate key",
    );
    assert_ipc_err(
        decode_payload(br#"{"type":"ping","version":1,"ver\u0073ion":1}"#),
        "escaped object key",
    );
    assert_ipc_err(decode_payload(br#"{"type":"ping","version":0}"#), "version 0");
    assert_ipc_err(decode_payload(br#"{"type":"ping","version":2}"#), "version 2");

    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_ipc_err(decode_payload(deep.as_bytes()), "nesting depth > 8");

    let ack = IpcMessage::Ack {
        version: IPC_PROTOCOL_VERSION,
        ok: true,
        message: "configuration rechargée".to_owned(),
    };
    let ack_frame = encode_frame(&ack)?;
    assert_eq!(decode_payload(ack_frame.get(4..).unwrap_or(&[]))?, ack);

    let pong = IpcMessage::Pong {
        version: IPC_PROTOCOL_VERSION,
        security_level: SecurityLevel::Hardened,
        pid: 42,
    };
    let pong_frame = encode_frame(&pong)?;
    assert_eq!(decode_payload(pong_frame.get(4..).unwrap_or(&[]))?, pong);
    Ok(())
}

#[test]
fn decode_payload_validates_status_response_audit_head() -> TestResult {
    let make_status = |head: String| IpcMessage::StatusResponse {
        version: IPC_PROTOCOL_VERSION,
        security_level: SecurityLevel::SystemShield,
        daemon_running: true,
        rules_count: 19,
        audit_head: head,
        killswitch_active: false,
    };

    let empty_bytes = serde_json::to_vec(&make_status(String::new()))?;
    assert!(decode_payload(&empty_bytes).is_ok());

    let valid_hex = "a".repeat(64);
    let valid_bytes = serde_json::to_vec(&make_status(valid_hex))?;
    assert!(decode_payload(&valid_bytes).is_ok());

    for bad_head in ["A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64)] {
        let bytes = serde_json::to_vec(&make_status(bad_head.clone()))?;
        assert_ipc_err(decode_payload(&bytes), &format!("audit_head {bad_head}"));
    }
    Ok(())
}

#[test]
fn decode_payload_validates_ipc_id_and_nonce_bounds() -> TestResult {
    let mut resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "a".to_owned(),
        nonce: "0".repeat(32),
        decision: ApprovalDecision::AllowOnce,
        human_reason: String::new(),
    };
    assert!(decode_payload(&serde_json::to_vec(&IpcMessage::ApprovalResponse(resp.clone()))?).is_ok());

    resp.id = "A0._:-z9".repeat(16); // exact 128 bytes
    resp.nonce = "f".repeat(128);
    assert!(decode_payload(&serde_json::to_vec(&IpcMessage::ApprovalResponse(resp.clone()))?).is_ok());

    for bad_id in [
        String::new(),
        "a".repeat(129),
        "bad id".to_owned(),
        "bad/id".to_owned(),
        "bad\nid".to_owned(),
        "bad\u{001B}[31m".to_owned(),
        "bad\u{202E}".to_owned(),
        "café".to_owned(),
    ] {
        let mut bad = resp.clone();
        bad.id = bad_id.clone();
        let bytes = serde_json::to_vec(&IpcMessage::ApprovalResponse(bad))?;
        assert_ipc_err(decode_payload(&bytes), &format!("bad id {bad_id:?}"));
    }

    for bad_nonce in [
        String::new(),
        "0".repeat(30),
        "0".repeat(33),
        "0".repeat(130),
        "A".repeat(32),
        "z".repeat(32),
    ] {
        let mut bad = resp.clone();
        bad.nonce = bad_nonce.clone();
        let bytes = serde_json::to_vec(&IpcMessage::ApprovalResponse(bad))?;
        assert_ipc_err(decode_payload(&bytes), &format!("bad nonce len={}", bad_nonce.len()));
    }
    Ok(())
}

#[test]
fn decode_payload_validates_secret_and_ssh_host_responses() -> TestResult {
    let synth_secret = format!("{}{}", "synth_val_", "123456");

    let deny_sec = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: "refus".to_owned(),
    };
    assert!(
        decode_payload(&serde_json::to_vec(&IpcMessage::SecretPromptResponse(
            Box::new(deny_sec.clone())
        ))?)
        .is_ok()
    );

    let mut bad_deny_sec = deny_sec.clone();
    bad_deny_sec.secret_value = synth_secret.clone();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SecretPromptResponse(
            Box::new(bad_deny_sec),
        ))?),
        "Deny with non-empty secret_value",
    );

    for dec in [
        SecretPromptDecision::UseOnce,
        SecretPromptDecision::SaveAndUse,
    ] {
        let ok_sec = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "sec-1".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: dec,
            secret_value: synth_secret.clone(),
            human_reason: "ok".to_owned(),
        };
        assert!(
            decode_payload(&serde_json::to_vec(&IpcMessage::SecretPromptResponse(
                Box::new(ok_sec)
            ))?)
            .is_ok()
        );
        for bad_val in [
            "   ".to_owned(),
            "a\0b".to_owned(),
            "a".repeat(MAX_SECRET_VALUE_BYTES + 1),
        ] {
            let bad_sec = SecretPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: "sec-1".to_owned(),
                nonce: VALID_NONCE.to_owned(),
                decision: dec,
                secret_value: bad_val,
                human_reason: "ok".to_owned(),
            };
            assert_ipc_err(
                decode_payload(&serde_json::to_vec(&IpcMessage::SecretPromptResponse(
                    Box::new(bad_sec),
                ))?),
                "invalid secret_value on accept",
            );
        }
    }

    let deny_host = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "host-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SshHostPromptDecision::Deny,
        alias: "dev-api".to_owned(),
        environment: Environment::Dev,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: "refus".to_owned(),
    };
    assert!(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(deny_host.clone())
        ))?)
        .is_ok()
    );

    let mut deny_target = deny_host.clone();
    deny_target.target = "dev.example.invalid".to_owned();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(deny_target),
        ))?),
        "Deny with target",
    );

    let mut deny_id_file = deny_host.clone();
    deny_id_file.identity_file = Some(String::new());
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(deny_id_file),
        ))?),
        "Deny with Some identity_file",
    );

    let mut deny_pw = deny_host.clone();
    deny_pw.ssh_password = synth_secret.clone();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(deny_pw),
        ))?),
        "Deny with ssh_password",
    );

    let save_host = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "host-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SshHostPromptDecision::SaveHost,
        alias: "dev-api".to_owned(),
        environment: Environment::Dev,
        target: "deploy@dev.example.invalid:2222".to_owned(),
        identity_file: Some("~/.ssh/id_ed25519".to_owned()),
        ssh_password: synth_secret,
        human_reason: "ok".to_owned(),
    };
    assert!(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(save_host.clone())
        ))?)
        .is_ok()
    );

    let mut bad_alias = save_host.clone();
    bad_alias.alias = "-bad".to_owned();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(bad_alias),
        ))?),
        "SaveHost bad alias",
    );

    let mut bad_target = save_host.clone();
    bad_target.target = "-oProxyCommand=id".to_owned();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(bad_target),
        ))?),
        "SaveHost bad target",
    );

    let mut bad_id_file = save_host.clone();
    bad_id_file.identity_file = Some("~/.ssh/id;id".to_owned());
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(bad_id_file),
        ))?),
        "SaveHost bad identity_file",
    );

    let mut empty_id_file = save_host.clone();
    empty_id_file.identity_file = Some(String::new());
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(empty_id_file),
        ))?),
        "SaveHost empty identity_file",
    );

    let mut bad_pw = save_host;
    bad_pw.ssh_password = "   ".to_owned();
    assert_ipc_err(
        decode_payload(&serde_json::to_vec(&IpcMessage::SshHostPromptResponse(
            Box::new(bad_pw),
        ))?),
        "SaveHost whitespace ssh_password",
    );
    Ok(())
}

#[test]
fn validate_approval_request_enforces_timeouts_ttl_cooldown_and_critical_policy() {
    for kind in [
        ApprovalKind::FileAccess,
        ApprovalKind::SshExec,
        ApprovalKind::SshOp,
        ApprovalKind::VaultExec,
    ] {
        let mut req = base_approval_request(kind);
        req.timeout_seconds = MIN_TIMEOUT_SECONDS;
        assert!(validate_approval_request(&req).is_ok());

        req.timeout_seconds = MAX_TIMEOUT_SECONDS;
        req.allow_ttl_seconds = MAX_ALLOW_TTL_SECONDS;
        req.allow_until_reboot = true;
        assert!(validate_approval_request(&req).is_ok());

        let mut too_short = req.clone();
        too_short.timeout_seconds = MIN_TIMEOUT_SECONDS - 1;
        assert_ipc_err(validate_approval_request(&too_short), "timeout < min");

        let mut too_long = req.clone();
        too_long.timeout_seconds = MAX_TIMEOUT_SECONDS + 1;
        assert_ipc_err(validate_approval_request(&too_long), "timeout > max non-crit");

        let mut ttl_over = req;
        ttl_over.allow_ttl_seconds = MAX_ALLOW_TTL_SECONDS + 1;
        assert_ipc_err(validate_approval_request(&ttl_over), "ttl > max");
    }

    for kind in [
        ApprovalKind::ProdSshExec,
        ApprovalKind::RawSshExec,
        ApprovalKind::SudoExec,
    ] {
        let mut req = base_approval_request(kind);
        req.timeout_seconds = MAX_CRITICAL_TIMEOUT_SECONDS;
        req.allow_ttl_seconds = 0;
        // Intentional policy: callers pass allow_until_reboot = true on critical requests too.
        req.allow_until_reboot = true;
        assert!(validate_approval_request(&req).is_ok());

        let mut over = req.clone();
        over.timeout_seconds = MAX_CRITICAL_TIMEOUT_SECONDS + 1;
        assert_ipc_err(validate_approval_request(&over), "critical timeout > 600");

        let mut with_ttl = req;
        with_ttl.allow_ttl_seconds = 1;
        assert_ipc_err(validate_approval_request(&with_ttl), "critical ttl > 0");
    }

    let mut req = base_approval_request(ApprovalKind::SshExec);
    for ok_cd in [
        0,
        MIN_DEV_GRANT_COOLDOWN_SECONDS,
        MAX_DEV_GRANT_COOLDOWN_SECONDS,
    ] {
        req.dev_grant_cooldown_seconds = ok_cd;
        assert!(validate_approval_request(&req).is_ok());
    }
    for bad_cd in [
        MIN_DEV_GRANT_COOLDOWN_SECONDS - 1,
        MAX_DEV_GRANT_COOLDOWN_SECONDS + 1,
    ] {
        req.dev_grant_cooldown_seconds = bad_cd;
        assert_ipc_err(validate_approval_request(&req), "cooldown out of bounds");
    }

    let mut bad_ver = base_approval_request(ApprovalKind::FileAccess);
    bad_ver.version = IPC_PROTOCOL_VERSION + 1;
    assert_ipc_err(validate_approval_request(&bad_ver), "wrong version");
}

#[test]
fn validate_approval_request_enforces_dev_grant_scope() {
    let mut dev_ssh = base_approval_request(ApprovalKind::DevSshRead);
    dev_ssh.action = "ssh [dev]".to_owned();
    dev_ssh.commands = vec!["uptime".to_owned()];
    dev_ssh.timeout_seconds = MAX_TIMEOUT_SECONDS;
    assert!(validate_approval_request(&dev_ssh).is_ok());

    let mut dev_ssh_over_timeout = dev_ssh.clone();
    dev_ssh_over_timeout.timeout_seconds = MAX_TIMEOUT_SECONDS + 1;
    assert_ipc_err(
        validate_approval_request(&dev_ssh_over_timeout),
        "DevSshRead timeout > 300",
    );

    let mut dev_ssh_bad_action = dev_ssh.clone();
    dev_ssh_bad_action.action = "exec".to_owned();
    assert_ipc_err(
        validate_approval_request(&dev_ssh_bad_action),
        "DevSshRead wrong action",
    );

    let mut dev_ssh_two_cmds = dev_ssh.clone();
    dev_ssh_two_cmds.commands.push("pwd".to_owned());
    assert_ipc_err(
        validate_approval_request(&dev_ssh_two_cmds),
        "DevSshRead two commands",
    );

    let mut dev_ssh_ttl = dev_ssh.clone();
    dev_ssh_ttl.allow_ttl_seconds = 60;
    assert_ipc_err(
        validate_approval_request(&dev_ssh_ttl),
        "DevSshRead non-zero ttl",
    );

    let mut dev_ssh_forbidden_cmd = dev_ssh;
    dev_ssh_forbidden_cmd.commands = vec!["docker inspect app".to_owned()];
    assert_ipc_err(
        validate_approval_request(&dev_ssh_forbidden_cmd),
        "DevSshRead non-rememberable cmd",
    );

    let mut dev_sql = base_approval_request(ApprovalKind::DevSqlRead);
    dev_sql.action = "ssh [dev]".to_owned();
    dev_sql.commands = vec!["mariadb -e 'SELECT 1'".to_owned()];
    dev_sql.timeout_seconds = MAX_CRITICAL_TIMEOUT_SECONDS;
    assert!(validate_approval_request(&dev_sql).is_ok());

    let mut dev_sql_bad_cmd = dev_sql.clone();
    dev_sql_bad_cmd.commands = vec!["uptime".to_owned()];
    assert_ipc_err(
        validate_approval_request(&dev_sql_bad_cmd),
        "DevSqlRead non-sql cmd",
    );

    let mut dev_sql_drop = dev_sql;
    dev_sql_drop.commands = vec!["mariadb -e 'DROP TABLE x'".to_owned()];
    assert_ipc_err(
        validate_approval_request(&dev_sql_drop),
        "DevSqlRead destructive sql",
    );
}

#[test]
fn validate_approval_request_enforces_command_counts_lengths_and_charset() {
    for kind in [
        ApprovalKind::SshExec,
        ApprovalKind::DevSshRead,
        ApprovalKind::DevSqlRead,
        ApprovalKind::ProdSshExec,
        ApprovalKind::RawSshExec,
        ApprovalKind::SudoExec,
        ApprovalKind::SshOp,
        ApprovalKind::VaultExec,
    ] {
        let mut req = base_approval_request(kind);
        req.commands.clear();
        assert_ipc_err(validate_approval_request(&req), "empty commands");
    }

    // Dev SSH relaxed ceilings for SshExec and RawSshExec.
    for kind in [ApprovalKind::SshExec, ApprovalKind::RawSshExec] {
        let mut req = base_approval_request(kind);
        req.action = "ssh [dev]".to_owned();
        req.commands = vec!["uptime".to_owned(); HARD_MAX_DEV_SSH_COMMANDS];
        assert!(validate_approval_request(&req).is_ok());

        req.commands.push("pwd".to_owned());
        assert_ipc_err(validate_approval_request(&req), "dev cmd count > 10");

        let dev_half = HARD_MAX_DEV_SSH_TOTAL_CHARS / 2;
        let dev_rest = HARD_MAX_DEV_SSH_TOTAL_CHARS - dev_half;
        req.commands = vec!["a".repeat(dev_half), "b".repeat(dev_rest)];
        assert!(validate_approval_request(&req).is_ok());

        req.commands = vec!["a".repeat(dev_half + 1), "b".repeat(dev_rest)];
        assert_ipc_err(validate_approval_request(&req), "dev total bytes > 1500");
    }

    // Non-dev SSH, ProdSshExec, SshOp (even with "ssh [dev]"), SudoExec, VaultExec stay capped at 5 / 1000.
    for (kind, action) in [
        (ApprovalKind::SshExec, "ssh [staging]"),
        (ApprovalKind::ProdSshExec, "ssh [dev]"),
        (ApprovalKind::SshOp, "ssh [dev]"),
        (ApprovalKind::SudoExec, "sudo_exec"),
        (ApprovalKind::VaultExec, "vault_exec"),
    ] {
        let mut req = base_approval_request(kind);
        req.action = action.to_owned();
        req.commands = vec!["ls".to_owned(); HARD_MAX_SSH_COMMANDS];
        assert!(validate_approval_request(&req).is_ok());

        req.commands.push("id".to_owned());
        assert_ipc_err(validate_approval_request(&req), "cmd count > 5");

        let half = HARD_MAX_SSH_TOTAL_CHARS / 2;
        let rest = HARD_MAX_SSH_TOTAL_CHARS - half;
        req.commands = vec!["a".repeat(half), "b".repeat(rest)];
        assert!(validate_approval_request(&req).is_ok());

        req.commands = vec!["a".repeat(half + 1), "b".repeat(rest)];
        assert_ipc_err(validate_approval_request(&req), "total bytes > 1000");
    }

    // Target and action bounds + dangerous Unicode rejection.
    let mut req = base_approval_request(ApprovalKind::FileAccess);
    req.target = "/srv/données/été.pdf".to_owned();
    assert!(validate_approval_request(&req).is_ok());

    req.target = "a".repeat(4_096);
    req.action = "b".repeat(128);
    assert!(validate_approval_request(&req).is_ok());

    let mut bad_target = req.clone();
    bad_target.target = "a".repeat(4_097);
    assert_ipc_err(validate_approval_request(&bad_target), "target > 4096");

    let mut empty_target = req.clone();
    empty_target.target.clear();
    assert_ipc_err(validate_approval_request(&empty_target), "empty target");

    let mut bad_action = req.clone();
    bad_action.action = "b".repeat(129);
    assert_ipc_err(validate_approval_request(&bad_action), "action > 128");

    let mut empty_action = req.clone();
    empty_action.action.clear();
    assert_ipc_err(validate_approval_request(&empty_action), "empty action");

    for bad in ["ok\u{001B}[31m", "ok\u{202E}bad", "ok\0nul", "ok\nline"] {
        let mut t = req.clone();
        t.target = bad.to_owned();
        assert_ipc_err(validate_approval_request(&t), "dangerous target");
        let mut a = req.clone();
        a.action = bad.to_owned();
        assert_ipc_err(validate_approval_request(&a), "dangerous action");
        let mut c = req.clone();
        c.commands = vec![bad.to_owned()];
        assert_ipc_err(validate_approval_request(&c), "dangerous command");
    }

    // Clean UTF-8 is allowed in SshOp and VaultExec, rejected in SSH/SUDO exec kinds.
    for utf8_kind in [ApprovalKind::SshOp, ApprovalKind::VaultExec] {
        let mut ok_utf8 = base_approval_request(utf8_kind);
        ok_utf8.commands = vec!["Copie vers /srv/données/été.txt".to_owned()];
        assert!(validate_approval_request(&ok_utf8).is_ok());
    }
    for ascii_kind in [
        ApprovalKind::SshExec,
        ApprovalKind::ProdSshExec,
        ApprovalKind::RawSshExec,
        ApprovalKind::SudoExec,
    ] {
        let mut bad_utf8 = base_approval_request(ascii_kind);
        bad_utf8.commands = vec!["echo été".to_owned()];
        assert_ipc_err(validate_approval_request(&bad_utf8), "non-ascii cmd");

        let mut too_long_cmd = base_approval_request(ascii_kind);
        too_long_cmd.commands = vec!["a".repeat(1_001)];
        assert_ipc_err(validate_approval_request(&too_long_cmd), "cmd > 1000");

        let mut empty_cmd = base_approval_request(ascii_kind);
        empty_cmd.commands = vec![String::new()];
        assert_ipc_err(validate_approval_request(&empty_cmd), "empty cmd item");
    }
}

#[test]
fn validate_secret_and_ssh_host_prompt_requests_enforce_bounds() {
    let mut sec = base_secret_prompt_request();
    sec.allow_save = true;
    sec.allow_use_once = false;
    sec.command_preview.clear();
    sec.timeout_seconds = MIN_TIMEOUT_SECONDS;
    assert!(validate_secret_prompt_request(&sec).is_ok());

    sec.allow_save = false;
    sec.allow_use_once = true;
    sec.command_preview = "a".repeat(MAX_EXEC_TOTAL_CMD_BYTES);
    sec.timeout_seconds = MAX_TIMEOUT_SECONDS;
    assert!(validate_secret_prompt_request(&sec).is_ok());

    let mut no_opt = sec.clone();
    no_opt.allow_use_once = false;
    assert_ipc_err(validate_secret_prompt_request(&no_opt), "no accept option");

    let mut bad_ver = sec.clone();
    bad_ver.version = 2;
    assert_ipc_err(validate_secret_prompt_request(&bad_ver), "secret bad version");

    let mut bad_name = sec.clone();
    bad_name.secret_name = "../bad".to_owned();
    assert_ipc_err(validate_secret_prompt_request(&bad_name), "secret bad name");

    let mut bad_env = sec.clone();
    bad_env.env_var = "LD_PRELOAD".to_owned();
    assert_ipc_err(validate_secret_prompt_request(&bad_env), "secret bad env");

    let mut bad_timeout = sec.clone();
    bad_timeout.timeout_seconds = MAX_TIMEOUT_SECONDS + 1;
    assert_ipc_err(validate_secret_prompt_request(&bad_timeout), "secret timeout");

    let mut bad_preview = sec.clone();
    bad_preview.command_preview = "a".repeat(MAX_EXEC_TOTAL_CMD_BYTES + 1);
    assert_ipc_err(validate_secret_prompt_request(&bad_preview), "secret preview len");

    bad_preview.command_preview = "curl \u{202E}bad".to_owned();
    assert_ipc_err(validate_secret_prompt_request(&bad_preview), "secret preview bidi");

    let mut host = base_ssh_host_prompt_request();
    host.suggested_target.clear();
    host.command_preview.clear();
    host.timeout_seconds = MIN_TIMEOUT_SECONDS;
    assert!(validate_ssh_host_prompt_request(&host).is_ok());

    host.suggested_target = "ops@[::1]:2222".to_owned();
    host.command_preview = "a".repeat(HARD_MAX_SSH_TOTAL_CHARS);
    host.timeout_seconds = MAX_TIMEOUT_SECONDS;
    assert!(validate_ssh_host_prompt_request(&host).is_ok());

    let mut h_ver = host.clone();
    h_ver.version = 0;
    assert_ipc_err(validate_ssh_host_prompt_request(&h_ver), "host bad version");

    let mut h_alias = host.clone();
    h_alias.alias = "-bad".to_owned();
    assert_ipc_err(validate_ssh_host_prompt_request(&h_alias), "host bad alias");

    let mut h_target = host.clone();
    h_target.suggested_target = "-oProxyCommand=id".to_owned();
    assert_ipc_err(validate_ssh_host_prompt_request(&h_target), "host bad target");

    let mut h_timeout = host.clone();
    h_timeout.timeout_seconds = MIN_TIMEOUT_SECONDS - 1;
    assert_ipc_err(validate_ssh_host_prompt_request(&h_timeout), "host timeout");

    let mut h_preview = host;
    h_preview.command_preview = "a".repeat(HARD_MAX_SSH_TOTAL_CHARS + 1);
    assert_ipc_err(validate_ssh_host_prompt_request(&h_preview), "host preview len");
}
