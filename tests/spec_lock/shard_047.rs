use std::io::Cursor;

use crate::common::TestResult;
use malo_core::config::Environment;
use malo_core::error::MaloError;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, MAX_IPC_FRAME_BYTES, SecretPromptDecision, SecretPromptRequest,
    SecretPromptResponse, SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse,
    encode_frame,
};
use malo_core::levels::SecurityLevel;
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use malo_ipc::{
    CONTROL_TIMEOUT_SECS, MAX_CONCURRENT_CONNECTIONS, read_frame,
    validate_anonymous_approval_reply, validate_anonymous_secret_prompt_reply,
    validate_anonymous_ssh_host_prompt_reply, write_frame,
};

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_NONCE: &str = "fedcba9876543210fedcba9876543210";

fn sample_approval_request(kind: ApprovalKind) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-shard047".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "dev-api".to_owned(),
        action: if kind == ApprovalKind::DevSshRead {
            "ssh [dev]".to_owned()
        } else {
            "read".to_owned()
        },
        risk: RiskLevel::Lecture,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo-test".to_owned(),
        reason_unverified: "test reason".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: if kind == ApprovalKind::DevSshRead {
            vec!["uptime".to_owned()]
        } else {
            Vec::new()
        },
    }
}

fn sample_secret_request(allow_save: bool, allow_use_once: bool) -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-shard047".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "api-dev".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "API_DEV".to_owned(),
        allow_save,
        allow_use_once,
        command_preview: "curl https://example.invalid".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "test secret".to_owned(),
        timeout_seconds: 30,
    }
}

fn sample_ssh_host_request() -> SshHostPromptRequest {
    SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "ssh-shard047".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        alias: "dev-api".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev.example.invalid".to_owned(),
        command_preview: "uptime".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh".to_owned(),
        reason_unverified: "register host".to_owned(),
        timeout_seconds: 30,
    }
}

#[test]
fn ipc_constants_and_frame_roundtrip_and_bounds() -> TestResult {
    assert_eq!(MAX_CONCURRENT_CONNECTIONS, 8);
    assert_eq!(CONTROL_TIMEOUT_SECS, 5);

    let ping = IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    };
    let mut wire = Vec::new();
    write_frame(&mut wire, &ping)?;
    let declared_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]);
    assert_eq!(usize::try_from(declared_len)?, wire.len() - 4);
    assert_eq!(read_frame(&mut Cursor::new(&wire))?, ping);

    let pong = IpcMessage::Pong {
        version: IPC_PROTOCOL_VERSION,
        security_level: SecurityLevel::Portable,
        pid: 1234,
    };
    wire.clear();
    write_frame(&mut wire, &pong)?;
    assert_eq!(read_frame(&mut Cursor::new(&wire))?, pong);

    let bad_ver = IpcMessage::Ping { version: 2 };
    let mut sink = Vec::new();
    assert!(matches!(
        write_frame(&mut sink, &bad_ver),
        Err(MaloError::Ipc(_))
    ));
    assert!(sink.is_empty());

    assert!(matches!(
        read_frame(&mut Cursor::new(b"")),
        Err(MaloError::Io { .. })
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(0_u32.to_be_bytes())),
        Err(MaloError::Ipc(_))
    ));
    let oversized = u32::try_from(MAX_IPC_FRAME_BYTES + 1)?;
    assert!(matches!(
        read_frame(&mut Cursor::new(oversized.to_be_bytes())),
        Err(MaloError::Ipc(_))
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(u32::MAX.to_be_bytes())),
        Err(MaloError::Ipc(_))
    ));

    let mut truncated = Vec::new();
    truncated.extend_from_slice(&16_u32.to_be_bytes());
    truncated.extend_from_slice(b"abc");
    assert!(matches!(
        read_frame(&mut Cursor::new(truncated)),
        Err(MaloError::Io { .. })
    ));
    Ok(())
}

#[test]
fn validate_anonymous_approval_reply_nominal_and_fail_closed() -> TestResult {
    let mut req = sample_approval_request(ApprovalKind::FileAccess);
    req.allow_ttl_seconds = 300;
    req.allow_until_reboot = true;

    for decision in [
        ApprovalDecision::Deny,
        ApprovalDecision::AllowOnce,
        ApprovalDecision::AllowTtl,
        ApprovalDecision::AllowUntilReboot,
    ] {
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: req.id.clone(),
            nonce: req.nonce.clone(),
            decision,
            human_reason: "ok".to_owned(),
        };
        let frame = encode_frame(&IpcMessage::ApprovalResponse(resp.clone()))?;
        assert_eq!(validate_anonymous_approval_reply(&req, &frame), resp);
    }

    let dev_req = sample_approval_request(ApprovalKind::DevSshRead);
    let dev_resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: dev_req.id.clone(),
        nonce: dev_req.nonce.clone(),
        decision: ApprovalDecision::RememberDev,
        human_reason: "remember".to_owned(),
    };
    let dev_frame = encode_frame(&IpcMessage::ApprovalResponse(dev_resp.clone()))?;
    assert_eq!(
        validate_anonymous_approval_reply(&dev_req, &dev_frame),
        dev_resp
    );

    // Corrupted / empty reply
    let denied = validate_anonymous_approval_reply(&req, b"");
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "réponse pop-up absente ou corrompue (fail-closed)"
    );

    // Trailing byte after valid frame
    let ok_resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::AllowOnce,
        human_reason: String::new(),
    };
    let mut with_trailing = encode_frame(&IpcMessage::ApprovalResponse(ok_resp.clone()))?;
    with_trailing.push(b'\n');
    let denied = validate_anonymous_approval_reply(&req, &with_trailing);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "octets résiduels détectés après la trame pop-up (fail-closed)"
    );

    // Wrong message variant
    let wrong_msg = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    let denied = validate_anonymous_approval_reply(&req, &wrong_msg);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "type de message pop-up invalide (fail-closed)"
    );

    // Nonce mismatch and id mismatch
    let mut bad_nonce = ok_resp.clone();
    bad_nonce.nonce = OTHER_NONCE.to_owned();
    let frame = encode_frame(&IpcMessage::ApprovalResponse(bad_nonce))?;
    let denied = validate_anonymous_approval_reply(&req, &frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse invalide (fail-closed)"
    );

    let mut bad_id = ok_resp;
    bad_id.id = "other-id".to_owned();
    let frame = encode_frame(&IpcMessage::ApprovalResponse(bad_id))?;
    let denied = validate_anonymous_approval_reply(&req, &frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse invalide (fail-closed)"
    );

    // Strict request disallowing AllowUntilReboot and AllowTtl
    let strict_req = sample_approval_request(ApprovalKind::FileAccess);
    let reboot_resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: strict_req.id.clone(),
        nonce: strict_req.nonce.clone(),
        decision: ApprovalDecision::AllowUntilReboot,
        human_reason: String::new(),
    };
    let frame = encode_frame(&IpcMessage::ApprovalResponse(reboot_resp))?;
    let denied = validate_anonymous_approval_reply(&strict_req, &frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse invalide (fail-closed)"
    );

    let ttl_resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: strict_req.id.clone(),
        nonce: strict_req.nonce.clone(),
        decision: ApprovalDecision::AllowTtl,
        human_reason: String::new(),
    };
    let frame = encode_frame(&IpcMessage::ApprovalResponse(ttl_resp))?;
    let denied = validate_anonymous_approval_reply(&strict_req, &frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "autorisation temporaire interdite sur règle stricte (fail-closed)"
    );

    // RememberDev on non-dev request fails matches_request
    let rem_file = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: strict_req.id.clone(),
        nonce: strict_req.nonce.clone(),
        decision: ApprovalDecision::RememberDev,
        human_reason: String::new(),
    };
    let frame = encode_frame(&IpcMessage::ApprovalResponse(rem_file))?;
    let denied = validate_anonymous_approval_reply(&strict_req, &frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse invalide (fail-closed)"
    );

    // RememberDev where can_remember_dev() is true but validate_approval_request(req) fails
    let mut invalid_dev_req = sample_approval_request(ApprovalKind::DevSshRead);
    invalid_dev_req.timeout_seconds = 0;
    let denied = validate_anonymous_approval_reply(&invalid_dev_req, &dev_frame);
    assert_eq!(denied.decision, ApprovalDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "autorisation dev hors périmètre (fail-closed)"
    );
    Ok(())
}

#[test]
fn validate_anonymous_secret_prompt_reply_nominal_and_fail_closed() -> TestResult {
    let req = sample_secret_request(true, true);
    let synth_val = format!("{}_{}", "synthetic", "value_047");

    for decision in [
        SecretPromptDecision::UseOnce,
        SecretPromptDecision::SaveAndUse,
    ] {
        let resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: req.id.clone(),
            nonce: req.nonce.clone(),
            decision,
            secret_value: synth_val.clone(),
            human_reason: "ok".to_owned(),
        };
        let frame = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(resp.clone())))?;
        let validated = validate_anonymous_secret_prompt_reply(&req, &frame);
        assert_eq!(validated.decision, decision);
        assert_eq!(validated.secret_value, synth_val);
    }

    let deny_resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: "refusé".to_owned(),
    };
    let deny_frame = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(deny_resp)))?;
    let validated = validate_anonymous_secret_prompt_reply(&req, &deny_frame);
    assert_eq!(validated.decision, SecretPromptDecision::Deny);
    assert!(validated.secret_value.is_empty());

    // Disallowed UseOnce
    let no_once_req = sample_secret_request(true, false);
    let once_resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::UseOnce,
        secret_value: synth_val.clone(),
        human_reason: String::new(),
    };
    let once_frame = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(once_resp)))?;
    let denied = validate_anonymous_secret_prompt_reply(&no_once_req, &once_frame);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert!(denied.secret_value.is_empty());
    assert_eq!(
        denied.human_reason,
        "utilisation ponctuelle non autorisée pour cette demande (fail-closed)"
    );

    // Disallowed SaveAndUse
    let no_save_req = sample_secret_request(false, true);
    let save_resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::SaveAndUse,
        secret_value: synth_val,
        human_reason: String::new(),
    };
    let save_frame = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(save_resp)))?;
    let denied = validate_anonymous_secret_prompt_reply(&no_save_req, &save_frame);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert!(denied.secret_value.is_empty());
    assert_eq!(
        denied.human_reason,
        "enregistrement dans le coffre non autorisé pour cette demande (fail-closed)"
    );

    // Corrupted / trailing / wrong type / nonce mismatch
    let denied = validate_anonymous_secret_prompt_reply(&req, b"bad");
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "réponse pop-up secret absente ou corrompue (fail-closed)"
    );

    let mut with_trailing = once_frame;
    with_trailing.push(0);
    let denied = validate_anonymous_secret_prompt_reply(&req, &with_trailing);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "octets résiduels détectés après la trame pop-up secret (fail-closed)"
    );

    let wrong = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    let denied = validate_anonymous_secret_prompt_reply(&req, &wrong);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "type de message pop-up secret invalide (fail-closed)"
    );

    let bad_nonce = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: OTHER_NONCE.to_owned(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: String::new(),
    };
    let bad_nonce_frame = encode_frame(&IpcMessage::SecretPromptResponse(Box::new(bad_nonce)))?;
    let denied = validate_anonymous_secret_prompt_reply(&req, &bad_nonce_frame);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse secret invalide (fail-closed)"
    );

    // Whitespace-only secret rejected at frame validation (fail-closed)
    let ws_resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::UseOnce,
        secret_value: "   ".to_owned(),
        human_reason: String::new(),
    };
    let raw_payload = serde_json::to_vec(&IpcMessage::SecretPromptResponse(Box::new(ws_resp)))?;
    let mut ws_frame = Vec::with_capacity(4 + raw_payload.len());
    ws_frame.extend_from_slice(&u32::try_from(raw_payload.len())?.to_be_bytes());
    ws_frame.extend_from_slice(&raw_payload);
    let denied = validate_anonymous_secret_prompt_reply(&req, &ws_frame);
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert!(denied.secret_value.is_empty());
    Ok(())
}

#[test]
fn validate_anonymous_ssh_host_prompt_reply_nominal_and_fail_closed() -> TestResult {
    let req = sample_ssh_host_request();
    let synth_pw = format!("{}_{}", "synth_pw", "047");

    // Nominal SaveHost allowing user to override suggested_env (Dev -> Staging)
    let save_resp = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SshHostPromptDecision::SaveHost,
        alias: req.alias.clone(),
        environment: Environment::Staging,
        target: "deploy@staging.example.invalid:2222".to_owned(),
        identity_file: Some("~/.ssh/id_ed25519".to_owned()),
        ssh_password: synth_pw.clone(),
        human_reason: "approved".to_owned(),
    };
    let save_frame = encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(
        save_resp.clone(),
    )))?;
    let validated = validate_anonymous_ssh_host_prompt_reply(&req, &save_frame);
    assert_eq!(validated.decision, SshHostPromptDecision::SaveHost);
    assert_eq!(validated.environment, Environment::Staging);
    assert_eq!(validated.ssh_password, synth_pw);

    // Alias mismatch triggers fail-closed check inside validate_anonymous_ssh_host_prompt_reply
    let mut wrong_alias = save_resp;
    wrong_alias.alias = "other-host".to_owned();
    let wrong_alias_frame =
        encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(wrong_alias)))?;
    let denied = validate_anonymous_ssh_host_prompt_reply(&req, &wrong_alias_frame);
    assert_eq!(denied.decision, SshHostPromptDecision::Deny);
    assert_eq!(denied.alias, req.alias);
    assert_eq!(denied.environment, req.suggested_env);
    assert!(denied.target.is_empty());
    assert!(denied.identity_file.is_none());
    assert!(denied.ssh_password.is_empty());
    assert_eq!(
        denied.human_reason,
        "alias, cible, clé ou mot de passe SSH invalide refusé (fail-closed)"
    );

    // Invalid target on wire rejected during read_frame/decode_payload
    let bad_target = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SshHostPromptDecision::SaveHost,
        alias: req.alias.clone(),
        environment: Environment::Dev,
        target: "-oProxyCommand=id".to_owned(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: String::new(),
    };
    let raw_payload = serde_json::to_vec(&IpcMessage::SshHostPromptResponse(Box::new(bad_target)))?;
    let mut bad_frame = Vec::with_capacity(4 + raw_payload.len());
    bad_frame.extend_from_slice(&u32::try_from(raw_payload.len())?.to_be_bytes());
    bad_frame.extend_from_slice(&raw_payload);
    let denied = validate_anonymous_ssh_host_prompt_reply(&req, &bad_frame);
    assert_eq!(denied.decision, SshHostPromptDecision::Deny);
    assert!(denied.target.is_empty());
    assert_eq!(
        denied.human_reason,
        "réponse pop-up hôte SSH absente ou corrompue (fail-closed)"
    );

    // Trailing byte, wrong variant, nonce mismatch
    let mut with_trailing = save_frame;
    with_trailing.push(b' ');
    let denied = validate_anonymous_ssh_host_prompt_reply(&req, &with_trailing);
    assert_eq!(denied.decision, SshHostPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "octets résiduels détectés après la trame pop-up hôte SSH (fail-closed)"
    );

    let wrong = encode_frame(&IpcMessage::Ping {
        version: IPC_PROTOCOL_VERSION,
    })?;
    let denied = validate_anonymous_ssh_host_prompt_reply(&req, &wrong);
    assert_eq!(denied.decision, SshHostPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "type de message pop-up hôte SSH invalide (fail-closed)"
    );

    let bad_nonce = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: OTHER_NONCE.to_owned(),
        decision: SshHostPromptDecision::Deny,
        alias: req.alias.clone(),
        environment: Environment::Dev,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: String::new(),
    };
    let bad_nonce_frame = encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(bad_nonce)))?;
    let denied = validate_anonymous_ssh_host_prompt_reply(&req, &bad_nonce_frame);
    assert_eq!(denied.decision, SshHostPromptDecision::Deny);
    assert_eq!(
        denied.human_reason,
        "nonce/id/version de réponse hôte SSH invalide (fail-closed)"
    );
    Ok(())
}

#[cfg(unix)]
mod unix_ipc {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::Duration;

    use super::*;
    use malo_ipc::{LocalIpcServer, send_control_request};

    #[test]
    fn local_ipc_server_and_send_control_request_roundtrip() -> TestResult {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("m.sock");
        let server = LocalIpcServer::bind(&sock)?;

        let mode = std::fs::symlink_metadata(&sock)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let handle = std::thread::spawn(move || {
            server.serve_one(|msg| {
                assert_eq!(
                    msg,
                    IpcMessage::Ping {
                        version: IPC_PROTOCOL_VERSION,
                    }
                );
                IpcMessage::Pong {
                    version: IPC_PROTOCOL_VERSION,
                    security_level: SecurityLevel::Hardened,
                    pid: 77,
                }
            })
        });

        let reply = send_control_request(
            &sock,
            &IpcMessage::Ping {
                version: IPC_PROTOCOL_VERSION,
            },
        )?;
        assert_eq!(
            reply,
            IpcMessage::Pong {
                version: IPC_PROTOCOL_VERSION,
                security_level: SecurityLevel::Hardened,
                pid: 77,
            }
        );
        handle.join().map_err(|_| "server thread panicked")??;
        Ok(())
    }

    #[test]
    fn local_ipc_rejects_forbidden_approval_messages_both_sides() -> TestResult {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("absent.sock");

        let app_req = sample_approval_request(ApprovalKind::FileAccess);
        let app_resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: app_req.id.clone(),
            nonce: app_req.nonce.clone(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        };
        let sec_req = sample_secret_request(true, true);
        let sec_resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: sec_req.id.clone(),
            nonce: sec_req.nonce.clone(),
            decision: SecretPromptDecision::Deny,
            secret_value: String::new(),
            human_reason: String::new(),
        };
        let ssh_req = sample_ssh_host_request();
        let ssh_resp = SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: ssh_req.id.clone(),
            nonce: ssh_req.nonce.clone(),
            decision: SshHostPromptDecision::Deny,
            alias: ssh_req.alias.clone(),
            environment: Environment::Dev,
            target: String::new(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: String::new(),
        };

        for msg in [
            IpcMessage::ApprovalRequest(Box::new(app_req)),
            IpcMessage::ApprovalResponse(app_resp.clone()),
            IpcMessage::SecretPromptRequest(Box::new(sec_req)),
            IpcMessage::SecretPromptResponse(Box::new(sec_resp)),
            IpcMessage::SshHostPromptRequest(Box::new(ssh_req)),
            IpcMessage::SshHostPromptResponse(Box::new(ssh_resp)),
        ] {
            assert!(matches!(
                send_control_request(&missing, &msg),
                Err(MaloError::Policy(_))
            ));
        }

        // Direct UnixStream sending forbidden ApprovalResponse to LocalIpcServer
        let sock = dir.path().join("fs.sock");
        let server = LocalIpcServer::bind(&sock)?;
        let srv_handle = std::thread::spawn(move || {
            server.serve_one(|_| IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: true,
                message: "unexpected".to_owned(),
            })
        });
        let mut client = UnixStream::connect(&sock)?;
        client.set_read_timeout(Some(Duration::from_secs(3)))?;
        client.set_write_timeout(Some(Duration::from_secs(3)))?;
        write_frame(&mut client, &IpcMessage::ApprovalResponse(app_resp.clone()))?;
        let reply = read_frame(&mut client)?;
        assert_eq!(
            reply,
            IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message:
                    "les messages d'approbation sont interdits sur un socket système de fichiers"
                        .to_owned(),
            }
        );
        let srv_res = srv_handle.join().map_err(|_| "server thread panicked")?;
        assert!(matches!(srv_res, Err(MaloError::Policy(_))));

        // Server handler attempting to return a forbidden ApprovalResponse
        let sock2 = dir.path().join("fs2.sock");
        let server2 = LocalIpcServer::bind(&sock2)?;
        let srv_handle2 = std::thread::spawn(move || {
            server2.serve_one(move |_| IpcMessage::ApprovalResponse(app_resp))
        });
        let client_res = send_control_request(
            &sock2,
            &IpcMessage::Ping {
                version: IPC_PROTOCOL_VERSION,
            },
        );
        assert!(client_res.is_err());
        let srv_res2 = srv_handle2.join().map_err(|_| "server2 thread panicked")?;
        assert!(matches!(srv_res2, Err(MaloError::Policy(_))));
        Ok(())
    }

    #[test]
    fn send_control_request_rejects_non_socket_symlink_and_wide_mode() -> TestResult {
        let dir = tempfile::tempdir()?;
        let regular = dir.path().join("regular.sock");
        std::fs::write(&regular, b"not a socket")?;
        assert!(matches!(
            send_control_request(
                &regular,
                &IpcMessage::Ping {
                    version: IPC_PROTOCOL_VERSION,
                },
            ),
            Err(MaloError::Policy(_))
        ));

        let real_sock = dir.path().join("real.sock");
        let _server = LocalIpcServer::bind(&real_sock)?;
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&real_sock, &link)?;
        assert!(matches!(
            send_control_request(
                &link,
                &IpcMessage::Ping {
                    version: IPC_PROTOCOL_VERSION,
                },
            ),
            Err(MaloError::Policy(_))
        ));

        std::fs::set_permissions(&real_sock, std::fs::Permissions::from_mode(0o644))?;
        assert!(matches!(
            send_control_request(
                &real_sock,
                &IpcMessage::Ping {
                    version: IPC_PROTOCOL_VERSION,
                },
            ),
            Err(MaloError::Policy(_))
        ));
        Ok(())
    }

    #[test]
    fn local_ipc_server_enforces_concurrent_connection_cap() -> TestResult {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("cap.sock");
        let server = Arc::new(LocalIpcServer::bind(&sock)?);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();

        let mut handles = Vec::with_capacity(MAX_CONCURRENT_CONNECTIONS);
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            let srv = Arc::clone(&server);
            let tx = entered_tx.clone();
            let g = Arc::clone(&gate);
            handles.push(std::thread::spawn(move || {
                srv.serve_one(|msg| {
                    let _ = tx.send(());
                    let (lock, cvar) = &*g;
                    if let Ok(guard) = lock.lock() {
                        let _ = cvar.wait_timeout_while(guard, Duration::from_secs(3), |open| {
                            !*open
                        });
                    }
                    match msg {
                        IpcMessage::Ping { version } => IpcMessage::Pong {
                            version,
                            security_level: SecurityLevel::Hardened,
                            pid: 1,
                        },
                        other => other,
                    }
                })
            }));
        }

        let mut clients = Vec::with_capacity(MAX_CONCURRENT_CONNECTIONS);
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            let mut c = UnixStream::connect(&sock)?;
            c.set_read_timeout(Some(Duration::from_secs(3)))?;
            c.set_write_timeout(Some(Duration::from_secs(3)))?;
            write_frame(
                &mut c,
                &IpcMessage::Ping {
                    version: IPC_PROTOCOL_VERSION,
                },
            )?;
            clients.push(c);
        }

        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            entered_rx.recv_timeout(Duration::from_secs(3))?;
        }

        let srv_extra = Arc::clone(&server);
        let extra_handle = std::thread::spawn(move || {
            srv_extra.serve_one(|_| IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: true,
                message: String::new(),
            })
        });
        let extra_client = UnixStream::connect(&sock)?;
        let extra_res = extra_handle.join().map_err(|_| "extra thread panicked")?;
        drop(extra_client);

        // Release the 8 active handlers before asserting so workers always finish cleanly.
        {
            let (lock, cvar) = &*gate;
            let mut open = lock.lock().map_err(|_| "mutex poisoned")?;
            *open = true;
            cvar.notify_all();
        }

        for mut c in clients {
            let reply = read_frame(&mut c)?;
            assert!(matches!(reply, IpcMessage::Pong { .. }));
        }
        for h in handles {
            h.join().map_err(|_| "worker thread panicked")??;
        }
        assert!(matches!(extra_res, Err(MaloError::Ipc(_))));
        Ok(())
    }
}
