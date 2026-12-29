use crate::common::TestResult;
use malo_core::config::Environment;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, SecretPromptDecision, SecretPromptRequest, SecretPromptResponse,
    SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse, decode_payload,
    validate_approval_request, validate_secret_prompt_request, validate_ssh_host_prompt_request,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";
const DANGEROUS_VECTORS: &[&str] = &[
    "ok\u{001B}[31mred",
    "ok\u{202E}gpj.sh",
    "ok\0nul",
    "ok\u{009B}31m",
    "ok\u{E0041}tag",
];

fn sample_approval_request() -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-h1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind: ApprovalKind::FileAccess,
        target: "/srv/data/report.txt".to_owned(),
        action: "read".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: Vec::new(),
    }
}

fn sample_secret_request() -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-h2".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "api-dev".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "API_DEV".to_owned(),
        allow_save: true,
        allow_use_once: true,
        command_preview: "curl https://example.invalid".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
    }
}

fn sample_ssh_host_request() -> SshHostPromptRequest {
    SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "host-h3".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        alias: "dev-api".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev.example.invalid".to_owned(),
        command_preview: "uptime".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
    }
}

/// HARDENING-ID: shard_031-H01 | RISK: Injection | TARGET: crates/malo-core/src/ipc_proto.rs:734 validate_approval_request
#[test]
fn rejects_dangerous_unicode_in_approval_request_untrusted_fields() -> TestResult {
    for &vec in DANGEROUS_VECTORS {
        let mut req_cmd = sample_approval_request();
        req_cmd.caller_cmd_untrusted = vec.to_owned();
        assert!(
            validate_approval_request(&req_cmd).is_err(),
            "validate_approval_request accepted dangerous caller_cmd_untrusted: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::ApprovalRequest(Box::new(req_cmd)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous ApprovalRequest.caller_cmd_untrusted: {vec:?}"
        );

        let mut req_reason = sample_approval_request();
        req_reason.reason_unverified = vec.to_owned();
        assert!(
            validate_approval_request(&req_reason).is_err(),
            "validate_approval_request accepted dangerous reason_unverified: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::ApprovalRequest(Box::new(req_reason)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous ApprovalRequest.reason_unverified: {vec:?}"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_031-H02 | RISK: Injection | TARGET: crates/malo-core/src/ipc_proto.rs:842 validate_secret_prompt_request
#[test]
fn rejects_dangerous_unicode_in_secret_prompt_untrusted_fields() -> TestResult {
    for &vec in DANGEROUS_VECTORS {
        let mut req_cmd = sample_secret_request();
        req_cmd.caller_cmd_untrusted = vec.to_owned();
        assert!(
            validate_secret_prompt_request(&req_cmd).is_err(),
            "validate_secret_prompt_request accepted dangerous caller_cmd_untrusted: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::SecretPromptRequest(Box::new(req_cmd)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous SecretPromptRequest.caller_cmd_untrusted: {vec:?}"
        );

        let mut req_reason = sample_secret_request();
        req_reason.reason_unverified = vec.to_owned();
        assert!(
            validate_secret_prompt_request(&req_reason).is_err(),
            "validate_secret_prompt_request accepted dangerous reason_unverified: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::SecretPromptRequest(Box::new(req_reason)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous SecretPromptRequest.reason_unverified: {vec:?}"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_031-H03 | RISK: Injection | TARGET: crates/malo-core/src/ipc_proto.rs:882 validate_ssh_host_prompt_request
#[test]
fn rejects_dangerous_unicode_in_ssh_host_prompt_untrusted_fields() -> TestResult {
    for &vec in DANGEROUS_VECTORS {
        let mut req_cmd = sample_ssh_host_request();
        req_cmd.caller_cmd_untrusted = vec.to_owned();
        assert!(
            validate_ssh_host_prompt_request(&req_cmd).is_err(),
            "validate_ssh_host_prompt_request accepted dangerous caller_cmd_untrusted: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::SshHostPromptRequest(Box::new(req_cmd)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous SshHostPromptRequest.caller_cmd_untrusted: {vec:?}"
        );

        let mut req_reason = sample_ssh_host_request();
        req_reason.reason_unverified = vec.to_owned();
        assert!(
            validate_ssh_host_prompt_request(&req_reason).is_err(),
            "validate_ssh_host_prompt_request accepted dangerous reason_unverified: {vec:?}"
        );
        let bytes = serde_json::to_vec(&IpcMessage::SshHostPromptRequest(Box::new(req_reason)))?;
        assert!(
            decode_payload(&bytes).is_err(),
            "decode_payload accepted dangerous SshHostPromptRequest.reason_unverified: {vec:?}"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_031-H04 | RISK: Injection | TARGET: crates/malo-core/src/ipc_proto.rs:577 validate_message_bounds
#[test]
fn rejects_dangerous_unicode_in_response_human_reason_and_ack_message() -> TestResult {
    for &vec in DANGEROUS_VECTORS {
        let approval_resp = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "req-h4".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: ApprovalDecision::Deny,
            human_reason: vec.to_owned(),
        });
        assert!(
            decode_payload(&serde_json::to_vec(&approval_resp)?).is_err(),
            "decode_payload accepted dangerous ApprovalResponse.human_reason: {vec:?}"
        );

        let secret_resp = IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "sec-h4".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: SecretPromptDecision::Deny,
            secret_value: String::new(),
            human_reason: vec.to_owned(),
        }));
        assert!(
            decode_payload(&serde_json::to_vec(&secret_resp)?).is_err(),
            "decode_payload accepted dangerous SecretPromptResponse.human_reason: {vec:?}"
        );

        let host_resp = IpcMessage::SshHostPromptResponse(Box::new(SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "host-h4".to_owned(),
            nonce: VALID_NONCE.to_owned(),
            decision: SshHostPromptDecision::Deny,
            alias: "dev-api".to_owned(),
            environment: Environment::Dev,
            target: String::new(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: vec.to_owned(),
        }));
        assert!(
            decode_payload(&serde_json::to_vec(&host_resp)?).is_err(),
            "decode_payload accepted dangerous SshHostPromptResponse.human_reason: {vec:?}"
        );

        let ack = IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: false,
            message: vec.to_owned(),
        };
        assert!(
            decode_payload(&serde_json::to_vec(&ack)?).is_err(),
            "decode_payload accepted dangerous Ack.message: {vec:?}"
        );
    }
    Ok(())
}
