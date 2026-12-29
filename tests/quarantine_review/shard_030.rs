use malo_core::config::Environment;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    SecretPromptDecision, SecretPromptRequest, SecretPromptResponse, SshHostPromptDecision,
    SshHostPromptRequest, SshHostPromptResponse,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:136 | ApprovalResponse::matches_request rejects RememberDev and AllowUntilReboot when disallowed on the request, but returns true for AllowTtl even when req.allow_ttl_seconds == 0 (callers malo-ipc and guard::request enforce it separately). | Should ApprovalResponse::matches_request also reject ApprovalDecision::AllowTtl when req.allow_ttl_seconds == 0?
#[test]
#[ignore = "QUARANTINE_PREPROD: ApprovalResponse::matches_request does not reject AllowTtl when allow_ttl_seconds == 0"]
fn approval_matches_request_allow_ttl_on_zero_ttl_request() {
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "crit-ttl".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind: ApprovalKind::ProdSshExec,
        target: "prod-web".to_owned(),
        action: "ssh [prod]".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 120,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: vec!["uptime".to_owned()],
    };
    let resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::AllowTtl,
        human_reason: String::new(),
    };
    assert!(!resp.matches_request(&req));
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:214 | SecretPromptResponse::matches_request checks id, version, and nonce, but does not enforce req.allow_save for SaveAndUse or req.allow_use_once for UseOnce (malo-ipc::validate_anonymous_secret_prompt_reply enforces both separately). | Should SecretPromptResponse::matches_request also reject decisions disallowed by req.allow_save / req.allow_use_once?
#[test]
#[ignore = "QUARANTINE_PREPROD: SecretPromptResponse::matches_request does not check allow_save/allow_use_once"]
fn secret_prompt_matches_request_disallowed_decision() {
    let req = SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-q1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "demo-secret".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "DEMO_SECRET".to_owned(),
        allow_save: false,
        allow_use_once: true,
        command_preview: "env".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
    };
    let resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::SaveAndUse,
        secret_value: ["synth_", "val_", "q1"].concat(),
        human_reason: String::new(),
    };
    assert!(!resp.matches_request(&req));
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:315 | SshHostPromptResponse::matches_request checks id, version, and nonce, but does not require self.alias == req.alias (malo-ipc::validate_anonymous_ssh_host_prompt_reply enforces it separately). | Should SshHostPromptResponse::matches_request require self.alias == req.alias?
#[test]
#[ignore = "QUARANTINE_PREPROD: SshHostPromptResponse::matches_request does not check alias equality"]
fn ssh_host_prompt_matches_request_mismatched_alias() {
    let req = SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "ssh-q1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        alias: "dev-api".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev.example.invalid".to_owned(),
        command_preview: "uptime".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 60,
    };
    let resp = SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SshHostPromptDecision::SaveHost,
        alias: "other-host".to_owned(),
        environment: Environment::Dev,
        target: "deploy@dev.example.invalid".to_owned(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: String::new(),
    };
    assert!(!resp.matches_request(&req));
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:182 | SecretPromptResponse and SshHostPromptResponse mark nonce with #[zeroize(skip)] even though their Debug implementations redact nonce as "<redacted>". | Should nonce also be zeroized on Drop for consistency with Debug redaction?
#[test]
#[ignore = "QUARANTINE_PREPROD: nonce is redacted in Debug but skipped by Zeroize/ZeroizeOnDrop"]
fn prompt_response_nonce_zeroized_on_drop_policy() {
    use zeroize::Zeroize;

    let mut resp = SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-q2".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: String::new(),
    };
    resp.zeroize();
    assert!(resp.nonce.is_empty());
}
