use crate::common::TestResult;
use malo_core::config::Environment;
use malo_core::ipc_proto::{
    ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, IpcMessage, SshHostPromptDecision,
    SshHostPromptResponse, decode_payload, validate_approval_request,
};
use malo_core::levels::SecurityLevel;
use malo_core::ssh::RiskLevel;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn base_req(kind: ApprovalKind) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "q-1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "prod-host".to_owned(),
        action: "exec".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 10,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "review".to_owned(),
        timeout_seconds: 60,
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

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:614 | SshHostPromptResponse with decision Deny skips validate_ssh_alias on resp.alias | Should decode_payload reject invalid or ANSI/bidi-containing alias values even on Deny decisions?
#[test]
#[ignore = "QUARANTINE_PREPROD: Deny alias echo behavior interacts with ssh_host_popup make_deny_response"]
fn ssh_host_deny_accepts_unvalidated_alias() -> TestResult {
    let resp = IpcMessage::SshHostPromptResponse(Box::new(SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: "host-q1".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        decision: SshHostPromptDecision::Deny,
        alias: "-bad\u{001B}[31m".to_owned(),
        environment: Environment::Dev,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: String::new(),
    }));
    assert!(decode_payload(&serde_json::to_vec(&resp)?).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:673 | Critical ApprovalRequest kinds enforce allow_ttl_seconds == 0 yet accept allow_until_reboot == true (used intentionally by ssh.rs and sudo.rs) | Should critical actions (ProdSshExec/RawSshExec/DevSqlRead/SudoExec) stay eligible for allow_until_reboot session consent or be restricted to AllowOnce?
#[test]
#[ignore = "QUARANTINE_PREPROD: security/usability tradeoff intentionally enabled across CLI callers"]
fn critical_approval_allows_until_reboot() {
    let mut req = base_req(ApprovalKind::ProdSshExec);
    req.allow_until_reboot = true;
    assert!(validate_approval_request(&req).is_err());
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:708 | validate_approval_request does not cross-check risk == Dangereux for critical kinds or forbid allow_ttl_seconds > 0 when action == "ssh [dev]" on SshExec | Should IPC validation enforce semantic consistency between kind, action, risk, and allow_ttl_seconds?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy coupling between kind, action, risk, and TTL"]
fn approval_request_accepts_mismatched_risk_and_dev_ttl() {
    let mut crit = base_req(ApprovalKind::ProdSshExec);
    crit.risk = RiskLevel::Lecture;
    assert!(validate_approval_request(&crit).is_err());

    let mut dev_exec = base_req(ApprovalKind::SshExec);
    dev_exec.action = "ssh [dev]".to_owned();
    dev_exec.allow_ttl_seconds = 300;
    assert!(validate_approval_request(&dev_exec).is_err());
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:725 | target, action, and commands accept whitespace-only strings and untrusted/reason/Ack fields have no individual byte cap below MAX_IPC_FRAME_BYTES | Should whitespace-only authoritative fields be rejected and per-field length limits enforced on reason_unverified/caller_cmd_untrusted/human_reason/Ack.message?
#[test]
#[ignore = "QUARANTINE_PREPROD: soft validation and per-field byte cap choice"]
fn approval_request_accepts_whitespace_fields_and_large_untrusted_text() {
    let mut req = base_req(ApprovalKind::FileAccess);
    req.target = "   ".to_owned();
    req.action = "   ".to_owned();
    assert!(validate_approval_request(&req).is_err());

    let mut long_reason = base_req(ApprovalKind::FileAccess);
    long_reason.reason_unverified = "r".repeat(2_048);
    assert!(validate_approval_request(&long_reason).is_err());
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:569 | StatusResponse allows an empty audit_head string instead of requiring an explicit Option or valid SHA-256 hex digest | Should empty audit_head remain valid when no audit anchor exists yet?
#[test]
#[ignore = "QUARANTINE_PREPROD: wire compatibility decision for empty StatusResponse.audit_head"]
fn status_response_accepts_empty_audit_head() -> TestResult {
    let msg = IpcMessage::StatusResponse {
        version: IPC_PROTOCOL_VERSION,
        security_level: SecurityLevel::Hardened,
        daemon_running: true,
        rules_count: 1,
        audit_head: String::new(),
        killswitch_active: false,
    };
    assert!(decode_payload(&serde_json::to_vec(&msg)?).is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ipc_proto.rs:646 | FileAccess allows non-empty commands (up to 5 x 1000 bytes without the 1000-byte cumulative cap) | Should FileAccess forbid non-empty commands or apply the same cumulative byte cap as SSH/SUDO/Vault?
#[test]
#[ignore = "QUARANTINE_PREPROD: schema tightness question for ApprovalKind::FileAccess.commands"]
fn file_access_accepts_non_empty_commands_without_total_cap() {
    let mut req = base_req(ApprovalKind::FileAccess);
    req.commands = vec!["a".repeat(1_000), "b".repeat(1_000)];
    assert!(validate_approval_request(&req).is_err());
}
