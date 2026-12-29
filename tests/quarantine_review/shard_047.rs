use crate::common::TestResult;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, encode_frame,
};
use malo_core::ssh::RiskLevel;
use malo_ipc::validate_anonymous_approval_reply;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

/// QUARANTINE: crates/malo-ipc/src/lib.rs:104 | validate_anonymous_approval_reply only checks allow_ttl_seconds == 0 for AllowTtl and runs validate_approval_request only for RememberDev, not rejecting a malformed critical ApprovalRequest (ProdSshExec/RawSshExec/DevSqlRead/SudoExec) that carries non-zero allow_ttl_seconds | Should validate_anonymous_approval_reply also enforce !request.kind.is_critical() (or full validate_approval_request) for AllowTtl/AllowOnce/AllowUntilReboot?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether caller pre-validates ApprovalRequest or validate_anonymous_approval_reply should also guard critical AllowTtl"]
fn validate_anonymous_approval_reply_allow_ttl_on_critical_request() -> TestResult {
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
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 120,
        allow_ttl_seconds: 60,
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
    let frame = encode_frame(&IpcMessage::ApprovalResponse(resp))?;
    let validated = validate_anonymous_approval_reply(&req, &frame);
    assert_eq!(validated.decision, ApprovalDecision::Deny);
    Ok(())
}

/// QUARANTINE: crates/malo-ipc/src/lib.rs:90 | validate_anonymous_approval_reply, validate_anonymous_secret_prompt_reply, and validate_anonymous_ssh_host_prompt_reply pass human_reason through without a length cap below MAX_IPC_FRAME_BYTES or ANSI/control/bidi rejection | Should human_reason be length-bounded and stripped/rejected for ANSI/control/bidi chars at the IPC reply boundary instead of relying on Debug/downstream sanitizers?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether human_reason should reject/strip ANSI/control/bidi chars at IPC validation time"]
fn validate_anonymous_replies_human_reason_sanitization_and_length_cap() -> TestResult {
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "reason-check".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind: ApprovalKind::FileAccess,
        target: "/tmp/secret".to_owned(),
        action: "read".to_owned(),
        risk: RiskLevel::Lecture,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: Vec::new(),
    };
    let resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::AllowOnce,
        human_reason: "ok\u{001B}[31mred".to_owned(),
    };
    let frame = encode_frame(&IpcMessage::ApprovalResponse(resp))?;
    let validated = validate_anonymous_approval_reply(&req, &frame);
    assert!(!validated.human_reason.contains('\u{001B}'));
    Ok(())
}

/// QUARANTINE: crates/malo-ipc/src/lib.rs:422 | send_control_request validates only socket_path.parent() via validate_secure_dir (accepts 0755 and does not walk ancestor symlinks), unlike LocalIpcServer::bind which calls ensure_private_dir (walks ancestors and enforces 0700) | Should send_control_request keep accepting 0755 parent dirs and ancestor symlinks (for Level 3 /run/malo and macOS /var symlinks) while relying on peer UID checks, or tighten ancestor/mode checks?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether send_control_request should stay permissive on parent dir mode 0755 / ancestor symlinks"]
fn send_control_request_parent_mode_and_ancestor_symlinks() -> TestResult {
    let dir = tempfile::tempdir()?;
    let real_parent = dir.path().join("real_parent");
    let real_run = real_parent.join("run");
    let sock = real_run.join("m.sock");
    let server = malo_ipc::LocalIpcServer::bind(&sock)?;
    let link_parent = dir.path().join("link_parent");
    std::os::unix::fs::symlink(&real_parent, &link_parent)?;

    let srv_handle = std::thread::spawn(move || {
        server.serve_one(|_| IpcMessage::Pong {
            version: IPC_PROTOCOL_VERSION,
            security_level: malo_core::levels::SecurityLevel::Hardened,
            pid: 1,
        })
    });
    let res = malo_ipc::send_control_request(
        &link_parent.join("run").join("m.sock"),
        &IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        },
    );
    if res.is_err() {
        // Wake accept() if send_control_request rejected the path before connecting.
        let _ = std::os::unix::net::UnixStream::connect(&sock);
    }
    let _ = srv_handle.join();
    assert!(res.is_err());
    Ok(())
}
