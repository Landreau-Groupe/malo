use crate::common::TestResult;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION,
};
use malo_core::ssh::RiskLevel;
use malo_ui::scene_prompt::ApprovalScene;

fn make_request(
    kind: ApprovalKind,
    action: &str,
    risk: RiskLevel,
    allow_ttl_seconds: u64,
    allow_until_reboot: bool,
    commands: Vec<String>,
) -> TestResult<ApprovalRequest> {
    Ok(ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-quarantine-091".to_owned(),
        nonce: malo_os::generate_nonce_hex()?,
        kind,
        target: "target".to_owned(),
        action: action.to_owned(),
        risk,
        caller_pid: 4242,
        caller_ppid: 1001,
        caller_cmd_untrusted: "malo-test".to_owned(),
        reason_unverified: "audit quarantine shard_091".to_owned(),
        timeout_seconds: 180,
        allow_ttl_seconds,
        dev_grant_cooldown_seconds: 60,
        allow_until_reboot,
        commands,
    })
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:333 | `ApprovalScene::finish_allow` allows `ApprovalDecision::AllowUntilReboot` on critical kinds (`ProdSshExec`, `RawSshExec`, `SudoExec`) whenever `req.allow_until_reboot` and `self.until_reboot` are true, whereas `allow_ttl_seconds` is strictly forbidden on `is_critical()` kinds | Should critical non-dev kinds (`ProdSshExec`, `RawSshExec`, `SudoExec`) be restricted to `AllowOnce` by ignoring `allow_until_reboot`?
#[test]
#[ignore = "QUARANTINE_PREPROD: critical non-dev allow_until_reboot policy requires human decision"]
fn critical_non_dev_actions_allow_until_reboot_when_flag_is_set() -> TestResult {
    for kind in [
        ApprovalKind::ProdSshExec,
        ApprovalKind::RawSshExec,
        ApprovalKind::SudoExec,
    ] {
        let req = make_request(
            kind,
            "ssh_exec",
            RiskLevel::Dangereux,
            0,
            true,
            vec!["uptime".to_owned()],
        )?;
        let mut scene = ApprovalScene::new(req);
        scene.allow_unlocked = true;
        scene.critical_ack = true;
        scene.until_reboot = true;
        scene.finish_allow(false);
        assert_eq!(
            scene.decision.as_ref().map(|d| d.decision),
            Some(ApprovalDecision::AllowOnce)
        );
    }
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:333 | When a non-critical request sets both `allow_ttl_seconds > 0` and `allow_until_reboot = true`, calling `finish_allow(true)` emits `AllowUntilReboot` (session-wide) instead of `AllowTtl` if `self.until_reboot` is toggled on | Should `finish_allow(true)` respect the explicit TTL action instead of escalating to `AllowUntilReboot`?
#[test]
#[ignore = "QUARANTINE_PREPROD: finish_allow(true) precedence between AllowUntilReboot and AllowTtl requires product confirmation"]
fn finish_allow_ttl_click_precedence_over_until_reboot_toggle() -> TestResult {
    let req = make_request(
        ApprovalKind::FileAccess,
        "read",
        RiskLevel::Lecture,
        300,
        true,
        Vec::new(),
    )?;
    let mut scene = ApprovalScene::new(req);
    scene.allow_unlocked = true;
    scene.until_reboot = true;
    scene.finish_allow(true);
    assert_eq!(
        scene.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::AllowTtl)
    );
    Ok(())
}
