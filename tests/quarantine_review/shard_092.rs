use malo_core::ipc_proto::{
    ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, SecretPromptDecision, SecretPromptRequest,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{ApprovalScene, SecretPromptScene};
use malo_ui::ui_canvas::UiInput;
use zeroize::Zeroizing;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn base_input() -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("btn_deny"),
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

fn make_approval_req(
    kind: ApprovalKind,
    action: &str,
    allow_ttl_seconds: u64,
    allow_until_reboot: bool,
    commands: Vec<String>,
) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-q-092".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "/tmp/demo-file.txt".to_owned(),
        action: action.to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo-test".to_owned(),
        reason_unverified: "review".to_owned(),
        timeout_seconds: 60,
        allow_ttl_seconds,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot,
        commands,
    }
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:793 | ApprovalKind::FileAccess with empty commands unconditionally renders the read-only subtitle even when action != "read" or allow_ttl_seconds > 0 | Should this subtitle be conditioned on req.action == "read" && req.allow_ttl_seconds == 0 (matching title_for)?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether FileAccess subtitle should match action/TTL"]
fn quarantine_file_access_subtitle_ignores_action_and_ttl() {
    let mut text = TextEngine::new();
    let mut scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::FileAccess,
        "write",
        60,
        false,
        Vec::new(),
    ));
    let (batches, _) = scene.build_hud(&mut text, 760.0, 720.0, &base_input(), 1.0, 60);
    assert!(!batches.is_empty());
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1151 | ApprovalScene::activate_focused omits Some("sw_reboot") even though sw_reboot is present in tab_order | Should Enter/Space on focused sw_reboot toggle until_reboot (with mutual exclusion against remember_dev), or remain mouse-only friction?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether sw_reboot should be toggleable via keyboard Enter/Space"]
fn quarantine_approval_activate_focused_omits_sw_reboot() {
    let mut scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::DevSshRead,
        "ssh [dev]",
        0,
        true,
        vec!["uptime".to_owned()],
    ));
    scene.focused = Some("sw_reboot");
    scene.activate_focused();
    assert!(scene.until_reboot);
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1259 | SecretPromptScene::finish_submit(true) silently downgrades to UseOnce when allow_save is false and allow_use_once is true | Should finish_submit(true) keep downgrading to UseOnce or refuse without setting a decision?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether finish_submit(true) should downgrade or reject when allow_save is false"]
fn quarantine_secret_finish_submit_save_downgrades_when_allow_save_false() {
    let req = SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-q-092".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "fixture-api-key".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "FIXTURE_API_KEY".to_owned(),
        allow_save: false,
        allow_use_once: true,
        command_preview: "curl -sS https://api.example.invalid/status".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "review".to_owned(),
        timeout_seconds: 60,
    };
    let mut scene = SecretPromptScene::new(req);
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("fixture-entry-9012".to_owned());
    scene.finish_submit(true);
    assert_eq!(
        scene.decision.map(|d| d.decision),
        Some(SecretPromptDecision::UseOnce)
    );
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1153 | ApprovalScene::activate_focused toggles critical_ack and remember_dev without checking is_critical or can_remember_dev (finish_allow re-guards both) | Should activate_focused also guard those flags before mutating state?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether activate_focused should guard hidden switch toggles"]
fn quarantine_approval_activate_focused_toggles_hidden_switches() {
    let mut scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        60,
        false,
        vec!["uptime".to_owned()],
    ));
    scene.focused = Some("sw_ack");
    scene.activate_focused();
    assert!(!scene.critical_ack);
    scene.focused = Some("sw_rem");
    scene.activate_focused();
    assert!(!scene.remember_dev);
}
