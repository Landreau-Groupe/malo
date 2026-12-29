use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, SecretPromptRequest,
    validate_secret_prompt_request,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{ApprovalScene, SecretPromptScene};
use malo_ui::ui_canvas::{UiInput, rgba_hex};
use zeroize::Zeroizing;

use crate::common::TestResult;

const VALID_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn base_input(scale: f32) -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale,
        focused_id: Some("btn_deny"),
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

fn make_approval_req(
    kind: ApprovalKind,
    action: &str,
    allow_until_reboot: bool,
    caller_cmd_untrusted: &str,
    reason_unverified: &str,
    commands: Vec<String>,
) -> ApprovalRequest {
    ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-harden-092".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "dev · demo@dev.example.invalid:22".to_owned(),
        action: action.to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: caller_cmd_untrusted.to_owned(),
        reason_unverified: reason_unverified.to_owned(),
        timeout_seconds: 60,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot,
        commands,
    }
}

fn make_secret_req(allow_save: bool, allow_use_once: bool) -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-harden-092".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        secret_name: "fixture-api-key".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "FIXTURE_API_KEY".to_owned(),
        allow_save,
        allow_use_once,
        command_preview: "curl -sS https://api.example.invalid/status".to_owned(),
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "fixture secret lookup".to_owned(),
        timeout_seconds: 60,
    }
}

/// HARDENING-ID: shard_092-H01 | RISK: ConfusedDeputy | TARGET: crates/malo-ui/src/scene_prompt.rs:1246 SecretPromptScene::finish_submit
#[test]
fn secret_finish_submit_respects_allow_use_once_false() -> TestResult {
    let req = make_secret_req(true, false);
    validate_secret_prompt_request(&req)?;

    let mut scene = SecretPromptScene::new(req);
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("fixture-entry-1234".to_owned());
    scene.finish_submit(false);
    assert!(
        scene.decision.is_none(),
        "finish_submit(false) emitted UseOnce even though req.allow_use_once is false"
    );

    let mut none_allowed = SecretPromptScene::new(make_secret_req(false, false));
    none_allowed.allow_unlocked = true;
    none_allowed.secret_input = Zeroizing::new("fixture-entry-5678".to_owned());
    none_allowed.finish_submit(false);
    none_allowed.finish_submit(true);
    assert!(
        none_allowed.decision.is_none(),
        "finish_submit emitted a decision when both allow_save and allow_use_once are false"
    );
    Ok(())
}

/// HARDENING-ID: shard_092-H02 | RISK: Injection | TARGET: crates/malo-ui/src/scene_prompt.rs:808 ApprovalScene::build_hud
#[test]
fn approval_build_hud_strips_ansi_osc_from_untrusted_fields() -> TestResult {
    let mut text = TextEngine::new();
    let input = base_input(1.0);
    let amber_fill = rgba_hex(0x362412, 0.86);

    let mut clean_scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        false,
        "cli",
        "ok",
        vec!["uptime".to_owned()],
    ));
    let (clean_batches, _) = clean_scene.build_hud(&mut text, 760.0, 720.0, &input, 1.0, 60);
    let clean_reason_h = clean_batches
        .iter()
        .flat_map(|b| b.instances.iter())
        .find(|inst| inst.params[2] == 0.0 && inst.fill == amber_fill)
        .map(|inst| inst.rect[3])
        .ok_or("missing amber reason capsule in clean scene")?;
    let clean_glyphs = clean_batches
        .iter()
        .flat_map(|b| b.instances.iter())
        .filter(|inst| inst.params[2] == 1.0)
        .count();

    let osc_reason = format!("\u{001B}]0;{}\u{0007}ok", "X".repeat(220));
    let osc_caller = "cli\u{001B}]0;spoof\u{0007}";
    let mut injected_scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        false,
        osc_caller,
        &osc_reason,
        vec!["uptime".to_owned()],
    ));
    let (injected_batches, _) = injected_scene.build_hud(&mut text, 760.0, 720.0, &input, 1.0, 60);
    let injected_reason_h = injected_batches
        .iter()
        .flat_map(|b| b.instances.iter())
        .find(|inst| inst.params[2] == 0.0 && inst.fill == amber_fill)
        .map(|inst| inst.rect[3])
        .ok_or("missing amber reason capsule in injected scene")?;
    let injected_glyphs = injected_batches
        .iter()
        .flat_map(|b| b.instances.iter())
        .filter(|inst| inst.params[2] == 1.0)
        .count();

    assert!(
        (injected_reason_h - clean_reason_h).abs() < 0.5,
        "ANSI OSC payload expanded reason capsule height from {clean_reason_h} to {injected_reason_h}"
    );
    if clean_glyphs > 0 {
        assert_eq!(
            injected_glyphs, clean_glyphs,
            "ANSI OSC payload in reason_unverified/caller_cmd_untrusted rendered extra glyphs"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_092-H03 | RISK: ConfusedDeputy | TARGET: crates/malo-ui/src/scene_prompt.rs:1154 ApprovalScene::activate_focused
#[test]
fn approval_activate_focused_sw_rem_clears_until_reboot() {
    let req = make_approval_req(
        ApprovalKind::DevSshRead,
        "ssh [dev]",
        true,
        "malo ssh",
        "check uptime",
        vec!["uptime".to_owned()],
    );
    let mut scene = ApprovalScene::new(req);
    scene.allow_unlocked = true;
    scene.until_reboot = true;
    scene.remember_dev = false;
    scene.focused = Some("sw_rem");
    scene.activate_focused();

    assert!(scene.remember_dev);
    assert!(
        !scene.until_reboot,
        "toggling sw_rem via keyboard left until_reboot=true, violating mutual exclusion"
    );
    scene.finish_allow(false);
    assert_eq!(
        scene.decision.map(|d| d.decision),
        Some(ApprovalDecision::RememberDev)
    );
}

/// HARDENING-ID: shard_092-H04 | RISK: NaN | TARGET: crates/malo-ui/src/scene_prompt.rs:753 ApprovalScene::build_hud
#[test]
fn approval_build_hud_clamps_wrap_scale_consistent_with_ui_frame() {
    let mut text = TextEngine::new();
    let req = make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        false,
        "malo ssh",
        "check host",
        vec!["uptime && whoami && df -h".to_owned()],
    );

    let mut min_scene = ApprovalScene::new(req.clone());
    let _ = min_scene.build_hud(&mut text, 760.0, 720.0, &base_input(0.75), 1.0, 60);

    let mut zero_scene = ApprovalScene::new(req);
    let _ = zero_scene.build_hud(&mut text, 760.0, 720.0, &base_input(0.0), 1.0, 60);

    assert!(
        (zero_scene.max_scroll - min_scene.max_scroll).abs() < 1.0,
        "build_hud wrapped using raw input.scale=0.0 instead of ui.scale=0.75 (max_scroll {} vs {})",
        zero_scene.max_scroll,
        min_scene.max_scroll
    );
}
