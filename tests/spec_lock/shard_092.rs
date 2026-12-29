use std::time::{Duration, Instant};

use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, SecretPromptDecision,
    SecretPromptRequest,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::{MAX_SECRET_VALUE_BYTES, SecretKind};
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{ApprovalScene, SecretPromptScene};
use malo_ui::ui_canvas::{Rect, UiInput};
use zeroize::Zeroizing;

use crate::common::TestResult;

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

fn click_at(x: f32, y: f32) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        mouse_down: false,
        mouse_clicked: true,
        ..base_input()
    }
}

fn rect_center(r: Rect) -> (f32, f32) {
    (r.x + r.w * 0.5, r.y + r.h * 0.5)
}

fn control_rect(controls: &[(&'static str, Rect)], id: &str) -> Result<Rect, String> {
    controls
        .iter()
        .find(|(cid, _)| *cid == id)
        .map(|(_, r)| *r)
        .ok_or_else(|| format!("missing control `{id}`"))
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
        id: "req-lock-092".to_owned(),
        nonce: VALID_NONCE.to_owned(),
        kind,
        target: "dev · demo@dev.example.invalid:22".to_owned(),
        action: action.to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: 42,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo-test".to_owned(),
        reason_unverified: "verification contractuelle".to_owned(),
        timeout_seconds: 60,
        allow_ttl_seconds,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot,
        commands,
    }
}

fn make_secret_req(allow_save: bool, allow_use_once: bool, timeout_seconds: u64) -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "sec-lock-092".to_owned(),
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
        timeout_seconds,
    }
}

#[test]
fn approval_mouse_switches_enforce_mutual_exclusion_non_critical_and_critical() -> TestResult {
    let mut text = TextEngine::new();
    let cases = [
        (
            ApprovalKind::DevSshRead,
            vec!["uptime".to_owned()],
            false,
        ),
        (
            ApprovalKind::DevSqlRead,
            vec!["mariadb -e 'SELECT 1'".to_owned()],
            true,
        ),
    ];

    for (kind, commands, is_crit) in cases {
        let req = make_approval_req(kind, "ssh [dev]", 0, true, commands);
        assert!(req.can_remember_dev());
        let mut scene = ApprovalScene::new(req.clone());
        assert_eq!(scene.is_critical, is_crit);
        let _ = scene.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);

        let sw_reboot = control_rect(&scene.controls, "sw_reboot")?;
        let sw_rem = control_rect(&scene.controls, "sw_rem")?;
        assert!(scene.tab_order.contains(&"sw_reboot"));
        assert!(scene.tab_order.contains(&"sw_rem"));

        let (rx, ry) = rect_center(sw_reboot);
        let _ = scene.build_hud(&mut text, 760.0, 720.0, &click_at(rx, ry), 0.75, 60);
        assert!(scene.until_reboot);
        assert!(!scene.remember_dev);

        let (mx, my) = rect_center(sw_rem);
        let _ = scene.build_hud(&mut text, 760.0, 720.0, &click_at(mx, my), 0.75, 60);
        assert!(scene.remember_dev);
        assert!(!scene.until_reboot);

        let _ = scene.build_hud(&mut text, 760.0, 720.0, &click_at(rx, ry), 0.75, 60);
        assert!(scene.until_reboot);
        assert!(!scene.remember_dev);

        scene.allow_unlocked = true;
        if is_crit {
            let sw_ack = control_rect(&scene.controls, "sw_ack")?;
            let (ax, ay) = rect_center(sw_ack);
            let _ = scene.build_hud(&mut text, 760.0, 720.0, &click_at(ax, ay), 0.75, 60);
            assert!(scene.critical_ack);
        }

        let btn_allow = control_rect(&scene.controls, "btn_allow")?;
        let (bx, by) = rect_center(btn_allow);
        let _ = scene.build_hud(&mut text, 760.0, 720.0, &click_at(bx, by), 0.75, 60);
        let resp = scene.decision.as_ref().ok_or("expected allow decision")?;
        assert_eq!(resp.decision, ApprovalDecision::AllowUntilReboot);
        assert!(resp.matches_request(&req));
    }
    Ok(())
}

#[test]
fn approval_activate_focused_covers_ack_rem_allow_ttl_and_deny_defaults() -> TestResult {
    let ttl_req = make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        60,
        false,
        vec!["uptime".to_owned()],
    );
    let mut ttl_scene = ApprovalScene::new(ttl_req.clone());
    ttl_scene.allow_unlocked = true;
    ttl_scene.focused = Some("btn_ttl");
    ttl_scene.activate_focused();
    let ttl_resp = ttl_scene.decision.as_ref().ok_or("expected ttl decision")?;
    assert_eq!(ttl_resp.decision, ApprovalDecision::AllowTtl);
    assert!(ttl_resp.matches_request(&ttl_req));

    let crit_req = make_approval_req(
        ApprovalKind::ProdSshExec,
        "ssh [prod]",
        0,
        false,
        vec!["uptime".to_owned()],
    );
    let mut crit_scene = ApprovalScene::new(crit_req.clone());
    crit_scene.allow_unlocked = true;
    crit_scene.focused = Some("sw_ack");
    crit_scene.activate_focused();
    assert!(crit_scene.critical_ack);
    crit_scene.focused = Some("btn_allow");
    crit_scene.activate_focused();
    let crit_resp = crit_scene
        .decision
        .as_ref()
        .ok_or("expected allow once decision")?;
    assert_eq!(crit_resp.decision, ApprovalDecision::AllowOnce);
    assert!(crit_resp.matches_request(&crit_req));

    let dev_req = make_approval_req(
        ApprovalKind::DevSshRead,
        "ssh [dev]",
        0,
        false,
        vec!["uptime".to_owned()],
    );
    let mut dev_scene = ApprovalScene::new(dev_req);
    dev_scene.focused = Some("sw_rem");
    dev_scene.activate_focused();
    assert!(dev_scene.remember_dev);

    let mut deny_input_scene = ApprovalScene::new(ttl_req.clone());
    deny_input_scene.refusal_reason = "refus operateur".to_owned();
    deny_input_scene.focused = Some("input_refusal");
    deny_input_scene.activate_focused();
    let deny_resp = deny_input_scene
        .decision
        .as_ref()
        .ok_or("expected deny decision")?;
    assert_eq!(deny_resp.decision, ApprovalDecision::Deny);
    assert_eq!(deny_resp.human_reason, "refus operateur");

    let mut deny_none_scene = ApprovalScene::new(ttl_req);
    deny_none_scene.focused = None;
    deny_none_scene.activate_focused();
    let none_resp = deny_none_scene
        .decision
        .as_ref()
        .ok_or("expected deny decision for None focus")?;
    assert_eq!(none_resp.decision, ApprovalDecision::Deny);
    Ok(())
}

#[test]
fn approval_ttl_visibility_tab_order_scroll_clamp_and_active_input() -> TestResult {
    let mut text = TextEngine::new();

    // Non-critical SSH with TTL: locked hides btn_ttl/btn_allow from tab_order, unlocked shows them.
    let ttl_req = make_approval_req(
        ApprovalKind::SshExec,
        "ssh [staging]",
        120,
        false,
        vec!["uptime".to_owned()],
    );
    let mut locked = ApprovalScene::new(ttl_req);
    let _ = locked.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert_eq!(locked.tab_order, vec!["btn_deny", "input_refusal"]);
    locked.allow_unlocked = true;
    locked.focused = Some("input_refusal");
    let _ = locked.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert_eq!(
        locked.tab_order,
        vec!["btn_ttl", "btn_allow", "btn_deny", "input_refusal"]
    );
    assert_eq!(locked.active_input, Some("input_refusal"));
    locked.focused = Some("btn_deny");
    let _ = locked.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert_eq!(locked.active_input, None);

    // Critical dev SQL with reboot + remember: exact unlocked tab order and no btn_ttl.
    let crit_req = make_approval_req(
        ApprovalKind::DevSqlRead,
        "ssh [dev]",
        0,
        true,
        vec!["mariadb -e 'SELECT 1'".to_owned()],
    );
    let mut crit = ApprovalScene::new(crit_req);
    crit.floating = true;
    crit.allow_unlocked = true;
    crit.critical_ack = true;
    let _ = crit.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert_eq!(
        crit.tab_order,
        vec![
            "sw_ack",
            "sw_reboot",
            "sw_rem",
            "btn_allow",
            "btn_deny",
            "input_refusal"
        ]
    );
    assert!(!crit.controls.iter().any(|(id, _)| *id == "btn_ttl"));

    // Scroll clamping on overflowing command list.
    let many_cmds = (0..20)
        .map(|i| format!("echo command-entry-{i:02} && uptime"))
        .collect::<Vec<_>>();
    let long_req = make_approval_req(ApprovalKind::SshExec, "ssh [staging]", 0, false, many_cmds);
    let mut long_scene = ApprovalScene::new(long_req);
    long_scene.scroll_y = 9_999.0;
    let _ = long_scene.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert!(long_scene.max_scroll > 0.0);
    assert!((long_scene.scroll_y - long_scene.max_scroll).abs() < 1.0e-3);

    // Scroll clamping back to 0 when content fits.
    let mut short_scene = ApprovalScene::new(make_approval_req(
        ApprovalKind::FileAccess,
        "read",
        0,
        false,
        Vec::new(),
    ));
    short_scene.scroll_y = 500.0;
    let _ = short_scene.build_hud(&mut text, 760.0, 720.0, &base_input(), 0.75, 60);
    assert!((short_scene.max_scroll - 0.0).abs() < 1.0e-3);
    assert!((short_scene.scroll_y - 0.0).abs() < 1.0e-3);
    Ok(())
}

#[test]
fn secret_prompt_scene_initial_state_anti_reflex_and_timeout() -> TestResult {
    let req = make_secret_req(true, true, 1);
    let mut scene = SecretPromptScene::new(req.clone());
    assert!(!scene.allow_unlocked);
    assert_eq!(scene.focused, Some("input_secret"));
    assert!(scene.decision.is_none());
    assert!(!scene.floating);
    assert!(scene.secret_input.is_empty());

    // Anti-reflex gate blocks submission before allow_unlocked is set.
    scene.secret_input = Zeroizing::new("fixture-value-1234".to_owned());
    let (ratio, secs) = scene.tick();
    assert!((0.0..=1.0).contains(&ratio));
    assert!(secs <= 1);
    if !scene.allow_unlocked {
        scene.finish_submit(true);
        assert!(scene.decision.is_none());
    }

    // Timeout denominator clamps 0 to 1 without NaN.
    let mut zero_to_scene = SecretPromptScene::new(make_secret_req(true, true, 0));
    let (z_ratio, _) = zero_to_scene.tick();
    assert!(z_ratio.is_finite() && (0.0..=1.0).contains(&z_ratio));

    // Expired prompt fails closed and wipes secret_input.
    if let Some(past) = Instant::now().checked_sub(Duration::from_secs(3)) {
        let mut expired = SecretPromptScene::new(req.clone());
        expired.secret_input = Zeroizing::new("fixture-value-to-wipe".to_owned());
        expired.started_at = past;
        let (e_ratio, e_secs) = expired.tick();
        assert!((e_ratio - 0.0).abs() < f32::EPSILON);
        assert_eq!(e_secs, 0);
        assert!(expired.secret_input.is_empty());
        let resp = expired.decision.as_ref().ok_or("expected timeout deny")?;
        assert_eq!(resp.decision, SecretPromptDecision::Deny);
        assert_eq!(resp.secret_value, "");
        assert_eq!(resp.human_reason, "délai de saisie expiré (fail-closed)");
        assert!(resp.matches_request(&req));
    }
    Ok(())
}

#[test]
fn secret_prompt_scene_validation_submit_deny_and_render_smoke() -> TestResult {
    let req = make_secret_req(true, true, 60);
    let mut scene = SecretPromptScene::new(req.clone());
    scene.allow_unlocked = true;

    scene.error_text = "stale error".to_owned();
    scene.validate_live();
    assert!(scene.error_text.is_empty());

    for invalid in [
        "   ".to_owned(),
        "abc\0def".to_owned(),
        "a".repeat(MAX_SECRET_VALUE_BYTES + 1),
    ] {
        scene.secret_input = Zeroizing::new(invalid);
        scene.validate_live();
        assert!(!scene.error_text.is_empty());
        scene.finish_submit(true);
        assert!(scene.decision.is_none());
    }

    scene.secret_input = Zeroizing::new("fixture-value-1234".to_owned());
    scene.validate_live();
    assert!(scene.error_text.is_empty());
    scene.finish_submit(true);
    assert!(scene.secret_input.is_empty());
    // First decision wins.
    scene.finish_deny("late deny");
    let saved = scene.decision.as_ref().ok_or("expected SaveAndUse")?;
    assert_eq!(saved.decision, SecretPromptDecision::SaveAndUse);
    assert_eq!(saved.secret_value, "fixture-value-1234");
    assert!(saved.matches_request(&req));

    let mut once_scene = SecretPromptScene::new(req.clone());
    once_scene.allow_unlocked = true;
    once_scene.secret_input = Zeroizing::new("fixture-once-5678".to_owned());
    once_scene.finish_submit(false);
    let once = once_scene.decision.as_ref().ok_or("expected UseOnce")?;
    assert_eq!(once.decision, SecretPromptDecision::UseOnce);
    assert_eq!(once.secret_value, "fixture-once-5678");
    assert!(once.matches_request(&req));

    let mut deny_scene = SecretPromptScene::new(req.clone());
    deny_scene.secret_input = Zeroizing::new("fixture-wiped".to_owned());
    deny_scene.refusal_reason = format!("bad\u{001B}[31m{}", "é".repeat(300));
    deny_scene.finish_deny("");
    assert!(deny_scene.secret_input.is_empty());
    let denied = deny_scene.decision.as_ref().ok_or("expected Deny")?;
    assert_eq!(denied.decision, SecretPromptDecision::Deny);
    assert_eq!(denied.secret_value, "");
    assert!(denied.human_reason.len() <= 512);
    assert!(!denied.human_reason.contains('\u{001B}'));
    assert!(denied.matches_request(&req));

    let (draws_plain, cam_pos, vp, bg_mode) = scene.build_3d(1.0, 0.5, 680.0, 620.0);
    assert_eq!(draws_plain.len(), 8);
    assert!((bg_mode - 1.0).abs() < f32::EPSILON);
    assert!(cam_pos.x.is_finite() && cam_pos.y.is_finite() && cam_pos.z.is_finite());
    assert!(vp.cols.iter().flatten().all(|v| v.is_finite()));

    scene.floating = true;
    let (draws_float, _, vp_zero, _) = scene.build_3d(1.0, 0.5, 0.0, 0.0);
    assert_eq!(draws_float.len(), 9);
    assert!(vp_zero.cols.iter().flatten().all(|v| v.is_finite()));

    let mut text = TextEngine::new();
    let mut hud_scene = SecretPromptScene::new(req);
    let _ = hud_scene.build_hud(&mut text, 680.0, 620.0, &base_input(), 0.75, 60);
    for id in ["input_secret", "btn_once", "btn_save", "btn_deny", "input_refusal"] {
        assert!(hud_scene.controls.iter().any(|(cid, _)| *cid == id));
    }
    assert_eq!(
        hud_scene.tab_order,
        vec!["input_secret", "btn_deny", "input_refusal"]
    );
    Ok(())
}
