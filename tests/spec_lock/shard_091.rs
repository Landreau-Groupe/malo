use std::time::{Duration, Instant};

use crate::common::TestResult;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION,
};
use malo_core::ssh::RiskLevel;
use malo_ui::engine::renderer::MeshId;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{ApprovalScene, format_ttl_label};
use malo_ui::ui_canvas::UiInput;

fn make_request(
    kind: ApprovalKind,
    target: &str,
    action: &str,
    risk: RiskLevel,
    timeout_seconds: u64,
    allow_ttl_seconds: u64,
    allow_until_reboot: bool,
    commands: Vec<String>,
) -> TestResult<ApprovalRequest> {
    Ok(ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-shard-091".to_owned(),
        nonce: malo_os::generate_nonce_hex()?,
        kind,
        target: target.to_owned(),
        action: action.to_owned(),
        risk,
        caller_pid: 4242,
        caller_ppid: 1001,
        caller_cmd_untrusted: "malo-test-caller".to_owned(),
        reason_unverified: "Test unitaire déterministe shard_091.".to_owned(),
        timeout_seconds,
        allow_ttl_seconds,
        dev_grant_cooldown_seconds: 60,
        allow_until_reboot,
        commands,
    })
}

fn make_input(scale: f32) -> UiInput {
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

#[test]
fn format_ttl_label_exact_outputs() {
    assert_eq!(format_ttl_label(0), "");
    assert_eq!(format_ttl_label(1), "Autoriser 1 s");
    assert_eq!(format_ttl_label(59), "Autoriser 59 s");
    assert_eq!(format_ttl_label(60), "Autoriser 1 min");
    assert_eq!(format_ttl_label(90), "Autoriser 1 min 30 s");
    assert_eq!(format_ttl_label(300), "Autoriser 5 min");
    assert_eq!(format_ttl_label(3600), "Autoriser 60 min");
    assert_eq!(
        format_ttl_label(u64::MAX),
        "Autoriser 307445734561825860 min 15 s"
    );
}

#[test]
fn approval_scene_initial_state_fail_closed_defaults() -> TestResult {
    let cases = [
        (ApprovalKind::FileAccess, false),
        (ApprovalKind::DevSshRead, false),
        (ApprovalKind::SshExec, false),
        (ApprovalKind::SshOp, false),
        (ApprovalKind::VaultExec, false),
        (ApprovalKind::ProdSshExec, true),
        (ApprovalKind::RawSshExec, true),
        (ApprovalKind::SudoExec, true),
        (ApprovalKind::DevSqlRead, true),
    ];

    for (kind, expect_crit) in cases {
        let req = make_request(
            kind,
            "target",
            "ssh [dev]",
            RiskLevel::Lecture,
            120,
            0,
            false,
            vec!["uptime".to_owned()],
        )?;
        let scene = ApprovalScene::new(req);
        assert_eq!(scene.is_critical, expect_crit);
        assert!(!scene.allow_unlocked);
        assert!(!scene.critical_ack);
        assert!(!scene.remember_dev);
        assert!(!scene.until_reboot);
        assert_eq!(scene.focused, Some("btn_deny"));
        assert!(scene.decision.is_none());
        assert!(!scene.floating);
        assert!(scene.scroll_y.abs() < f32::EPSILON);
        assert!(scene.max_scroll.abs() < f32::EPSILON);
    }
    Ok(())
}

#[test]
fn approval_scene_active_text_mut_only_when_refusal_input_focused() -> TestResult {
    let req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        120,
        0,
        false,
        Vec::new(),
    )?;
    let mut scene = ApprovalScene::new(req);
    assert!(scene.active_text_mut().is_none());

    scene.focused = Some("btn_allow");
    assert!(scene.active_text_mut().is_none());

    scene.focused = None;
    assert!(scene.active_text_mut().is_none());

    scene.focused = Some("input_refusal");
    if let Some(buf) = scene.active_text_mut() {
        buf.push_str("refus explicite");
    } else {
        return Err("expected refusal_reason mutable slot".into());
    }
    assert_eq!(scene.refusal_reason, "refus explicite");
    Ok(())
}

#[test]
fn approval_scene_finish_deny_sanitizes_truncates_and_is_idempotent() -> TestResult {
    let req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        120,
        0,
        false,
        Vec::new(),
    )?;
    let mut scene = ApprovalScene::new(req.clone());
    scene.refusal_reason = format!("\u{001B}[31mALERT\u{001B}[0m\u{202E}ok\n{}", "é".repeat(400));
    scene.finish_deny("");

    let resp = scene
        .decision
        .clone()
        .ok_or("expected Deny response after finish_deny")?;
    assert_eq!(resp.version, IPC_PROTOCOL_VERSION);
    assert_eq!(resp.id, req.id);
    assert_eq!(resp.nonce, req.nonce);
    assert_eq!(resp.decision, ApprovalDecision::Deny);
    assert!(resp.matches_request(&req));
    assert!(!resp.human_reason.contains('\u{001B}'));
    assert!(!resp.human_reason.contains('\u{202E}'));
    assert!(!resp.human_reason.contains('\n'));
    assert!(resp.human_reason.starts_with("ALERTok "));
    assert_eq!(resp.human_reason.len(), 512);

    // Once decided, neither finish_deny nor finish_allow can mutate the response.
    scene.allow_unlocked = true;
    scene.finish_deny("other reason");
    scene.finish_allow(false);
    let after = scene.decision.ok_or("decision vanished")?;
    assert_eq!(after.decision, ApprovalDecision::Deny);
    assert_eq!(after.human_reason, resp.human_reason);
    Ok(())
}

#[test]
fn approval_scene_finish_allow_enforces_guards_and_precedence() -> TestResult {
    // 1. Anti-reflex gate blocks finish_allow before allow_unlocked.
    let file_req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        120,
        300,
        false,
        Vec::new(),
    )?;
    let mut locked = ApprovalScene::new(file_req.clone());
    locked.finish_allow(false);
    locked.finish_allow(true);
    assert!(locked.decision.is_none());

    // 2. Non-critical AllowOnce vs AllowTtl.
    locked.allow_unlocked = true;
    locked.finish_allow(false);
    let once = locked.decision.clone().ok_or("expected AllowOnce")?;
    assert_eq!(once.decision, ApprovalDecision::AllowOnce);
    assert_eq!(once.human_reason, "");
    assert!(once.matches_request(&file_req));
    locked.finish_deny("too late");
    assert_eq!(
        locked.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::AllowOnce)
    );

    let mut ttl_scene = ApprovalScene::new(file_req.clone());
    ttl_scene.allow_unlocked = true;
    ttl_scene.finish_allow(true);
    assert_eq!(
        ttl_scene.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::AllowTtl)
    );

    // 3. Critical ProdSshExec requires critical_ack and never emits AllowTtl.
    let prod_req = make_request(
        ApprovalKind::ProdSshExec,
        "prod · deploy@prod.example.test:22",
        "ssh [prod]",
        RiskLevel::Dangereux,
        180,
        300,
        false,
        vec!["uptime".to_owned()],
    )?;
    let mut prod_scene = ApprovalScene::new(prod_req);
    prod_scene.allow_unlocked = true;
    prod_scene.finish_allow(false);
    prod_scene.finish_allow(true);
    assert!(prod_scene.decision.is_none());
    prod_scene.critical_ack = true;
    prod_scene.finish_allow(true);
    assert_eq!(
        prod_scene.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::AllowOnce)
    );

    // 4. DevSshRead remembers dev instead of AllowTtl when opted in.
    let dev_req = make_request(
        ApprovalKind::DevSshRead,
        "dev · user@dev.example.test:22",
        "ssh [dev]",
        RiskLevel::Lecture,
        120,
        0,
        false,
        vec!["uptime".to_owned()],
    )?;
    assert!(dev_req.can_remember_dev());
    let mut dev_scene = ApprovalScene::new(dev_req.clone());
    dev_scene.allow_unlocked = true;
    dev_scene.remember_dev = true;
    dev_scene.finish_allow(true);
    let dev_resp = dev_scene.decision.ok_or("expected RememberDev")?;
    assert_eq!(dev_resp.decision, ApprovalDecision::RememberDev);
    assert!(dev_resp.matches_request(&dev_req));

    // 5. DevSqlRead (critical + rememberable + allow_until_reboot).
    let sql_req = make_request(
        ApprovalKind::DevSqlRead,
        "dev · user@dev.example.test:22",
        "ssh [dev]",
        RiskLevel::Dangereux,
        180,
        0,
        true,
        vec!["mariadb -e 'SELECT 1'".to_owned()],
    )?;
    assert!(sql_req.can_remember_dev());

    let mut sql_rem = ApprovalScene::new(sql_req.clone());
    sql_rem.allow_unlocked = true;
    sql_rem.critical_ack = true;
    sql_rem.remember_dev = true;
    sql_rem.finish_allow(true);
    assert_eq!(
        sql_rem.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::RememberDev)
    );

    let mut sql_reboot = ApprovalScene::new(sql_req.clone());
    sql_reboot.allow_unlocked = true;
    sql_reboot.critical_ack = true;
    sql_reboot.remember_dev = true;
    sql_reboot.until_reboot = true;
    sql_reboot.finish_allow(false);
    let reboot_resp = sql_reboot.decision.ok_or("expected AllowUntilReboot")?;
    assert_eq!(reboot_resp.decision, ApprovalDecision::AllowUntilReboot);
    assert!(reboot_resp.matches_request(&sql_req));

    Ok(())
}

#[test]
fn approval_scene_tick_anti_reflex_countdown_and_nan_dt() -> TestResult {
    // Zero timeout is clamped defensively to 1 s and NaN dt does not panic or poison.
    let zero_req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        0,
        0,
        false,
        Vec::new(),
    )?;
    let mut zero_scene = ApprovalScene::new(zero_req);
    let (ratio, secs) = zero_scene.tick(f32::NAN);
    assert!(ratio.is_finite() && (0.0..=1.0).contains(&ratio));
    assert!(secs <= 1);

    // Past anti-reflex delay (600 ms) unlocks allow while keeping decision None.
    let req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        60,
        0,
        false,
        Vec::new(),
    )?;
    let mut unlocked_scene = ApprovalScene::new(req);
    unlocked_scene.started_at = Instant::now()
        .checked_sub(Duration::from_millis(600))
        .ok_or("system uptime too short")?;
    let (ratio, secs) = unlocked_scene.tick(0.016);
    assert!(unlocked_scene.allow_unlocked);
    assert!(unlocked_scene.decision.is_none());
    assert!(ratio > 0.0 && ratio <= 1.0);
    assert!(secs > 0 && secs <= 60);

    // Expired deadline fails closed to Deny when no decision has been recorded.
    let exp_req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        2,
        0,
        false,
        Vec::new(),
    )?;
    let mut exp_scene = ApprovalScene::new(exp_req.clone());
    exp_scene.started_at = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .ok_or("system uptime too short")?;
    let (exp_ratio, exp_secs) = exp_scene.tick(0.016);
    assert!(exp_ratio.abs() < f32::EPSILON);
    assert_eq!(exp_secs, 0);
    let exp_resp = exp_scene.decision.ok_or("expected fail-closed Deny")?;
    assert_eq!(exp_resp.decision, ApprovalDecision::Deny);
    assert!(exp_resp.human_reason.contains("fail-closed"));
    assert!(exp_resp.matches_request(&exp_req));

    // Existing AllowOnce decision is preserved even after timeout expires.
    let mut decided = ApprovalScene::new(exp_req);
    decided.allow_unlocked = true;
    decided.finish_allow(false);
    decided.started_at = Instant::now()
        .checked_sub(Duration::from_secs(5))
        .ok_or("system uptime too short")?;
    let _ = decided.tick(0.016);
    assert_eq!(
        decided.decision.as_ref().map(|d| d.decision),
        Some(ApprovalDecision::AllowOnce)
    );
    Ok(())
}

#[test]
fn approval_scene_build_3d_critical_vs_normal_and_jaw_motion() -> TestResult {
    // Normal scene: pool/shadow + crown only.
    let file_req = make_request(
        ApprovalKind::FileAccess,
        "/srv/docs/a.txt",
        "read",
        RiskLevel::Lecture,
        120,
        0,
        false,
        Vec::new(),
    )?;
    let mut normal = ApprovalScene::new(file_req);
    let (draws_n, _, _, bg_n) = normal.build_3d(0.0, 1.0, 760.0, 580.0);
    assert_eq!(draws_n.len(), 2);
    assert!((bg_n - 1.0).abs() < 1.0e-5);
    assert_eq!(draws_n[0].mesh, MeshId::Quad);
    assert!((draws_n[0].mat_kind - 3.0).abs() < 1.0e-5);
    assert!(draws_n[0].emissive_strength >= 0.0);
    assert_eq!(draws_n[1].mesh, MeshId::CapsuleCrown);

    normal.floating = true;
    let (draws_nf, _, _, bg_nf) = normal.build_3d(0.0, 1.0, 760.0, 580.0);
    assert_eq!(draws_nf.len(), 2);
    assert!((bg_nf - 1.0).abs() < 1.0e-5);
    assert!((draws_nf[0].emissive_strength - (-2.0)).abs() < 1.0e-5);

    // Critical scene: pool/shadow + 2 glass shells + 14 jaw parts + crown = 18 draws.
    let prod_req = make_request(
        ApprovalKind::ProdSshExec,
        "prod · deploy@prod.example.test:22",
        "ssh [prod]",
        RiskLevel::Dangereux,
        180,
        0,
        false,
        vec!["uptime".to_owned()],
    )?;
    let mut crit = ApprovalScene::new(prod_req);
    let (draws_c, _, _, bg_c) = crit.build_3d(0.0, 1.0, 760.0, 720.0);
    assert_eq!(draws_c.len(), 18);
    assert!((bg_c - 2.0).abs() < 1.0e-5);
    assert_eq!(draws_c[1].mesh, MeshId::Sphere);
    assert!((draws_c[1].albedo.w - 0.20).abs() < 1.0e-5);
    assert_eq!(draws_c[2].mesh, MeshId::Sphere);
    assert!((draws_c[2].albedo.w - 0.15).abs() < 1.0e-5);
    assert_eq!(draws_c[3].mesh, MeshId::JawClampArc);
    assert_eq!(draws_c[10].mesh, MeshId::JawClampArc);
    assert_eq!(draws_c[17].mesh, MeshId::CapsuleCrown);

    // Jaws tighten as ratio decreases from 1.0 to 0.0.
    let (draws_tight, _, _, _) = crit.build_3d(0.0, 0.0, 760.0, 720.0);
    assert!(draws_tight[3].model.cols[0][0] < draws_c[3].model.cols[0][0]);

    // Jaws slide apart once critical_ack is toggled and ticked.
    let x_right_closed = draws_c[3].model.cols[3][0];
    let x_left_closed = draws_c[10].model.cols[3][0];
    crit.critical_ack = true;
    let _ = crit.tick(1.0);
    let (draws_open, _, _, _) = crit.build_3d(0.0, 1.0, 760.0, 720.0);
    assert!(draws_open[3].model.cols[3][0] > x_right_closed);
    assert!(draws_open[10].model.cols[3][0] < x_left_closed);

    // Floating critical scene switches to desktop ambient shadow and smoked inner glass core.
    crit.floating = true;
    let (draws_cf, _, _, bg_cf) = crit.build_3d(0.0, 1.0, 760.0, 720.0);
    assert_eq!(draws_cf.len(), 18);
    assert!((bg_cf - 2.0).abs() < 1.0e-5);
    assert!((draws_cf[0].emissive_strength - (-2.0)).abs() < 1.0e-5);
    assert!((draws_cf[1].albedo.w - 0.88).abs() < 1.0e-5);
    assert!((draws_cf[2].albedo.w - 0.22).abs() < 1.0e-5);
    Ok(())
}

#[test]
fn approval_scene_build_hud_normal_short_request_does_not_overflow() -> TestResult {
    let req = make_request(
        ApprovalKind::FileAccess,
        "/srv/atelier/docs/rapport-annuel.pdf",
        "read",
        RiskLevel::Lecture,
        120,
        0,
        false,
        Vec::new(),
    )?;
    let mut scene = ApprovalScene::new(req);
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let (batches, _hovered) = scene.build_hud(&mut text, 760.0, 720.0, &input, 0.9, 108);
    let total_instances: usize = batches.iter().map(|b| b.instances.len()).sum();
    assert!(!batches.is_empty());
    assert!(total_instances > 0);
    assert!(scene.max_scroll.abs() < f32::EPSILON);
    Ok(())
}
