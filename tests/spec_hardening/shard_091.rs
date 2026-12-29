use crate::common::TestResult;
use malo_core::ipc_proto::{ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION};
use malo_core::ssh::RiskLevel;
use malo_ui::engine::renderer::MeshId;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::ApprovalScene;
use malo_ui::ui_canvas::UiInput;

fn make_request(
    kind: ApprovalKind,
    target: &str,
    action: &str,
    risk: RiskLevel,
    timeout_seconds: u64,
    commands: Vec<String>,
) -> TestResult<ApprovalRequest> {
    Ok(ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "req-hardening-091".to_owned(),
        nonce: malo_os::generate_nonce_hex()?,
        kind,
        target: target.to_owned(),
        action: action.to_owned(),
        risk,
        caller_pid: 4242,
        caller_ppid: 1001,
        caller_cmd_untrusted: String::new(),
        reason_unverified: String::new(),
        timeout_seconds,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 60,
        allow_until_reboot: false,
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

/// HARDENING-ID: shard_091-H01 | RISK: DoS | TARGET: crates/malo-ui/src/scene_prompt.rs:656 ApprovalScene::build_hud
#[test]
fn build_hud_uses_clamped_ui_scale_for_text_wrapping_below_floor() -> TestResult {
    let req = make_request(
        ApprovalKind::FileAccess,
        "/srv/atelier/docs/rapport-annuel.pdf",
        "read",
        RiskLevel::Lecture,
        120,
        Vec::new(),
    )?;
    let mut text = TextEngine::new();

    let mut scene_floor = ApprovalScene::new(req.clone());
    let input_floor = make_input(0.75);
    let _ = scene_floor.build_hud(&mut text, 760.0, 720.0, &input_floor, 0.9, 60);

    let mut scene_zero = ApprovalScene::new(req);
    let input_zero = make_input(0.0);
    let _ = scene_zero.build_hud(&mut text, 760.0, 720.0, &input_zero, 0.9, 60);

    assert!(
        (scene_zero.max_scroll - scene_floor.max_scroll).abs() < 1.0,
        "build_hud wrapped target text with raw input.scale (0.0) instead of UiFrame's clamped ui.scale (0.75): max_scroll={} vs {}",
        scene_zero.max_scroll,
        scene_floor.max_scroll
    );
    Ok(())
}

/// HARDENING-ID: shard_091-H02 | RISK: Overflow | TARGET: crates/malo-ui/src/scene_prompt.rs:378 ApprovalScene::build_3d
#[test]
fn build_3d_floating_desktop_shadow_never_emits_negative_scale_on_small_viewport() -> TestResult {
    let req = make_request(
        ApprovalKind::ProdSshExec,
        "prod · deploy@prod.example.test:22",
        "ssh [prod]",
        RiskLevel::Dangereux,
        180,
        vec!["uptime".to_owned()],
    )?;
    let mut scene = ApprovalScene::new(req);
    scene.floating = true;

    for (w, h) in [(300.0_f32, 200.0_f32), (10.0_f32, 10.0_f32)] {
        let (draws, _, _, _) = scene.build_3d(0.0, 1.0, w, h);
        let shadow = draws.first().ok_or("missing desktop_shadow draw call")?;
        assert_eq!(shadow.mesh, MeshId::Quad);
        assert!((shadow.emissive_strength - (-2.0)).abs() < 1.0e-5);
        // `translate * rotate_x(PI/2) * scale(sx, 1, sz)` places `sx` at [0][0] and `-sz` at [2][1].
        let sx = shadow.model.cols[0][0];
        let sz = -shadow.model.cols[2][1];
        assert!(
            sx.is_finite() && sz.is_finite() && sx >= 0.0 && sz >= 0.0,
            "negative or non-finite desktop_shadow scale at viewport {w}x{h}: sx={sx}, sz={sz}"
        );
    }
    Ok(())
}
