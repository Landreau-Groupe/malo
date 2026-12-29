use std::time::Instant;

use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::renderer::MeshId;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;
use zeroize::Zeroizing;

use crate::common::TestResult;

fn idle_input() -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

fn click_input(x: f32, y: f32) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        mouse_down: false,
        mouse_clicked: true,
        ..idle_input()
    }
}

fn hover_input(x: f32, y: f32) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        ..idle_input()
    }
}

fn hermetic_backend(dir: &std::path::Path) -> TestResult<MaloBackend> {
    let config_dir = dir.join("config");
    let state_dir = dir.join("state");
    let runtime_dir = dir.join("runtime");
    for d in [&config_dir, &state_dir, &runtime_dir] {
        std::fs::create_dir_all(d)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let paths = AppPaths {
        portable: true,
        config_file: config_dir.join("malo.toml"),
        vault_file: config_dir.join("vault.enc.json"),
        vault_key_file: config_dir.join("vault.key"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        socket_file: runtime_dir.join("malo.sock"),
        config_dir,
        state_dir,
        runtime_dir,
    };
    let platform = PlatformInfo {
        os_name: "test",
        is_wsl2: false,
        flavor: OsPathFlavor::current(),
        is_elevated: Some(false),
        has_gui_session: false,
    };
    Ok(MaloBackend::load(&paths, &platform))
}

#[test]
fn build_3d_emits_domain_specific_meshes_and_ssh_overlays() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());

    let (home_draws, home_extras, _vp) = scene.build_3d(1.2, 1280.0, 800.0);
    assert!(
        home_draws
            .iter()
            .any(|d| d.mesh == MeshId::ProdShieldGlass)
    );
    assert!(home_draws.iter().any(|d| d.mesh == MeshId::GaugeArcRibbon));
    assert_eq!(
        home_draws
            .iter()
            .filter(|d| d.mesh == MeshId::DecisionRibbon)
            .count(),
        1
    );
    assert_eq!(
        home_draws
            .iter()
            .filter(|d| d.mesh == MeshId::DecisionRibbonRail)
            .count(),
        3
    );
    assert!(!home_draws.iter().any(|d| d.mesh == MeshId::HexPrism));
    assert_eq!(home_extras.len(), 6);
    assert!(
        home_extras
            .iter()
            .all(|(_, dc)| dc.mesh == MeshId::TorusThin && dc.additive)
    );

    scene.switch_domain(Domain::Ssh);
    let (ssh_draws, ssh_extras, _vp) = scene.build_3d(1.2, 1280.0, 800.0);
    assert!(ssh_draws.iter().any(|d| d.mesh == MeshId::ProdShieldGlass));
    assert!(ssh_draws.iter().any(|d| d.mesh == MeshId::GaugeArcRibbon));
    assert!(!ssh_draws.iter().any(|d| d.mesh == MeshId::DecisionRibbon));
    assert!(!ssh_draws.iter().any(|d| d.mesh == MeshId::HexPrism));
    assert_eq!(ssh_extras.len(), 6);

    scene.backend.dev_grants.clear();
    let (no_grant_draws, _extras, _vp) = scene.build_3d(1.2, 1280.0, 800.0);
    assert!(
        !no_grant_draws
            .iter()
            .any(|d| d.mesh == MeshId::GaugeArcRibbon)
    );

    scene.switch_domain(Domain::Gov);
    let (gov_draws, gov_extras, _vp) = scene.build_3d(1.2, 1280.0, 800.0);
    assert_eq!(
        gov_draws
            .iter()
            .filter(|d| d.mesh == MeshId::HexPrism)
            .count(),
        1
    );
    assert!(gov_extras.is_empty());
}

#[test]
fn build_3d_empty_hosts_uses_three_default_ssh_slots() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.backend.config.ssh.hosts.clear();
    scene.refresh_snap();
    scene.switch_domain(Domain::Ssh);

    let (draws, extras, _vp) = scene.build_3d(0.8, 1280.0, 800.0);
    assert!(draws.iter().any(|d| d.mesh == MeshId::ProdShieldGlass));
    assert_eq!(extras.len(), 6);
}

#[test]
fn build_hud_nav_dock_switches_domains_and_blocks_world_hover() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let mut text = TextEngine::new();

    // At 1280x800: nav_w=656, nav_r.x=312, nav_r.y=724, slot_w=(656-12)/7=92.
    let targets: [(usize, Domain, &'static str); 7] = [
        (1, Domain::Files, "nav_1"),
        (2, Domain::Ssh, "nav_2"),
        (3, Domain::Vault, "nav_3"),
        (4, Domain::Gov, "nav_4"),
        (5, Domain::Audit, "nav_5"),
        (6, Domain::Settings, "nav_6"),
        (0, Domain::Home, "nav_0"),
    ];
    for (idx, expected_domain, expected_id) in targets {
        let cx = 318.0 + 92.0 * (idx as f32 + 0.5);
        let cy = 756.0;
        let (_batches, blocks) =
            scene.build_hud(&mut text, 1280.0, 800.0, &click_input(cx, cy), Mat4::IDENTITY, false);
        assert!(blocks);
        assert!(scene.last_hud_blocks_world());
        assert_eq!(scene.domain, expected_domain);
        assert_eq!(scene.focused, Some(expected_id));
    }

    // Hovering empty top area on Home does not block world.
    let (_batches, blocks_bg) =
        scene.build_hud(&mut text, 1280.0, 800.0, &hover_input(640.0, 120.0), Mat4::IDENTITY, false);
    assert!(!blocks_bg);
}

#[test]
fn build_hud_confirm_modal_neutralizes_background_and_same_frame_click() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let mut text = TextEngine::new();

    // Top-right "Tester une capsule" button at 1280x800 is Rect::new(1092, 18, 162, 32).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1173.0, 34.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.pending_demo.is_some());
    scene.pending_demo = None;

    // Open confirm modal by clicking "Retirer" on row 0 in Domain::Ssh (Rect(534, 379, 54, 24)).
    scene.switch_domain(Domain::Ssh);
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(561.0, 391.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.is_point_on_hud(0.0, 0.0));

    // While modal is open, clicking top_demo must be neutralized and world stays blocked.
    let (_batches, blocks) = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1173.0, 34.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(blocks);
    assert!(scene.pending_demo.is_none());
    assert!(scene.is_point_on_hud(0.0, 0.0));

    // Clicking "Annuler (Échap)" (Rect(432, 454, 188, 38)) closes modal without removing hosts.
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(526.0, 473.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(!scene.is_point_on_hud(0.0, 0.0));
    assert_eq!(scene.backend.config.ssh.hosts.len(), 3);
}

#[test]
fn build_hud_confirm_remove_edited_host_clears_edit_state() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut backend = hermetic_backend(dir.path())?;
    let empty_pwd = Zeroizing::new(String::new());
    let (_, ok1) = backend.add_ssh_host("dev", 0, "demo", "dev.example.test", "22", "", &empty_pwd);
    let (_, ok2) =
        backend.add_ssh_host("prod-api", 2, "ops", "prod.example.test", "22", "", &empty_pwd);
    assert!(ok1 && ok2);

    let mut scene = MainScene::new(backend);
    let mut text = TextEngine::new();
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("dev");
    assert_eq!(scene.editing_host_idx, Some(0));

    // Open confirmation for row 0 ("dev") and click "Confirmer" (Rect(660, 454, 188, 38)).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(561.0, 391.0),
        Mat4::IDENTITY,
        false,
    );
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(754.0, 473.0),
        Mat4::IDENTITY,
        false,
    );

    assert!(scene.editing_host_idx.is_none());
    assert_eq!(scene.backend.config.ssh.hosts.len(), 1);
    assert_eq!(
        scene.backend.config.ssh.hosts.first().map(|h| h.alias.as_str()),
        Some("prod-api")
    );
    let msg = scene.toast.as_ref().map(|(m, _, _)| m.as_str()).unwrap_or("");
    assert!(msg.contains("retiré"), "unexpected toast: {msg}");
    Ok(())
}

#[test]
fn build_hud_toast_dismiss_at_wide_viewport_and_alert_badge() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let mut text = TextEngine::new();

    // At 1280x800, short toast ("ok") has tw=220, tr=(530, 18, 220, 34), toast_x=(722, 24, 22, 22).
    scene.toast = Some(("ok".to_owned(), malo_ui::backend::ToastKind::Info, Instant::now()));
    let (_batches, blocks) =
        scene.build_hud(&mut text, 1280.0, 800.0, &hover_input(640.0, 35.0), Mat4::IDENTITY, false);
    assert!(blocks);
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(733.0, 35.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.toast.is_none());
    assert!(scene.pending_demo.is_none());

    // Enabling alert_mode adds the "Alerte intégrité" pill badge instances.
    let (normal_batches, _) =
        scene.build_hud(&mut text, 1280.0, 800.0, &idle_input(), Mat4::IDENTITY, false);
    let normal_count: usize = normal_batches.iter().map(|b| b.instances.len()).sum();

    scene.snap.alert_mode = true;
    let (alert_batches, _) =
        scene.build_hud(&mut text, 1280.0, 800.0, &idle_input(), Mat4::IDENTITY, false);
    let alert_count: usize = alert_batches.iter().map(|b| b.instances.len()).sum();
    assert!(alert_count > normal_count);
}
