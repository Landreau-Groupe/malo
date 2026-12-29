use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::renderer::MeshId;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

use crate::common::TestResult;

fn click_input(x: f32, y: f32) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1322 | Every dev-environment SSH node draws GaugeArcRibbon whenever dev_grants is globally non-empty, without matching grant.alias | Should the dev gauge arc only appear on dev hosts that match an active grant alias?
#[test]
#[ignore = "QUARANTINE_PREPROD: UI semantics ambiguity on whether dev gauge arc is per-alias or global"]
fn dev_gauge_arc_scoped_to_matching_grant_alias() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.backend.config.ssh.hosts.push(malo_core::SshHost::simple(
        "dev-two".to_owned(),
        malo_core::Environment::Dev,
        "demo@dev2.example.test:22".to_owned(),
    ));
    scene.refresh_snap();
    scene.switch_domain(Domain::Ssh);

    // Only "dev" has an entry in synthetic_demo().dev_grants, not "dev-two".
    let (draws, _extras, _vp) = scene.build_3d(1.0, 1280.0, 800.0);
    assert_eq!(
        draws
            .iter()
            .filter(|d| d.mesh == MeshId::GaugeArcRibbon)
            .count(),
        1
    );
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1612 | When show_wsl_bar is true, wsl_close and wsl_min buttons discard their click result (app_loop currently passes false) | Should show_wsl_bar be wired to window close/minimize actions or removed from build_hud?
#[test]
#[ignore = "QUARANTINE_PREPROD: show_wsl_bar is currently unused by app_loop and has no action hook"]
fn wsl_bar_buttons_are_dead_controls_when_enabled() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let mut text = TextEngine::new();
    // At 1280x800 with show_wsl_bar=true: wsl_close is Rect(1224, 18, 26, 26).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1237.0, 31.0),
        Mat4::IDENTITY,
        true,
    );
    assert_eq!(scene.focused, Some("wsl_close"));
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1888 | execute_confirm calls cancel_edit_host() before checking whether remove_ssh_host() succeeded, wiping unsaved edits on read-only rollback | Should cancel_edit_host() run only after remove_ssh_host() succeeds?
#[test]
#[ignore = "QUARANTINE_PREPROD: UX tradeoff on preserving edit form state when deletion fails and rolls back"]
fn confirm_remove_host_preserves_edit_form_on_failed_delete() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config_dir = dir.path().join("config");
    let state_dir = dir.path().join("state");
    let runtime_dir = dir.path().join("runtime");
    std::fs::create_dir_all(&config_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&runtime_dir)?;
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
    let mut backend = MaloBackend::load(&paths, &platform);
    backend
        .config
        .ssh
        .hosts
        .push(malo_core::SshHost::simple(
            "dev".to_owned(),
            malo_core::Environment::Dev,
            "demo@dev.example.test:22".to_owned(),
        ));
    backend.config_load_error = Some("simulated read-only".to_owned());

    let mut scene = MainScene::new(backend);
    let mut text = TextEngine::new();
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("dev");
    assert_eq!(scene.editing_host_idx, Some(0));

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
    assert_eq!(scene.backend.config.ssh.hosts.len(), 1);
    assert_eq!(scene.editing_host_idx, Some(0));
    Ok(())
}
