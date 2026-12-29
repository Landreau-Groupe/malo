use std::time::Instant;

use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::{MaloBackend, ToastKind};
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;
use zeroize::Zeroizing;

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

/// HARDENING-ID: shard_087-H01 | RISK: IO | TARGET: crates/malo-ui/src/scene_main.rs:1888 execute_confirm
#[test]
fn remove_preceding_ssh_host_must_not_retarget_editing_host_idx() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut backend = hermetic_backend(dir.path())?;
    let empty_pwd = Zeroizing::new(String::new());
    let (_, ok1) = backend.add_ssh_host("dev", 0, "demo", "dev.example.test", "22", "", &empty_pwd);
    let (_, ok2) = backend.add_ssh_host(
        "recette",
        1,
        "demo",
        "staging.example.test",
        "22",
        "",
        &empty_pwd,
    );
    let (_, ok3) =
        backend.add_ssh_host("prod-api", 2, "ops", "prod.example.test", "22", "", &empty_pwd);
    assert!(ok1 && ok2 && ok3);

    let mut scene = MainScene::new(backend);
    let mut text = TextEngine::new();
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("recette");
    assert_eq!(scene.editing_host_idx, Some(1));
    assert_eq!(scene.new_host_alias, "recette");

    // Open confirm modal to remove row 0 ("dev") while editing row 1 ("recette").
    // Row 0 "Retirer" button at 1280x800 is Rect::new(534, 379, 54, 24).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(561.0, 391.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.is_point_on_hud(0.0, 0.0));

    // Confirm removal via "cfm_ok" (Rect::new(660, 454, 188, 38)).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(754.0, 473.0),
        Mat4::IDENTITY,
        false,
    );

    assert_eq!(
        scene
            .backend
            .config
            .ssh
            .hosts
            .iter()
            .map(|h| h.alias.as_str())
            .collect::<Vec<_>>(),
        vec!["recette", "prod-api"]
    );

    // After removing index 0, editing_host_idx must either follow "recette" (Some(0)) or be
    // cleared (None). Leaving it at Some(1) silently retargets saves onto "prod-api".
    if let Some(idx) = scene.editing_host_idx {
        let target_alias = scene
            .backend
            .config
            .ssh
            .hosts
            .get(idx)
            .map(|h| h.alias.as_str());
        assert_eq!(
            target_alias,
            Some("recette"),
            "editing_host_idx={idx} now points to {target_alias:?} instead of 'recette'"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_087-H02 | RISK: IO | TARGET: crates/malo-ui/src/scene_main.rs:1814 build_hud
#[test]
fn dismissing_long_toast_at_min_width_must_not_trigger_top_demo() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let mut text = TextEngine::new();

    // At the documented minimum window width 860x620:
    // - top_demo occupies Rect::new(672, 18, 162, 32)
    // - a long toast clamps to tw=560 -> Rect::new(150, 18, 560, 34)
    // - toast_x occupies Rect::new(682, 24, 22, 22), entirely inside top_demo.
    scene.toast = Some(("W".repeat(200), ToastKind::Error, Instant::now()));
    let _ = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &click_input(693.0, 35.0),
        Mat4::IDENTITY,
        false,
    );

    if scene.toast.is_none() {
        assert!(
            scene.pending_demo.is_none(),
            "clicking toast_x to dismiss a toast also triggered top_demo underneath"
        );
    }
}
