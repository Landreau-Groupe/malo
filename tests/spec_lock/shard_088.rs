use std::path::Path;

use malo_core::paths::OsPathFlavor;
use malo_core::{AccessKind, DirRule, Environment, SshHost};
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{DemoRequest, Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

use crate::common::{TestResult, path_str};

fn idle_input() -> UiInput {
    UiInput {
        mouse_x: -100.0,
        mouse_y: -100.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.4,
    }
}

fn click_input(x: f32, y: f32) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        mouse_clicked: true,
        ..idle_input()
    }
}

fn create_private_dir(dir: &Path) -> TestResult {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn temp_scene(root: &Path) -> Result<MainScene, Box<dyn std::error::Error>> {
    let cfg_dir = root.join("config");
    let state_dir = root.join("state");
    let runtime_dir = root.join("runtime");
    create_private_dir(&cfg_dir)?;
    create_private_dir(&state_dir)?;
    create_private_dir(&runtime_dir)?;

    let paths = AppPaths {
        portable: true,
        config_file: cfg_dir.join("malo.toml"),
        vault_file: cfg_dir.join("vault.enc.json"),
        vault_key_file: cfg_dir.join("vault.key"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        socket_file: runtime_dir.join("malo.sock"),
        config_dir: cfg_dir,
        state_dir,
        runtime_dir,
    };
    let platform = PlatformInfo {
        os_name: "Linux",
        is_wsl2: false,
        flavor: OsPathFlavor::current(),
        is_elevated: Some(false),
        has_gui_session: false,
    };
    Ok(MainScene::new(MaloBackend::load(&paths, &platform)))
}

#[test]
fn hud_home_exposes_spatial_anchors_and_ribbon_capsules_that_open_audit() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    let (_, _, vp) = main.build_3d(1.4, 1280.0, 800.0);
    let (batches, blocks_world) =
        main.build_hud(&mut text, 1280.0, 800.0, &idle_input(), vp, false);

    assert!(!batches.is_empty());
    assert!(!blocks_world);
    for id in [
        "home_lbl_files",
        "home_lbl_vault",
        "home_lbl_ssh",
        "home_lbl_settings",
        "rib_0",
        "rib_1",
        "rib_2",
    ] {
        assert!(
            main.tab_order.contains(&id),
            "expected Home tab_order to contain {id}"
        );
    }

    // Without build_3d(), ribbon_anchors is empty so the deterministic fallback geometry applies.
    // At 1280x800: pw=206.0, spacing=224.0, pill 0 is centered at (416.0, 660.0).
    let mut fallback = MainScene::new(MaloBackend::synthetic_demo());
    let _ = fallback.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(416.0, 660.0),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(fallback.domain, Domain::Audit);
}

#[test]
fn hud_files_tester_toggles_and_add_rule_work_hermetically() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let guarded = tmp.path().join("guarded_docs");
    std::fs::create_dir_all(&guarded)?;
    let guarded_str = path_str(&guarded)?.to_owned();
    let target_file = path_str(&guarded.join("report.txt"))?.to_owned();

    let mut text = TextEngine::new();
    let mut main = temp_scene(tmp.path())?;
    main.backend.config.guard.protected_dirs.push(DirRule {
        path: guarded_str,
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "Docs Test".to_owned(),
    });
    main.refresh_snap();
    main.switch_domain(Domain::Files);
    assert!(!main.new_rule_glob);
    assert!(main.new_rule_strict);

    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    for id in [
        "rule_test",
        "btn_test_r",
        "btn_test_w",
        "rule_val",
        "rule_lbl",
        "btn_glob",
        "btn_strict",
        "btn_add_rule",
        "guard_search",
    ] {
        assert!(
            main.tab_order.contains(&id),
            "expected Files tab_order to contain {id}"
        );
    }

    // Read test button center at 1280x800 (side_pane right: p.x=664, p.y=82, x=684, iw=552, s1.y=147).
    main.rule_test_path = target_file;
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1147.0, 171.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(!main.rule_test_write);
    assert_eq!(main.rule_test_status, 1);
    assert!(main.rule_test_verdict.contains("malo guard request"));

    // Write test button center at (1201.0, 171.0).
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1201.0, 171.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.rule_test_write);
    assert_eq!(main.rule_test_status, 1);
    assert!(
        main.rule_test_verdict
            .contains("Aucune demande d’écriture possible.")
    );

    // With non-empty verdict, s1.h expands by 28 px so s2.y=233 and toggle/add buttons sit at y=277..=303.
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(742.0, 290.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.new_rule_glob);

    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(840.0, 290.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(!main.new_rule_strict);

    main.new_rule_value = "**/*.customsec".to_owned();
    main.new_rule_label = "Custom".to_owned();
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(1167.0, 290.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.new_rule_value.is_empty());
    assert!(main.new_rule_label.is_empty());
    assert!(
        main.backend
            .config
            .guard
            .protected_files
            .iter()
            .any(|f| f.glob == "**/*.customsec" && !f.strict && f.label == "Custom")
    );
    assert!(main.toast.is_some());
    Ok(())
}

#[test]
fn hud_files_clamps_scroll_and_remove_button_opens_confirm_modal() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    for i in 0..10_u32 {
        main.backend.config.guard.protected_dirs.push(DirRule {
            path: format!("/srv/test/dir-{i}"),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: format!("Dir {i}"),
        });
    }
    main.refresh_snap();
    main.switch_domain(Domain::Files);

    main.scroll_y = 99_999.0;
    let _ = main.build_hud(
        &mut text,
        1280.0,
        620.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.max_scroll > 0.0);
    assert!((main.scroll_y - main.max_scroll).abs() < 0.01);

    main.scroll_y = -40.0;
    let _ = main.build_hud(
        &mut text,
        1280.0,
        620.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(main.scroll_y, 0.0);

    // At 1280x620 with scroll_y=0, rule 0's "Retirer" button is inside list_r at (1160..=1216, 342..=366).
    let _ = main.build_hud(
        &mut text,
        1280.0,
        620.0,
        &click_input(1188.0, 354.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.is_point_on_hud(-100.0, -100.0));
    assert!(main.active_text_mut().is_none());

    main.handle_escape();
    assert!(!main.is_point_on_hud(-100.0, -100.0));
}

#[test]
fn hud_ssh_simulator_env_selector_demo_and_grants_navigation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut text = TextEngine::new();
    let mut main = temp_scene(tmp.path())?;
    main.backend.config.ssh.hosts.push(SshHost::simple(
        "devbox".to_owned(),
        Environment::Dev,
        "demo@dev.example.test:22".to_owned(),
    ));
    main.refresh_snap();
    main.switch_domain(Domain::Ssh);

    // Left side pane at 1280x800: p.x=24, p.y=82, x=44, iw=552.
    // "Pop-up hôte" button center at (378.0, 110.0).
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(378.0, 110.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(matches!(main.pending_demo, Some(DemoRequest::SshHost)));

    // Simulate SSH request for devbox / uptime ("Simuler" center at (545.0, 155.0)).
    main.sim_alias = "devbox".to_owned();
    main.sim_cmd = "uptime".to_owned();
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(545.0, 155.0),
        Mat4::IDENTITY,
        false,
    );
    assert!(!main.sim_result.is_empty());
    assert!(!main.sim_blocked);
    assert!(main.sim_result.contains("dev"));

    // With non-empty sim_result, s1.h expands by 26 px so s2.y=214 and env segmented_3 is at (400..=586, 244..=272).
    // Segment 2 ("prod") spans x=523..=583, y=247..=269 -> center (553.0, 258.0).
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(553.0, 258.0),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(main.new_host_env, 2);

    // "Accords (N)" button center at (522.0, 110.0) switches immediately to Domain::Grants.
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &click_input(522.0, 110.0),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(main.domain, Domain::Grants);
    Ok(())
}
