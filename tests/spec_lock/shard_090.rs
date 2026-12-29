use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::{FontStyle, TextEngine};
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;
use tempfile::TempDir;

use crate::common::{TestResult, path_str};

fn temp_backend() -> Result<(TempDir, MaloBackend), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    let paths = AppPaths {
        portable: true,
        config_dir: cfg_dir.clone(),
        state_dir: state_dir.clone(),
        runtime_dir: state_dir.clone(),
        config_file: cfg_dir.join("malo.toml"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        vault_file: cfg_dir.join("vault.enc.json"),
        vault_key_file: cfg_dir.join("vault.key"),
        socket_file: state_dir.join("malo.sock"),
    };
    let platform = PlatformInfo {
        os_name: "linux-test",
        is_wsl2: false,
        flavor: OsPathFlavor::Linux,
        is_elevated: Some(false),
        has_gui_session: false,
    };
    Ok((dir, MaloBackend::load(&paths, &platform)))
}

const fn ui_input(x: f32, y: f32, clicked: bool) -> UiInput {
    UiInput {
        mouse_x: x,
        mouse_y: y,
        mouse_down: false,
        mouse_clicked: clicked,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.5,
    }
}

fn settings_geometry(
    scene: &MainScene,
    text: &mut TextEngine,
    width: f32,
    height: f32,
) -> (f32, f32, f32, f32) {
    let pw = (width * 0.485).clamp(436.0, 592.0).min(width - 48.0);
    let px = width - pw - 24.0;
    let x = px + 20.0;
    let iw = pw - 40.0;
    let inner_w = if scene.max_scroll > 2.0 { iw - 10.0 } else { iw };
    let preview_lines = text.wrap(
        &scene.level_preview_text,
        FontStyle::Regular,
        12.0,
        inner_w - 24.0,
    );
    let preview_lh = 16.5_f32.round();
    let preview_h = (preview_lines.len() as f32 * preview_lh).max(40.0);
    let s1_h = 94.0 + preview_h;
    let s2_y = 128.0 + s1_h + 10.0;
    (x, inner_w, s1_h, s2_y)
}

#[test]
fn hud_gov_preview_apply_strict_and_check_flow() -> TestResult {
    let (dir, backend) = temp_backend()?;
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir)?;

    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Gov);
    scene.repo_path = path_str(&repo_dir)?.to_owned();
    let mut text = TextEngine::new();

    // 1280x800: side_pane=(664, 82, 592, 622), x=684, iw=552, siw=528 (single 4-button row)
    // sx=696, bw=(528-24)/4=126, by=197..227 => centers 759, 893, 1027, 1161
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(759.0, 212.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.init_strict);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(893.0, 212.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.gov_summary.starts_with("Dry-run :"));
    assert_eq!(scene.gov_level, 0);
    assert!(scene.findings.is_empty());
    assert!(!repo_dir.join(".malo").join("rules.md").exists());

    // Current behavior: "Synchroniser" writes governance files immediately on one click.
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(1027.0, 212.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.gov_level, 0);
    assert!(scene.gov_summary.contains("synchronisé(s)"));
    assert!(repo_dir.join(".malo").join("rules.md").is_file());
    assert!(repo_dir.join(".malo").join("manifest.sha256").is_file());
    assert_eq!(
        scene.snap.audit_rows.first().map(|r| r.category),
        Some("Init")
    );

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(1161.0, 212.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.gov_summary.starts_with("Check :"));
    assert!(scene.gov_summary.contains("manifeste = oui"));
    assert!(scene.gov_level <= 1);
    Ok(())
}

#[test]
fn hud_gov_responsive_two_row_layout_at_860x620() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Gov);
    let mut text = TextEngine::new();

    // 860x620: side_pane=(400, 82, 436, 442), x=420, iw=396, siw=372 (<430 => 2x2 grid)
    // sx=432, bw=182, by1=197..227 => btn_gov_strict center (523, 212)
    let (_, blocks_inside) = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(523.0, 212.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(blocks_inside);
    assert!(scene.init_strict);

    let (_, blocks_outside) = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(100.0, 300.0, false),
        Mat4::IDENTITY,
        false,
    );
    assert!(!blocks_outside);
    Ok(())
}

#[test]
fn hud_audit_verify_and_export_buttons_and_synthetic_rows() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let state_dir = backend.paths.state_dir.clone();
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Audit);
    let mut text = TextEngine::new();

    // 1280x800: audit_pane=(242, 82, 796, 622), x=264, iw=752, y=100
    // btn_aud_ver=(770, 97, 86, 26) => 813, btn_aud_csv=(862, 97, 74, 26) => 899,
    // btn_aud_json=(942, 97, 74, 26) => 979; all at y=110
    let (_, blocks_panel) = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(640.0, 400.0, false),
        Mat4::IDENTITY,
        false,
    );
    assert!(blocks_panel);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(813.0, 110.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(
        scene.toast.as_ref().map(|(m, _, _)| m.as_str()),
        Some(scene.snap.audit_status_detail.as_str())
    );

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(899.0, 110.0, true),
        Mat4::IDENTITY,
        false,
    );
    let csv_msg = scene
        .toast
        .as_ref()
        .map(|(m, _, _)| m.as_str())
        .ok_or("missing csv export toast")?;
    assert!(csv_msg.starts_with("Exporté ("));

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(979.0, 110.0, true),
        Mat4::IDENTITY,
        false,
    );
    let json_msg = scene
        .toast
        .as_ref()
        .map(|(m, _, _)| m.as_str())
        .ok_or("missing json export toast")?;
    assert!(json_msg.starts_with("Exporté ("));

    let mut has_csv = false;
    let mut has_json = false;
    for entry in std::fs::read_dir(&state_dir)? {
        let path = entry?.path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("csv") => has_csv = true,
            Some("json") => has_json = true,
            _ => {}
        }
    }
    assert!(has_csv);
    assert!(has_json);

    let mut demo = MainScene::new(MaloBackend::synthetic_demo());
    demo.switch_domain(Domain::Audit);
    assert_eq!(demo.snap.audit_rows.len(), 3);
    let (batches, demo_blocks) = demo.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(640.0, 400.0, false),
        Mat4::IDENTITY,
        false,
    );
    assert!(demo_blocks);
    assert!(!batches.is_empty());
    Ok(())
}

#[test]
fn hud_settings_updates_timeout_cooldown_switches_sudo_secret_and_level() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Settings);
    let mut text = TextEngine::new();

    // Prime frame at 1280x800 (Portable preview is 3 lines => fits without scrolling).
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(-10.0, -10.0, false),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.max_scroll <= 2.0);
    let (scroll_x, inner_w, _s1_h, s2_y) = settings_geometry(&scene, &mut text, 1280.0, 800.0);
    let ox = scroll_x + 10.0;
    let oiw = inner_w - 20.0;

    scene.timeout_input = "90".to_owned();
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 230.0, s2_y + 24.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.guard.timeout_seconds, 90);

    // Cooldown segmented control: ox+138, width oiw-138
    let cd_w = (oiw - 138.0).max(168.0);
    let seg_w = (cd_w - 6.0) / 3.0;
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 141.0 + seg_w * 0.5, s2_y + 60.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.ssh.dev_grant_cooldown_seconds, 15);
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 141.0 + seg_w * 2.5, s2_y + 60.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.ssh.dev_grant_cooldown_seconds, 60);

    // Switches toggle immediately on one click (existing behavior).
    let sw_x = ox + oiw * 0.5;
    let prev_notif = scene.snap.notify_before_popup;
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(sw_x, s2_y + 100.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.guard.notify_before_popup, !prev_notif);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(sw_x, s2_y + 138.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.backend.config.ssh.allow_raw_approved);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(sw_x, s2_y + 176.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.backend.config.ssh.allow_prod_approved);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(sw_x, s2_y + 214.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.backend.config.sudo.allow_sudo_approved);

    scene.sudo_secret_input = "sudo-pass".to_owned();
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + oiw - 44.0, s2_y + 250.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(
        scene.backend.config.sudo.password_secret.as_deref(),
        Some("sudo-pass")
    );

    // Select Level 2 preview, confirm modal cancels on Cancel, applies on Confirm.
    let lvl_seg_w = (oiw - 6.0) / 3.0;
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 3.0 + lvl_seg_w * 1.5, 153.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.preview_level, 2);
    assert_eq!(scene.level_preview_text, scene.backend.preview_level(2));

    let (_, _, s1_h_lvl2, _) = settings_geometry(&scene, &mut text, 1280.0, 800.0);
    let apply_y = 128.0 + s1_h_lvl2 - 24.0;
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 80.0, apply_y, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.security_level.as_u8(), 1);

    // Cancel at 1280x800: mr=(406, 292, 468, 216), cfm_cancel=(432, 454, 188, 38) => (526, 473)
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(526.0, 473.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.security_level.as_u8(), 1);

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 80.0, apply_y, true),
        Mat4::IDENTITY,
        false,
    );
    // Confirm at 1280x800: cfm_ok=(660, 454, 188, 38) => (754, 473)
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(754.0, 473.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.security_level.as_u8(), 2);
    Ok(())
}

#[test]
fn hud_settings_level3_confirm_refuses_auto_elevation() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Settings);
    let mut text = TextEngine::new();

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(-10.0, -10.0, false),
        Mat4::IDENTITY,
        false,
    );
    let (scroll_x, inner_w, _, _) = settings_geometry(&scene, &mut text, 1280.0, 800.0);
    let ox = scroll_x + 10.0;
    let siw = inner_w - 20.0;
    let lvl_seg_w = (siw - 6.0) / 3.0;

    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 3.0 + lvl_seg_w * 2.5, 153.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.preview_level, 3);

    let (_, _, s1_h_lvl3, _) = settings_geometry(&scene, &mut text, 1280.0, 800.0);
    let apply_y = 128.0 + s1_h_lvl3 - 24.0;
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(ox + 80.0, apply_y, true),
        Mat4::IDENTITY,
        false,
    );
    let _ = scene.build_hud(
        &mut text,
        1280.0,
        800.0,
        &ui_input(754.0, 473.0, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(scene.backend.config.security_level.as_u8(), 1);
    let msg = scene
        .toast
        .as_ref()
        .map(|(m, _, _)| m.as_str())
        .ok_or("missing level 3 refusal toast")?;
    assert!(msg.contains("malo level script"));
    Ok(())
}
