use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::{FontStyle, TextEngine};
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;
use tempfile::TempDir;

use crate::common::TestResult;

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

fn settings_s2_y_860x620(scene: &MainScene, text: &mut TextEngine) -> (f32, f32, f32) {
    // side_pane(860, 620, true) => x=400, y=82, w=436, h=442; scroll_r=(420, 128, 396, 382)
    let scroll_w = 396.0_f32;
    let inner_w = if scene.max_scroll > 2.0 {
        scroll_w - 10.0
    } else {
        scroll_w
    };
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
    (420.0, inner_w, s2_y)
}

/// HARDENING-ID: shard_090-H01 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:3853 hud_settings
#[test]
fn settings_clipped_opt_in_switches_cannot_fire_through_bottom_dock_at_860x620() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Settings);
    scene.preview_level = 2;
    scene.level_preview_text = scene.backend.preview_level(2);
    let mut text = TextEngine::new();

    // Prime one frame so `scene.max_scroll` matches the scrollbar state at min_size 860x620.
    let _ = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(-10.0, -10.0, false),
        Mat4::IDENTITY,
        false,
    );
    let (scroll_x, inner_w, s2_y) = settings_s2_y_860x620(&scene, &mut text);
    let scroll_r_bottom = 128.0 + 382.0; // 510.0
    // At 860x620, dock nav_r=(102, 544, 656, 64), nav_5 ("Journal") covers x=568..660, y=549..603.
    let ox = scroll_x + 10.0;
    let oiw = inner_w - 20.0;
    let click_x = 614.0_f32;
    assert!(click_x >= ox && click_x <= ox + oiw);

    let hidden_switch = [
        ("sw_raw", 122.0_f32),
        ("sw_prod", 160.0_f32),
        ("sw_sudo", 198.0_f32),
    ]
    .into_iter()
    .find_map(|(name, off)| {
        let cy = s2_y + off + 16.0;
        (cy > scroll_r_bottom && (549.0..=603.0).contains(&cy)).then_some((name, cy))
    });
    let (switch_name, click_y) =
        hidden_switch.ok_or("expected a clipped opt-in switch behind bottom dock nav_5")?;

    // Click the visible "Journal" dock button; invisible clipped switches underneath must not fire.
    let _ = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(click_x, click_y, true),
        Mat4::IDENTITY,
        false,
    );
    assert!(
        !scene.backend.config.ssh.allow_raw_approved
            && !scene.backend.config.ssh.allow_prod_approved
            && !scene.backend.config.sudo.allow_sudo_approved,
        "clicking visible dock button nav_5 at ({click_x}, {click_y}) fired invisible clipped switch '{switch_name}' below scroll_r_bottom={scroll_r_bottom}: raw={}, prod={}, sudo={}",
        scene.backend.config.ssh.allow_raw_approved,
        scene.backend.config.ssh.allow_prod_approved,
        scene.backend.config.sudo.allow_sudo_approved,
    );
    Ok(())
}

/// HARDENING-ID: shard_090-H02 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:3746 hud_settings
#[test]
fn settings_scrolled_out_top_level_selector_cannot_fire_above_scroll_clip() -> TestResult {
    let (_dir, backend) = temp_backend()?;
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Settings);
    scene.preview_level = 2;
    scene.level_preview_text = scene.backend.preview_level(2);
    let mut text = TextEngine::new();

    // Prime frame so `max_scroll` is computed (> 45 px at 860x620 for Level 2 preview).
    let _ = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(-10.0, -10.0, false),
        Mat4::IDENTITY,
        false,
    );
    assert!(scene.max_scroll >= 45.0);
    let (scroll_x, inner_w, _) = settings_s2_y_860x620(&scene, &mut text);
    let scroll_r_top = 128.0_f32;
    let sx = scroll_x + 10.0;
    let siw = inner_w - 20.0;
    let seg_w = (siw - 6.0) / 3.0;

    // Scroll down 45 px so `segmented_3` (lvl_0/lvl_1/lvl_2) sits at y=93..123, fully above clip top 128.
    scene.scroll_y = 45.0;
    let click_x = sx + 3.0 + seg_w * 2.5;
    let click_y = 108.0_f32;
    assert!(click_y < scroll_r_top);

    let _ = scene.build_hud(
        &mut text,
        860.0,
        620.0,
        &ui_input(click_x, click_y, true),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(
        scene.preview_level, 2,
        "clicking clipped area above scroll_r_top={scroll_r_top} at ({click_x}, {click_y}) activated hidden lvl_2 button"
    );
    Ok(())
}
