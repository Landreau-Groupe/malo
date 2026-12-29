use std::panic::{AssertUnwindSafe, catch_unwind};

use malo_core::{AccessKind, DirRule};
use malo_ui::backend::MaloBackend;
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

/// HARDENING-ID: shard_088-H01 | RISK: Panic | TARGET: crates/malo-ui/src/scene_main.rs:2097 MainScene::hud_home
#[test]
fn hud_home_narrow_width_must_not_panic_on_ribbon_pill_clamp() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    let input = UiInput {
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
    };

    // When width < 174.0 (e.g. 160.0), pw is clamped to 142.0 so width - pw - 16.0 == 2.0 < 16.0,
    // causing f32::clamp(16.0, 2.0) to panic unconditionally when recent_audit is non-empty.
    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = main.build_hud(&mut text, 160.0, 620.0, &input, Mat4::IDENTITY, false);
    }));
    assert!(
        res.is_ok(),
        "hud_home panicked on ribbon capsule horizontal clamp for narrow viewport width=160.0"
    );
}

/// HARDENING-ID: shard_088-H02 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:2394 MainScene::hud_files
#[test]
fn hud_files_click_above_list_clip_must_not_trigger_scrolled_remove_button() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    for i in 0..6_u32 {
        main.backend.config.guard.protected_dirs.push(DirRule {
            path: format!("/srv/test/clip-{i}"),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: format!("Clip {i}"),
        });
    }
    main.refresh_snap();
    main.switch_domain(Domain::Files);
    main.scroll_y = 25.0;

    // At 1280x620: guard_search spans (684..=1236, 293..=323) and list_r starts at y=331.0.
    // With scroll_y=25.0, rule 0's clipped "Retirer" button still spans (1160..=1216, 317..=341),
    // so clicking inside guard_search at (1188.0, 320.0) clicks through to the clipped button.
    let click = UiInput {
        mouse_x: 1188.0,
        mouse_y: 320.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.4,
    };
    let _ = main.build_hud(&mut text, 1280.0, 620.0, &click, Mat4::IDENTITY, false);

    assert!(
        !main.is_point_on_hud(-100.0, -100.0),
        "clicking guard_search above list_r clip edge must not open the destructive RemoveRule confirm modal"
    );
}
