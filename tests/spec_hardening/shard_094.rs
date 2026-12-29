use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{Rect, UiFrame, UiInput};

fn make_input(scale: f32) -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    }
}

/// HARDENING-ID: shard_094-H01 | RISK: Overflow | TARGET: crates/malo-ui/src/ui_canvas.rs:218 UiFrame::push_clip
#[test]
fn push_clip_nested_intersection_does_not_overflow_u32_bounds() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    // First clip has large/unbounded width and height (saturating to u32::MAX).
    // prev[0] + prev[2] and prev[1] + prev[3] panic in debug and wrap to 9/19 in release.
    frame.push_clip(Rect::new(10.0, 20.0, f32::MAX, f32::MAX));
    frame.push_clip(Rect::new(10.0, 20.0, 50.0, 60.0));
    frame.glass_panel(Rect::new(0.0, 0.0, 100.0, 100.0), 0.0, [1.0; 4], [0.0; 4], 0.0, 0.0);

    let scissor = frame.batches.last().and_then(|b| b.scissor);
    assert_eq!(scissor, Some([10, 20, 50, 60]));
}

/// HARDENING-ID: shard_094-H02 | RISK: Overflow | TARGET: crates/malo-ui/src/ui_canvas.rs:210 UiFrame::push_clip
#[test]
fn push_clip_trims_negative_origin_instead_of_shifting_scissor() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    // Entirely off-screen to the top-left: x in [-100, -50], y in [-80, -50].
    frame.push_clip(Rect::new(-100.0, -80.0, 50.0, 30.0));
    frame.glass_panel(Rect::new(0.0, 0.0, 100.0, 100.0), 0.0, [1.0; 4], [0.0; 4], 0.0, 0.0);
    let offscreen = frame.batches.last().and_then(|b| b.scissor);
    assert!(
        matches!(offscreen, Some([_, _, 0, 0])),
        "off-screen negative clip leaked non-empty scissor: {offscreen:?}"
    );
    frame.pop_clip();

    // Partially off-screen to the top-left: visible region is x in [0, 40], y in [0, 25].
    frame.push_clip(Rect::new(-10.0, -5.0, 50.0, 30.0));
    frame.glass_panel(Rect::new(0.0, 0.0, 100.0, 100.0), 0.0, [1.0; 4], [0.0; 4], 0.0, 0.0);
    let partial = frame.batches.last().and_then(|b| b.scissor);
    assert_eq!(partial, Some([0, 0, 40, 25]));
}

/// HARDENING-ID: shard_094-H03 | RISK: Overflow | TARGET: crates/malo-ui/src/ui_canvas.rs:474 UiFrame::scrollbar
#[test]
fn scrollbar_thumb_fits_inside_track_and_moves_forward_when_height_is_24() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    let list_r = Rect::new(0.0, 0.0, 100.0, 24.0);
    frame.scrollbar(list_r, 0.0, 200.0);
    frame.scrollbar(list_r, 176.0, 200.0);

    let insts = &frame.batches[0].instances;
    assert_eq!(insts.len(), 4);
    let track_y = insts[0].rect[1];
    let track_h = insts[0].rect[3];
    let thumb0_y = insts[1].rect[1];
    let thumb0_h = insts[1].rect[3];
    let thumb1_y = insts[3].rect[1];
    let thumb1_h = insts[3].rect[3];

    assert!(
        thumb0_h <= track_h && thumb0_y >= track_y && thumb0_y + thumb0_h <= track_y + track_h,
        "thumb at scroll=0 ({thumb0_y}, h={thumb0_h}) overflows track ({track_y}, h={track_h})"
    );
    assert!(
        thumb1_h <= track_h && thumb1_y >= track_y && thumb1_y + thumb1_h <= track_y + track_h,
        "thumb at max scroll ({thumb1_y}, h={thumb1_h}) overflows track ({track_y}, h={track_h})"
    );
    assert!(
        thumb1_y >= thumb0_y,
        "thumb moved backwards on scroll down: start={thumb0_y}, end={thumb1_y}"
    );
}

/// HARDENING-ID: shard_094-H04 | RISK: NaN | TARGET: crates/malo-ui/src/ui_canvas.rs:476 UiFrame::scrollbar
#[test]
fn scrollbar_sanitizes_nan_scroll_offset() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    frame.scrollbar(Rect::new(0.0, 0.0, 100.0, 100.0), f32::NAN, 200.0);
    for inst in &frame.batches[0].instances {
        assert!(
            inst.rect.iter().all(|v| v.is_finite()),
            "scrollbar emitted non-finite rect: {:?}",
            inst.rect
        );
    }
}

/// HARDENING-ID: shard_094-H05 | RISK: NaN | TARGET: crates/malo-ui/src/ui_canvas.rs:452 UiFrame::arc_ring
#[test]
fn arc_ring_sanitizes_nan_ratio() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    frame.arc_ring(50.0, 50.0, 20.0, 3.0, f32::NAN, [1.0; 4], [0.5; 4]);
    let ratio = frame.batches[0].instances[0].params[3];
    assert!(
        ratio.is_finite() && (0.0..=1.0).contains(&ratio),
        "arc_ring emitted non-finite or out-of-range ratio: {ratio}"
    );
}

/// HARDENING-ID: shard_094-H06 | RISK: NaN | TARGET: crates/malo-ui/src/ui_canvas.rs:294 UiFrame::frosted_panel
#[test]
fn frosted_surfaces_sanitize_nan_frost_opacity() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    frame.frosted_panel(
        Rect::new(0.0, 0.0, 100.0, 50.0),
        10.0,
        [1.0; 4],
        [1.0; 4],
        1.0,
        0.2,
        f32::NAN,
        0.4,
    );
    frame.feathered_frosted_disc(50.0, 50.0, 20.0, [1.0; 4], f32::NAN);

    let panel_frost = frame.batches[0].instances[0].uv_rect[0];
    let disc_frost = frame.batches[0].instances[1].uv_rect[0];
    assert!(
        panel_frost.is_finite() && (0.05..=1.0).contains(&panel_frost),
        "frosted_panel emitted non-finite or out-of-range frost_opacity: {panel_frost}"
    );
    assert!(
        disc_frost.is_finite() && (0.05..=1.0).contains(&disc_frost),
        "feathered_frosted_disc emitted non-finite or out-of-range frost_opacity: {disc_frost}"
    );
}
