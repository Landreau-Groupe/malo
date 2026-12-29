use malo_ui::engine::renderer::HudInstance;
use malo_ui::engine::text::{FontStyle, TextEngine};
use malo_ui::ui_canvas::{IconKind, Rect, UiFrame, UiInput, palette, rgba_hex};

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

fn assert_close(actual: f32, expected: f32) {
    assert!(
        (actual - expected).abs() < 1.0e-5,
        "expected {expected}, got {actual}"
    );
}

fn assert_rgba_close(actual: [f32; 4], expected: [f32; 4]) {
    for i in 0..4 {
        assert_close(actual[i], expected[i]);
    }
}

fn all_instances<'a>(frame: &'a UiFrame<'_>) -> Vec<&'a HudInstance> {
    frame.batches.iter().flat_map(|b| &b.instances).collect()
}

#[test]
fn palette_constants_match_direction_c_hex_values() {
    assert_eq!(palette::TEXT_PRIMARY, 0xF1F7FF);
    assert_eq!(palette::TEXT_SECONDARY, 0xBED2E6);
    assert_eq!(palette::TEXT_MUTED, 0x8FA8C0);
    assert_eq!(palette::GLACIER, 0xCCF2FF);
    assert_eq!(palette::CYAN, 0x67D9F4);
    assert_eq!(palette::CYAN_SOFT, 0x3998BC);
    assert_eq!(palette::GLASS_FILL, 0x101C2E);
    assert_eq!(palette::GLASS_DEEP, 0x0A1220);
    assert_eq!(palette::GLASS_RIM, 0x90C9EB);
    assert_eq!(palette::AMBER, 0xF2B86B);
    assert_eq!(palette::AMBER_BG, 0x3C2A17);
    assert_eq!(palette::CORAL, 0xE9695E);
    assert_eq!(palette::CORAL_DARK, 0xA83933);
    assert_eq!(palette::CORAL_BG, 0x3E1B1E);
    assert_eq!(palette::OK, 0x5EE2BA);
    assert_eq!(palette::OK_BG, 0x14332C);
    assert_eq!(palette::FOCUS_RING, 0xAAE9FF);
}

#[test]
fn rgba_hex_extracts_rgb_channels_and_preserves_alpha() {
    assert_rgba_close(rgba_hex(0x000000, 0.0), [0.0, 0.0, 0.0, 0.0]);
    assert_rgba_close(rgba_hex(0xFFFFFF, 1.0), [1.0, 1.0, 1.0, 1.0]);
    assert_rgba_close(
        rgba_hex(palette::CYAN, 0.62),
        [0x67 as f32 / 255.0, 0xD9 as f32 / 255.0, 0xF4 as f32 / 255.0, 0.62],
    );
    // Upper byte beyond 24-bit RGB is masked off.
    assert_rgba_close(rgba_hex(0xAA112233, 0.4), rgba_hex(0x112233, 0.4));
}

#[test]
fn rect_new_contains_inclusive_edges_and_rejects_negative_or_nan() {
    let def = Rect::default();
    assert_rgba_close([def.x, def.y, def.w, def.h], [0.0; 4]);

    let r = Rect::new(10.0, 20.0, 30.0, 40.0);
    assert!(r.contains(25.0, 40.0));
    assert!(r.contains(10.0, 20.0));
    assert!(r.contains(40.0, 20.0));
    assert!(r.contains(10.0, 60.0));
    assert!(r.contains(40.0, 60.0));
    assert!(!r.contains(9.99, 40.0));
    assert!(!r.contains(40.01, 40.0));
    assert!(!r.contains(25.0, 19.99));
    assert!(!r.contains(25.0, 60.01));
    assert!(!r.contains(f32::NAN, 40.0));
    assert!(!r.contains(25.0, f32::NAN));

    let neg = Rect::new(10.0, 20.0, -5.0, 40.0);
    assert!(!neg.contains(10.0, 30.0));
}

#[test]
fn rect_inset_shrinks_and_clamps_dimensions_to_zero() {
    let r = Rect::new(10.0, 20.0, 30.0, 40.0);
    let same = r.inset(0.0);
    assert_rgba_close([same.x, same.y, same.w, same.h], [10.0, 20.0, 30.0, 40.0]);

    let inner = r.inset(4.0);
    assert_rgba_close([inner.x, inner.y, inner.w, inner.h], [14.0, 24.0, 22.0, 32.0]);

    let over = r.inset(50.0);
    assert_rgba_close([over.x, over.y, over.w, over.h], [60.0, 70.0, 0.0, 0.0]);
}

#[test]
fn icon_kind_variants_are_distinct() {
    let all = [
        IconKind::Home,
        IconKind::Files,
        IconKind::Ssh,
        IconKind::Vault,
        IconKind::Git,
        IconKind::Audit,
        IconKind::Settings,
        IconKind::Lock,
        IconKind::Alert,
        IconKind::Close,
        IconKind::Minimize,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            assert_eq!(a == b, i == j);
        }
    }
}

#[test]
fn ui_frame_new_initializes_defaults_and_clamps_min_scale() {
    let mut text = TextEngine::new();
    for bad_scale in [0.5_f32, 0.0, -2.0, f32::NAN] {
        let input = make_input(bad_scale);
        let frame = UiFrame::new(&mut text, &input);
        assert_close(frame.scale, 0.75);
        assert_eq!(frame.batches.len(), 1);
        assert_eq!(frame.batches[0].scissor, None);
        assert!(frame.batches[0].instances.is_empty());
        assert!(frame.hits.is_empty());
        assert!(frame.tab_order.is_empty());
        assert_eq!(frame.clicked_id, None);
        assert_eq!(frame.clicked_text_cursor, None);
        assert!(!frame.any_hovered);
        assert_close(frame.bend, 0.0);
    }

    let input = make_input(2.0);
    let frame = UiFrame::new(&mut text, &input);
    assert_close(frame.scale, 2.0);
}

#[test]
fn ui_frame_whole_and_snapping_behavior() {
    let mut text = TextEngine::new();
    let input2 = make_input(2.0);
    let mut frame2 = UiFrame::new(&mut text, &input2);
    assert_close(frame2.whole(10.2), 10.0);
    assert_close(frame2.whole(10.3), 10.5);
    assert_close(frame2.whole(10.8), 11.0);

    // Small non-square stroke at 2x snaps origin and dimensions to whole physical pixels.
    frame2.glass_panel(
        Rect::new(10.2, 20.3, 1.6, 10.3),
        0.0,
        [1.0; 4],
        [0.0; 4],
        0.0,
        0.0,
    );
    let inst = all_instances(&frame2)[0];
    assert_rgba_close(inst.rect, [20.0, 41.0, 3.0, 21.0]);

    let input1 = make_input(1.0);
    let mut frame1 = UiFrame::new(&mut text, &input1);
    let dummy = [1.0; 4];
    // Hairline (< 1.5 logical px) stays unsnapped.
    frame1.glass_panel(Rect::new(10.3, 20.7, 1.0, 50.3), 0.0, dummy, [0.0; 4], 0.0, 0.0);
    // Small square (< 14 logical px).
    frame1.glass_panel(Rect::new(0.4, 0.6, 10.2, 10.2), 0.0, dummy, [0.0; 4], 0.0, 0.0);
    // Large non-square panel snaps right/bottom edge relative to snapped origin.
    frame1.glass_panel(Rect::new(10.4, 20.6, 100.3, 40.4), 0.0, dummy, [0.0; 4], 0.0, 0.0);
    // Large square panel snaps side directly.
    frame1.glass_panel(Rect::new(0.4, 0.6, 20.2, 20.2), 0.0, dummy, [0.0; 4], 0.0, 0.0);

    let insts = all_instances(&frame1);
    assert_eq!(insts.len(), 4);
    assert_rgba_close(insts[0].rect, [10.3, 20.7, 1.0, 50.3]);
    assert_rgba_close(insts[1].rect, [0.0, 1.0, 10.0, 10.0]);
    assert_rgba_close(insts[2].rect, [10.0, 21.0, 101.0, 40.0]);
    assert_rgba_close(insts[3].rect, [0.0, 1.0, 20.0, 20.0]);
}

#[test]
fn ui_frame_push_clip_intersects_positive_rects_and_pop_preserves_root() {
    let mut text = TextEngine::new();
    let input = make_input(1.5);
    let mut frame = UiFrame::new(&mut text, &input);
    let panel = |f: &mut UiFrame<'_>| {
        f.glass_panel(Rect::new(0.0, 0.0, 20.0, 20.0), 0.0, [1.0; 4], [0.0; 4], 0.0, 0.0);
    };

    panel(&mut frame);
    frame.push_clip(Rect::new(10.0, 20.0, 100.0, 80.0));
    panel(&mut frame);
    frame.push_clip(Rect::new(50.0, 40.0, 100.0, 100.0));
    panel(&mut frame);
    frame.push_clip(Rect::new(200.0, 200.0, 50.0, 50.0));
    panel(&mut frame);
    frame.pop_clip();
    panel(&mut frame);
    for _ in 0..5 {
        frame.pop_clip();
    }
    panel(&mut frame);

    let scissors: Vec<Option<[u32; 4]>> = frame.batches.iter().map(|b| b.scissor).collect();
    assert_eq!(
        scissors,
        vec![
            None,
            Some([15, 30, 150, 120]),
            Some([75, 60, 90, 90]),
            Some([300, 300, 0, 0]),
            Some([75, 60, 90, 90]),
            None,
        ]
    );
}

#[test]
fn ui_frame_shadow_and_drop_shadow_encode_kind_2() {
    let mut text = TextEngine::new();
    let input = make_input(2.0);
    let mut frame = UiFrame::new(&mut text, &input);
    frame.bend = 6.0;
    let col = rgba_hex(0x112233, 0.5);
    frame.shadow(Rect::new(10.0, 20.0, 40.0, 30.0), 8.0, 12.0, col);
    frame.drop_shadow(Rect::new(10.0, 20.0, 40.0, 30.0), 10.0);

    let insts = all_instances(&frame);
    assert_eq!(insts.len(), 2);

    assert_rgba_close(insts[0].rect, [20.0, 40.0, 80.0, 60.0]);
    assert_rgba_close(insts[0].uv_rect, [0.0, 0.0, 12.0, 0.0]);
    assert_rgba_close(insts[0].fill, col);
    assert_rgba_close(insts[0].border, [0.0; 4]);
    assert_rgba_close(insts[0].params, [16.0, 0.0, 2.0, 24.0]);

    assert_rgba_close(insts[1].rect, [20.0, 50.0, 80.0, 60.0]);
    assert_rgba_close(insts[1].fill, rgba_hex(0x02060C, 0.62));
    assert_rgba_close(insts[1].params, [20.0, 0.0, 2.0, 44.0]);
}

#[test]
fn ui_frame_frosted_panel_and_disc_clamp_frost_opacity() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);
    frame.bend = -4.0;
    let tint = rgba_hex(palette::GLASS_FILL, 0.7);
    let rim = rgba_hex(palette::GLASS_RIM, 0.5);

    frame.frosted_panel(Rect::new(10.0, 20.0, 80.0, 40.0), 12.0, tint, rim, 1.5, 0.3, 0.0, 0.8);
    frame.frosted_panel(Rect::new(10.0, 20.0, 80.0, 40.0), 12.0, tint, rim, 1.5, 0.3, 1.5, 0.2);
    frame.feathered_frosted_disc(50.5, 60.5, 20.0, tint, 0.01);

    let insts = all_instances(&frame);
    assert_eq!(insts.len(), 3);
    assert_rgba_close(insts[0].uv_rect, [0.05, 0.8, -4.0, 0.0]);
    assert_rgba_close(insts[0].fill, tint);
    assert_rgba_close(insts[0].border, rim);
    assert_rgba_close(insts[0].params, [12.0, 1.5, 0.0, 0.3]);

    assert_rgba_close(insts[1].uv_rect, [1.0, 0.2, -4.0, 0.0]);

    // Feathered disc preserves sub-pixel center without snapping.
    assert_rgba_close(insts[2].rect, [30.5, 40.5, 40.0, 40.0]);
    assert_rgba_close(insts[2].uv_rect, [0.05, 0.45, 0.0, -1.0]);
    assert_rgba_close(insts[2].border, [0.0; 4]);
    assert_rgba_close(insts[2].params, [20.0, 0.0, 0.0, 0.14]);
}

#[test]
fn ui_frame_panel_lens_and_arc_ring_encode_exact_instances() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);
    frame.bend = 5.0;
    let fill = rgba_hex(palette::CYAN, 0.4);
    let border = rgba_hex(palette::GLACIER, 0.8);
    let r = Rect::new(10.0, 20.0, 60.0, 30.0);

    frame.glass_panel(r, 8.0, fill, border, 1.0, 0.25);
    frame.recessed_panel(r, 6.0, fill, border, 1.2, 0.55);
    frame.section_deck(r, palette::AMBER);
    frame.bevel_pill(r, 15.0, fill, border, 1.5, 0.7);
    frame.optical_lens_overlay(50.5, 60.5, 30.0, 0.12, 0.9, 0.8, 0.7, 0.6, fill, border);
    frame.arc_ring(40.5, 50.5, 16.0, 3.0, -0.5, fill, border);
    frame.arc_ring(40.5, 50.5, 16.0, 3.0, 1.7, fill, border);

    let insts = all_instances(&frame);
    assert_eq!(insts.len(), 7);

    // glass_panel
    assert_rgba_close(insts[0].uv_rect, [0.0, 0.0, 5.0, 0.0]);
    assert_rgba_close(insts[0].params, [8.0, 1.0, 0.0, 0.25]);
    // recessed_panel zeroes bend
    assert_rgba_close(insts[1].uv_rect, [0.0, 0.0, 0.0, 0.55]);
    assert_rgba_close(insts[1].params, [6.0, 1.2, 0.0, 0.12]);
    // section_deck
    assert_rgba_close(insts[2].fill, rgba_hex(0x0B1525, 0.60));
    assert_rgba_close(insts[2].border, rgba_hex(palette::AMBER, 0.24));
    assert_rgba_close(insts[2].params, [16.0, 0.95, 0.0, 0.34]);
    // bevel_pill
    assert_rgba_close(insts[3].uv_rect, [0.0, 0.0, 5.0, 0.0]);
    assert_rgba_close(insts[3].fill, fill);
    assert_rgba_close(insts[3].border, border);
    assert_rgba_close(insts[3].params, [15.0, 1.5, 3.0, 0.7]);
    // optical_lens_overlay
    assert_rgba_close(insts[4].rect, [20.5, 30.5, 60.0, 60.0]);
    assert_rgba_close(insts[4].uv_rect, [0.9, 0.8, 0.7, 0.6]);
    assert_rgba_close(insts[4].params, [30.0, 0.12, 5.0, 0.0]);
    // arc_ring clamps ratio to 0..=1
    assert_rgba_close(insts[5].rect, [24.5, 34.5, 32.0, 32.0]);
    assert_rgba_close(insts[5].uv_rect, [0.0; 4]);
    assert_rgba_close(insts[5].params, [0.0, 3.0, 4.0, 0.0]);
    assert_rgba_close(insts[6].params, [0.0, 3.0, 4.0, 1.0]);
}

#[test]
fn ui_frame_scrollbar_thresholds_and_normal_thumb_geometry() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);

    // Hidden when content fits within list height + 2.0 or list height < 24.0.
    frame.scrollbar(Rect::new(10.0, 20.0, 100.0, 100.0), 0.0, 102.0);
    frame.scrollbar(Rect::new(10.0, 20.0, 100.0, 23.9), 0.0, 500.0);
    assert!(all_instances(&frame).is_empty());

    let list_r = Rect::new(10.0, 20.0, 100.0, 100.0);
    frame.scrollbar(list_r, -50.0, 200.0);
    frame.scrollbar(list_r, 50.0, 200.0);
    frame.scrollbar(list_r, 500.0, 200.0);
    frame.scrollbar(list_r, 0.0, 10_000.0);

    let insts = all_instances(&frame);
    assert_eq!(insts.len(), 8);
    assert_rgba_close(insts[0].rect, [104.0, 24.0, 4.0, 92.0]);
    assert_rgba_close(insts[0].fill, rgba_hex(0x0A1322, 0.45));
    assert_rgba_close(insts[0].border, rgba_hex(0, 0.0));
    assert_rgba_close(insts[1].rect, [104.0, 24.0, 4.0, 46.0]);
    assert_rgba_close(insts[1].fill, rgba_hex(palette::CYAN, 0.62));
    assert_rgba_close(insts[1].border, rgba_hex(palette::GLACIER, 0.35));
    assert_rgba_close(insts[3].rect, [104.0, 47.0, 4.0, 46.0]);
    assert_rgba_close(insts[5].rect, [104.0, 70.0, 4.0, 46.0]);
    // Minimum thumb height of 20.0 px when content height is very large.
    assert_rgba_close(insts[7].rect, [104.0, 24.0, 4.0, 20.0]);
}

#[test]
fn ui_frame_text_raw_emits_straight_half_pixel_aligned_glyphs() {
    let mut text = TextEngine::new();
    let input = make_input(1.0);
    let mut frame = UiFrame::new(&mut text, &input);
    frame.bend = 12.0;
    let col = rgba_hex(palette::TEXT_PRIMARY, 0.9);

    frame.text_raw(10.0, 20.0, "", FontStyle::Regular, 14.0, col);
    frame.text_raw(10.0, 20.0, "   ", FontStyle::Regular, 14.0, col);
    assert!(all_instances(&frame).is_empty());

    frame.text_raw(10.0, 20.0, "Bonjour éà", FontStyle::Regular, 14.0, col);
    for inst in all_instances(&frame) {
        assert_close(inst.params[2], 1.0);
        // text_raw passes pill = None, so slope remains 0 even when frame.bend != 0.
        assert_close(inst.params[0], 0.0);
        assert_rgba_close(inst.fill, col);
        assert_rgba_close(inst.border, [0.0; 4]);
        assert!((inst.rect[0] * 2.0).fract().abs() < 1.0e-4);
    }
}

#[test]
fn ui_frame_interactive_registration_tracks_hits_tab_order_and_click() {
    let mut text = TextEngine::new();
    let input = UiInput {
        mouse_x: 103.0,
        mouse_y: 38.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("s1"),
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut frame = UiFrame::new(&mut text, &input);
    let chosen = frame.segmented_3(
        ["s0", "s1", "s2"],
        Rect::new(10.0, 20.0, 186.0, 36.0),
        ["DEV", "STAGE", "PROD"],
        2,
    );
    assert_eq!(chosen, Some(1));
    assert_eq!(frame.clicked_id, Some("s1"));
    assert!(frame.any_hovered);
    assert_eq!(frame.tab_order, vec!["s0", "s1", "s2"]);
    assert_eq!(frame.hits.len(), 3);
    for (hit, expected_id) in frame.hits.iter().zip(["s0", "s1", "s2"]) {
        assert_eq!(hit.id, expected_id);
        assert!(!hit.is_text_input);
        assert!(!hit.disabled);
    }
    // Selected segment index 2 labelled "PROD" uses coral warning styling.
    let expected_prod_fill = rgba_hex(palette::CORAL_DARK, 0.92);
    assert!(all_instances(&frame).iter().any(|inst| {
        inst.fill
            .iter()
            .zip(expected_prod_fill.iter())
            .all(|(a, b)| (a - b).abs() < 1.0e-5)
    }));
}
