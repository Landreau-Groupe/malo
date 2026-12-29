use malo_ui::engine::renderer::HudInstance;
use malo_ui::engine::text::{FontStyle, TextEngine};
use malo_ui::ui_canvas::{IconKind, Rect, UiFrame, UiInput, palette, rgba_hex};

fn base_input(scale: f32) -> UiInput {
    UiInput {
        mouse_x: -100.0,
        mouse_y: -100.0,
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

fn all_instances<'a>(ui: &'a UiFrame<'_>) -> Vec<&'a HudInstance> {
    ui.batches.iter().flat_map(|b| b.instances.iter()).collect()
}

fn assert_rgba_eq(actual: [f32; 4], expected: [f32; 4], label: &str) {
    for (i, (a, e)) in actual.into_iter().zip(expected).enumerate() {
        assert!(
            (a - e).abs() < 1.0e-5,
            "{label}[{i}]: expected {e}, got {a}"
        );
    }
}

fn assert_f32_eq(actual: f32, expected: f32, eps: f32, label: &str) {
    assert!(
        (actual - expected).abs() <= eps,
        "{label}: expected {expected} (±{eps}), got {actual}"
    );
}

#[test]
fn text_metrics_wrapping_and_curved_pill_text() {
    let mut text = TextEngine::new();
    for scale in [1.0_f32, 2.0] {
        let input = base_input(scale);
        let mut ui = UiFrame::new(&mut text, &input);
        for style in [FontStyle::Regular, FontStyle::Bold, FontStyle::Mono] {
            let asc = ui.ascent(style, 12.0);
            assert!(asc.is_finite() && asc > 0.0, "ascent invalid at scale {scale}");
        }
        assert_f32_eq(
            ui.text_width("", FontStyle::Regular, 12.0),
            0.0,
            1.0e-5,
            "empty text width",
        );
        let w1 = ui.text_width("M", FontStyle::Regular, 12.0);
        let w4 = ui.text_width("Malo", FontStyle::Regular, 12.0);
        assert!(w1 > 0.0 && w4 > w1);

        let expected = ui.text.measure("Malo", FontStyle::Regular, 12.0 * scale) / scale;
        assert_f32_eq(w4, expected, 1.0e-4, "text_width matches measure / scale");

        let samples = [
            "",
            "a\nb\nc",
            "Sécurité œuvre été",
            "/srv/atelier/archives/tres-long-nom-de-fichier-sans-espace.pdf",
        ];
        for s in samples {
            let h = ui.wrapped_height(84.0, s, FontStyle::Regular, 12.0);
            assert!(h > 0.0 && h.is_finite());
            let end_y = ui.text_wrapped(
                10.0,
                25.0,
                84.0,
                s,
                FontStyle::Regular,
                12.0,
                rgba_hex(palette::TEXT_PRIMARY, 1.0),
            );
            assert_f32_eq(end_y - 25.0, h, 1.0e-4, "text_wrapped height mismatch");
        }
    }

    // max_lines == 0 emits zero instances.
    let input = base_input(1.0);
    let mut ui_zero = UiFrame::new(&mut text, &input);
    ui_zero.text_block(
        Rect::new(0.0, 0.0, 120.0, 60.0),
        "un\ndeux\ntrois",
        FontStyle::Regular,
        12.0,
        0,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    assert!(all_instances(&ui_zero).is_empty());

    // max_lines truncation emits strictly fewer glyphs when a system font is loaded.
    let mut ui_one = UiFrame::new(&mut text, &input);
    ui_one.text_block(
        Rect::new(0.0, 0.0, 80.0, 60.0),
        "un\ndeux\ntrois\nquatre",
        FontStyle::Regular,
        12.0,
        1,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let count_one = all_instances(&ui_one).len();

    let mut ui_four = UiFrame::new(&mut text, &input);
    ui_four.text_block(
        Rect::new(0.0, 0.0, 80.0, 60.0),
        "un\ndeux\ntrois\nquatre",
        FontStyle::Regular,
        12.0,
        4,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let count_four = all_instances(&ui_four).len();
    if count_four > 0 {
        assert!(count_one < count_four, "expected truncated block to emit fewer glyphs");
    }

    // text_centered applies curvature slope when bend.abs() > 0.01, and zero slope when straight.
    let r = Rect::new(0.0, 0.0, 120.0, 30.0);
    let mut ui_flat = UiFrame::new(&mut text, &input);
    ui_flat.text_centered(
        r,
        "Valider",
        FontStyle::Bold,
        12.0,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    for inst in all_instances(&ui_flat) {
        assert_f32_eq(inst.params[0], 0.0, 1.0e-6, "flat glyph slope");
    }

    let mut ui_bent = UiFrame::new(&mut text, &input);
    ui_bent.bend = 6.0;
    ui_bent.text_centered(
        r,
        "Valider",
        FontStyle::Bold,
        12.0,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let bent_insts = all_instances(&ui_bent);
    if !bent_insts.is_empty() {
        assert!(
            bent_insts.iter().any(|i| i.params[0].abs() > 0.0),
            "expected curved pill glyphs to carry non-zero slope"
        );
    }

    // text_left elides long lines to fewer glyphs than full rendering when fonts are loaded.
    let long_txt = "Une phrase très longue qui dépasse la largeur disponible";
    let mut ui_full = UiFrame::new(&mut text, &input);
    ui_full.text_left(
        Rect::new(0.0, 0.0, 800.0, 24.0),
        long_txt,
        FontStyle::Regular,
        12.0,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let full_n = all_instances(&ui_full).len();

    let mut ui_cut = UiFrame::new(&mut text, &input);
    ui_cut.text_left(
        Rect::new(0.0, 0.0, 48.0, 24.0),
        long_txt,
        FontStyle::Regular,
        12.0,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let cut_n = all_instances(&ui_cut).len();
    if full_n > 0 {
        assert!(cut_n > 0 && cut_n < full_n, "expected elided line to emit fewer glyphs");
    }
}

#[test]
fn overline_enforces_contrast_and_alpha_floor() {
    let mut text = TextEngine::new();
    let input = base_input(1.0);
    let r = Rect::new(10.0, 10.0, 200.0, 20.0);

    let cases: [([f32; 4], [f32; 4], &str); 4] = [
        (
            [0.4, 0.4, 0.4, 0.2],
            rgba_hex(palette::TEXT_SECONDARY, 0.88),
            "dark neutral replaced with TEXT_SECONDARY and alpha lifted",
        ),
        (
            [0.9, 0.9, 0.9, 0.1],
            [0.9, 0.9, 0.9, 0.88],
            "bright neutral preserves RGB and lifts alpha",
        ),
        (
            rgba_hex(palette::CYAN, 0.3),
            rgba_hex(palette::CYAN, 0.88),
            "saturated cyan preserves RGB and lifts alpha",
        ),
        (
            rgba_hex(palette::CORAL, 0.95),
            rgba_hex(palette::CORAL, 0.95),
            "high alpha preserved",
        ),
    ];

    for (in_col, expected, label) in cases {
        let mut ui = UiFrame::new(&mut text, &input);
        ui.overline(r, "ETAT", in_col);
        for inst in all_instances(&ui) {
            assert_f32_eq(inst.params[2], 1.0, 1.0e-6, "overline glyph kind");
            assert_rgba_eq(inst.fill, expected, label);
        }
    }
}

#[test]
fn tag_and_pill_badge_geometry_and_non_interactive() {
    let mut text = TextEngine::new();
    let input = base_input(1.0);

    let mut ui = UiFrame::new(&mut text, &input);
    let expected_w = ui.text_width("dev", FontStyle::Bold, 11.8) + 18.0;
    ui.tag(40.0, 100.0, "dev", palette::OK);
    assert!(ui.hits.is_empty());
    assert!(ui.tab_order.is_empty());
    let panels: Vec<&HudInstance> = all_instances(&ui)
        .into_iter()
        .filter(|i| i.params[2] == 0.0)
        .collect();
    assert_eq!(panels.len(), 1);
    let tag_panel = panels[0];
    assert_f32_eq(tag_panel.rect[0], 40.0, 1.0e-4, "tag x");
    assert_f32_eq(tag_panel.rect[1], 90.0, 1.0e-4, "tag y");
    assert_f32_eq(tag_panel.rect[2], expected_w, 1.0, "tag w");
    assert_f32_eq(tag_panel.rect[3], 20.0, 1.0e-4, "tag h");
    assert_f32_eq(tag_panel.params[0], 10.0, 1.0e-4, "tag radius");
    assert_f32_eq(tag_panel.params[1], 1.0, 1.0e-4, "tag border_w");
    assert_f32_eq(tag_panel.params[3], 0.0, 1.0e-4, "tag sheen");
    assert_rgba_eq(tag_panel.fill, rgba_hex(palette::OK, 0.18), "tag fill");
    assert_rgba_eq(tag_panel.border, rgba_hex(palette::OK, 0.50), "tag border");

    let mut ui_badge = UiFrame::new(&mut text, &input);
    ui_badge.pill_badge(
        Rect::new(20.0, 30.0, 80.0, 24.0),
        "prod",
        palette::CORAL,
        palette::CORAL_BG,
        palette::CORAL,
    );
    assert!(ui_badge.hits.is_empty());
    assert!(ui_badge.tab_order.is_empty());
    let badge_panels: Vec<&HudInstance> = all_instances(&ui_badge)
        .into_iter()
        .filter(|i| i.params[2] == 0.0)
        .collect();
    assert_eq!(badge_panels.len(), 1);
    let bp = badge_panels[0];
    assert_f32_eq(bp.params[0], 12.0, 1.0e-4, "badge radius");
    assert_f32_eq(bp.params[1], 1.1, 1.0e-4, "badge border_w");
    assert_f32_eq(bp.params[3], 0.48, 1.0e-4, "badge sheen");
    assert_rgba_eq(bp.fill, rgba_hex(palette::CORAL_BG, 0.84), "badge fill");
    assert_rgba_eq(bp.border, rgba_hex(palette::CORAL, 0.76), "badge border");
}

#[test]
fn all_icon_kinds_emit_finite_instances_and_expected_primitives() {
    let mut text = TextEngine::new();
    let kinds = [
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

    for scale in [1.0_f32, 1.5] {
        let input = base_input(scale);
        for size in [20.5_f32, 0.0] {
            for kind in kinds {
                let mut ui = UiFrame::new(&mut text, &input);
                ui.icon(kind, 50.0, 60.0, size, rgba_hex(palette::CYAN, 0.5));
                let insts = all_instances(&ui);
                assert!(
                    !insts.is_empty(),
                    "icon {kind:?} at size {size} emitted nothing"
                );
                for inst in insts {
                    assert!(inst.rect.iter().all(|v| v.is_finite()));
                    assert!(inst.uv_rect.iter().all(|v| v.is_finite()));
                    assert!(inst.fill.iter().all(|v| v.is_finite()));
                    assert!(inst.border.iter().all(|v| v.is_finite()));
                    assert!(inst.params.iter().all(|v| v.is_finite()));
                }
                assert!(ui.hits.is_empty());
                assert!(ui.tab_order.is_empty());
            }
        }
    }

    let input = base_input(1.0);

    let mut ui_min = UiFrame::new(&mut text, &input);
    ui_min.icon(
        IconKind::Minimize,
        50.0,
        60.0,
        20.5,
        rgba_hex(palette::TEXT_PRIMARY, 1.0),
    );
    let min_insts = all_instances(&ui_min);
    assert_eq!(min_insts.len(), 1);
    assert_f32_eq(min_insts[0].params[2], 0.0, 1.0e-6, "minimize kind");
    assert!(min_insts[0].rect[2] > min_insts[0].rect[3]);

    let mut ui_alert = UiFrame::new(&mut text, &input);
    ui_alert.icon(
        IconKind::Alert,
        50.0,
        60.0,
        20.5,
        rgba_hex(palette::AMBER, 1.0),
    );
    let alert_insts = all_instances(&ui_alert);
    assert_eq!(alert_insts.len(), 3);
    assert_eq!(
        alert_insts.iter().filter(|i| i.params[2] == 4.0).count(),
        1
    );
    assert_eq!(
        alert_insts.iter().filter(|i| i.params[2] == 0.0).count(),
        2
    );

    let mut ui_close = UiFrame::new(&mut text, &input);
    ui_close.icon(
        IconKind::Close,
        50.0,
        60.0,
        20.5,
        rgba_hex(palette::CORAL, 1.0),
    );
    let close_insts = all_instances(&ui_close);
    assert!((6..=66).contains(&close_insts.len()));
    assert!(close_insts.iter().all(|i| i.params[2] == 0.0));
}

#[test]
fn hitbox_registers_state_tab_order_and_painters_order_click() {
    let mut text = TextEngine::new();
    let r = Rect::new(10.0, 20.0, 100.0, 40.0);

    let idle = base_input(1.0);
    let mut ui = UiFrame::new(&mut text, &idle);
    assert_eq!(ui.hitbox("box_a", r), (false, false, false));
    assert!(!ui.any_hovered);
    assert_eq!(ui.clicked_id, None);
    assert_eq!(ui.tab_order, vec!["box_a"]);
    assert_eq!(ui.hits.len(), 1);
    assert!(!ui.hits[0].disabled);
    assert!(!ui.hits[0].is_text_input);
    assert!(all_instances(&ui).is_empty());

    let focused = UiInput {
        focused_id: Some("box_a"),
        ..base_input(1.0)
    };
    let mut ui_f = UiFrame::new(&mut text, &focused);
    assert_eq!(ui_f.hitbox("box_a", r), (false, false, true));

    let down = UiInput {
        mouse_x: 50.0,
        mouse_y: 40.0,
        mouse_down: true,
        mouse_clicked: false,
        ..base_input(1.0)
    };
    let mut ui_d = UiFrame::new(&mut text, &down);
    assert_eq!(ui_d.hitbox("box_a", r), (true, true, false));
    assert!(ui_d.any_hovered);
    assert_eq!(ui_d.clicked_id, None);

    let clicked = UiInput {
        mouse_x: 50.0,
        mouse_y: 40.0,
        mouse_down: false,
        mouse_clicked: true,
        ..base_input(1.0)
    };
    let mut ui_c = UiFrame::new(&mut text, &clicked);
    assert_eq!(ui_c.hitbox("back", r), (true, false, false));
    assert_eq!(ui_c.hitbox("front", r), (true, false, false));
    assert_eq!(ui_c.tab_order, vec!["back", "front"]);
    assert_eq!(ui_c.clicked_id, Some("front"));
}

#[test]
fn frosted_pill_button_states_travel_and_click() {
    let mut text = TextEngine::new();
    let r = Rect::new(20.0, 40.0, 120.0, 30.0);

    let idle = base_input(2.0);
    let mut ui = UiFrame::new(&mut text, &idle);
    let clicked = ui.frosted_pill_button(
        "pill_a",
        r,
        "Audit",
        palette::TEXT_SECONDARY,
        palette::GLASS_FILL,
        palette::CYAN,
        false,
    );
    assert!(!clicked);
    assert_eq!(ui.tab_order, vec!["pill_a"]);
    let insts = all_instances(&ui);
    assert_eq!(insts.iter().filter(|i| i.params[2] == 2.0).count(), 0);
    let panels: Vec<&HudInstance> = insts.into_iter().filter(|i| i.params[2] == 0.0).collect();
    assert_eq!(panels.len(), 1);
    let p = panels[0];
    assert_f32_eq(p.rect[1], 80.0, 1.0e-4, "idle pill y at 2x");
    assert_f32_eq(p.uv_rect[0], 0.96, 1.0e-5, "frost opacity");
    assert_f32_eq(p.uv_rect[1], 0.35, 1.0e-5, "frost refract");
    assert_f32_eq(p.params[1], 2.2, 1.0e-4, "idle border_w at 2x");
    assert_rgba_eq(p.fill, rgba_hex(palette::GLASS_FILL, 0.58), "idle fill");
    assert_rgba_eq(p.border, rgba_hex(palette::CYAN, 0.65), "idle border");

    let active = UiInput {
        mouse_x: 60.0,
        mouse_y: 55.0,
        mouse_down: true,
        mouse_clicked: true,
        focused_id: Some("pill_a"),
        ..base_input(2.0)
    };
    let mut ui_a = UiFrame::new(&mut text, &active);
    let clicked_a = ui_a.frosted_pill_button(
        "pill_a",
        r,
        "Audit",
        palette::TEXT_SECONDARY,
        palette::GLASS_FILL,
        palette::CYAN,
        true,
    );
    assert!(clicked_a);
    assert_eq!(ui_a.clicked_id, Some("pill_a"));
    let insts_a = all_instances(&ui_a);
    assert_eq!(insts_a.iter().filter(|i| i.params[2] == 2.0).count(), 1);
    let panels_a: Vec<&HudInstance> = insts_a.into_iter().filter(|i| i.params[2] == 0.0).collect();
    assert_eq!(panels_a.len(), 1);
    let pa = panels_a[0];
    assert_f32_eq(pa.rect[1], 83.0, 1.0e-4, "pressed pill y (+1.5 logical at 2x)");
    assert_f32_eq(pa.params[1], 3.0, 1.0e-4, "selected border_w at 2x");
    assert_rgba_eq(pa.fill, rgba_hex(palette::GLASS_FILL, 0.72), "active fill");
    assert_rgba_eq(
        pa.border,
        rgba_hex(palette::FOCUS_RING, 0.92),
        "focused border",
    );
}

#[test]
fn button_primary_disabled_coral_and_standard_states() {
    let mut text = TextEngine::new();
    let r = Rect::new(20.0, 30.0, 140.0, 36.0);

    // Disabled button ignores hover, focus, and click, and emits no shadow or focus ring.
    let hit_attempt = UiInput {
        mouse_x: 50.0,
        mouse_y: 45.0,
        mouse_down: true,
        mouse_clicked: true,
        focused_id: Some("btn_dis"),
        ..base_input(1.0)
    };
    let mut ui_dis = UiFrame::new(&mut text, &hit_attempt);
    assert!(!ui_dis.button_primary("btn_dis", r, "Envoyer", true, true));
    assert!(!ui_dis.any_hovered);
    assert_eq!(ui_dis.clicked_id, None);
    assert!(ui_dis.tab_order.is_empty());
    assert_eq!(ui_dis.hits.len(), 1);
    assert!(ui_dis.hits[0].disabled);
    let dis_insts = all_instances(&ui_dis);
    assert_eq!(dis_insts.iter().filter(|i| i.params[2] == 2.0).count(), 0);
    assert_eq!(dis_insts.iter().filter(|i| i.params[2] == 0.0).count(), 0);
    let dis_bevels: Vec<&HudInstance> =
        dis_insts.into_iter().filter(|i| i.params[2] == 3.0).collect();
    assert_eq!(dis_bevels.len(), 1);
    assert_rgba_eq(
        dis_bevels[0].fill,
        rgba_hex(0x233144, 0.86),
        "disabled top",
    );
    assert_rgba_eq(
        dis_bevels[0].border,
        rgba_hex(0x182332, 0.88),
        "disabled bot",
    );

    // Coral enabled idle.
    let idle = base_input(1.0);
    let mut ui_ci = UiFrame::new(&mut text, &idle);
    assert!(!ui_ci.button_primary("btn_coral", r, "Refuser", false, true));
    let ci_insts = all_instances(&ui_ci);
    let ci_shadows: Vec<&HudInstance> =
        ci_insts.iter().copied().filter(|i| i.params[2] == 2.0).collect();
    assert_eq!(ci_shadows.len(), 1);
    assert_rgba_eq(ci_shadows[0].fill, rgba_hex(0xC9413B, 0.34), "coral idle glow");
    assert_eq!(ci_insts.iter().filter(|i| i.params[2] == 0.0).count(), 0);
    let ci_bevels: Vec<&HudInstance> =
        ci_insts.into_iter().filter(|i| i.params[2] == 3.0).collect();
    assert_eq!(ci_bevels.len(), 1);
    assert_f32_eq(ci_bevels[0].rect[1], 30.0, 1.0e-4, "coral idle y");
    assert_f32_eq(ci_bevels[0].params[3], 0.55, 1.0e-4, "coral idle gloss");
    assert_rgba_eq(ci_bevels[0].fill, rgba_hex(0xC9413B, 0.98), "coral idle top");
    assert_rgba_eq(
        ci_bevels[0].border,
        rgba_hex(0x8F2925, 0.99),
        "coral idle bot",
    );

    // Coral enabled hovered + pressed + focused + clicked.
    let coral_hit = UiInput {
        mouse_x: 50.0,
        mouse_y: 45.0,
        mouse_down: true,
        mouse_clicked: true,
        focused_id: Some("btn_coral"),
        ..base_input(1.0)
    };
    let mut ui_cp = UiFrame::new(&mut text, &coral_hit);
    assert!(ui_cp.button_primary("btn_coral", r, "Refuser", false, true));
    assert!(ui_cp.any_hovered);
    assert_eq!(ui_cp.tab_order, vec!["btn_coral"]);
    let cp_insts = all_instances(&ui_cp);
    let cp_shadows: Vec<&HudInstance> =
        cp_insts.iter().copied().filter(|i| i.params[2] == 2.0).collect();
    assert_eq!(cp_shadows.len(), 1);
    assert_rgba_eq(
        cp_shadows[0].fill,
        rgba_hex(0xC9413B, 0.52),
        "coral hover glow",
    );
    let cp_rings: Vec<&HudInstance> =
        cp_insts.iter().copied().filter(|i| i.params[2] == 0.0).collect();
    assert_eq!(cp_rings.len(), 1);
    assert_rgba_eq(
        cp_rings[0].border,
        rgba_hex(palette::FOCUS_RING, 0.95),
        "focus ring border",
    );
    let cp_bevels: Vec<&HudInstance> =
        cp_insts.into_iter().filter(|i| i.params[2] == 3.0).collect();
    assert_eq!(cp_bevels.len(), 1);
    assert_f32_eq(cp_bevels[0].rect[1], 32.0, 1.0e-4, "coral pressed travel +2");
    assert_f32_eq(cp_bevels[0].params[3], 1.0, 1.0e-4, "coral hover gloss");
    assert_rgba_eq(cp_bevels[0].fill, rgba_hex(0xD84C45, 0.98), "coral hover top");
    assert_rgba_eq(
        cp_bevels[0].border,
        rgba_hex(0x9E302B, 0.99),
        "coral hover bot",
    );

    // Standard (non-coral) hovered button lifts by -1 px and uses CYAN palette.
    let hover = UiInput {
        mouse_x: 50.0,
        mouse_y: 45.0,
        mouse_down: false,
        mouse_clicked: false,
        ..base_input(1.0)
    };
    let mut ui_sh = UiFrame::new(&mut text, &hover);
    assert!(!ui_sh.button_primary("btn_ok", r, "Autoriser", false, false));
    let sh_insts = all_instances(&ui_sh);
    let sh_shadows: Vec<&HudInstance> =
        sh_insts.iter().copied().filter(|i| i.params[2] == 2.0).collect();
    assert_eq!(sh_shadows.len(), 1);
    assert_rgba_eq(
        sh_shadows[0].fill,
        rgba_hex(palette::CYAN, 0.44),
        "std hover glow",
    );
    let sh_bevels: Vec<&HudInstance> =
        sh_insts.into_iter().filter(|i| i.params[2] == 3.0).collect();
    assert_eq!(sh_bevels.len(), 1);
    assert_f32_eq(sh_bevels[0].rect[1], 29.0, 1.0e-4, "std hover lift -1");
    assert_rgba_eq(sh_bevels[0].fill, rgba_hex(0x87E5FD, 0.95), "std hover top");
    assert_rgba_eq(
        sh_bevels[0].border,
        rgba_hex(palette::CYAN_SOFT, 0.97),
        "std hover bot",
    );
}
