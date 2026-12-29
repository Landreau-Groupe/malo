use malo_ui::engine::renderer::HudInstance;
use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{Rect, UiFrame, UiInput, palette, rgba_hex};

fn make_input(
    mouse_x: f32,
    mouse_y: f32,
    mouse_down: bool,
    mouse_clicked: bool,
    focused_id: Option<&'static str>,
) -> UiInput {
    UiInput {
        mouse_x,
        mouse_y,
        mouse_down,
        mouse_clicked,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    }
}

fn all_instances<'a>(ui: &'a UiFrame<'_>) -> Vec<&'a HudInstance> {
    ui.batches.iter().flat_map(|b| b.instances.iter()).collect()
}

fn is_kind(inst: &HudInstance, kind: f32) -> bool {
    (inst.params[2] - kind).abs() < 1e-4
}

fn approx_eq(a: f32, b: f32) -> bool {
    (a - b).abs() < 1e-3
}

#[test]
fn button_primary_enabled_variants_focus_and_travel() {
    let r = Rect::new(20.0, 40.0, 180.0, 40.0);

    // Default (cyan) idle + focused
    let mut text = TextEngine::new();
    let input = make_input(0.0, 0.0, false, false, Some("btn_ok"));
    let mut ui = UiFrame::new(&mut text, &input);
    assert!(!ui.button_primary("btn_ok", r, "OK", false, false));
    assert!(!ui.any_hovered);
    assert_eq!(ui.clicked_id, None);
    assert_eq!(ui.tab_order, vec!["btn_ok"]);
    assert_eq!(ui.hits.len(), 1);
    assert_eq!(ui.hits[0].id, "btn_ok");
    assert!(!ui.hits[0].disabled);
    assert!(!ui.hits[0].is_text_input);

    let insts = all_instances(&ui);
    let bevel = insts.iter().find(|i| is_kind(i, 3.0)).copied();
    let bevel = bevel.expect("primary button emits bevel pill");
    assert_eq!(bevel.fill, rgba_hex(palette::CYAN, 0.95));
    assert_eq!(bevel.border, rgba_hex(palette::CYAN_SOFT, 0.97));
    assert!(approx_eq(bevel.rect[1], r.y));
    assert!(approx_eq(bevel.params[3], 0.55));
    assert!(
        insts
            .iter()
            .any(|i| is_kind(i, 2.0) && i.fill == rgba_hex(palette::CYAN, 0.24))
    );
    assert!(insts.iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(0, 0.0)
        && i.border == rgba_hex(palette::FOCUS_RING, 0.95)
        && approx_eq(i.params[1], 1.8)));

    // Coral pressed + clicked
    let input_press = make_input(100.0, 60.0, true, true, None);
    let mut ui_press = UiFrame::new(&mut text, &input_press);
    assert!(ui_press.button_primary("btn_deny", r, "Refuser", false, true));
    assert!(ui_press.any_hovered);
    assert_eq!(ui_press.clicked_id, Some("btn_deny"));
    let insts_p = all_instances(&ui_press);
    let bevel_p = insts_p
        .iter()
        .find(|i| is_kind(i, 3.0))
        .copied()
        .expect("coral button emits bevel pill");
    assert_eq!(bevel_p.fill, rgba_hex(0xD84C45, 0.98));
    assert_eq!(bevel_p.border, rgba_hex(0x9E302B, 0.99));
    assert!(approx_eq(bevel_p.rect[1], r.y + 2.0));
    assert!(approx_eq(bevel_p.params[3], 1.0));
    assert!(
        insts_p
            .iter()
            .any(|i| is_kind(i, 2.0) && i.fill == rgba_hex(0xC9413B, 0.52))
    );
}

#[test]
fn button_primary_disabled_blocks_click_tab_order_and_glow() {
    let r = Rect::new(20.0, 40.0, 180.0, 40.0);
    let mut text = TextEngine::new();
    let input = make_input(100.0, 60.0, true, true, Some("btn_dis"));
    let mut ui = UiFrame::new(&mut text, &input);
    assert!(!ui.button_primary("btn_dis", r, "OK", true, true));
    assert!(!ui.any_hovered);
    assert_eq!(ui.clicked_id, None);
    assert!(ui.tab_order.is_empty());
    assert_eq!(ui.hits.len(), 1);
    assert!(ui.hits[0].disabled);

    let insts = all_instances(&ui);
    assert!(insts.iter().all(|i| !is_kind(i, 2.0)));
    let bevel = insts
        .iter()
        .find(|i| is_kind(i, 3.0))
        .copied()
        .expect("disabled primary button emits bevel pill");
    assert_eq!(bevel.fill, rgba_hex(0x233144, 0.86));
    assert_eq!(bevel.border, rgba_hex(0x182332, 0.88));
    assert!(approx_eq(bevel.rect[1], r.y));
}

#[test]
fn button_smoked_glass_states_and_frosted_params() {
    let r = Rect::new(10.0, 20.0, 160.0, 38.0);
    let mut text = TextEngine::new();

    // Enabled + hovered + clicked
    let input = make_input(50.0, 35.0, false, true, None);
    let mut ui = UiFrame::new(&mut text, &input);
    assert!(ui.button_smoked_glass("btn_once", r, "Autoriser", false));
    assert_eq!(ui.tab_order, vec!["btn_once"]);
    let expected_y = ui.whole(r.y - 0.5);
    let insts = all_instances(&ui);
    assert!(
        insts
            .iter()
            .any(|i| is_kind(i, 2.0) && i.fill == rgba_hex(0x02060D, 0.55))
    );
    let panel = insts
        .iter()
        .find(|i| is_kind(i, 0.0))
        .copied()
        .expect("smoked button emits frosted panel");
    assert_eq!(panel.fill, rgba_hex(0x283C54, 0.76));
    assert_eq!(panel.border, rgba_hex(palette::GLACIER, 0.80));
    assert!(approx_eq(panel.rect[1], expected_y));
    assert!(approx_eq(panel.uv_rect[0], 0.98));
    assert!(approx_eq(panel.uv_rect[1], 0.48));
    assert!(approx_eq(panel.params[3], 0.92));

    // Disabled + focused ignored
    let input_dis = make_input(50.0, 35.0, true, true, Some("btn_once"));
    let mut ui_dis = UiFrame::new(&mut text, &input_dis);
    assert!(!ui_dis.button_smoked_glass("btn_once", r, "Autoriser", true));
    assert!(ui_dis.tab_order.is_empty());
    assert!(ui_dis.hits[0].disabled);
    let panel_dis = all_instances(&ui_dis)
        .into_iter()
        .find(|i| is_kind(i, 0.0))
        .expect("disabled smoked button emits frosted panel");
    assert_eq!(panel_dis.fill, rgba_hex(0x1B2738, 0.68));
    assert_eq!(panel_dis.border, rgba_hex(palette::GLACIER, 0.36));
    assert!(approx_eq(panel_dis.params[1], 1.25));

    // Enabled + focused
    let input_foc = make_input(0.0, 0.0, false, false, Some("btn_once"));
    let mut ui_foc = UiFrame::new(&mut text, &input_foc);
    assert!(!ui_foc.button_smoked_glass("btn_once", r, "Autoriser", false));
    let panel_foc = all_instances(&ui_foc)
        .into_iter()
        .find(|i| is_kind(i, 0.0))
        .expect("focused smoked button emits frosted panel");
    assert_eq!(panel_foc.border, rgba_hex(palette::FOCUS_RING, 0.95));
    assert!(approx_eq(panel_foc.params[1], 1.8));
}

#[test]
fn button_glass_active_inactive_and_disabled_shadow() {
    let r = Rect::new(10.0, 20.0, 140.0, 36.0);
    let mut text = TextEngine::new();

    // Inactive idle: no shadow
    let idle = make_input(0.0, 0.0, false, false, None);
    let mut ui_idle = UiFrame::new(&mut text, &idle);
    assert!(!ui_idle.button_glass("btn_g", r, "Vue", false, false));
    let insts_idle = all_instances(&ui_idle);
    assert!(insts_idle.iter().all(|i| !is_kind(i, 2.0)));
    let panel_idle = insts_idle
        .iter()
        .find(|i| is_kind(i, 0.0))
        .copied()
        .expect("glass button emits panel");
    assert_eq!(panel_idle.fill, rgba_hex(0x1B2B41, 0.78));
    assert_eq!(panel_idle.border, rgba_hex(palette::GLASS_RIM, 0.44));

    // Active + clicked
    let click = make_input(40.0, 35.0, true, true, None);
    let mut ui_act = UiFrame::new(&mut text, &click);
    assert!(ui_act.button_glass("btn_g", r, "Vue", false, true));
    let expected_act_y = ui_act.whole(r.y + 1.5);
    let insts_act = all_instances(&ui_act);
    assert!(
        insts_act
            .iter()
            .any(|i| is_kind(i, 2.0) && i.fill == rgba_hex(palette::CYAN, 0.24))
    );
    let panel_act = insts_act
        .iter()
        .find(|i| is_kind(i, 0.0))
        .copied()
        .expect("active glass button emits panel");
    assert_eq!(panel_act.fill, rgba_hex(0x285571, 0.86));
    assert_eq!(panel_act.border, rgba_hex(palette::CYAN, 0.90));
    assert!(approx_eq(panel_act.rect[1], expected_act_y));

    // Disabled + active: click blocked, cyan shadow still emitted today
    let mut ui_dis = UiFrame::new(&mut text, &click);
    assert!(!ui_dis.button_glass("btn_g", r, "Vue", true, true));
    assert!(ui_dis.tab_order.is_empty());
    let insts_dis = all_instances(&ui_dis);
    assert!(
        insts_dis
            .iter()
            .any(|i| is_kind(i, 2.0) && i.fill == rgba_hex(palette::CYAN, 0.24))
    );
    let panel_dis = insts_dis
        .iter()
        .find(|i| is_kind(i, 0.0))
        .copied()
        .expect("disabled glass button emits panel");
    assert_eq!(panel_dis.fill, rgba_hex(0x162233, 0.80));
    assert_eq!(panel_dis.border, rgba_hex(palette::GLASS_RIM, 0.34));
}

#[test]
fn tactile_switch_knob_positions_and_danger_accent() {
    let r = Rect::new(10.0, 20.0, 240.0, 34.0);
    let mut text = TextEngine::new();

    // Unchecked (left knob) + click
    let click = make_input(30.0, 35.0, false, true, None);
    let mut ui_off = UiFrame::new(&mut text, &click);
    assert!(ui_off.tactile_switch("sw_ack", r, "Vérifié", false, true));
    assert_eq!(ui_off.tab_order, vec!["sw_ack"]);
    assert!(!ui_off.hits[0].is_text_input);
    let insts_off = all_instances(&ui_off);
    let knob_off = insts_off
        .iter()
        .find(|i| is_kind(i, 3.0))
        .copied()
        .expect("switch emits chrome knob");
    // track = (17, 24, 46, 26), gap = 2, knob_d = 22
    assert!(approx_eq(knob_off.rect[0], 19.0));
    assert!(approx_eq(knob_off.rect[1], 26.0));
    assert!(approx_eq(knob_off.rect[2], 22.0));
    assert!(approx_eq(knob_off.rect[3], 22.0));

    // Checked with danger_accent (right knob + coral palette)
    let idle = make_input(0.0, 0.0, false, false, None);
    let mut ui_on = UiFrame::new(&mut text, &idle);
    assert!(!ui_on.tactile_switch("sw_ack", r, "Vérifié", true, true));
    let insts_on = all_instances(&ui_on);
    let outer_on = insts_on
        .iter()
        .find(|i| is_kind(i, 0.0))
        .copied()
        .expect("switch emits outer glass panel");
    assert_eq!(outer_on.fill, rgba_hex(0x4E2226, 0.90));
    assert_eq!(outer_on.border, rgba_hex(palette::CORAL, 0.90));
    let knob_on = insts_on
        .iter()
        .find(|i| is_kind(i, 3.0))
        .copied()
        .expect("checked switch emits chrome knob");
    assert!(approx_eq(knob_on.rect[0], 39.0));
    assert!(approx_eq(knob_on.rect[1], 26.0));

    // Checked without danger_accent (cyan palette)
    let mut ui_cyan = UiFrame::new(&mut text, &idle);
    assert!(!ui_cyan.tactile_switch("sw_rem", r, "Mémoriser", true, false));
    let outer_cyan = all_instances(&ui_cyan)
        .into_iter()
        .find(|i| is_kind(i, 0.0))
        .expect("cyan switch emits outer panel");
    assert_eq!(outer_cyan.fill, rgba_hex(0x17445B, 0.90));
    assert_eq!(outer_cyan.border, rgba_hex(palette::CYAN, 0.90));
}

#[test]
fn button_row_unclipped_click_and_dynamic_registration() {
    let r = Rect::new(40.0, 60.0, 80.0, 26.0);
    let mut text = TextEngine::new();

    let click = make_input(80.0, 72.0, true, true, None);
    let mut ui = UiFrame::new(&mut text, &click);
    assert!(ui.button_row(r, "Retirer"));
    assert!(ui.any_hovered);
    // Intentional dynamic-row behavior: no static HitTarget or tab_order entry.
    assert!(ui.hits.is_empty());
    assert!(ui.tab_order.is_empty());
    assert_eq!(ui.clicked_id, None);
    let expected_row_y = ui.whole(r.y + 1.5);
    let panel = all_instances(&ui)
        .into_iter()
        .find(|i| is_kind(i, 0.0))
        .expect("button_row emits glass panel");
    assert!(approx_eq(panel.rect[1], expected_row_y));

    let miss = make_input(10.0, 10.0, false, true, None);
    let mut ui_miss = UiFrame::new(&mut text, &miss);
    assert!(!ui_miss.button_row(r, "Retirer"));
    assert!(!ui_miss.any_hovered);
}

#[test]
fn text_input_cursor_placement_utf8_masked_hint_and_blink() {
    let r = Rect::new(0.0, 0.0, 240.0, 34.0);
    let mut text = TextEngine::new();

    // Empty click -> cursor at 0, registered as text input
    let click_empty = make_input(50.0, 15.0, false, true, None);
    let mut ui_empty = UiFrame::new(&mut text, &click_empty);
    assert!(ui_empty.text_input("inp_e", r, "", "placeholder", false, Some("Esc")));
    assert_eq!(ui_empty.clicked_text_cursor, Some(0));
    assert_eq!(ui_empty.tab_order, vec!["inp_e"]);
    assert!(ui_empty.hits[0].is_text_input);
    assert!(all_instances(&ui_empty).iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(0x1E3048, 0.92)
        && i.border == rgba_hex(palette::GLASS_RIM, 0.58)));

    // Multi-byte UTF-8: clicking left edge gives 0, far right gives char count (3, not 6 bytes)
    let click_left = make_input(12.0, 15.0, false, true, Some("inp_u"));
    let mut ui_left = UiFrame::new(&mut text, &click_left);
    assert!(ui_left.text_input("inp_u", r, "éàç", "", false, None));
    assert_eq!(ui_left.clicked_text_cursor, Some(0));

    let click_right = make_input(230.0, 15.0, false, true, Some("inp_u"));
    let mut ui_right = UiFrame::new(&mut text, &click_right);
    assert!(ui_right.text_input("inp_u", r, "éàç", "", false, None));
    assert_eq!(ui_right.clicked_text_cursor, Some(3));

    // Masked click far right uses char count
    let mut ui_mask = UiFrame::new(&mut text, &click_right);
    assert!(ui_mask.text_input("inp_u", r, "éàç", "", true, None));
    assert_eq!(ui_mask.clicked_text_cursor, Some(3));

    // Short text Ctrl+A selection highlight + caret blink on even vs odd half-seconds
    let sel_even = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("inp_s"),
        cursor_char: usize::MAX,
        select_all: true,
        time_secs: 0.0,
    };
    let mut ui_even = UiFrame::new(&mut text, &sel_even);
    assert!(!ui_even.text_input("inp_s", r, "abc", "", false, None));
    let insts_even = all_instances(&ui_even);
    assert!(insts_even.iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(palette::CYAN, 0.30)
        && i.border == rgba_hex(palette::CYAN, 0.50)));
    assert!(insts_even.iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(palette::CYAN, 0.96)
        && i.border == rgba_hex(0, 0.0)));

    let sel_odd = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("inp_s"),
        cursor_char: usize::MAX,
        select_all: true,
        time_secs: 0.5,
    };
    let mut ui_odd = UiFrame::new(&mut text, &sel_odd);
    assert!(!ui_odd.text_input("inp_s", r, "abc", "", false, None));
    assert!(
        all_instances(&ui_odd)
            .iter()
            .all(|i| i.fill != rgba_hex(palette::CYAN, 0.96))
    );

    // Unfocused: neither selection highlight nor caret even when select_all is true
    let unfocused = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: usize::MAX,
        select_all: true,
        time_secs: 0.0,
    };
    let mut ui_unfoc = UiFrame::new(&mut text, &unfocused);
    assert!(!ui_unfoc.text_input("inp_s", r, "abc", "", false, None));
    let insts_unfoc = all_instances(&ui_unfoc);
    assert!(
        insts_unfoc
            .iter()
            .all(|i| i.fill != rgba_hex(palette::CYAN, 0.30))
    );
    assert!(
        insts_unfoc
            .iter()
            .all(|i| i.fill != rgba_hex(palette::CYAN, 0.96))
    );
}

#[test]
fn segmented_3_selection_clicks_and_prod_styling() {
    let r = Rect::new(10.0, 20.0, 306.0, 34.0);
    let ids = ["env_0", "env_1", "env_2"];
    let labels = ["dev", "staging", "prod"];
    let mut text = TextEngine::new();

    // Clicking each segment center returns its index
    for (idx, mx) in [(0, 63.0), (1, 163.0), (2, 263.0)] {
        let click = make_input(mx, 37.0, false, true, None);
        let mut ui = UiFrame::new(&mut text, &click);
        assert_eq!(ui.segmented_3(ids, r, labels, 0), Some(idx));
        assert_eq!(ui.tab_order, ids.to_vec());
        assert_eq!(ui.hits.len(), 3);
    }

    // Index 2 with "prod" (case-insensitive) uses coral styling
    let idle = make_input(0.0, 0.0, false, false, None);
    let mut ui_prod = UiFrame::new(&mut text, &idle);
    assert_eq!(
        ui_prod.segmented_3(ids, r, ["dev", "staging", "PROD"], 2),
        None
    );
    assert!(all_instances(&ui_prod).iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(palette::CORAL_DARK, 0.92)
        && i.border == rgba_hex(palette::CORAL, 0.88)));

    // Index 2 with non-"prod" label uses cyan styling
    let mut ui_other = UiFrame::new(&mut text, &idle);
    assert_eq!(ui_other.segmented_3(ids, r, ["a", "b", "other"], 2), None);
    assert!(all_instances(&ui_other).iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(0x275B78, 0.94)
        && i.border == rgba_hex(palette::CYAN, 0.88)));

    // "prod" at index 0 uses cyan styling (coral only applies to i == 2)
    let mut ui_p0 = UiFrame::new(&mut text, &idle);
    assert_eq!(ui_p0.segmented_3(ids, r, ["prod", "b", "c"], 0), None);
    let insts_p0 = all_instances(&ui_p0);
    assert!(insts_p0.iter().any(|i| is_kind(i, 0.0)
        && i.fill == rgba_hex(0x275B78, 0.94)
        && i.border == rgba_hex(palette::CYAN, 0.88)));
    assert!(
        insts_p0
            .iter()
            .all(|i| i.fill != rgba_hex(palette::CORAL_DARK, 0.92))
    );

    // Out-of-range current index draws no selected pill and does not panic
    let mut ui_oor = UiFrame::new(&mut text, &idle);
    assert_eq!(ui_oor.segmented_3(ids, r, labels, 99), None);
    let insts_oor = all_instances(&ui_oor);
    assert!(insts_oor.iter().all(|i| {
        i.fill != rgba_hex(palette::CORAL_DARK, 0.92) && i.fill != rgba_hex(0x275B78, 0.94)
    }));
}
