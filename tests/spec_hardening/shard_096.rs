use malo_ui::engine::renderer::HudInstance;
use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{Rect, UiFrame, UiInput, palette, rgba_hex};

fn find_select_all_rect<'a>(ui: &'a UiFrame<'_>) -> Option<&'a HudInstance> {
    ui.batches.iter().flat_map(|b| b.instances.iter()).find(|i| {
        (i.params[2] - 0.0).abs() < 1e-4
            && i.fill == rgba_hex(palette::CYAN, 0.30)
            && i.border == rgba_hex(palette::CYAN, 0.50)
    })
}

/// HARDENING-ID: shard_096-H01 | RISK: Injection | TARGET: crates/malo-ui/src/ui_canvas.rs:1320 button_row
#[test]
fn button_row_ignores_clicks_outside_active_scissor_clip() {
    let mut text = TextEngine::new();
    let clip = Rect::new(0.0, 50.0, 200.0, 100.0);

    // Row button extends above clip y=50; click at y=45 hits the invisible clipped-out strip.
    let click_top = UiInput {
        mouse_x: 100.0,
        mouse_y: 45.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut ui_top = UiFrame::new(&mut text, &click_top);
    ui_top.push_clip(clip);
    let clicked_top = ui_top.button_row(Rect::new(50.0, 40.0, 100.0, 24.0), "Retirer");
    ui_top.pop_clip();
    assert!(
        !clicked_top && !ui_top.any_hovered,
        "button_row must not fire or hover when pointer is above the active scissor clip"
    );

    // Row button extends below clip y=150; click at y=155 hits the invisible clipped-out strip.
    let click_bot = UiInput {
        mouse_x: 100.0,
        mouse_y: 155.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut ui_bot = UiFrame::new(&mut text, &click_bot);
    ui_bot.push_clip(clip);
    let clicked_bot = ui_bot.button_row(Rect::new(50.0, 140.0, 100.0, 24.0), "Retirer");
    ui_bot.pop_clip();
    assert!(
        !clicked_bot && !ui_bot.any_hovered,
        "button_row must not fire or hover when pointer is below the active scissor clip"
    );
}

/// HARDENING-ID: shard_096-H02 | RISK: Overflow | TARGET: crates/malo-ui/src/ui_canvas.rs:1461 text_input
#[test]
fn text_input_select_all_highlight_covers_visible_scrolled_text() {
    let mut text = TextEngine::new();
    let r = Rect::new(20.0, 10.0, 120.0, 34.0);
    let pad_l = 12.0_f32;
    let inner_w = r.w - pad_l * 2.0; // 96.0 px (hint = None)
    let value = "M".repeat(80);
    let input = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("inp"),
        cursor_char: value.chars().count(),
        select_all: true,
        time_secs: 0.0,
    };
    let mut ui = UiFrame::new(&mut text, &input);
    let _ = ui.text_input("inp", r, &value, "", false, None);

    let sel = find_select_all_rect(&ui).expect("select_all must emit a highlight rectangle");
    let sel_left = sel.rect[0];
    let sel_right = sel.rect[0] + sel.rect[2];
    assert!(sel.rect[2] > 0.0, "selection highlight width must be positive");
    assert!(
        sel_left <= r.x + pad_l + 1.0,
        "selection highlight left ({sel_left}) must reach start of visible text ({})",
        r.x + pad_l
    );
    assert!(
        sel_right >= r.x + pad_l + inner_w - 7.0,
        "selection highlight right ({sel_right}) shifted off-screen when scrolled; expected >= {}",
        r.x + pad_l + inner_w - 7.0
    );
}

/// HARDENING-ID: shard_096-H03 | RISK: Overflow | TARGET: crates/malo-ui/src/ui_canvas.rs:1465 text_input
#[test]
fn text_input_select_all_highlight_height_non_negative_for_short_rect() {
    let mut text = TextEngine::new();
    let r = Rect::new(10.0, 10.0, 120.0, 6.0);
    let input = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("inp"),
        cursor_char: 3,
        select_all: true,
        time_secs: 0.0,
    };
    let mut ui = UiFrame::new(&mut text, &input);
    let _ = ui.text_input("inp", r, "abc", "", false, None);

    let sel = find_select_all_rect(&ui).expect("select_all must emit a highlight rectangle");
    assert!(
        sel.rect[3] >= 0.0,
        "selection highlight height ({}) must not be negative when r.h < 10.0",
        sel.rect[3]
    );
}
