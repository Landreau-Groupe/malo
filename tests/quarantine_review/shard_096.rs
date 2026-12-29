use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{Rect, UiFrame, UiInput};

/// QUARANTINE: crates/malo-ui/src/ui_canvas.rs:1320 | button_row skips register_interactive so dynamic row buttons are omitted from hits and tab_order | Should dynamic row buttons participate in keyboard Tab navigation and HitTarget tracking (requiring non-&'static str IDs)?
#[test]
#[ignore = "QUARANTINE_PREPROD: design tradeoff between unlimited dynamic rows without static IDs vs keyboard Tab accessibility and HitTarget tracking"]
fn button_row_excluded_from_hits_and_tab_order() {
    let mut text = TextEngine::new();
    let input = UiInput {
        mouse_x: 0.0,
        mouse_y: 0.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut ui = UiFrame::new(&mut text, &input);
    let _ = ui.button_row(Rect::new(20.0, 20.0, 80.0, 24.0), "Retirer");
    assert!(!ui.tab_order.is_empty());
    assert!(!ui.hits.is_empty());
}

/// QUARANTINE: crates/malo-ui/src/ui_canvas.rs:1395 | unmasked text_input renders value verbatim without stripping or escaping bidi override or control characters | Should text_input sanitize or visibly flag dangerous Unicode/bidi characters during rendering, or leave sanitization strictly to submit/display boundaries?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous UX/security policy on whether text_input itself should filter bidi/control chars pasted into host/reason fields"]
fn text_input_does_not_filter_bidi_override_chars() {
    let mut text = TextEngine::new();
    let value = "dev\u{202E}moc.live";
    let input = UiInput {
        mouse_x: 200.0,
        mouse_y: 16.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("ssh_host"),
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut ui = UiFrame::new(&mut text, &input);
    let _ = ui.text_input(
        "ssh_host",
        Rect::new(0.0, 0.0, 240.0, 34.0),
        value,
        "",
        false,
        None,
    );
    assert_eq!(ui.clicked_text_cursor, Some(value.chars().count()));
}
