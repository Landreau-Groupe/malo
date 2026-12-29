use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{Rect, UiFrame, UiInput};

/// QUARANTINE: crates/malo-ui/src/ui_canvas.rs:249 | register_interactive checks rect.contains(mouse_x, mouse_y) without intersecting the active scissor_stack clip rect, so controls outside a push_clip viewport still record hits, enter tab_order, set any_hovered, and fire clicked_id | Should interactive hit-testing reject mouse clicks outside the active scissor clip while deciding whether off-screen controls stay in tab_order for keyboard scroll-into-view?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether clipped-out controls should reject mouse hits while optionally remaining in tab_order"]
fn register_interactive_outside_active_scissor_clip() {
    let mut text = TextEngine::new();
    let input = UiInput {
        mouse_x: 133.0,
        mouse_y: 118.0,
        mouse_down: false,
        mouse_clicked: true,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    };
    let mut frame = UiFrame::new(&mut text, &input);
    frame.push_clip(Rect::new(0.0, 0.0, 20.0, 20.0));
    let chosen = frame.segmented_3(
        ["s0", "s1", "s2"],
        Rect::new(100.0, 100.0, 186.0, 36.0),
        ["DEV", "STAGE", "PROD"],
        0,
    );
    frame.pop_clip();

    assert_eq!(chosen, None);
    assert_eq!(frame.clicked_id, None);
    assert!(!frame.any_hovered);
}
