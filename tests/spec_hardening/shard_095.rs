use malo_ui::engine::text::TextEngine;
use malo_ui::ui_canvas::{IconKind, UiFrame, UiInput};

fn base_input() -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 0.0,
    }
}

/// HARDENING-ID: shard_095-H01 | RISK: NaN | TARGET: crates/malo-ui/src/ui_canvas.rs:719 icon_stroke_seg
#[test]
fn icon_non_finite_geometry_does_not_emit_nan_instances() {
    let mut text = TextEngine::new();
    let input = base_input();

    for (cx, cy, size, case) in [
        (10.0_f32, 10.0_f32, f32::NAN, "nan_size"),
        (f32::INFINITY, 10.0_f32, 16.0_f32, "inf_cx"),
        (10.0_f32, 10.0_f32, f32::INFINITY, "inf_size"),
    ] {
        let mut ui = UiFrame::new(&mut text, &input);
        ui.icon(IconKind::Close, cx, cy, size, [1.0, 1.0, 1.0, 1.0]);
        for batch in &ui.batches {
            for inst in &batch.instances {
                assert!(
                    inst.rect.iter().all(|v| v.is_finite())
                        && inst.params.iter().all(|v| v.is_finite()),
                    "case {case} emitted non-finite HUD instance: rect={:?}, params={:?}",
                    inst.rect,
                    inst.params,
                );
            }
        }
    }
}
