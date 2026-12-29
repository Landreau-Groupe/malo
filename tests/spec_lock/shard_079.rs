use crate::common::TestResult;
use malo_ui::engine::math::{Mat4, Vec3};
use malo_ui::engine::mesh::{MeshData, Vertex};
use malo_ui::engine::renderer::{
    DrawCall, HudBatch, HudInstance, MeshId, SceneFrame, SpatialRenderer,
};
use malo_ui::engine::{GpuContext, SurfaceIntent, negotiate_surface};

fn try_headless_renderer() -> Option<SpatialRenderer> {
    let gpu = GpuContext::create_headless().ok()?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    Some(gpu.into_renderer(setup.format))
}

fn empty_frame<'a>(width: u32, height: u32, floating: bool, bg_mode: f32) -> SceneFrame<'a> {
    SceneFrame {
        width,
        height,
        time_secs: 0.5,
        bg_mode,
        floating,
        bg_yaw: 0.0,
        bg_pitch: 0.0,
        alert_mix: 0.0,
        cam_pos: Vec3::new(0.0, 0.0, 4.0),
        view_proj: Mat4::perspective(0.8, 1.0, 0.1, 50.0).mul(Mat4::look_at(
            Vec3::new(0.0, 0.0, 4.0),
            Vec3::ZERO,
            Vec3::UP,
        )),
        draws: &[],
        extra_meshes: &[],
        hud_batches: &[],
    }
}

fn unit_triangle() -> MeshData {
    MeshData {
        vertices: vec![
            Vertex {
                pos: [-0.5, -0.5, 0.0],
                normal: [0.0, 0.0, 1.0],
                uv: [0.0, 0.0],
                ao: 1.0,
            },
            Vertex {
                pos: [0.5, -0.5, 0.0],
                normal: [0.0, 0.0, 1.0],
                uv: [1.0, 0.0],
                ao: 1.0,
            },
            Vertex {
                pos: [0.0, 0.5, 0.0],
                normal: [0.0, 0.0, 1.0],
                uv: [0.5, 1.0],
                ao: 1.0,
            },
        ],
        indices: vec![0, 1, 2],
    }
}

#[test]
fn render_offscreen_zero_dimensions_clamp_to_1x1_and_floating_stays_transparent() -> TestResult {
    let Some(mut renderer) = try_headless_renderer() else {
        return Ok(());
    };
    let frame = empty_frame(0, 0, true, 1.0);
    let rgba = renderer
        .render_offscreen_rgba(&frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(rgba.len(), 4);
    assert_eq!(rgba[3], 0);
    Ok(())
}

#[test]
fn render_offscreen_non_floating_is_opaque_and_strips_row_padding() -> TestResult {
    let Some(mut renderer) = try_headless_renderer() else {
        return Ok(());
    };
    for (w, h, bg_mode) in [(37_u32, 19_u32, 0.0_f32), (65_u32, 9_u32, 1.0_f32)] {
        let frame = empty_frame(w, h, false, bg_mode);
        let rgba = renderer
            .render_offscreen_rgba(&frame)
            .map_err(std::io::Error::other)?;
        assert_eq!(rgba.len(), (w * h * 4) as usize);
        for (px_idx, px) in rgba.chunks_exact(4).enumerate() {
            assert_eq!(
                px[3], 255,
                "non-floating bg_mode={bg_mode} pixel {px_idx} must be opaque"
            );
        }
    }
    Ok(())
}

#[test]
fn hud_batches_clamp_scissor_skip_empty_and_toggle_frosted_backdrop() -> TestResult {
    let Some(mut renderer) = try_headless_renderer() else {
        return Ok(());
    };
    let red_panel = HudInstance {
        rect: [0.0, 0.0, 32.0, 32.0],
        uv_rect: [0.0, 0.0, 0.0, 0.0],
        fill: [1.0, 0.0, 0.0, 1.0],
        border: [0.0, 0.0, 0.0, 0.0],
        params: [0.0, 0.0, 0.0, 0.0],
    };
    let green_panel = HudInstance {
        fill: [0.0, 1.0, 0.0, 1.0],
        ..red_panel
    };
    let batches = [
        HudBatch {
            scissor: None,
            instances: Vec::new(),
        },
        HudBatch {
            scissor: Some([10, 10, 0, 10]),
            instances: vec![green_panel],
        },
        HudBatch {
            scissor: Some([100, 100, 20, 20]),
            instances: vec![green_panel],
        },
        HudBatch {
            scissor: Some([16, 16, u32::MAX, u32::MAX]),
            instances: vec![red_panel],
        },
    ];
    let mut frame = empty_frame(32, 32, true, 1.0);
    frame.hud_batches = &batches;
    let rgba = renderer
        .render_offscreen_rgba(&frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(rgba.len(), 32 * 32 * 4);

    let px = |x: usize, y: usize| -> [u8; 4] {
        let i = (y * 32 + x) * 4;
        [rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]]
    };
    // Outside the clamped scissor [16, 16, 16, 16] remains transparent.
    assert_eq!(px(4, 4)[3], 0);
    // Inside the clamped scissor renders solid red; zero-area and out-of-bounds green batches skipped.
    let inside = px(24, 24);
    assert!(inside[0] >= 250, "expected red inside scissor, got {inside:?}");
    assert!(inside[1] <= 5, "unexpected green leak: {inside:?}");
    assert_eq!(inside[3], 255);

    // Exercise Pass 3 (frosted backdrop blur) when kind-0 requests uv_rect[0] > 0.01.
    let frosted = [HudBatch {
        scissor: None,
        instances: vec![HudInstance {
            uv_rect: [0.9, 0.0, 0.0, 0.0],
            fill: [0.1, 0.2, 0.3, 0.8],
            ..red_panel
        }],
    }];
    let mut frosted_frame = empty_frame(32, 32, false, 0.0);
    frosted_frame.hud_batches = &frosted;
    let frosted_rgba = renderer
        .render_offscreen_rgba(&frosted_frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(frosted_rgba.len(), 32 * 32 * 4);
    Ok(())
}

#[test]
fn draw_classification_sorting_extra_meshes_and_max_draws_cap_do_not_panic() -> TestResult {
    let Some(mut renderer) = try_headless_renderer() else {
        return Ok(());
    };
    let mut both_add_and_two_pass =
        DrawCall::additive_emissive(MeshId::Sphere, Mat4::IDENTITY, [0.4, 0.7, 1.0], 1.0, 0.4);
    both_add_and_two_pass.two_pass_glass = true;

    let mut nan_sort = DrawCall::glass(
        MeshId::Quad,
        Mat4::translate(Vec3::new(0.0, 0.0, -1.0)),
        [0.5, 0.8, 1.0],
        0.3,
        [0.8, 0.9, 1.0],
        0.4,
    );
    nan_sort.sort_depth = f32::NAN;

    let mut draws = vec![
        DrawCall::pbr(MeshId::Sphere, Mat4::IDENTITY, [0.6, 0.6, 0.7], 0.8, 0.25)
            .with_point_light([0.2, 0.8, 1.0], 1.0, 3.0)
            .with_cast_shadow(true),
        DrawCall::pbr(
            MeshId::Quad,
            Mat4::translate(Vec3::new(1.0, 0.0, 0.0)),
            [0.4, 0.4, 0.4],
            0.2,
            0.6,
        )
        .with_point_light([1.0, 0.0, 0.0], f32::NAN, 2.0),
        DrawCall::pbr(
            MeshId::Quad,
            Mat4::translate(Vec3::new(-1.0, 0.0, 0.0)),
            [0.4, 0.4, 0.4],
            0.2,
            0.6,
        )
        .with_point_light([0.1, 0.9, 0.7], 2.5, 4.0),
        DrawCall::chamber_floor(Mat4::translate(Vec3::new(0.0, -1.0, 0.0)), [0.2, 0.2, 0.2], 0.4),
        DrawCall::thick_glass(
            MeshId::ShieldGlass,
            Mat4::translate(Vec3::new(0.0, 0.0, 0.5)),
            [0.4, 0.7, 0.9],
            0.3,
            [0.8, 0.9, 1.0],
            0.6,
        ),
        both_add_and_two_pass,
        nan_sort,
    ];
    // Exceed MAX_DRAWS (768) to confirm extra draws are capped without panic.
    for _ in 0..770 {
        draws.push(DrawCall::pbr(
            MeshId::Quad,
            Mat4::translate(Vec3::new(0.0, 0.0, -5.0)),
            [0.1, 0.1, 0.1],
            0.0,
            0.9,
        ));
    }

    let extra_meshes = vec![
        (
            MeshData::default(),
            DrawCall::pbr(MeshId::Quad, Mat4::IDENTITY, [1.0, 0.0, 0.0], 0.0, 0.5),
        ),
        (
            unit_triangle(),
            DrawCall::pbr(
                MeshId::Quad,
                Mat4::translate(Vec3::new(0.0, 0.0, -0.5)),
                [0.2, 0.8, 0.4],
                0.0,
                0.5,
            ),
        ),
        (
            unit_triangle(),
            DrawCall::glass(
                MeshId::Quad,
                Mat4::translate(Vec3::new(0.0, 0.0, 0.2)),
                [0.2, 0.5, 0.9],
                0.4,
                [0.8, 0.9, 1.0],
                0.3,
            ),
        ),
    ];

    let mut frame = empty_frame(16, 16, false, 0.0);
    frame.draws = &draws;
    frame.extra_meshes = &extra_meshes;
    let rgba = renderer
        .render_offscreen_rgba(&frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(rgba.len(), 16 * 16 * 4);
    assert!(rgba.chunks_exact(4).all(|px| px[3] == 255));

    // Confirm device() and queue() accessors work and same-size target reuse succeeds.
    let _ = (renderer.device(), renderer.queue());
    let rgba_repeat = renderer
        .render_offscreen_rgba(&frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(rgba_repeat.len(), 16 * 16 * 4);
    Ok(())
}

#[test]
fn straight_alpha_output_runs_unpremultiply_pass() -> TestResult {
    let Some(mut renderer) = try_headless_renderer() else {
        return Ok(());
    };
    renderer.set_straight_alpha_output(true);
    let batches = [HudBatch {
        scissor: None,
        instances: vec![HudInstance {
            rect: [8.0, 8.0, 16.0, 16.0],
            uv_rect: [0.0, 0.0, 0.0, 0.0],
            fill: [1.0, 0.0, 0.0, 0.5],
            border: [0.0, 0.0, 0.0, 0.0],
            params: [0.0, 0.0, 0.0, 0.0],
        }],
    }];
    let mut frame = empty_frame(32, 32, true, 1.0);
    frame.hud_batches = &batches;
    let rgba = renderer
        .render_offscreen_rgba(&frame)
        .map_err(std::io::Error::other)?;
    assert_eq!(rgba.len(), 32 * 32 * 4);
    assert_eq!(rgba[3], 0);
    let idx = (16 * 32 + 16) * 4;
    let center = [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]];
    assert!(center[0] >= 245, "expected unpremultiplied red, got {center:?}");
    assert!(center[1] <= 5 && center[2] <= 5, "unexpected color bleed: {center:?}");
    assert!(
        (120..=136).contains(&center[3]),
        "expected ~0.5 alpha, got {center:?}"
    );
    Ok(())
}
