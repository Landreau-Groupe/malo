use crate::common::TestResult;
use malo_ui::engine::math::{Mat4, Vec3};
use malo_ui::engine::renderer::{SceneFrame, SpatialRenderer};
use malo_ui::engine::{GpuContext, SurfaceIntent, negotiate_surface};

fn headless_renderer() -> Result<SpatialRenderer, Box<dyn std::error::Error>> {
    let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    Ok(gpu.into_renderer(setup.format))
}

fn bare_frame<'a>(width: u32, height: u32) -> SceneFrame<'a> {
    SceneFrame {
        width,
        height,
        time_secs: 0.0,
        bg_mode: 1.0,
        floating: true,
        bg_yaw: 0.0,
        bg_pitch: 0.0,
        alert_mix: 0.0,
        cam_pos: Vec3::new(0.0, 0.0, 4.0),
        view_proj: Mat4::IDENTITY,
        draws: &[],
        extra_meshes: &[],
        hud_batches: &[],
    }
}

/// HARDENING-ID: shard_079-H01 | RISK: Panic | TARGET: crates/malo-ui/src/engine/renderer.rs:2877 SpatialRenderer::render_offscreen_rgba
#[test]
fn render_offscreen_rgba_rejects_oversized_dimensions_without_panic() -> TestResult {
    let mut renderer = headless_renderer()?;
    let oversized = renderer
        .device()
        .limits()
        .max_texture_dimension_2d
        .saturating_add(1);
    let frame = bare_frame(oversized, 1);
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(
        res.is_err(),
        "expected Err for width={oversized} exceeding max_texture_dimension_2d, got Ok"
    );
    Ok(())
}

/// HARDENING-ID: shard_079-H02 | RISK: Overflow | TARGET: crates/malo-ui/src/engine/renderer.rs:2893 SpatialRenderer::render_offscreen_rgba
#[test]
fn render_offscreen_rgba_rejects_u32_max_width_overflow() -> TestResult {
    let mut renderer = headless_renderer()?;
    let frame = bare_frame(u32::MAX, 1);
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(
        res.is_err(),
        "expected Err for width=u32::MAX (overflows w * 4 and exceeds GPU limits), got Ok"
    );
    Ok(())
}
