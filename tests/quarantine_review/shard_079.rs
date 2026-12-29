use crate::common::TestResult;
use malo_ui::engine::math::{Mat4, Vec3};
use malo_ui::engine::mesh::{MeshData, Vertex};
use malo_ui::engine::renderer::{DrawCall, MeshId, SceneFrame};
use malo_ui::engine::{GpuContext, SurfaceIntent, negotiate_surface};

fn bare_frame<'a>(width: u32, height: u32) -> SceneFrame<'a> {
    SceneFrame {
        width,
        height,
        time_secs: 0.0,
        bg_mode: 0.0,
        floating: false,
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

/// QUARANTINE: crates/malo-ui/src/engine/renderer.rs:2489 | draws beyond MAX_DRAWS (768) are silently dropped without error or warning | Should draws beyond MAX_DRAWS continue to be silently dropped or return an error/warning/grow dynamically?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether MAX_DRAWS=768 silent truncation is intentional"]
fn draws_beyond_max_draws_truncation_policy() -> TestResult {
    let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    let mut renderer = gpu.into_renderer(setup.format);
    let draws: Vec<DrawCall> = (0..800)
        .map(|_| DrawCall::pbr(MeshId::Quad, Mat4::IDENTITY, [0.5, 0.5, 0.5], 0.0, 0.5))
        .collect();
    let mut frame = bare_frame(16, 16);
    frame.draws = &draws;
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(res.is_ok());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/engine/renderer.rs:2371 | dynamic point light scan inspects only frame.draws (skipping frame.extra_meshes) and keeps only the single highest intensity > 0 (first wins on ties) | Should extra_meshes participate in dynamic point-light selection or remain excluded?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether extra_meshes should be excluded from point light selection"]
fn extra_meshes_point_light_exclusion_policy() -> TestResult {
    let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    let mut renderer = gpu.into_renderer(setup.format);
    let tri = MeshData {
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
    };
    let extra = [(
        tri,
        DrawCall::pbr(MeshId::Quad, Mat4::IDENTITY, [0.5, 0.5, 0.5], 0.0, 0.5)
            .with_point_light([1.0, 1.0, 1.0], 5.0, 6.0),
    )];
    let mut frame = bare_frame(16, 16);
    frame.extra_meshes = &extra;
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(res.is_ok());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/engine/renderer.rs:2602 | shadow pass iterates all draw_records including transparent draws whenever cast_shadow is true | Should transparent draws automatically be skipped in the opaque depth shadow pass?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether transparent draws with cast_shadow=true should cast opaque shadows"]
fn transparent_draw_shadow_casting_policy() -> TestResult {
    let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    let mut renderer = gpu.into_renderer(setup.format);
    let draws = [DrawCall::glass(
        MeshId::Sphere,
        Mat4::IDENTITY,
        [0.4, 0.8, 1.0],
        0.2,
        [0.9, 0.9, 1.0],
        0.5,
    )
    .with_cast_shadow(true)];
    let mut frame = bare_frame(16, 16);
    frame.draws = &draws;
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(res.is_ok());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/engine/renderer.rs:2875 | render_offscreen_rgba clamps zero width/height silently to 1x1 instead of returning Err | Should zero dimensions keep clamping to 1x1 or return an error?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether zero offscreen dimensions should clamp to 1x1 or return Err"]
fn render_offscreen_zero_dimensions_policy() -> TestResult {
    let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
    let backend = gpu.adapter.get_info().backend;
    let setup = negotiate_surface(&[], &[], backend, SurfaceIntent::default());
    let mut renderer = gpu.into_renderer(setup.format);
    let frame = bare_frame(0, 0);
    let res = renderer.render_offscreen_rgba(&frame);
    assert!(res.is_ok());
    Ok(())
}
