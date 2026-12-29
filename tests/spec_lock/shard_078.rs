use std::fs;
use std::mem::{align_of, offset_of, size_of};

use malo_ui::engine::math::{Mat4, Vec3};
use malo_ui::engine::renderer::{HudBatch, HudInstance, SceneFrame, SpatialRenderer};
use malo_ui::engine::text::{FontStyle, TextEngine};

use crate::common::{TestResult, repo_root};

#[test]
fn hud_instance_abi_matches_pipeline_vertex_layout() -> TestResult {
    assert_eq!(size_of::<HudInstance>(), 80);
    assert_eq!(align_of::<HudInstance>(), 4);
    assert_eq!(offset_of!(HudInstance, rect), 0);
    assert_eq!(offset_of!(HudInstance, uv_rect), 16);
    assert_eq!(offset_of!(HudInstance, fill), 32);
    assert_eq!(offset_of!(HudInstance, border), 48);
    assert_eq!(offset_of!(HudInstance, params), 64);

    let renderer_src = fs::read_to_string(
        repo_root()
            .join("crates")
            .join("malo-ui")
            .join("src")
            .join("engine")
            .join("renderer.rs"),
    )?;
    assert!(renderer_src.contains("array_stride: size_of::<HudInstance>() as u64"));
    assert!(renderer_src.contains("step_mode: wgpu::VertexStepMode::Instance"));
    for (loc, off) in [(0, 0), (1, 16), (2, 32), (3, 48), (4, 64)] {
        let needle = format!(
            "offset: {off},\n                            shader_location: {loc},\n                            format: wgpu::VertexFormat::Float32x4,"
        );
        assert!(
            renderer_src.contains(&needle),
            "missing HudInstance attribute location {loc} at offset {off}"
        );
    }
    Ok(())
}

#[test]
fn spatial_renderer_pub_api_signatures_locked() {
    let _: fn(&mut SpatialRenderer, bool) = SpatialRenderer::set_straight_alpha_output;
    let _: fn(&SpatialRenderer) -> u32 = SpatialRenderer::msaa_samples;
    let _: fn(&SpatialRenderer) -> bool = SpatialRenderer::is_software_renderer;
    let _: fn(&mut SpatialRenderer, &SceneFrame<'_>) -> Result<Vec<u8>, String> =
        SpatialRenderer::render_offscreen_rgba;
    let _ = SpatialRenderer::render_to_view;
    let _ = SpatialRenderer::target_format;
    let _ = SpatialRenderer::device;
    let _ = SpatialRenderer::queue;

    let batch = HudBatch {
        scissor: Some([10, 20, 300, 120]),
        instances: vec![HudInstance::default()],
    };
    let batches = [batch];
    let frame = SceneFrame {
        width: 1280,
        height: 800,
        time_secs: 1.4,
        bg_mode: 0.0,
        floating: false,
        bg_yaw: 0.0,
        bg_pitch: 0.0,
        alert_mix: 0.0,
        cam_pos: Vec3::new(0.0, 1.0, 5.0),
        view_proj: Mat4::IDENTITY,
        draws: &[],
        extra_meshes: &[],
        hud_batches: &batches,
    };
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 800);
    assert_eq!(frame.hud_batches.len(), 1);
    assert_eq!(
        frame.hud_batches.first().map(|b| b.instances.len()),
        Some(1)
    );
}

#[test]
fn text_engine_atlas_matches_hud_upload_contract() {
    let mut text = TextEngine::new();
    assert_eq!(text.atlas_size, 2048);
    let stride = text.atlas_size as usize;
    assert_eq!(text.atlas_bytes().len(), stride * stride);
    assert_eq!(text.take_dirty_rows(), None);

    // Manual dirty flag falls back to uploading the full atlas height.
    text.dirty = true;
    assert_eq!(text.take_dirty_rows(), Some((0, text.atlas_size)));
    assert_eq!(text.take_dirty_rows(), None);

    // When a system font is present, rasterizing marks a valid row slice inside atlas_bytes().
    let _ = text.glyph(FontStyle::Regular, 'É', 14.0);
    if let Some((y_min, y_max)) = text.take_dirty_rows() {
        let rows = y_max.saturating_sub(y_min);
        assert!(rows > 0);
        assert!(y_max <= text.atlas_size);
        let start = y_min as usize * stride;
        let end = y_max as usize * stride;
        assert!(text.atlas_bytes().get(start..end).is_some());
        assert_eq!(text.take_dirty_rows(), None);
    }
}

#[test]
fn render_to_view_lighting_and_shadow_frustum_math_is_valid() {
    let rim_dir = Vec3::new(0.76, 0.40, -0.50).normalize();
    assert!((rim_dir.length() - 1.0).abs() < 1.0e-5);
    assert!(rim_dir.x.is_finite() && rim_dir.y.is_finite() && rim_dir.z.is_finite());

    let cases = [
        (
            Vec3::new(-0.28, 0.86, 0.42).normalize(),
            Vec3::new(-2.2, 8.2, 3.6),
            Vec3::new(0.0, -0.5, -0.3),
            Mat4::orthographic(-6.6, 6.6, -5.2, 5.2, 1.0, 18.0),
            1.0_f32,
            18.0_f32,
        ),
        (
            Vec3::new(-0.34, 0.72, 0.60).normalize(),
            Vec3::new(-1.4, 3.8, 3.4),
            Vec3::ZERO,
            Mat4::orthographic(-3.2, 3.2, -3.2, 3.2, 0.5, 11.0),
            0.5_f32,
            11.0_f32,
        ),
    ];

    for (key_dir, eye, target, proj, z_near, z_far) in cases {
        assert!((key_dir.length() - 1.0).abs() < 1.0e-5);
        assert!(proj.transform_point(Vec3::new(0.0, 0.0, -z_near)).z.abs() < 1.0e-5);
        assert!((proj.transform_point(Vec3::new(0.0, 0.0, -z_far)).z - 1.0).abs() < 1.0e-5);

        let lv = Mat4::look_at(eye, target, Vec3::UP);
        let lvp = proj.mul(lv);
        for col in lvp.cols {
            for v in col {
                assert!(v.is_finite());
            }
        }
        let ndc = lvp.transform_point(target);
        assert!(ndc.x.abs() < 1.0e-4 && ndc.y.abs() < 1.0e-4);
        assert!(ndc.z > 0.0 && ndc.z < 1.0);
    }
}

#[test]
fn renderer_pipeline_shader_bindings_and_targets_match_wgsl() -> TestResult {
    let eng_dir = repo_root()
        .join("crates")
        .join("malo-ui")
        .join("src")
        .join("engine");
    let renderer_src = fs::read_to_string(eng_dir.join("renderer.rs"))?;
    let bloom_wgsl = fs::read_to_string(eng_dir.join("shaders").join("bloom.wgsl"))?;
    let hud_wgsl = fs::read_to_string(eng_dir.join("shaders").join("hud.wgsl"))?;
    let bg_wgsl = fs::read_to_string(eng_dir.join("shaders").join("bg.wgsl"))?;

    // Composite, backdrop seed, and HUD pipeline contracts (renderer.rs:1771..=2368).
    assert!(renderer_src.contains("make_comp_pipe(\"fs_composite\", target_format, \"comp_pipeline\")"));
    assert!(renderer_src.contains("\"fs_backdrop_seed\""));
    assert!(renderer_src.contains("BACKDROP_FORMAT"));
    assert!(renderer_src.contains("format: wgpu::TextureFormat::R8Unorm"));
    assert!(renderer_src.contains("blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING)"));
    assert!(renderer_src.contains("let hud_inst_cap = 8192_usize;"));

    // Straight-alpha toggle invalidates cached RenderTargets.
    assert!(renderer_src.contains("self.straight_alpha = straight;\n            self.targets = None;"));

    // ensure_targets lower-bound clamping, quarter-res dimensions, and post-process UBO constants.
    assert!(renderer_src.contains("let w = width.max(1);"));
    assert!(renderer_src.contains("let h = height.max(1);"));
    assert!(renderer_src.contains("let qw = (w / 4).max(1);"));
    assert!(renderer_src.contains("let qh = (h / 4).max(1);"));
    assert!(renderer_src.contains("dir_params: [1.0 / wf, 1.0 / hf, 0.94, 0.0]"));
    assert!(renderer_src.contains("dir_params: [0.90 / qwf, 0.0, 1.0, 0.0]"));
    assert!(renderer_src.contains("dir_params: [0.0, 0.90 / qhf, 1.0, 0.0]"));
    assert!(renderer_src.contains("dir_params: [1.35 / qwf, 0.0, 1.0, 0.0]"));
    assert!(renderer_src.contains("dir_params: [0.0, 1.35 / qhf, 1.0, 0.0]"));

    // WGSL entry points and bindings expected by the pipelines.
    for entry in [
        "fn fs_composite(",
        "fn fs_backdrop_seed(",
        "fn fs_bright(",
        "fn fs_blur(",
        "fn fs_unpremultiply(",
    ] {
        assert!(bloom_wgsl.contains(entry), "missing {entry} in bloom.wgsl");
    }
    for needle in [
        "fn vs_main(",
        "fn fs_main(",
        "@binding(0)",
        "@binding(1)",
        "@binding(2)",
        "@binding(3)",
        "@location(0) rect:",
        "@location(1) uv_rect:",
        "@location(2) fill:",
        "@location(3) border:",
        "@location(4) params:",
    ] {
        assert!(hud_wgsl.contains(needle), "missing {needle} in hud.wgsl");
    }
    for needle in ["struct BgUniform", "resolution_time", "camera_misc"] {
        assert!(bg_wgsl.contains(needle), "missing {needle} in bg.wgsl");
    }
    Ok(())
}
