use std::fs;
use std::mem::{align_of, offset_of, size_of};

use malo_ui::engine::mesh::Vertex;
use malo_ui::engine::renderer::SpatialRenderer;
use malo_ui::engine::text::TextEngine;

use crate::common::{TestResult, repo_root};

fn read_repo_file(rel: &str) -> Result<String, std::io::Error> {
    fs::read_to_string(repo_root().join(rel))
}

fn section_between<'a>(
    src: &'a str,
    start_marker: &str,
    end_marker: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    let start = src
        .find(start_marker)
        .ok_or_else(|| format!("missing start marker: {start_marker}"))?;
    let rest = src
        .get(start..)
        .ok_or_else(|| format!("invalid slice offset for: {start_marker}"))?;
    let end = rest
        .find(end_marker)
        .ok_or_else(|| format!("missing end marker: {end_marker}"))?;
    rest.get(..end)
        .ok_or_else(|| format!("invalid end offset for: {end_marker}").into())
}

#[test]
fn spatial_renderer_exposes_public_text_engine_field() {
    let _accessor: fn(&SpatialRenderer) -> &TextEngine = |renderer| &renderer.text;
}

#[test]
fn vertex_struct_matches_renderer_vertex_layout_and_wgsl_inputs() -> TestResult {
    assert_eq!(size_of::<Vertex>(), 36);
    assert_eq!(align_of::<Vertex>(), 4);
    assert_eq!(offset_of!(Vertex, pos), 0);
    assert_eq!(offset_of!(Vertex, normal), 12);
    assert_eq!(offset_of!(Vertex, uv), 24);
    assert_eq!(offset_of!(Vertex, ao), 32);

    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    let layout_fn = section_between(
        &renderer,
        "fn vertex_layout() -> wgpu::VertexBufferLayout<'static> {",
        "fn scene_pipeline(",
    )?;
    for expected in [
        "offset: 0,",
        "shader_location: 0,",
        "format: wgpu::VertexFormat::Float32x3,",
        "offset: 12,",
        "shader_location: 1,",
        "offset: 24,",
        "shader_location: 2,",
        "format: wgpu::VertexFormat::Float32x2,",
        "offset: 32,",
        "shader_location: 3,",
        "format: wgpu::VertexFormat::Float32,",
        "array_stride: size_of::<Vertex>() as u64,",
        "step_mode: wgpu::VertexStepMode::Vertex,",
    ] {
        assert!(
            layout_fn.contains(expected),
            "vertex_layout missing `{expected}`"
        );
    }

    let wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/scene.wgsl")?;
    let vs_in = section_between(&wgsl, "struct VsIn {", "struct VsOut {")?;
    for expected in [
        "@location(0) pos: vec3<f32>,",
        "@location(1) normal: vec3<f32>,",
        "@location(2) uv: vec2<f32>,",
        "@location(3) ao: f32,",
    ] {
        assert!(vs_in.contains(expected), "VsIn missing `{expected}`");
    }
    Ok(())
}

#[test]
fn build_meshes_populates_all_38_mesh_id_variants_uniquely() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    assert!(renderer.contains("const COUNT: usize = 38;"));

    let body = section_between(
        &renderer,
        "fn build_meshes(device: &wgpu::Device) -> Vec<Option<GpuMesh>> {",
        "fn vertex_layout()",
    )?;
    assert!(body.contains("let specs: [(MeshId, MeshData, &str); MeshId::COUNT] = ["));

    let variants = [
        "ChamberRotunda",
        "ChamberFloor",
        "ChamberOculus",
        "VolumetricCone",
        "ShieldFrame",
        "ShieldGlass",
        "ShieldChevron",
        "HaloBand",
        "TorusThin",
        "CountdownRing",
        "GaugeArcRibbon",
        "GlassMembrane",
        "MembraneClamp",
        "LeftSweepRibbon",
        "LeftSweepRailTop",
        "LeftSweepRailBot",
        "VaultPetal",
        "VaultPetalLiner",
        "VaultPolarCap",
        "VaultHingeRing",
        "SecretShard",
        "SshCapsule",
        "SshLid",
        "ProdShieldGlass",
        "HexPrism",
        "Sphere",
        "AuraSphere",
        "CapsuleCrown",
        "DecisionRibbon",
        "DecisionRibbonRail",
        "JawClampArc",
        "JawInlay",
        "JawShoulder",
        "JawStrut",
        "BoltSocket",
        "JawBolt",
        "JawStatusRing",
        "Quad",
    ];
    assert_eq!(variants.len(), 38);
    for variant in variants {
        let token = format!("MeshId::{variant},");
        assert_eq!(
            body.matches(&token).count(),
            1,
            "expected exactly one build_meshes entry for `{token}`"
        );
    }
    Ok(())
}

#[test]
fn pooled_mesh_and_texture_helpers_preserve_safety_guards() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;

    let upload_fn = section_between(&renderer, "fn upload_pooled_mesh(", "struct RenderTargets {")?;
    assert!(upload_fn.contains("let index_count = u32::try_from(data.indices.len()).unwrap_or(0);"));
    assert!(upload_fn.contains("slot.vcap = v_need.next_power_of_two().max(4096);"));
    assert!(upload_fn.contains("slot.icap = i_need.next_power_of_two().max(4096);"));
    assert!(upload_fn.contains("let vcap = (vbytes.len() as u64).next_power_of_two().max(4096);"));
    assert!(upload_fn.contains("let icap = (ibytes.len() as u64).next_power_of_two().max(4096);"));
    assert_eq!(upload_fn.matches("if !vbytes.is_empty() {").count(), 2);
    assert_eq!(upload_fn.matches("if !ibytes.is_empty() {").count(), 2);

    let tex_fn = section_between(&renderer, "fn create_tex_2d(", "fn build_meshes(")?;
    for expected in [
        "width: w.max(1),",
        "height: h.max(1),",
        "depth_or_array_layers: 1,",
        "mip_level_count: 1,",
        "dimension: wgpu::TextureDimension::D2,",
        "create_tex_2d(device, w, h, sample_count, HDR_FORMAT, usage, label)",
    ] {
        assert!(tex_fn.contains(expected), "texture helper missing `{expected}`");
    }
    Ok(())
}

#[test]
fn scene_pipeline_preserves_hdr_depth_and_shader_entry_points() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    let pipe_fn = section_between(&renderer, "fn scene_pipeline(", "impl SpatialRenderer {")?;
    for expected in [
        "entry_point: Some(\"vs_main\"),",
        "entry_point: Some(frag_entry),",
        "format: HDR_FORMAT,",
        "topology: wgpu::PrimitiveTopology::TriangleList,",
        "format: DEPTH_FORMAT,",
        "depth_write_enabled: Some(depth_write),",
        "depth_compare: Some(wgpu::CompareFunction::LessEqual),",
        "alpha_to_coverage_enabled: false,",
    ] {
        assert!(
            pipe_fn.contains(expected),
            "scene_pipeline missing `{expected}`"
        );
    }

    let wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/scene.wgsl")?;
    for entry in ["fn vs_main(", "fn fs_opaque(", "fn fs_glass("] {
        assert!(wgsl.contains(entry), "scene.wgsl missing `{entry}`");
    }
    Ok(())
}
