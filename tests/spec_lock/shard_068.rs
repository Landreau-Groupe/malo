use malo_ui::engine::ibl::StudioMaps;

use crate::common::{TestResult, repo_root};

#[test]
fn studio_maps_layout_entries_lock_bindings_5_6_7_contract() {
    let entries = StudioMaps::layout_entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].binding, 5);
    assert_eq!(entries[1].binding, 6);
    assert_eq!(entries[2].binding, 7);

    for entry in &entries {
        assert!(entry.count.is_none());
        let vis = format!("{:?}", entry.visibility);
        assert!(vis.contains("FRAGMENT"), "unexpected visibility: {vis}");
        assert!(!vis.contains("VERTEX"), "unexpected visibility: {vis}");
        assert!(!vis.contains("COMPUTE"), "unexpected visibility: {vis}");
    }
    assert_eq!(entries[0].visibility, entries[1].visibility);
    assert_eq!(entries[1].visibility, entries[2].visibility);

    // Bindings 5 (studio_tex) and 7 (grain_tex) share the same 2D filterable float texture type.
    assert_eq!(entries[0].ty, entries[2].ty);
    let tex_ty = format!("{:?}", entries[0].ty);
    assert!(
        tex_ty.contains("Texture"),
        "unexpected binding 5 type: {tex_ty}"
    );
    assert!(
        tex_ty.contains("Float"),
        "unexpected binding 5 type: {tex_ty}"
    );
    assert!(
        tex_ty.contains("filterable: true"),
        "unexpected binding 5 type: {tex_ty}"
    );
    assert!(
        tex_ty.contains("D2"),
        "unexpected binding 5 type: {tex_ty}"
    );
    assert!(
        tex_ty.contains("multisampled: false"),
        "unexpected binding 5 type: {tex_ty}"
    );

    // Binding 6 (studio_sampler) is a filtering sampler.
    let samp_ty = format!("{:?}", entries[1].ty);
    assert!(
        samp_ty.contains("Sampler(Filtering)"),
        "unexpected binding 6 type: {samp_ty}"
    );
}

#[test]
fn ibl_studio_and_grain_contract_matches_scene_wgsl_and_renderer() -> TestResult {
    let root = repo_root();
    let ibl_src = std::fs::read_to_string(root.join("crates/malo-ui/src/engine/ibl.rs"))?;
    let wgsl_src =
        std::fs::read_to_string(root.join("crates/malo-ui/src/engine/shaders/scene.wgsl"))?;
    let renderer_src =
        std::fs::read_to_string(root.join("crates/malo-ui/src/engine/renderer.rs"))?;

    // Dimensions, mip counts, formats, and shared sampler configuration in ibl.rs.
    for needle in [
        "const STUDIO_WIDTH: u32 = 256;",
        "const STUDIO_HEIGHT: u32 = 128;",
        "const STUDIO_LEVELS: u32 = 5;",
        "const GRAIN_SIZE: u32 = 256;",
        "const GRAIN_LEVELS: u32 = 7;",
        "fn studio_boxes() -> [Softbox; 6]",
        "\"studio_tex\"",
        "\"grain_tex\"",
        "label: Some(\"studio_sampler\")",
        "wgpu::TextureFormat::Rgba16Float",
        "wgpu::TextureFormat::Rgba8Unorm",
        "wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST",
        "address_mode_u: wgpu::AddressMode::Repeat",
        "address_mode_v: wgpu::AddressMode::Repeat",
        "mag_filter: wgpu::FilterMode::Linear",
        "min_filter: wgpu::FilterMode::Linear",
        "mipmap_filter: wgpu::MipmapFilterMode::Linear",
    ] {
        assert!(
            ibl_src.contains(needle),
            "ibl.rs missing expected contract fragment: {needle}"
        );
    }

    // Shader bindings 5..=7 and pole/lod constants must match STUDIO_HEIGHT=128 and STUDIO_LEVELS=5.
    for needle in [
        "@group(0) @binding(5)",
        "var studio_tex: texture_2d<f32>;",
        "@group(0) @binding(6)",
        "var studio_samp: sampler;",
        "@group(0) @binding(7)",
        "var grain_tex: texture_2d<f32>;",
        "let lod = clamp(roughness, 0.0, 1.0) * 4.0;",
        "let pole = exp2(ceil(lod)) / 256.0;",
    ] {
        assert!(
            wgsl_src.contains(needle),
            "scene.wgsl missing expected IBL contract fragment: {needle}"
        );
    }

    // Renderer wires both layout and bind entries from StudioMaps.
    assert!(renderer_src.contains("StudioMaps::layout_entries()"));
    assert!(renderer_src.contains("studio.bind_entries()"));

    Ok(())
}
