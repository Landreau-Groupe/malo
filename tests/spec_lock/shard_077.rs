use std::fs;

use crate::common::{TestResult, repo_root};

fn read_repo_file(rel: &str) -> Result<String, std::io::Error> {
    fs::read_to_string(repo_root().join(rel))
}

fn slice_between<'a>(
    src: &'a str,
    start_marker: &str,
    end_marker: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    let start = src
        .find(start_marker)
        .ok_or_else(|| format!("missing start marker: {start_marker}"))?;
    let tail = src
        .get(start..)
        .ok_or_else(|| format!("invalid slice start for: {start_marker}"))?;
    let end = tail
        .find(end_marker)
        .ok_or_else(|| format!("missing end marker: {end_marker}"))?;
    tail.get(..end)
        .ok_or_else(|| format!("invalid slice end for: {end_marker}").into())
}

fn compact(src: &str) -> String {
    src.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn spatial_renderer_constructor_constants_and_getters_locked() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;

    for expected in [
        "const HDR_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba16Float;",
        "const BACKDROP_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8Unorm;",
        "const DEPTH_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Depth32Float;",
        "const SHADOW_SIZE_HW: u32 = 1024;",
        "const SHADOW_SIZE_SW: u32 = 512;",
        "const DRAW_ALIGN: u64 = 256;",
        "const MAX_DRAWS: usize = 768;",
    ] {
        assert!(
            renderer.contains(expected),
            "expected renderer constant missing: {expected}"
        );
    }

    let impl_slice = slice_between(
        &renderer,
        "impl SpatialRenderer {",
        "pub fn set_straight_alpha_output(",
    )?;
    let compacted = compact(impl_slice);

    for expected in [
        "pubfntarget_format(&self)->wgpu::TextureFormat{self.target_format}",
        "pubfnmsaa_samples(&self)->u32{self.msaa_samples}",
        "pubfnis_software_renderer(&self)->bool{self.software_renderer}",
        "Self::new_with_tier(device,queue,target_format,msaa_samples,false)",
        "letencode_srgb_manually=!target_format.is_srgb();",
        "letmsaa_samples=ifmsaa_samples>=4{4}else{1};",
        "letshadow_size=ifsoftware_renderer{SHADOW_SIZE_SW}else{SHADOW_SIZE_HW};",
    ] {
        assert!(
            compacted.contains(expected),
            "expected SpatialRenderer constructor/getter invariant missing: {expected}"
        );
    }

    Ok(())
}

#[test]
fn spatial_renderer_pipeline_entry_points_match_wgsl_shaders() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    let bg_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let scene_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/scene.wgsl")?;
    let bloom_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?;

    let ctor = compact(slice_between(
        &renderer,
        "pub fn new_with_tier(",
        "pub fn set_straight_alpha_output(",
    )?);

    assert!(bg_wgsl.contains("fn vs_main("));
    assert!(bg_wgsl.contains("fn fs_main("));
    assert!(scene_wgsl.contains("fn vs_shadow("));
    assert!(scene_wgsl.contains("fn vs_main("));
    assert!(scene_wgsl.contains("fn fs_opaque("));
    assert!(scene_wgsl.contains("fn fs_glass("));
    assert!(bloom_wgsl.contains("fn vs_fullscreen("));
    assert!(bloom_wgsl.contains("fn fs_bright("));
    assert!(bloom_wgsl.contains("fn fs_blur("));
    assert!(bloom_wgsl.contains("fn fs_unpremultiply("));

    for expected in [
        "entry_point:Some(\"vs_main\")",
        "entry_point:Some(\"fs_main\")",
        "entry_point:Some(\"vs_shadow\")",
        "entry_point:Some(\"vs_fullscreen\")",
        "letscene_opaque=scene_pipeline(&device,&scene_shader,&opaque_layout,\"fs_opaque\",wgpu::BlendState::REPLACE,Some(wgpu::Face::Back),true,msaa_samples,\"scene_opaque\",);",
        "letscene_glass_back=scene_pipeline(&device,&scene_shader,&glass_layout,\"fs_glass\",wgpu::BlendState::ALPHA_BLENDING,Some(wgpu::Face::Front),false,msaa_samples,\"scene_glass_back\",);",
        "letscene_glass_front=scene_pipeline(&device,&scene_shader,&glass_layout,\"fs_glass\",wgpu::BlendState::ALPHA_BLENDING,Some(wgpu::Face::Back),false,msaa_samples,\"scene_glass_front\",);",
        "letscene_glass_twosided=scene_pipeline(&device,&scene_shader,&glass_layout,\"fs_glass\",wgpu::BlendState::ALPHA_BLENDING,None,false,msaa_samples,\"scene_glass_twosided\",);",
        "letscene_additive=scene_pipeline(&device,&scene_shader,&glass_layout,\"fs_glass\",additive_blend,Some(wgpu::Face::Back),false,msaa_samples,\"scene_additive\",);",
        "letbloom_bright=make_bloom_pipe(\"fs_bright\",HDR_FORMAT,\"bloom_bright\");",
        "letbloom_blur=make_bloom_pipe(\"fs_blur\",HDR_FORMAT,\"bloom_blur\");",
        "letbackdrop_blur=make_bloom_pipe(\"fs_blur\",BACKDROP_FORMAT,\"backdrop_blur\");",
        "letunpremul_pipeline=make_bloom_pipe(\"fs_unpremultiply\",target_format,\"unpremul_pipeline\");",
    ] {
        assert!(
            ctor.contains(expected),
            "expected pipeline definition missing: {expected}"
        );
    }

    Ok(())
}

#[test]
fn spatial_renderer_bind_group_layouts_shadow_and_blend_contracts_locked() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    let ctor = slice_between(
        &renderer,
        "pub fn new_with_tier(",
        "pub fn set_straight_alpha_output(",
    )?;

    let bg_pipe = compact(slice_between(
        ctor,
        "let bg_pipeline =",
        "// Shadow map texture",
    )?);
    for expected in [
        "format:HDR_FORMAT",
        "blend:Some(wgpu::BlendState::REPLACE)",
        "format:DEPTH_FORMAT",
        "depth_write_enabled:Some(false)",
        "depth_compare:Some(wgpu::CompareFunction::LessEqual)",
        "count:msaa_samples",
    ] {
        assert!(bg_pipe.contains(expected), "bg_pipeline missing {expected}");
    }

    let shadow_section = compact(slice_between(
        ctor,
        "let shadow_tex =",
        "let linear_sampler =",
    )?);
    for expected in [
        "width:shadow_size,height:shadow_size",
        "format:DEPTH_FORMAT",
        "sample_count:1",
        "address_mode_u:wgpu::AddressMode::ClampToEdge",
        "address_mode_v:wgpu::AddressMode::ClampToEdge",
        "compare:Some(wgpu::CompareFunction::LessEqual)",
    ] {
        assert!(
            shadow_section.contains(expected),
            "shadow texture/sampler missing {expected}"
        );
    }

    let draw_section = compact(slice_between(
        ctor,
        "let draw_ubo =",
        "// Shadow-only bind group layout",
    )?);
    for expected in [
        "size:DRAW_ALIGN*MAX_DRAWSasu64",
        "has_dynamic_offset:true",
        "min_binding_size:NonZeroU64::new(size_of::<DrawUniform>()asu64)",
        "offset:0,size:NonZeroU64::new(size_of::<DrawUniform>()asu64)",
    ] {
        assert!(
            draw_section.contains(expected),
            "draw_ubo/draw_bgl missing {expected}"
        );
    }

    let shadow_pipe = compact(slice_between(
        ctor,
        "let shadow_pipeline =",
        "// Opaque scene BGL:",
    )?);
    for expected in [
        "entry_point:Some(\"vs_shadow\")",
        "fragment:None",
        "cull_mode:Some(wgpu::Face::Back)",
        "depth_write_enabled:Some(true)",
        "depth_compare:Some(wgpu::CompareFunction::LessEqual)",
        "constant:2,slope_scale:2.0,clamp:0.0",
    ] {
        assert!(
            shadow_pipe.contains(expected),
            "shadow_pipeline missing {expected}"
        );
    }

    let opaque_bgl = compact(slice_between(
        ctor,
        "let frame_opaque_bgl =",
        "let frame_opaque_bind =",
    )?);
    for present in [
        "binding:0",
        "binding:1",
        "binding:2",
        "studio_tex_entry",
        "studio_samp_entry",
        "grain_tex_entry",
    ] {
        assert!(opaque_bgl.contains(present), "opaque BGL missing {present}");
    }
    assert!(!opaque_bgl.contains("binding:3"));
    assert!(!opaque_bgl.contains("binding:4"));

    let glass_bgl = compact(slice_between(
        ctor,
        "let frame_glass_bgl =",
        "let opaque_layout =",
    )?);
    for present in [
        "binding:0",
        "binding:1",
        "binding:2",
        "binding:3",
        "binding:4",
        "studio_tex_entry",
        "studio_samp_entry",
        "grain_tex_entry",
    ] {
        assert!(glass_bgl.contains(present), "glass BGL missing {present}");
    }

    let additive = compact(slice_between(
        ctor,
        "let additive_blend =",
        "let scene_opaque =",
    )?);
    for expected in [
        "color:wgpu::BlendComponent{src_factor:wgpu::BlendFactor::SrcAlpha,dst_factor:wgpu::BlendFactor::One,operation:wgpu::BlendOperation::Add,}",
        "src_factor:wgpu::BlendFactor::One,dst_factor:wgpu::BlendFactor::OneMinusSrcAlpha,operation:wgpu::BlendOperation::Add",
    ] {
        assert!(
            additive.contains(expected),
            "additive_blend missing {expected}"
        );
    }

    let bloom_bgl = compact(slice_between(ctor, "let bloom_bgl =", "let bloom_layout =")?);
    for present in ["binding:0", "binding:1", "binding:2"] {
        assert!(bloom_bgl.contains(present), "bloom BGL missing {present}");
    }
    assert!(!bloom_bgl.contains("binding:3"));

    let comp_bgl = compact(slice_between(ctor, "let comp_bgl =", "let comp_layout =")?);
    for present in ["binding:0", "binding:1", "binding:2", "binding:3"] {
        assert!(comp_bgl.contains(present), "comp BGL missing {present}");
    }
    assert!(!comp_bgl.contains("binding:4"));

    Ok(())
}

#[test]
fn spatial_renderer_studio_bindings_match_ibl_and_fs_opaque_skips_opaque_tex() -> TestResult {
    let ibl = read_repo_file("crates/malo-ui/src/engine/ibl.rs")?;
    let scene_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/scene.wgsl")?;

    let ibl_layout = compact(slice_between(
        &ibl,
        "pub fn layout_entries()",
        "pub fn bind_entries(",
    )?);
    for expected in [
        "entry(5,map)",
        "entry(6,wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),)",
        "entry(7,map)",
    ] {
        assert!(
            ibl_layout.contains(expected),
            "ibl layout_entries missing {expected}"
        );
    }

    let ibl_bind = compact(slice_between(&ibl, "pub fn bind_entries(", "fn create_map(")?);
    for expected in ["binding:5", "binding:6", "binding:7"] {
        assert!(
            ibl_bind.contains(expected),
            "ibl bind_entries missing {expected}"
        );
    }

    let scene_compact = compact(&scene_wgsl);
    for b in 0..=7 {
        let marker = format!("@group(0)@binding({b})");
        assert!(
            scene_compact.contains(&marker),
            "scene.wgsl missing {marker}"
        );
    }
    assert!(scene_compact.contains("@group(1)@binding(0)"));

    let fs_opaque_body = slice_between(&scene_wgsl, "fn fs_opaque(", "fn fs_glass(")?;
    assert!(
        !fs_opaque_body.contains("opaque_tex") && !fs_opaque_body.contains("opaque_samp"),
        "fs_opaque must not sample bindings 3/4 omitted from frame_opaque_bgl"
    );

    Ok(())
}

#[test]
fn spatial_renderer_uniform_structs_match_wgsl_layouts() -> TestResult {
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;
    let bg_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let scene_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/scene.wgsl")?;
    let bloom_wgsl = read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?;

    let rs_bg = slice_between(&renderer, "struct BgUniform {", "}")?;
    let wg_bg = slice_between(&bg_wgsl, "struct BgUniform {", "};")?;
    assert_eq!(rs_bg.matches(": [f32; 4]").count(), 2);
    assert_eq!(wg_bg.matches("vec4<f32>").count(), 2);

    let rs_frame = slice_between(&renderer, "struct FrameUniform {", "}")?;
    let wg_frame = slice_between(&scene_wgsl, "struct FrameUniform {", "};")?;
    assert_eq!(rs_frame.matches(": [[f32; 4]; 4]").count(), 2);
    assert_eq!(rs_frame.matches(": [f32; 4]").count(), 7);
    assert_eq!(wg_frame.matches("mat4x4<f32>").count(), 2);
    assert_eq!(wg_frame.matches("vec4<f32>").count(), 7);

    let rs_draw = slice_between(&renderer, "struct DrawUniform {", "}")?;
    let wg_draw = slice_between(&scene_wgsl, "struct DrawUniform {", "};")?;
    let draw_mats = rs_draw.matches(": [[f32; 4]; 4]").count();
    let draw_vecs = rs_draw.matches(": [f32; 4]").count();
    assert_eq!(draw_mats, 1);
    assert_eq!(draw_vecs, 3);
    assert_eq!(wg_draw.matches("mat4x4<f32>").count(), 1);
    assert_eq!(wg_draw.matches("vec4<f32>").count(), 3);
    assert!(draw_mats * 64 + draw_vecs * 16 <= 256);

    let rs_bloom = slice_between(&renderer, "struct BloomUniform {", "}")?;
    let wg_bloom = slice_between(&bloom_wgsl, "struct BloomUniform {", "};")?;
    assert_eq!(rs_bloom.matches(": [f32; 4]").count(), 1);
    assert_eq!(wg_bloom.matches("vec4<f32>").count(), 1);

    Ok(())
}
