use crate::common::{TestResult, repo_root};

fn read_scene_wgsl() -> Result<String, std::io::Error> {
    std::fs::read_to_string(repo_root().join("crates/malo-ui/src/engine/shaders/scene.wgsl"))
}

fn read_renderer_rs() -> Result<String, std::io::Error> {
    std::fs::read_to_string(repo_root().join("crates/malo-ui/src/engine/renderer.rs"))
}

fn section<'a>(src: &'a str, start: &str, end: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    let s = src
        .find(start)
        .ok_or_else(|| format!("missing section start marker: {start}"))?;
    let rest = &src[s..];
    let e = rest
        .find(end)
        .ok_or_else(|| format!("missing section end marker: {end}"))?;
    Ok(&rest[..e])
}

#[test]
fn scene_wgsl_uniform_layouts_and_bindings_match_renderer() -> TestResult {
    let wgsl = read_scene_wgsl()?;
    let renderer = read_renderer_rs()?;

    let wgsl_frame = section(&wgsl, "struct FrameUniform {", "struct DrawUniform {")?;
    let rust_frame = section(&renderer, "struct FrameUniform {", "struct DrawUniform {")?;
    let frame_fields = [
        "view_proj",
        "light_view_proj",
        "cam_pos_time",
        "key_dir_alert",
        "rim_dir_mode",
        "point_light_pos",
        "point_light_col",
        "viewport_fog",
        "quality_shadow",
    ];
    let mut prev_wgsl = 0_usize;
    let mut prev_rust = 0_usize;
    for field in frame_fields {
        let w_pos = wgsl_frame
            .find(field)
            .ok_or_else(|| format!("WGSL FrameUniform missing {field}"))?;
        let r_pos = rust_frame
            .find(field)
            .ok_or_else(|| format!("Rust FrameUniform missing {field}"))?;
        assert!(w_pos >= prev_wgsl, "WGSL FrameUniform order mismatch at {field}");
        assert!(r_pos >= prev_rust, "Rust FrameUniform order mismatch at {field}");
        prev_wgsl = w_pos;
        prev_rust = r_pos;
    }

    let wgsl_draw = section(&wgsl, "struct DrawUniform {", "@group(0) @binding(0)")?;
    let rust_draw = section(&renderer, "struct DrawUniform {", "struct BloomUniform {")?;
    for field in ["model", "albedo_alpha", "pbr_params", "emissive_hover"] {
        assert!(wgsl_draw.contains(field), "WGSL DrawUniform missing {field}");
        assert!(rust_draw.contains(field), "Rust DrawUniform missing {field}");
    }

    for binding in [
        "@group(0) @binding(0)\nvar<uniform> frame: FrameUniform;",
        "@group(0) @binding(1)\nvar shadow_tex: texture_depth_2d;",
        "@group(0) @binding(2)\nvar shadow_samp: sampler_comparison;",
        "@group(0) @binding(3)\nvar opaque_tex: texture_2d<f32>;",
        "@group(0) @binding(4)\nvar opaque_samp: sampler;",
        "@group(0) @binding(5)\nvar studio_tex: texture_2d<f32>;",
        "@group(0) @binding(6)\nvar studio_samp: sampler;",
        "@group(0) @binding(7)\nvar grain_tex: texture_2d<f32>;",
        "@group(1) @binding(0)\nvar<uniform> draw: DrawUniform;",
    ] {
        assert!(wgsl.contains(binding), "scene.wgsl missing binding: {binding}");
    }

    assert!(wgsl.contains("fn vs_shadow(in: VsIn) -> @builtin(position) vec4<f32>"));

    let fs_opaque = section(&wgsl, "fn fs_opaque(", "fn fs_glass(")?;
    assert!(
        !fs_opaque.contains("opaque_tex") && !fs_opaque.contains("opaque_samp"),
        "fs_opaque must not sample opaque_tex or opaque_samp"
    );
    Ok(())
}

#[test]
fn scene_wgsl_locks_all_mat_kind_branches_and_encoding_tags() -> TestResult {
    let wgsl = read_scene_wgsl()?;
    let fs_opaque = section(&wgsl, "fn fs_opaque(", "fn fs_glass(")?;
    let fs_glass = wgsl
        .find("fn fs_glass(")
        .map(|idx| &wgsl[idx..])
        .ok_or("missing fs_glass")?;

    for needle in [
        "if mat_kind > 1.5 && mat_kind < 2.5 {",
        "if mat_kind > 6.5 && mat_kind < 7.5 {",
        "if metallic >= 0.25 {",
        "if hover > 1.5 {",
        "let hover_val = select(hover, 0.0, hover > 1.5);",
    ] {
        assert!(
            fs_opaque.contains(needle),
            "fs_opaque missing expected contract: {needle}"
        );
    }

    for needle in [
        "if mat_kind > 2.5 && mat_kind < 3.5 {",
        "if emissive_strength < 0.0 {",
        "emissive_strength < -1.5",
        "if mat_kind > 7.5 {",
        "if mat_kind > 3.5 && mat_kind < 4.5 {",
        "if mat_kind > 4.5 && mat_kind < 5.5 {",
        "if mat_kind > 1.5 && mat_kind < 2.5 {",
        "if hover < -0.5 {",
        "if hover < -0.1 {",
        "metallic > 0.5",
        "if mat_kind > 5.5 && mat_kind < 6.5 {",
        "let is_etched = metallic > 0.30 && metallic < 0.70;",
        "let is_ribbon = metallic > 0.58 && metallic < 0.70;",
        "let is_bubble = metallic >= 0.70;",
        "if !is_front && !is_etched {",
    ] {
        assert!(
            fs_glass.contains(needle),
            "fs_glass missing expected contract: {needle}"
        );
    }
    Ok(())
}

#[test]
fn scene_wgsl_locks_software_tier_and_shadow_pcf_paths() -> TestResult {
    let wgsl = read_scene_wgsl()?;
    let pcf = section(&wgsl, "fn sample_shadow_pcf(", "fn apply_chamber_fog(")?;
    for needle in [
        "if strength <= 0.001 {",
        "let ndc = lp.xyz / max(lp.w, 1.0e-5);",
        "if frame.quality_shadow.y > 0.5 {",
        "let offsets4 = array<vec2<f32>, 4>(",
        "for (var i = 0; i < 4; i = i + 1) {",
        "return mix(1.0, acc4 * 0.25, strength);",
        "let offsets = array<vec2<f32>, 9>(",
        "for (var i = 0; i < 9; i = i + 1) {",
        "return mix(1.0, acc / 9.0, strength);",
    ] {
        assert!(pcf.contains(needle), "sample_shadow_pcf missing: {needle}");
    }

    let fs_glass = wgsl
        .find("fn fs_glass(")
        .map(|idx| &wgsl[idx..])
        .ok_or("missing fs_glass")?;
    assert_eq!(
        fs_glass.matches("if frame.quality_shadow.y > 0.5 {").count(),
        2,
        "expected software-tier dispersion branches in diamond and optical glass"
    );
    for ior in ["1.0 / 1.95", "1.0 / 2.15", "1.0 / 2.40"] {
        assert!(fs_glass.contains(ior), "diamond dispersion missing IOR {ior}");
    }
    Ok(())
}

#[test]
fn scene_wgsl_locks_safe_hdr_mip_bounds_and_uv_clamps() -> TestResult {
    let wgsl = read_scene_wgsl()?;
    let safe_hdr = section(&wgsl, "fn safe_hdr(", "@fragment")?;
    assert!(safe_hdr.contains("let finite = select(vec3<f32>(0.0), c, c == c);"));
    assert!(safe_hdr.contains("return clamp(finite, vec3<f32>(0.0), vec3<f32>(3.4));"));

    assert!(wgsl.contains("let lod = clamp(roughness, 0.0, 1.0) * 4.0;"));
    assert!(wgsl.contains("clamp(log2(px * 480.0), 0.0, 6.0)"));

    let fs_glass = wgsl
        .find("fn fs_glass(")
        .map(|idx| &wgsl[idx..])
        .ok_or("missing fs_glass")?;
    let px_pos = fs_glass
        .find("let px = max(fwidth(in.uv.y), 1.0e-4);")
        .ok_or("missing hoisted fwidth(in.uv.y)")?;
    let back_pos = fs_glass
        .find("if !is_front && !is_etched {")
        .ok_or("missing back-face early return")?;
    assert!(
        px_pos < back_pos,
        "fwidth(in.uv.y) must stay hoisted before non-uniform back-face return"
    );

    assert!(fs_glass.contains("vec2<f32>(0.002)"));
    assert!(fs_glass.contains("vec2<f32>(0.998)"));
    Ok(())
}

#[test]
fn scene_wgsl_locks_fog_point_light_light_loop_and_cofactor_normals() -> TestResult {
    let wgsl = read_scene_wgsl()?;

    let vs_main = section(&wgsl, "fn vs_main(", "fn studio_env(")?;
    for needle in [
        "let n0 = cross(c1, c2);",
        "let n1 = cross(c2, c0);",
        "let n2 = cross(c0, c1);",
        "let wn = select(vec3<f32>(0.0, 1.0, 0.0), wn_raw / wn_len, wn_len > 1.0e-5);",
    ] {
        assert!(vs_main.contains(needle), "vs_main missing: {needle}");
    }

    let fog = section(&wgsl, "fn apply_chamber_fog(", "fn eval_local_point_light(")?;
    assert!(fog.contains("if fog_d <= 0.0001 {"));
    assert!(fog.contains("return mix(col, fog_col, clamp(fog_t, 0.0, 0.78));"));

    let pt = section(&wgsl, "fn eval_local_point_light(", "fn safe_hdr(")?;
    assert!(pt.contains("if intensity <= 0.001 {"));
    assert!(pt.contains("let radius = max(frame.point_light_col.w, 0.5);"));
    assert!(pt.contains("if dist >= radius {"));

    let fs_opaque = section(&wgsl, "fn fs_opaque(", "fn fs_glass(")?;
    assert!(fs_opaque.contains("let lights_dir = array<vec3<f32>, 3>("));
    assert!(fs_opaque.contains("let lights_col = array<vec3<f32>, 3>("));
    assert!(fs_opaque.contains("let lights_shad = array<f32, 3>(shadow, 1.0, 1.0);"));
    assert!(fs_opaque.contains("for (var i = 0; i < 3; i = i + 1) {"));
    Ok(())
}
