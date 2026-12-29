use std::fs;
use std::mem::size_of;

use malo_ui::engine::renderer::HudInstance;

use crate::common::{TestResult, repo_root};

fn read_hud_wgsl() -> Result<String, std::io::Error> {
    fs::read_to_string(repo_root().join("crates/malo-ui/src/engine/shaders/hud.wgsl"))
}

#[test]
fn hud_wgsl_interface_and_instance_layout_match_renderer() -> TestResult {
    let wgsl = read_hud_wgsl()?;

    assert_eq!(
        size_of::<HudInstance>(),
        80,
        "HudInstance must remain 80 bytes aligned to five vec4<f32> attributes"
    );

    for expected in [
        "struct HudUniform {",
        "viewport: vec4<f32>,",
        "@group(0) @binding(0)\nvar<uniform> hud: HudUniform;",
        "@group(0) @binding(1)\nvar atlas_tex: texture_2d<f32>;",
        "@group(0) @binding(2)\nvar atlas_samp: sampler;",
        "@group(0) @binding(3)\nvar backdrop_tex: texture_2d<f32>;",
        "@location(0) rect: vec4<f32>,",
        "@location(1) uv_rect: vec4<f32>,",
        "@location(2) fill: vec4<f32>,",
        "@location(3) border: vec4<f32>,",
        "@location(4) params: vec4<f32>,",
        "fn vs_main(@builtin(vertex_index) vi: u32, inst: Inst) -> VsOut",
        "fn fs_main(in: VsOut) -> @location(0) vec4<f32>",
        "array<vec2<f32>, 6>",
    ] {
        assert!(
            wgsl.contains(expected),
            "hud.wgsl missing expected interface fragment: {expected:?}"
        );
    }

    Ok(())
}

#[test]
fn hud_wgsl_color_space_and_floating_readability_contracts() -> TestResult {
    let wgsl = read_hud_wgsl()?;

    for expected in [
        "fn srgb_to_linear(c: vec3<f32>) -> vec3<f32>",
        "select(hi, lo, c <= vec3<f32>(0.04045))",
        "fn linear_to_srgb(c: vec3<f32>) -> vec3<f32>",
        "select(hi, lo, c <= vec3<f32>(0.0031308))",
        "return hud.viewport.w > 0.5;",
        "dot(inst.fill.rgb, vec3<f32>(0.2126, 0.7152, 0.0722))",
        "var density = select(frost_mix, clamp(frost_mix, 0.90, 0.93), is_floating());",
        "density = select(frost_mix, 0.30, is_floating());",
        "let lens_a = select(spec_a, clamp(max(spec_a, max3(light_add)), 0.0, 1.0), is_floating());",
        "let cov = pow(textureSampleLevel(atlas_tex, atlas_samp, in.uv, 0.0).r, in.fill_lin.w);",
    ] {
        assert!(
            wgsl.contains(expected),
            "hud.wgsl missing expected color/floating contract: {expected:?}"
        );
    }

    // All texture reads must remain explicit LOD (`textureSampleLevel`) so sampling stays valid
    // inside per-instance and non-uniform branches.
    assert!(
        !wgsl.contains("textureSample("),
        "hud.wgsl must use textureSampleLevel rather than implicit-LOD textureSample"
    );

    Ok(())
}

#[test]
fn hud_wgsl_arc_rise_matches_ui_canvas_twin() -> TestResult {
    let wgsl = read_hud_wgsl()?;
    let ui_canvas = fs::read_to_string(repo_root().join("crates/malo-ui/src/ui_canvas.rs"))?;

    assert!(wgsl.contains("let k = abs(bend) / max(3.16 * half_w * half_w, 1.0);"));
    assert!(wgsl.contains("return k * x * (x + 2.16 * half_w * sign(bend));"));
    assert!(wgsl.contains("let pad = select(0.0, inst.params.w + 2.0, is_shadow) + select(0.0, bend + 1.0, bend > 0.01);"));
    assert!(wgsl.contains("let lean = select(0.0, inst.params.x * (0.5 - c.x) * inst.rect.z, is_glyph);"));

    assert!(ui_canvas.contains("let k = bend.abs() / (3.16 * half_w * half_w).max(1.0);"));
    assert!(ui_canvas.contains("let lead = 2.16 * half_w * bend.signum();"));

    Ok(())
}

#[test]
fn hud_wgsl_all_six_kinds_and_guarded_math_contracts() -> TestResult {
    let wgsl = read_hud_wgsl()?;

    for expected in [
        "if kind > 0.5 && kind < 1.5 {",
        "if kind > 1.5 && kind < 2.5 {",
        "if kind > 4.5 {",
        "if kind > 3.5 {",
        "if kind > 2.5 && kind < 3.5 {",
        "max(r_px, 1.0)",
        "max(in.size_px.y, 1.0)",
        "max(in.size_px.x, 1.0)",
        "max(hud.viewport.xy, vec2<f32>(1.0))",
        "max(bg_r.a, 0.02)",
        "max(bg_g.a, 0.02)",
        "max(bg_b.a, 0.02)",
        "max(bg.a, 0.02)",
        "sqrt(max(1.0 - kr * kr, 0.02))",
        "let encoded = encode_out_linear(out_lin);",
        "return vec4<f32>(encoded * final_a, final_a);",
    ] {
        assert!(
            wgsl.contains(expected),
            "hud.wgsl missing expected kind branch or guard: {expected:?}"
        );
    }

    Ok(())
}
