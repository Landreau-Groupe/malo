use std::fs;

use crate::common::{TestResult, repo_root};

fn read_repo_file(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(repo_root().join(rel))?)
}

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            out.push(' ');
            out.push(' ');
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
                out.push(' ');
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            out.push(' ');
            out.push(' ');
            let mut prev = '\0';
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn extract_fn_body<'a>(stripped: &'a str, fn_name: &str) -> Option<&'a str> {
    let needle = format!("fn {fn_name}");
    let start = stripped.find(&needle)?;
    let open = start + stripped[start..].find('{')?;
    let mut depth = 0usize;
    for (offset, b) in stripped.as_bytes()[open..].iter().enumerate() {
        match *b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&stripped[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_let_f32(body: &str, ident: &str) -> Result<f32, Box<dyn std::error::Error>> {
    let needle = format!("let {ident} = ");
    let start = body
        .find(&needle)
        .ok_or_else(|| format!("missing `{needle}` in shader function"))?
        + needle.len();
    let end = start
        + body[start..]
            .find(';')
            .ok_or_else(|| format!("missing `;` after `{ident}`"))?;
    Ok(body[start..end].trim().parse::<f32>()?)
}

fn assert_balanced_delimiters(src: &str, label: &str) {
    let mut stack: Vec<char> = Vec::new();
    for ch in src.chars() {
        match ch {
            '{' | '(' | '[' => stack.push(ch),
            '}' => assert_eq!(stack.pop(), Some('{'), "{label}: unmatched `}}`"),
            ')' => assert_eq!(stack.pop(), Some('('), "{label}: unmatched `)`"),
            ']' => assert_eq!(stack.pop(), Some('['), "{label}: unmatched `]`"),
            _ => {}
        }
    }
    assert!(stack.is_empty(), "{label}: unclosed delimiters: {stack:?}");
}

#[test]
fn bg_wgsl_declares_uniform_layout_and_renderer_contract() -> TestResult {
    let bg = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;

    assert!(bg.contains("struct BgUniform {"));
    assert!(bg.contains("resolution_time: vec4<f32>"));
    assert!(bg.contains("camera_misc: vec4<f32>"));
    assert!(bg.contains("@group(0) @binding(0)"));
    assert!(bg.contains("var<uniform> u: BgUniform;"));
    assert!(bg.contains("@vertex"));
    assert!(bg.contains("fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut"));
    assert!(bg.contains("var positions = array<vec2<f32>, 3>("));
    assert!(bg.contains("out.pos = vec4<f32>(p, 0.9999, 1.0);"));
    assert!(bg.contains("@fragment"));
    assert!(bg.contains("fn fs_main(in: VsOut) -> @location(0) vec4<f32>"));

    assert!(renderer.contains("struct BgUniform {"));
    assert!(renderer.contains("resolution_time: [f32; 4],"));
    assert!(renderer.contains("camera_misc: [f32; 4],"));
    assert!(renderer.contains("include_str!(\"shaders/bg.wgsl\")"));
    assert!(renderer.contains("entry_point: Some(\"vs_main\")"));
    assert!(renderer.contains("entry_point: Some(\"fs_main\")"));
    assert!(renderer.contains("if !frame.floating {"));
    assert!(renderer.contains("rp.draw(0..3, 0..1);"));
    Ok(())
}

#[test]
fn bg_wgsl_preserves_all_modes_opaque_alpha_and_uniform_fwidth() -> TestResult {
    let bg = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let stripped = strip_comments(&bg);

    assert!(stripped.contains("let alert_mix = clamp(u.camera_misc.z, 0.0, 1.0);"));
    assert!(stripped.contains("if mode < 0.5 {"));
    assert!(stripped.contains("if mode > 2.5 {"));
    assert!(stripped.contains("let is_crit = select(0.0, 1.0, mode > 1.5);"));
    assert!(stripped.contains("let px_w = 1.05 / max(u.resolution_time.y, 1.0);"));
    assert!(stripped.contains("fn hash21("));
    assert!(stripped.contains("fn noise2("));
    assert!(stripped.contains("fn fbm3("));
    assert!(stripped.contains("let node_pts = array<vec2<f32>, 4>("));

    let fwidth_pos = stripped
        .find("fwidth(topo_field)")
        .ok_or("missing fwidth(topo_field) in bg.wgsl")?;
    let bokeh_branch_pos = stripped
        .find("if rnd > 0.962 {")
        .ok_or("missing bokeh branch in bg.wgsl")?;
    assert!(
        fwidth_pos < bokeh_branch_pos,
        "fwidth(topo_field) must stay in uniform control flow before non-uniform bokeh branch"
    );

    let returns: Vec<&str> = stripped
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("return vec4<f32>("))
        .collect();
    assert_eq!(returns.len(), 3, "bg.wgsl fs_main must have 3 mode exits");
    for ret in returns {
        assert!(
            ret.ends_with(", 1.0);"),
            "bg.wgsl backdrop must emit opaque alpha 1.0, got: {ret}"
        );
    }
    Ok(())
}

#[test]
fn bg_wgsl_and_bloom_wgsl_have_balanced_syntax_and_bounded_loops() -> TestResult {
    for rel in [
        "crates/malo-ui/src/engine/shaders/bg.wgsl",
        "crates/malo-ui/src/engine/shaders/bloom.wgsl",
    ] {
        let src = read_repo_file(rel)?;
        let stripped = strip_comments(&src);
        assert_balanced_delimiters(&stripped, rel);
        assert!(!stripped.contains("while "), "{rel} must not use while loops");
        assert!(!stripped.contains("while("), "{rel} must not use while loops");
        assert!(!stripped.contains("loop {"), "{rel} must not use unbounded loop blocks");
        assert!(!stripped.contains("loop{"), "{rel} must not use unbounded loop blocks");
    }

    let bg = strip_comments(&read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?);
    assert!(bg.contains("for (var i = 0; i < 3; i = i + 1)"));
    assert!(bg.contains("for (var i = 0; i < 4; i = i + 1)"));
    Ok(())
}

#[test]
fn bloom_wgsl_declares_bindings_entry_points_and_renderer_contract() -> TestResult {
    let bloom = read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?;
    let renderer = read_repo_file("crates/malo-ui/src/engine/renderer.rs")?;

    assert!(bloom.contains("var tex_in: texture_2d<f32>;"));
    assert!(bloom.contains("var samp: sampler;"));
    assert!(bloom.contains("struct BloomUniform {"));
    assert!(bloom.contains("dir_params: vec4<f32>"));
    assert!(bloom.contains("var<uniform> u: BloomUniform;"));

    assert!(bloom.contains("struct CompositeUniform {"));
    assert!(bloom.contains("params: vec4<f32>"));
    assert!(bloom.contains("var scene_tex: texture_2d<f32>;"));
    assert!(bloom.contains("var bloom_tex: texture_2d<f32>;"));
    assert!(bloom.contains("var comp_samp: sampler;"));
    assert!(bloom.contains("var<uniform> comp_u: CompositeUniform;"));

    for entry in [
        "fn vs_fullscreen(",
        "fn fs_bright(",
        "fn fs_blur(",
        "fn fs_kawase_down(",
        "fn fs_kawase_up(",
        "fn fs_composite(",
        "fn fs_backdrop_seed(",
        "fn fs_unpremultiply(",
    ] {
        assert!(bloom.contains(entry), "missing entry point `{entry}`");
    }

    assert!(renderer.contains("const HDR_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba16Float;"));
    assert!(renderer.contains("const BACKDROP_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba8Unorm;"));
    assert!(renderer.contains("struct BloomUniform {"));
    assert!(renderer.contains("dir_params: [f32; 4],"));
    assert!(renderer.contains("struct CompositeUniform {"));
    assert!(renderer.contains("params: [f32; 4],"));
    assert!(renderer.contains("include_str!(\"shaders/bloom.wgsl\")"));
    assert!(renderer.contains("entry_point: Some(\"vs_fullscreen\")"));
    assert!(renderer.contains("\"fs_bright\""));
    assert!(renderer.contains("\"fs_blur\""));
    assert!(renderer.contains("\"fs_composite\""));
    assert!(renderer.contains("\"fs_backdrop_seed\""));
    assert!(renderer.contains("\"fs_unpremultiply\""));
    assert!(renderer.contains("address_mode_u: wgpu::AddressMode::ClampToEdge"));
    assert!(renderer.contains("address_mode_v: wgpu::AddressMode::ClampToEdge"));
    assert!(renderer.contains("let w = width.max(1);"));
    assert!(renderer.contains("let h = height.max(1);"));
    assert!(renderer.contains("let qw = (w / 4).max(1);"));
    assert!(renderer.contains("let qh = (h / 4).max(1);"));
    assert!(renderer.contains("dir_params: [1.0 / wf, 1.0 / hf, 0.94, 0.0],"));
    Ok(())
}

#[test]
fn bloom_wgsl_preserves_filter_weights_guards_and_alpha_contracts() -> TestResult {
    let bloom = strip_comments(&read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?);

    let blur_body = extract_fn_body(&bloom, "fs_blur").ok_or("missing fs_blur")?;
    let w0 = parse_let_f32(blur_body, "w0")?;
    let w1 = parse_let_f32(blur_body, "w1")?;
    let w2 = parse_let_f32(blur_body, "w2")?;
    let o1 = parse_let_f32(blur_body, "o1")?;
    let o2 = parse_let_f32(blur_body, "o2")?;
    let gauss_sum = w0 + 2.0 * w1 + 2.0 * w2;
    assert!(
        (gauss_sum - 1.0).abs() < 1e-6,
        "Gaussian weights must sum to 1.0, got {gauss_sum}"
    );
    assert!(0.0 < o1 && o1 < o2);

    let kawase_down = extract_fn_body(&bloom, "fs_kawase_down").ok_or("missing fs_kawase_down")?;
    assert!(kawase_down.contains("* 4.0;"));
    assert!(kawase_down.contains("return sum * 0.125;"));
    let kawase_up = extract_fn_body(&bloom, "fs_kawase_up").ok_or("missing fs_kawase_up")?;
    assert!(kawase_up.contains("return sum / 12.0;"));

    let bright = extract_fn_body(&bloom, "fs_bright").ok_or("missing fs_bright")?;
    assert!(bright.contains("raw == raw"));
    assert!(bright.contains("vec3<f32>(2.4)"));
    assert!(bright.contains("max(luma, 0.0001)"));

    let floating_body = extract_fn_body(&bloom, "floating_body").ok_or("missing floating_body")?;
    assert!(floating_body.contains("max(cov, 0.002)"));

    let comp = extract_fn_body(&bloom, "fs_composite").ok_or("missing fs_composite")?;
    assert!(comp.contains("max(glow_peak, 0.001)"));
    assert!(comp.contains("clamp(glow_peak, 0.0, 0.62)"));
    assert!(comp.contains("let body_out = select(body, linear_to_srgb(body), encode);"));
    assert!(comp.contains("let hue_out = select(hue, linear_to_srgb(hue), encode);"));
    assert!(comp.contains("smoothstep(0.0, 16.0, edge)"));
    assert!(comp.contains("return vec4<f32>(body_out * cov + hue_out * veil, cov + veil) * fade;"));

    let seed = extract_fn_body(&bloom, "fs_backdrop_seed").ok_or("missing fs_backdrop_seed")?;
    assert!(!seed.contains("linear_to_srgb"), "backdrop seed must remain linear for Rgba8Unorm blur");

    let unpremul = extract_fn_body(&bloom, "fs_unpremultiply").ok_or("missing fs_unpremultiply")?;
    assert!(unpremul.contains("max(c.a, 0.0039)"));

    let srgb = extract_fn_body(&bloom, "linear_to_srgb").ok_or("missing linear_to_srgb")?;
    assert!(srgb.contains("pow(max(c, vec3<f32>(0.0)), vec3<f32>(1.0 / 2.4))"));
    assert!(srgb.contains("0.0031308"));
    Ok(())
}

#[test]
fn bloom_wgsl_tonemap_srgb_and_veil_math_properties() -> TestResult {
    let bloom = strip_comments(&read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?);
    let aces_body = extract_fn_body(&bloom, "aces_filmic").ok_or("missing aces_filmic")?;
    let a = parse_let_f32(aces_body, "a")?;
    let b = parse_let_f32(aces_body, "b")?;
    let c = parse_let_f32(aces_body, "c")?;
    let d = parse_let_f32(aces_body, "d")?;
    let e = parse_let_f32(aces_body, "e")?;

    // Quadratic denominator c*x^2 + d*x + e has no real roots.
    assert!(d * d - 4.0 * c * e < 0.0);

    let aces = |x: f32| ((x * (a * x + b)) / (x * (c * x + d) + e)).clamp(0.0, 1.0);
    assert_eq!(aces(0.0), 0.0);
    assert!(aces(1.0) > 0.7 && aces(1.0) < 0.9);
    assert_eq!(aces(65_504.0), 1.0);

    let mut prev = 0.0_f32;
    for x in [0.0_f32, 0.01, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 65_504.0] {
        let y = aces(x);
        assert!(y.is_finite() && y >= prev, "aces_filmic must be finite and monotonic at x={x}");
        prev = y;
    }

    // sRGB piecewise transfer is continuous at the 0.0031308 boundary.
    let thresh = 0.0031308_f32;
    let lo = thresh * 12.92;
    let hi = 1.055 * thresh.powf(1.0 / 2.4) - 0.055;
    assert!((lo - hi).abs() < 1e-5, "sRGB seam mismatch: lo={lo}, hi={hi}");

    // Floating-window alpha (cov + veil) never exceeds 1.0.
    for cov in [0.0_f32, 0.002, 0.25, 0.5, 0.99, 1.0] {
        for glow_peak in [0.0_f32, 0.1, 0.5, 0.62, 1.0] {
            let veil = (1.0 - cov) * glow_peak.clamp(0.0, 0.62);
            assert!(cov + veil <= 1.0 + 1e-6);
        }
    }
    Ok(())
}
