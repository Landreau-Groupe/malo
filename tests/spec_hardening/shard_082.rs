use regex::Regex;

use crate::common::{TestResult, repo_root};

fn read_scene_code_without_comments() -> Result<String, std::io::Error> {
    let raw =
        std::fs::read_to_string(repo_root().join("crates/malo-ui/src/engine/shaders/scene.wgsl"))?;
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let code = line.split("//").next().unwrap_or(line);
        out.push_str(code);
        out.push('\n');
    }
    Ok(out)
}

fn slice_between<'a>(
    src: &'a str,
    start: &str,
    end: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    let s = src
        .find(start)
        .ok_or_else(|| format!("missing start anchor: {start}"))?;
    let rest = &src[s..];
    let e = rest
        .find(end)
        .ok_or_else(|| format!("missing end anchor: {end}"))?;
    Ok(&rest[..e])
}

/// HARDENING-ID: shard_082-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:120 studio_env
#[test]
fn studio_env_must_not_call_pow_on_signed_elevation_delta() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let body = slice_between(&code, "fn studio_env(", "fn studio_irradiance(")?;
    let bad = Regex::new(r"pow\(\s*\(\s*dir\.y\s*-\s*0\.06\s*\)")?;
    assert!(
        !bad.is_match(body),
        "studio_env calls pow((dir.y - 0.06) * 3.4, 2.0): negative base for dir.y < 0.06 is UB/NaN in WGSL/SPIR-V/HLSL and poisons returned studio color even when alert_mix == 0.0 (NaN * 0.0 == NaN); square the delta directly"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:366 fs_opaque
#[test]
fn chamber_floor_rings_must_not_call_pow_on_negative_radius_delta() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let fs_opaque = slice_between(&code, "fn fs_opaque(", "fn fs_glass(")?;
    let floor = slice_between(fs_opaque, "if mat_kind > 6.5 && mat_kind < 7.5 {", "var gn = n;")?;
    let bad = Regex::new(r"pow\(\s*\(\s*r_xz\s*-\s*(?:4\.10|7\.10)\s*\)")?;
    assert!(
        !bad.is_match(floor),
        "fs_opaque kind-7 floor calls pow((r_xz - 4.10|7.10) * ..., 2.0): strictly negative base across the central chamber floor (r_xz < 7.10) is UB/NaN in WGSL/SPIR-V/HLSL and causes safe_hdr to black out the floor; square the delta directly"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:578 fs_glass
#[test]
fn soft_light_pulse_must_not_call_pow_on_signed_fract_delta() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let fs_glass = code
        .find("fn fs_glass(")
        .map(|idx| &code[idx..])
        .ok_or("missing fs_glass")?;
    let kind2 = slice_between(
        fs_glass,
        "if mat_kind > 1.5 && mat_kind < 2.5 {",
        "let refl = reflect(-v, n);",
    )?;
    let bad = Regex::new(r"pow\(\s*\(\s*fract\([^)]*\)\s*-\s*0\.5\s*\)")?;
    assert!(
        !bad.is_match(kind2),
        "fs_glass kind-2 pulse calls pow((fract(...) - 0.5) * 7.0, 2.0): strictly negative base for half of every pulse cycle is UB/NaN in WGSL/SPIR-V/HLSL and blacks out light streams/filaments via safe_hdr; square the delta directly"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H04 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:687 fs_glass
#[test]
fn moulded_glass_caustics_must_not_call_pow_on_signed_uv_terms() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let kind1 = code
        .find("let is_etched = ")
        .map(|idx| &code[idx..])
        .ok_or("missing kind-1 glass block")?;
    let bad = Regex::new(r"pow\(\s*\(\(\s*in\.uv\.x\s*\*\s*(?:0\.72|0\.65)")?;
    assert!(
        !bad.is_match(kind1),
        "fs_glass kind-1 caustic calls pow(..., 2.0) on signed UV expressions (negative over most of [0,1]^2): UB/NaN in WGSL/SPIR-V/HLSL poisons col and unsanitized output alpha cover * ends; square the expressions directly"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H05 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:196 tick_line
#[test]
fn scene_wgsl_must_not_use_inverted_smoothstep_edges() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let band_body = slice_between(&code, "fn band(", "fn distribution_ggx(")?;
    let mut violations = Vec::new();
    if band_body.contains("smoothstep(to_x, to_x - soft, x)") {
        violations.push("band: smoothstep(to_x, to_x - soft, x)".to_string());
    }

    let lit_re = Regex::new(r"smoothstep\(\s*(-?[0-9]+(?:\.[0-9]+)?)\s*,\s*(-?[0-9]+(?:\.[0-9]+)?)\s*,")?;
    for (line_idx, line) in code.lines().enumerate() {
        for cap in lit_re.captures_iter(line) {
            if let (Some(m1), Some(m2)) = (cap.get(1), cap.get(2)) {
                let low: f64 = m1.as_str().parse()?;
                let high: f64 = m2.as_str().parse()?;
                if low >= high {
                    violations.push(format!("line {}: smoothstep({low}, {high}, ...)", line_idx + 1));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "inverted smoothstep(edge0 >= edge1) is undefined/indeterminate in WGSL, SPIR-V SmoothStep, and MSL smoothstep (rewrite as 1.0 - smoothstep(lo, hi, x)): {violations:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H06 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:304 eval_local_point_light
#[test]
fn half_vector_normalizations_must_guard_opposite_view_and_light_vectors() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let half_re = Regex::new(
        r"normalize\(\s*(?:v\s*\+\s*l|l\s*\+\s*v|key_l\s*\+\s*v|v\s*\+\s*key_l|rim_l\s*\+\s*v|v\s*\+\s*rim_l)\s*\)",
    )?;
    let mut hits = Vec::new();
    for (line_idx, line) in code.lines().enumerate() {
        for m in half_re.find_iter(line) {
            hits.push(format!("line {}: {}", line_idx + 1, m.as_str()));
        }
    }
    assert!(
        hits.is_empty(),
        "unguarded half-vector normalize() produces NaN when v == -l (grazing backlit silhouettes); use a length-guarded helper: {hits:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_082-H07 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/scene.wgsl:632 fs_glass
#[test]
fn glass_and_diamond_derived_output_alpha_must_sanitize_nan() -> TestResult {
    let code = read_scene_code_without_comments()?;
    let fs_glass = code
        .find("fn fs_glass(")
        .map(|idx| &code[idx..])
        .ok_or("missing fs_glass")?;
    let diamond = slice_between(
        fs_glass,
        "if mat_kind > 5.5 && mat_kind < 6.5 {",
        "let is_etched = ",
    )?;
    let glass = fs_glass
        .find("let is_etched = ")
        .map(|idx| &fs_glass[idx..])
        .ok_or("missing kind-1 glass block")?;

    let diamond_unsanitized = diamond.contains("let brightness = max(max(col.r, col.g), col.b);")
        && diamond.contains("return vec4<f32>(safe_hdr(col), alpha);")
        && !diamond.contains("alpha == alpha");
    let glass_unsanitized = glass.contains("let glare_peak = max(glare.r, max(glare.g, glare.b));")
        && glass.contains("return vec4<f32>(safe_hdr(col), cover * ends);")
        && !glass.contains("cover == cover");

    assert!(
        !diamond_unsanitized && !glass_unsanitized,
        "fs_glass derives output alpha from unsanitized col/glare and returns it without a NaN guard (diamond_unsanitized={diamond_unsanitized}, glass_unsanitized={glass_unsanitized}); sanitize derived alpha or compute brightness/glare_peak from safe_hdr(...)"
    );
    Ok(())
}
