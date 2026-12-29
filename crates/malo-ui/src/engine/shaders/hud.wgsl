// Instanced anti-aliased SDF optical frosted-glass UI + Spherical Optical Lens Fusion +
// Sculpted Chrome Hardware Knobs + Crisp Glyph Atlas shader.
// Samples the real Dual-Kawase blurred 3D backdrop texture for true visionOS frosted glass
// with double specular bevel rims, inner thickness shadows, and seamless 3D capsule fusion.

struct HudUniform {
    viewport: vec4<f32>, // xy = physical width, height; z = encode_srgb (0 or 1); w = floating window (0 or 1)
};

@group(0) @binding(0)
var<uniform> hud: HudUniform;
@group(0) @binding(1)
var atlas_tex: texture_2d<f32>;
@group(0) @binding(2)
var atlas_samp: sampler;
@group(0) @binding(3)
var backdrop_tex: texture_2d<f32>;

// Per-instance record (80 bytes aligned cleanly for WGSL).
struct Inst {
    @location(0) rect: vec4<f32>,        // x, y, w, h (physical px)
    @location(1) uv_rect: vec4<f32>,     // glyphs: u0,v0,u1,v1 | pills(0,2,3): frost, refract, bend, recess | lens(5): zenith, flank_coral, rim, vignette
    @location(2) fill: vec4<f32>,        // sRGB rgba fill (or glyph color)
    @location(3) border: vec4<f32>,      // sRGB rgba border/rim (or bottom color for kind 3)
    @location(4) params: vec4<f32>,      // x = radius (glyphs: slope of the line), y = border_width (lens: bolt shift), z = kind, w = extra
};
// kind:
//   0 = rounded glass/frosted SDF rect (uv_rect.x > 0 activates real blurred 3D backdrop sampling!)
//   1 = text glyph (samples atlas R channel for crisp AA coverage)
//   2 = soft outer shadow / glow under rounded rect (extra = blur px)
//   3 = sculpted 3D bevelled physical glass button OR chrome studio-horizon metallic knob
//   4 = circle arc ring / spinner (extra = fill ratio 0..1, border_width = stroke width)
//   5 = SPHERICAL OPTICAL GLASS LENS OVERLAY (drawn ON TOP of capsule HUD for seamless 3D+HUD fusion!)

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) local_px: vec2<f32>,
    @location(1) size_px: vec2<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) fill: vec4<f32>,
    @location(4) border: vec4<f32>,
    @location(5) params: vec4<f32>,
    @location(6) glass_opts: vec4<f32>,
    @location(7) fill_lin: vec4<f32>,   // rgb = srgb_to_linear(fill.rgb), w = glyph lift exponent
    @location(8) border_lin: vec3<f32>, // rgb = srgb_to_linear(border.rgb)
};

fn srgb_to_linear(c: vec3<f32>) -> vec3<f32> {
    let lo = c / 12.92;
    let hi = pow(max((c + 0.055) / 1.055, vec3<f32>(0.0)), vec3<f32>(2.4));
    return select(hi, lo, c <= vec3<f32>(0.04045));
}

fn linear_to_srgb(c: vec3<f32>) -> vec3<f32> {
    let lo = c * 12.92;
    let hi = 1.055 * pow(max(c, vec3<f32>(0.0)), vec3<f32>(1.0 / 2.4)) - 0.055;
    return select(hi, lo, c <= vec3<f32>(0.0031308));
}

// A floating window has no backdrop of its own: every colour must stay below its alpha, and panels
// must stay dense enough to read over a white page as well as over a dark editor.
fn is_floating() -> bool {
    return hud.viewport.w > 0.5;
}

fn max3(c: vec3<f32>) -> f32 {
    return max(c.r, max(c.g, c.b));
}

fn encode_out_linear(lin: vec3<f32>) -> vec3<f32> {
    let clamped = clamp(lin, vec3<f32>(0.0), vec3<f32>(1.0));
    return select(clamped, linear_to_srgb(clamped), hud.viewport.z > 0.5);
}

fn srgb_to_target(c: vec3<f32>) -> vec3<f32> {
    if hud.viewport.z > 0.5 {
        return clamp(c, vec3<f32>(0.0), vec3<f32>(1.0));
    }
    return srgb_to_linear(clamp(c, vec3<f32>(0.0), vec3<f32>(1.0)));
}

fn sdf_round_box(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - b + vec2<f32>(r);
    return length(max(q, vec2<f32>(0.0))) + min(max(q.x, q.y), 0.0) - r;
}

// Centre line of a curved pill: how far it rises at x from its middle. bend is the rise of the
// outer end, its sign telling which end that is; two neighbours of opposite signs draw one arc.
fn arc_rise(x: f32, half_w: f32, bend: f32) -> f32 {
    let k = abs(bend) / max(3.16 * half_w * half_w, 1.0);
    return k * x * (x + 2.16 * half_w * sign(bend));
}

fn hash_grain(p: vec2<f32>) -> f32 {
    let h = dot(p, vec2<f32>(127.1, 311.7));
    return fract(sin(h) * 43758.5453) - 0.5;
}

@vertex
fn vs_main(@builtin(vertex_index) vi: u32, inst: Inst) -> VsOut {
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0.0, 0.0), vec2<f32>(1.0, 0.0), vec2<f32>(0.0, 1.0),
        vec2<f32>(0.0, 1.0), vec2<f32>(1.0, 0.0), vec2<f32>(1.0, 1.0),
    );
    let c = corners[vi];
    let kind = inst.params.z;
    let is_glyph = kind > 0.5 && kind < 1.5;
    let is_shadow = kind > 1.5 && kind < 2.5;
    // Room for the blur of shadows and for the raised end of curved pills
    let bend = select(0.0, abs(inst.uv_rect.z), !is_glyph && kind < 3.5);
    let pad = select(0.0, inst.params.w + 2.0, is_shadow) + select(0.0, bend + 1.0, bend > 0.01);
    // The letters of a curved label lean along its line
    let lean = select(0.0, inst.params.x * (0.5 - c.x) * inst.rect.z, is_glyph);
    let p_px = inst.rect.xy - vec2<f32>(pad) + c * (inst.rect.zw + vec2<f32>(pad * 2.0))
        + vec2<f32>(0.0, lean);
    let ndc = vec2<f32>(
        (p_px.x / hud.viewport.x) * 2.0 - 1.0,
        1.0 - (p_px.y / hud.viewport.y) * 2.0,
    );
    var out: VsOut;
    out.pos = vec4<f32>(ndc, 0.0, 1.0);
    out.local_px = c * (inst.rect.zw + vec2<f32>(pad * 2.0)) - vec2<f32>(pad);
    out.size_px = inst.rect.zw;
    out.uv = mix(inst.uv_rect.xy, inst.uv_rect.zw, c);
    out.fill = inst.fill;
    out.border = inst.border;
    out.params = inst.params;
    out.glass_opts = inst.uv_rect;
    let fill_clamped = clamp(inst.fill.rgb, vec3<f32>(0.0), vec3<f32>(1.0));
    let border_clamped = clamp(inst.border.rgb, vec3<f32>(0.0), vec3<f32>(1.0));
    let ink = dot(inst.fill.rgb, vec3<f32>(0.2126, 0.7152, 0.0722));
    let glyph_lift = mix(1.0, 0.84, smoothstep(0.25, 0.65, ink));
    out.fill_lin = vec4<f32>(srgb_to_linear(fill_clamped), glyph_lift);
    out.border_lin = srgb_to_linear(border_clamped);
    return out;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let kind = in.params.z;
    let encode_srgb = hud.viewport.z > 0.5;
    let half_s = in.size_px * 0.5;
    var p = in.local_px - half_s;
    p.y += select(0.0, arc_rise(p.x, half_s.x, in.glass_opts.z), kind < 3.5);
    let rad = min(in.params.x, min(half_s.x, half_s.y));
    // Compute SDF and its screen-space derivative in uniform control flow (before any return/discard).
    let d = sdf_round_box(p, half_s, rad);
    let aa = max(fwidth(d), 0.6);

    // Kind 1: Crisp glyph from atlas
    if kind > 0.5 && kind < 1.5 {
        let cov = pow(textureSampleLevel(atlas_tex, atlas_samp, in.uv, 0.0).r, in.fill_lin.w);
        let alpha = in.fill.a * cov;
        if alpha <= 0.002 {
            discard;
        }
        let col = select(in.fill_lin.xyz, clamp(in.fill.rgb, vec3<f32>(0.0), vec3<f32>(1.0)), encode_srgb);
        return vec4<f32>(col * alpha, alpha);
    }

    // Kind 2: Soft outer shadow / backlit glow
    if kind > 1.5 && kind < 2.5 {
        let blur = max(in.params.w, 1.0);
        let glow = clamp(1.0 - smoothstep(-blur * 0.15, blur, d), 0.0, 1.0);
        let a = in.fill.a * glow * glow;
        if a <= 0.001 {
            discard;
        }
        let col = select(in.fill_lin.xyz, clamp(in.fill.rgb, vec3<f32>(0.0), vec3<f32>(1.0)), encode_srgb);
        return vec4<f32>(col * a, a);
    }

    // Kind 5: SPHERICAL OPTICAL GLASS LENS OVERLAY (drawn ON TOP of capsule interior HUD!)
    // Projects curved zenith skylight dome highlight, left/right internal coral wall refraction,
    // double optical wall rim, and spherical optical depth vignette — ZERO flat 2D sticker seam!
    if kind > 4.5 {
        let r_px = min(half_s.x, half_s.y);
        let pn = p / max(r_px, 1.0); // normalized -1..+1 circle coordinates
        let rr = length(pn);
        let aa_r = 1.5 / max(r_px, 1.0);
        let circle_cov = clamp(1.0 - smoothstep(1.0 - aa_r, 1.0 + aa_r, rr), 0.0, 1.0);
        if circle_cov <= 0.002 {
            discard;
        }

        let zenith_str = in.glass_opts.x;
        let flank_str = in.glass_opts.y;
        let rim_str = in.glass_opts.z;
        let vig_str = in.glass_opts.w;

        // 1. Lush curved zenithal studio skylight reflection crescent STRICTLY in top 22% dome cap
        // (sits cleanly ABOVE the interior title/badge so text stays 100% razor-crisp!)
        let dome_p = vec2<f32>(pn.x * 1.04, (pn.y + 0.80) * 2.15);
        let dome_r = length(dome_p);
        let zenith_arc = (1.0 - smoothstep(0.04, 0.62, dome_r))
            * (1.0 - smoothstep(0.76, 0.99, rr))
            * (1.0 - smoothstep(-0.76, -0.44, pn.y));
        // Razor-sharp top curved glass dome highlight
        let top_crescent_d = (rr - 0.945) * 24.0;
        let top_crescent = exp(-(top_crescent_d * top_crescent_d)) * (1.0 - smoothstep(-0.96, -0.48, pn.y));

        // 2. Warm rose-copper internal wall refraction strictly hugging the curved outer flanks (rr > 0.80!)
        let flank_band_d = (rr - 0.915) * 16.0;
        let flank_band = exp(-(flank_band_d * flank_band_d))
            * pow(clamp(abs(pn.x), 0.0, 1.0), 2.0)
            * (1.0 - smoothstep(0.10, 0.76, abs(pn.y)));
        let flank_inner_glow = smoothstep(0.76, 0.95, rr) * (1.0 - smoothstep(0.92, 1.01, rr))
            * pow(clamp(abs(pn.x), 0.0, 1.0), 2.4) * (1.0 - smoothstep(0.08, 0.74, abs(pn.y)));

        // 3. Double optical glass wall thickness rim (outer razor edge + subtle secondary inner wall)
        let outer_wall_d = (rr - 0.988) * 38.0;
        let outer_wall = exp(-(outer_wall_d * outer_wall_d)) * (0.52 + 0.48 * clamp(-pn.y * 0.5 + 0.5, 0.0, 1.0));
        let inner_wall_d = (rr - 0.935) * 30.0;
        let inner_wall = exp(-(inner_wall_d * inner_wall_d)) * 0.28;
        // Soft curved bottom bounce crescent along the bottom rim of the sphere
        let bot_bounce_d = (rr - 0.955) * 26.0;
        let bot_bounce = exp(-(bot_bounce_d * bot_bounce_d)) * smoothstep(0.45, 0.94, pn.y) * 0.50;

        // 4. Mask out the 4 corner metallic bolt sockets (at ±41°, ±139°, r ≈ 0.86) so real 3D metal
        // stays 100% crisp; they slide outwards with the jaws once the target is acknowledged
        let bolt_x = 0.648 + in.params.y;
        let bolt_y = 0.564;
        let db = min(
            min(length(pn - vec2<f32>(bolt_x, bolt_y)), length(pn - vec2<f32>(-bolt_x, bolt_y))),
            min(length(pn - vec2<f32>(bolt_x, -bolt_y)), length(pn - vec2<f32>(-bolt_x, -bolt_y))),
        );
        let bolt_clear = smoothstep(0.085, 0.145, db);

        // 5. Subtle spherical depth curvature darkening ONLY right at the outer 14% rim
        let rim_dark = smoothstep(0.82, 0.995, rr) * vig_str * 0.34 * bolt_clear;

        let coral_col = select(in.fill_lin.xyz, clamp(in.fill.rgb, vec3<f32>(0.0), vec3<f32>(1.0)), encode_srgb);
        let glacier_col = select(in.border_lin, clamp(in.border.rgb, vec3<f32>(0.0), vec3<f32>(1.0)), encode_srgb);

        let light_add = (glacier_col * (zenith_arc * 0.38 * zenith_str + top_crescent * 0.58 * zenith_str + outer_wall * 0.50 * rim_str + inner_wall * 0.24 * rim_str + bot_bounce * 0.44 * rim_str)
            + coral_col * (flank_band * 0.40 * flank_str + flank_inner_glow * 0.22 * flank_str)) * bolt_clear;

        let spec_a = clamp(
            rim_dark
                + (zenith_arc * 0.12 * zenith_str
                    + top_crescent * 0.24 * zenith_str
                    + flank_band * 0.12 * flank_str
                    + outer_wall * 0.34 * rim_str) * bolt_clear,
            0.0,
            0.72,
        );
        // Light added over the desktop has to bring its own coverage, or it would not be premultiplied.
        let lens_a = select(spec_a, clamp(max(spec_a, max3(light_add)), 0.0, 1.0), is_floating());
        return vec4<f32>(light_add * circle_cov, lens_a * circle_cov);
    }

    // Kind 4: Circular progress arc / ring
    if kind > 3.5 {
        let r_mid = min(half_s.x, half_s.y) - in.params.y * 0.5;
        let dist = abs(length(p) - r_mid) - in.params.y * 0.5;
        let cov = clamp(0.5 - dist, 0.0, 1.0);
        let angle = atan2(p.x, -p.y);
        let frac = select(angle / 6.2831853, (angle + 6.2831853) / 6.2831853, angle < 0.0);
        let ratio = clamp(in.params.w, 0.0, 1.0);
        let is_on = select(0.22, 1.0, frac <= ratio);
        let alpha = cov * mix(in.border.a, in.fill.a, is_on);
        if alpha <= 0.002 {
            discard;
        }
        let col_lin = mix(in.border_lin, in.fill_lin.xyz, is_on);
        let col_srgb = clamp(mix(in.border.rgb, in.fill.rgb, is_on), vec3<f32>(0.0), vec3<f32>(1.0));
        let col = select(col_lin, col_srgb, encode_srgb);
        return vec4<f32>(col * alpha, alpha);
    }

    let shape_cov = clamp(0.5 - d / aa, 0.0, 1.0);
    if shape_cov <= 0.002 {
        discard;
    }

    let y_norm = clamp((p.y + half_s.y) / max(in.size_px.y, 1.0), 0.0, 1.0);
    let x_norm = clamp(in.local_px.x / max(in.size_px.x, 1.0), 0.0, 1.0);

    // Kind 3: Sculpted 3D bevelled optical glass button OR chrome studio-horizon watch-crown knob!
    if kind > 2.5 && kind < 3.5 {
        let is_round_knob = abs(in.size_px.x - in.size_px.y) < 3.5 && in.size_px.x < 40.0;
        if is_round_knob {
            // Precision machined chrome / brushed-steel ball bearing knob with real studio horizon!
            let kn = p / max(half_s.x, 1.0);
            let kr = length(kn);
            let kz = sqrt(max(1.0 - kr * kr, 0.02));
            // Classic brushed-steel horizon reflection: bright sky top -> dark charcoal horizon -> cool silver bottom
            let sky_band = 1.0 - smoothstep(-0.78, 0.10, kn.y);
            let dark_horizon_d = (kn.y + 0.02) * 5.2;
            let dark_horizon = exp(-(dark_horizon_d * dark_horizon_d));
            let bot_bounce = smoothstep(0.12, 0.85, kn.y) * 0.65;
            var metal = mix(vec3<f32>(0.50, 0.60, 0.72), vec3<f32>(0.96, 0.99, 1.0), sky_band);
            metal = mix(metal, vec3<f32>(0.18, 0.24, 0.33), dark_horizon * 0.72);
            metal += vec3<f32>(0.24, 0.34, 0.45) * bot_bounce;
            // Subtle concentric lathe-turned metallic ring sheen + sharp offset specular highlight
            let lathe = sin(kr * 24.0) * 0.022;
            let spec_pt = exp(-dot(kn - vec2<f32>(-0.28, -0.34), kn - vec2<f32>(-0.28, -0.34)) * 22.0) * 0.58;
            let edge_bevel = smoothstep(0.76, 0.98, kr) * (0.45 - 0.35 * kn.y);
            let rgb_srgb = clamp(metal * (0.74 + 0.26 * kz) + vec3<f32>(lathe + spec_pt + edge_bevel * 0.30), vec3<f32>(0.0), vec3<f32>(1.0));
            let col = srgb_to_target(rgb_srgb);
            return vec4<f32>(col * shape_cov, shape_cov);
        }

        // Sculpted backlit optical glass-ceramic pill button (Refuser / Primary)
        var rgb_srgb = mix(in.fill.rgb, in.border.rgb, smoothstep(0.0, 1.0, y_norm));
        let a_base = mix(in.fill.a, in.border.a, y_norm);
        let bw = max(in.params.y, 1.25);
        let inner = clamp(0.5 - (d + bw) / aa, 0.0, 1.0);
        let rim = shape_cov - inner;
        let top_lit = 1.0 - smoothstep(0.0, 0.64, y_norm);
        rgb_srgb += vec3<f32>(0.38, 0.44, 0.50) * top_lit * rim * 0.96;
        let bot_shade = smoothstep(0.54, 1.0, y_norm);
        rgb_srgb *= 1.0 - 0.20 * bot_shade * rim;
        // Curved optical top lens sheen + internal lower backlit radiance
        let sheen = pow(clamp(1.0 - y_norm * 2.4, 0.0, 1.0), 2.1) * (0.12 + in.params.w * 0.16);
        let inner_glow = pow(clamp((y_norm - 0.45) / 0.55, 0.0, 1.0), 2.0) * (1.0 - abs(x_norm - 0.5) * 1.4) * 0.14;
        rgb_srgb += vec3<f32>(sheen) + in.fill.rgb * max(inner_glow, 0.0);
        let final_a = shape_cov * a_base;
        let col = srgb_to_target(rgb_srgb);
        return vec4<f32>(col * final_a, final_a);
    }

    // Kind 0: Rounded glass/frosted panel
    let frost_mix = clamp(in.glass_opts.x, 0.0, 1.0);
    let refract_amt = in.glass_opts.y;
    let inner_recess = in.glass_opts.w;

    if frost_mix > 0.01 {
        // ── TRUE VISIONOS FROSTED OPTICAL GLASS (samples blurred 3D backdrop!) ──
        let screen_uv = in.pos.xy / max(hud.viewport.xy, vec2<f32>(1.0));
        // Subtle lens refraction near the curved bezel edge; 1 tap across the flat interior,
        // 3-tap RGB chromatic dispersion only along the curved bevel rim.
        let edge_band = clamp(1.0 + d / max(min(half_s.x, half_s.y) * 0.22, 12.0), 0.0, 1.0);
        let uv_min = vec2<f32>(0.002);
        let uv_max = vec2<f32>(0.998);
        var glass_lin: vec3<f32>;
        var bg_alpha: f32;
        if edge_band > 0.005 && refract_amt > 0.01 {
            let dir_from_center = normalize(p + vec2<f32>(0.0001));
            let eb2 = edge_band * edge_band * refract_amt;
            let ref_off = dir_from_center * (eb2 * 0.014);
            let uv_b = clamp(screen_uv + ref_off, uv_min, uv_max);
            let disp = dir_from_center * (eb2 * 0.0026);
            let bg_r = textureSampleLevel(backdrop_tex, atlas_samp, clamp(uv_b + disp, uv_min, uv_max), 0.0);
            let bg_g = textureSampleLevel(backdrop_tex, atlas_samp, uv_b, 0.0);
            let bg_b = textureSampleLevel(backdrop_tex, atlas_samp, clamp(uv_b - disp, uv_min, uv_max), 0.0);
            glass_lin = vec3<f32>(
                bg_r.r / max(bg_r.a, 0.02),
                bg_g.g / max(bg_g.a, 0.02),
                bg_b.b / max(bg_b.a, 0.02),
            );
            bg_alpha = bg_g.a;
        } else {
            let bg = textureSampleLevel(backdrop_tex, atlas_samp, clamp(screen_uv, uv_min, uv_max), 0.0);
            glass_lin = bg.rgb / max(bg.a, 0.02);
            bg_alpha = bg.a;
        }

        // Dampen extreme background highlights so white typography stays effortlessly legible
        glass_lin = glass_lin / (vec3<f32>(1.0) + glass_lin * 0.34);

        // Blend smoked slate-indigo glass body tint over the blurred backdrop (linear space)
        let tint_lin = in.fill_lin.xyz;
        // Where nothing of the 3D scene lies behind the panel, only its own smoked tint is left.
        glass_lin = mix(tint_lin, glass_lin, clamp(bg_alpha, 0.0, 1.0));
        var out_lin = mix(glass_lin, tint_lin, in.fill.a);

        // Overhead frosted skylight sheen + subtle vertical glass depth gradient
        let sheen_top = pow(clamp(1.0 - y_norm * 2.5, 0.0, 1.0), 2.1) * in.params.w;
        out_lin += vec3<f32>(0.062, 0.084, 0.112) * sheen_top;

        // VisionOS double-rim slab depth: subtle dark inner crease shadow + bright inner bevel glow
        let inner_dark_ring = smoothstep(-5.5, -2.2, d) * (1.0 - smoothstep(-2.0, -0.6, d));
        out_lin *= 1.0 - 0.14 * inner_dark_ring;
        let inner_bevel = smoothstep(-10.0, -1.2, d) * (1.0 - smoothstep(-1.4, 0.0, d));
        out_lin += vec3<f32>(0.052, 0.078, 0.104) * inner_bevel * (0.42 + 0.58 * (1.0 - y_norm));

        // Ultra-fine frosted glass micro-grain (eliminates any subtle banding!)
        out_lin += vec3<f32>(hash_grain(floor(in.pos.xy)) * 0.008);

        // Double specular visionOS hairline rim (only evaluated on the actual border band!)
        let bw = in.params.y;
        if bw > 0.01 {
            let inner_cov = clamp(0.5 - (d + bw) / aa, 0.0, 1.0);
            let border_mix = clamp(1.0 - inner_cov, 0.0, 1.0);
            if border_mix > 0.001 {
                let top_catch = pow(clamp(1.0 - y_norm * 1.6, 0.0, 1.0), 1.8);
                let dir_lit = clamp(0.68 + top_catch * 0.68 - abs(x_norm - 0.5) * 0.22, 0.45, 1.40);
                let glacier_lin = vec3<f32>(0.7874, 0.9301, 1.0);
                let top_glacier_lin = mix(in.border_lin, glacier_lin, top_catch * 0.42);
                let b_lin = clamp(top_glacier_lin * (dir_lit * dir_lit), vec3<f32>(0.0), vec3<f32>(1.0));
                out_lin = mix(out_lin, b_lin, border_mix * clamp(in.border.a * 1.28, 0.0, 1.0));
            }
        }

        // Soft radial feathering for seamless spherical capsule interior (inner_recess < -0.1!)
        // Keeps the 3D corner bolt housings at r ≈ 0.86..0.92 razor-sharp with ZERO flat sticker edge!
        var feather = 1.0;
        var density = select(frost_mix, clamp(frost_mix, 0.90, 0.93), is_floating());
        if inner_recess < -0.1 {
            // The glass shells of a floating capsule are already about 88 % opaque behind this disc.
            density = select(frost_mix, 0.30, is_floating());
            let rn = length(p) / max(min(half_s.x, half_s.y), 1.0);
            feather = 1.0 - smoothstep(0.72, 0.95, rn);
            if feather <= 0.002 {
                discard;
            }
        }

        let final_a = shape_cov * density * feather;
        let encoded = encode_out_linear(out_lin);
        return vec4<f32>(encoded * final_a, final_a);
    }

    // Standard nested glass / recessed trough / pill without backdrop resampling
    let bw = in.params.y;
    var border_mix = 0.0;
    if bw > 0.01 {
        let inner_cov = clamp(0.5 - (d + bw) / aa, 0.0, 1.0);
        border_mix = clamp(1.0 - inner_cov, 0.0, 1.0);
    }
    // Fast path for flat interior pixels without sheen, recess, or border (avoids per-pixel pow(2.4)).
    if in.params.w <= 0.001 && inner_recess <= 0.01 && border_mix <= 0.001 {
        let final_a = shape_cov * in.fill.a;
        let col = select(in.fill_lin.xyz, clamp(in.fill.rgb, vec3<f32>(0.0), vec3<f32>(1.0)), encode_srgb);
        return vec4<f32>(col * final_a, final_a);
    }

    var rgb_srgb = in.fill.rgb;
    var a_base = in.fill.a;
    if in.params.w > 0.001 {
        let sheen_top = pow(clamp(1.0 - y_norm * 2.8, 0.0, 1.0), 2.0) * in.params.w;
        rgb_srgb += vec3<f32>(0.86, 0.95, 1.0) * sheen_top * 0.14;
    }
    // Carved troughs: a soft shadow falls from the upper lip and hugs its corners, a thin line of
    // light rests on the lower lip. Both are measured in hairlines, whatever the height.
    if inner_recess > 0.01 {
        let depth = max(-d, 0.0) / max(in.params.y, 1.0);
        let under_lip = exp(-depth / 3.4) * (1.0 - smoothstep(0.0, 0.80, y_norm)) * inner_recess;
        let low_lip = exp(-abs(depth - 1.6) / 0.9) * smoothstep(0.55, 1.0, y_norm) * inner_recess;
        rgb_srgb *= 1.0 - 0.62 * under_lip;
        rgb_srgb += vec3<f32>(0.10, 0.14, 0.19) * low_lip;
        a_base = min(a_base + 0.22 * under_lip, 1.0);
    }

    var out_rgb = rgb_srgb;
    var out_a = a_base;
    if border_mix > 0.001 {
        let top_catch = pow(clamp(1.0 - y_norm * 1.7, 0.0, 1.0), 1.6);
        let dir_lit = clamp(0.70 + top_catch * 0.56 - abs(x_norm - 0.5) * 0.16, 0.46, 1.32);
        let b_rgb = clamp(in.border.rgb * dir_lit, vec3<f32>(0.0), vec3<f32>(1.0));
        let b_a = in.border.a;
        out_a = mix(a_base, max(a_base, b_a), border_mix);
        out_rgb = mix(rgb_srgb, b_rgb, border_mix * clamp(b_a * 1.42, 0.0, 1.0));
    }
    let final_a = shape_cov * out_a;
    let col = srgb_to_target(out_rgb);
    return vec4<f32>(col * final_a, final_a);
}
