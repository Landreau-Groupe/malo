// Studio PBR lit by a pre-filtered photo studio panorama (see `ibl.rs`) + brushed micro-relief +
// 9-tap PCF zenithal shadow map + vertex AO + local point light + two-pass refractive glass +
// semi-reflective chamber floor + volumetric skylight.

struct FrameUniform {
    view_proj: mat4x4<f32>,
    light_view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,     // xyz = camera world pos, w = elapsed seconds
    key_dir_alert: vec4<f32>,    // xyz = key light dir (to light), w = alert mix
    rim_dir_mode: vec4<f32>,     // xyz = rim light dir, w = bg_mode (0=chamber, 1=calm, 2=critical)
    point_light_pos: vec4<f32>,  // xyz = local cyan vault diamond light pos, w = intensity
    point_light_col: vec4<f32>,  // rgb = linear light color, w = radius
    viewport_fog: vec4<f32>,     // xy = physical viewport px, z = fog_density, w = shadow_strength
    quality_shadow: vec4<f32>,   // x = shadow_texel (1 / shadow_size), y = software_tier (1.0 or 0.0), zw = reserved
};

struct DrawUniform {
    model: mat4x4<f32>,
    albedo_alpha: vec4<f32>,     // rgb = linear base color, a = base opacity
    pbr_params: vec4<f32>,       // x = metallic, y = roughness, z = mat_kind, w = emissive_strength
    emissive_hover: vec4<f32>,   // rgb = linear emissive tint, w = hover / ratio / special tag
};
// mat_kind:
//   0.0 = High-contrast machined studio PBR (titanium, copper-coral alloy, architectural gallery, SSH pucks)
//   1.0 = True 2-pass refractive thick optical crystal glass (samples opaque_tex, dispersion, Beer-Lambert)
//   2.0 = Soft light: filament (hover >= 0), flat ribbon with melting edges (hover -0.1..-0.5),
//         mist, bokeh or light stream without silhouette (hover < -0.5). metallic > 0.5 fades both ends
//   3.0 = Floor radial light pool (emissive_strength >= 0) OR dark contact shadow decal (emissive_strength < 0)
//   4.0 = Bold luminous graduated arc gauge (60s dev ring, countdown rings)
//   5.0 = Airy sculpted cylindrical glass countdown crown (180 s / 102 s)
//   6.0 = High-IOR brilliant-cut refractive crystal diamond (Vault centerpiece)
//   7.0 = Semi-reflective 3D architectural chamber floor (receives PCF shadows + oculus & hero reflections)
//   8.0 = 3D volumetric skylight god-ray cone (Fresnel-soft additive light curtains)

@group(0) @binding(0)
var<uniform> frame: FrameUniform;
@group(0) @binding(1)
var shadow_tex: texture_depth_2d;
@group(0) @binding(2)
var shadow_samp: sampler_comparison;
@group(0) @binding(3)
var opaque_tex: texture_2d<f32>;
@group(0) @binding(4)
var opaque_samp: sampler;
@group(0) @binding(5)
var studio_tex: texture_2d<f32>;
@group(0) @binding(6)
var studio_samp: sampler;
@group(0) @binding(7)
var grain_tex: texture_2d<f32>;

@group(1) @binding(0)
var<uniform> draw: DrawUniform;

struct VsIn {
    @location(0) pos: vec3<f32>,
    @location(1) normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) ao: f32,
};

struct VsOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) world_pos: vec3<f32>,
    @location(1) world_normal: vec3<f32>,
    @location(2) uv: vec2<f32>,
    @location(3) ao: f32,
    // Position (world units) and normal in the frame of the part itself: the surface grain is
    // mapped there, so it never swims when a part turns, slides or breathes.
    @location(4) part_pos: vec3<f32>,
    @location(5) part_normal: vec3<f32>,
};

const PI: f32 = 3.14159265;

@vertex
fn vs_shadow(in: VsIn) -> @builtin(position) vec4<f32> {
    let wp = draw.model * vec4<f32>(in.pos, 1.0);
    return frame.light_view_proj * wp;
}

@vertex
fn vs_main(in: VsIn) -> VsOut {
    let wp = draw.model * vec4<f32>(in.pos, 1.0);
    // Exact cofactor matrix of upper 3x3 for physically accurate normals under non-uniform scale
    let c0 = draw.model[0].xyz;
    let c1 = draw.model[1].xyz;
    let c2 = draw.model[2].xyz;
    let n0 = cross(c1, c2);
    let n1 = cross(c2, c0);
    let n2 = cross(c0, c1);
    let wn_raw = n0 * in.normal.x + n1 * in.normal.y + n2 * in.normal.z;
    let wn_len = length(wn_raw);
    let wn = select(vec3<f32>(0.0, 1.0, 0.0), wn_raw / wn_len, wn_len > 1.0e-5);

    var out: VsOut;
    out.clip_pos = frame.view_proj * wp;
    out.world_pos = wp.xyz;
    out.world_normal = wn;
    out.uv = in.uv;
    out.ao = in.ao;
    out.part_pos = in.pos * vec3<f32>(length(c0), length(c1), length(c2));
    out.part_normal = in.normal;
    return out;
}

// Light of the photo studio around the scene, pre-filtered on the CPU: one mip per roughness step.
fn studio_env(dir_in: vec3<f32>, roughness: f32, alert_mix: f32) -> vec3<f32> {
    let dir = normalize(dir_in);
    let ring = select(dir.xz, vec2<f32>(1.0e-3, 0.0), dot(dir.xz, dir.xz) < 1.0e-6);
    let lod = clamp(roughness, 0.0, 1.0) * 4.0;
    // The sampler wraps in both directions: keep half a texel away from the poles
    let pole = exp2(ceil(lod)) / 256.0;
    let uv = vec2<f32>(
        atan2(ring.y, ring.x) / (2.0 * PI) + 0.5,
        clamp(acos(clamp(dir.y, -1.0, 1.0)) / PI, pole, 1.0 - pole),
    );
    let studio = textureSampleLevel(studio_tex, studio_samp, uv, lod).rgb;
    // Coral glow on both flanks while a critical request is pending
    let flank = exp(-pow((dir.y - 0.06) * 3.4, 2.0)) * smoothstep(0.40, 0.95, abs(dir.x));
    let ember = vec3<f32>(0.92, 0.34, 0.25) * flank * mix(0.60, 0.24, roughness);
    return studio + ember * alert_mix;
}

// Fast analytic hemisphere irradiance matching mip-4 of the studio panorama (no atan2/acos/fetch).
fn studio_irradiance(dir: vec3<f32>, alert_mix: f32) -> vec3<f32> {
    let up = clamp(dir.y * 0.5 + 0.5, 0.0, 1.0);
    let nadir = vec3<f32>(0.05, 0.08, 0.12);
    let horizon = vec3<f32>(0.22, 0.28, 0.36);
    let zenith = vec3<f32>(0.76, 0.91, 1.08);
    var irr = select(
        mix(nadir, horizon, up * 2.0),
        mix(horizon, zenith, (up - 0.5) * 2.0),
        up >= 0.5,
    );
    let front = clamp(dir.z, 0.0, 1.0) * smoothstep(-0.6, 0.6, dir.y);
    irr += vec3<f32>(0.42, 0.52, 0.62) * front;
    if alert_mix > 0.001 {
        let flank = (1.0 - abs(dir.y)) * smoothstep(0.35, 0.95, abs(dir.x));
        irr += vec3<f32>(0.22, 0.08, 0.06) * flank * alert_mix;
    }
    return irr;
}

// Split-sum environment reflectance (Karis' analytic fit).
fn env_brdf(f0: vec3<f32>, roughness: f32, ndv: f32) -> vec3<f32> {
    let r = roughness * vec4<f32>(-1.0, -0.0275, -0.572, 0.022) + vec4<f32>(1.0, 0.0425, 1.04, -0.04);
    let a004 = min(r.x * r.x, exp2(-9.28 * ndv)) * r.x + r.y;
    let ab = vec2<f32>(-1.04, 1.04) * a004 + r.zw;
    return f0 * ab.x + vec3<f32>(ab.y);
}

struct Grain {
    normal: vec3<f32>,
    gloss: f32,
};

fn axis_dir(axis: vec3<f32>) -> vec3<f32> {
    return axis / max(length(axis), 1.0e-5);
}

// Brushed metal relief (see `ibl.rs`), projected along the three axes of the part.
fn brushed_grain(part_pos: vec3<f32>, part_normal: vec3<f32>, n: vec3<f32>, strength: f32) -> Grain {
    let p = part_pos * 0.62;
    let w_raw = pow(abs(part_normal), vec3<f32>(5.0));
    let w = w_raw / max(w_raw.x + w_raw.y + w_raw.z, 1.0e-4);
    let gx = textureSample(grain_tex, studio_samp, p.zy);
    let gy = textureSample(grain_tex, studio_samp, p.xz);
    let gz = textureSample(grain_tex, studio_samp, p.xy);
    let sx = (gx.xy * 2.0 - 1.0) * w.x;
    let sy = (gy.xy * 2.0 - 1.0) * w.y;
    let sz = (gz.xy * 2.0 - 1.0) * w.z;
    let bump = axis_dir(draw.model[0].xyz) * (sy.x + sz.x)
        + axis_dir(draw.model[1].xyz) * (sx.y + sz.y)
        + axis_dir(draw.model[2].xyz) * (sx.x + sy.y);

    var out: Grain;
    out.normal = normalize(n - (bump - n * dot(bump, n)) * strength);
    out.gloss = dot(vec3<f32>(gx.z, gy.z, gz.z), w) - 0.5;
    return out;
}

// Widens the highlight where the surface turns within a pixel: fine bevels glow instead of sparkling.
fn stable_roughness(roughness: f32, n: vec3<f32>) -> f32 {
    let du = dpdx(n);
    let dv = dpdy(n);
    let spread = min(0.5 * (dot(du, du) + dot(dv, dv)), 0.18);
    let alpha = roughness * roughness;
    return sqrt(sqrt(clamp(alpha * alpha + spread, 0.0, 1.0)));
}

// Ruler line of constant pixel width. `x` counts graduations and changes by `fw` per pixel.
fn tick_line(x: f32, fw: f32, width_px: f32) -> f32 {
    let d = abs(fract(x + 0.5) - 0.5) / max(fw, 1.0e-4);
    // Melts away before neighbouring graduations would merge into a moire
    return clamp(width_px * 0.5 + 0.5 - d, 0.0, 1.0) * smoothstep(0.42, 0.20, fw);
}

fn band(x: f32, from_x: f32, to_x: f32, soft: f32) -> f32 {
    return smoothstep(from_x, from_x + soft, x) * smoothstep(to_x, to_x - soft, x);
}

fn distribution_ggx(ndh: f32, alpha: f32) -> f32 {
    let a2 = alpha * alpha;
    let denom = ndh * ndh * (a2 - 1.0) + 1.0;
    return a2 / max(PI * denom * denom, 0.0001);
}

fn geometry_schlick(ndv: f32, rough: f32) -> f32 {
    let r = rough + 1.0;
    let k = (r * r) / 8.0;
    return ndv / max(ndv * (1.0 - k) + k, 0.0001);
}

fn fresnel_schlick(cos_t: f32, f0: vec3<f32>) -> vec3<f32> {
    return f0 + (vec3<f32>(1.0) - f0) * pow(clamp(1.0 - cos_t, 0.0, 1.0), 5.0);
}

fn sample_shadow_pcf(world_pos: vec3<f32>, world_normal: vec3<f32>) -> f32 {
    let strength = frame.viewport_fog.w;
    if strength <= 0.001 {
        return 1.0;
    }
    let biased_pos = world_pos + world_normal * 0.028;
    let lp = frame.light_view_proj * vec4<f32>(biased_pos, 1.0);
    let ndc = lp.xyz / max(lp.w, 1.0e-5);
    let uv = vec2<f32>(ndc.x * 0.5 + 0.5, 0.5 - ndc.y * 0.5);
    let depth = ndc.z - 0.0022;
    let in_bounds = uv.x >= 0.01 && uv.x <= 0.99 && uv.y >= 0.01 && uv.y <= 0.99 && depth > 0.0 && depth < 1.0;
    if !in_bounds {
        return 1.0;
    }

    let texel = 1.65 * frame.quality_shadow.x;
    let safe_uv = clamp(uv, vec2<f32>(0.005), vec2<f32>(0.995));
    let safe_depth = clamp(depth, 0.0, 1.0);

    // Software tier: 4-tap PCF kernel (2.25x fewer shadow comparisons).
    if frame.quality_shadow.y > 0.5 {
        let offsets4 = array<vec2<f32>, 4>(
            vec2<f32>(-0.75, -0.75),
            vec2<f32>( 0.75, -0.75),
            vec2<f32>(-0.75,  0.75),
            vec2<f32>( 0.75,  0.75),
        );
        var acc4 = 0.0;
        for (var i = 0; i < 4; i = i + 1) {
            acc4 += textureSampleCompareLevel(shadow_tex, shadow_samp, safe_uv + offsets4[i] * texel, safe_depth);
        }
        return mix(1.0, acc4 * 0.25, strength);
    }

    var acc = 0.0;
    let offsets = array<vec2<f32>, 9>(
        vec2<f32>(-1.0, -1.0), vec2<f32>(0.0, -1.0), vec2<f32>(1.0, -1.0),
        vec2<f32>(-1.0,  0.0), vec2<f32>(0.0,  0.0), vec2<f32>(1.0,  0.0),
        vec2<f32>(-1.0,  1.0), vec2<f32>(0.0,  1.0), vec2<f32>(1.0,  1.0),
    );
    for (var i = 0; i < 9; i = i + 1) {
        acc += textureSampleCompareLevel(shadow_tex, shadow_samp, safe_uv + offsets[i] * texel, safe_depth);
    }
    return mix(1.0, acc / 9.0, strength);
}

fn apply_chamber_fog(col: vec3<f32>, world_pos: vec3<f32>, alert_mix: f32) -> vec3<f32> {
    let fog_d = frame.viewport_fog.z;
    if fog_d <= 0.0001 {
        return col;
    }
    let dist = length(world_pos - frame.cam_pos_time.xyz);
    let fog_start = max(dist - 5.2, 0.0);
    let fog_t = 1.0 - exp(-fog_start * fog_start * fog_d * 0.022);
    let fog_col = mix(
        vec3<f32>(0.022, 0.036, 0.056),
        vec3<f32>(0.036, 0.024, 0.030),
        alert_mix * 0.35,
    );
    return mix(col, fog_col, clamp(fog_t, 0.0, 0.78));
}

fn eval_local_point_light(
    world_pos: vec3<f32>,
    n: vec3<f32>,
    v: vec3<f32>,
    base_col: vec3<f32>,
    metallic: f32,
    roughness: f32,
    f0: vec3<f32>,
) -> vec3<f32> {
    let intensity = frame.point_light_pos.w;
    if intensity <= 0.001 {
        return vec3<f32>(0.0);
    }
    let to_l = frame.point_light_pos.xyz - world_pos;
    let dist = length(to_l);
    let radius = max(frame.point_light_col.w, 0.5);
    if dist >= radius {
        return vec3<f32>(0.0);
    }
    let l = to_l / max(dist, 0.001);
    let falloff = pow(clamp(1.0 - dist / radius, 0.0, 1.0), 2.0) / (0.18 + dist * dist);
    let ndl = max(dot(n, l), 0.0);
    let ndv = clamp(dot(n, v), 0.02, 1.0);
    let h = normalize(v + l);
    let ndh = max(dot(n, h), 0.0);
    let hdv = max(dot(h, v), 0.0);
    let alpha_r = roughness * roughness;
    let d = distribution_ggx(ndh, alpha_r);
    let g = geometry_schlick(ndv, roughness) * geometry_schlick(ndl, roughness);
    let f = fresnel_schlick(hdv, f0);
    let spec = min((d * g * f) / max(4.0 * ndv * ndl, 0.06), vec3<f32>(2.4));
    let kd = (vec3<f32>(1.0) - f) * (1.0 - metallic);
    return (kd * base_col / PI + spec) * frame.point_light_col.rgb * intensity * falloff * ndl;
}

fn safe_hdr(c: vec3<f32>) -> vec3<f32> {
    let finite = select(vec3<f32>(0.0), c, c == c);
    return clamp(finite, vec3<f32>(0.0), vec3<f32>(3.4));
}

// ── OPAQUE PASS FRAGMENT SHADER (does not access opaque_tex!) ───────────────
@fragment
fn fs_opaque(in: VsOut, @builtin(front_facing) is_front: bool) -> @location(0) vec4<f32> {
    let mat_kind = draw.pbr_params.z;
    let emissive_strength = draw.pbr_params.w;
    let emissive_col = draw.emissive_hover.rgb;

    // Kind 2 (opaque emissive, e.g., oculus skylight dome): skip normal/shadow work completely.
    if mat_kind > 1.5 && mat_kind < 2.5 {
        let r_uv = length(in.uv * 2.0 - 1.0);
        let dome = mix(0.10, 1.0, pow(clamp(1.0 - r_uv * r_uv, 0.0, 1.0), 1.35));
        return vec4<f32>(safe_hdr(emissive_col * emissive_strength * dome), 1.0);
    }

    let base_col = draw.albedo_alpha.rgb;
    let base_alpha = draw.albedo_alpha.a;
    let metallic = clamp(draw.pbr_params.x, 0.0, 1.0);
    let roughness = clamp(draw.pbr_params.y, 0.08, 0.98);
    let hover = draw.emissive_hover.w;
    let alert_mix = frame.key_dir_alert.w;
    let ao = clamp(in.ao, 0.08, 1.0);

    let n_len = length(in.world_normal);
    var n = select(vec3<f32>(0.0, 1.0, 0.0), in.world_normal / n_len, n_len > 1.0e-4);
    let v_raw = frame.cam_pos_time.xyz - in.world_pos;
    let v_len = length(v_raw);
    let v = select(vec3<f32>(0.0, 0.0, 1.0), v_raw / v_len, v_len > 1.0e-4);
    if !is_front && dot(n, v) < 0.0 {
        n = -n;
    }
    let ndv = clamp(dot(n, v), 0.02, 1.0);
    let refl = reflect(-v, n);
    let shadow = sample_shadow_pcf(in.world_pos, n);

    // Kind 7: Semi-reflective 3D architectural studio floor
    if mat_kind > 6.5 && mat_kind < 7.5 {
        let r_xz = length(in.world_pos.xz);
        let floor_rough = clamp(roughness + smoothstep(2.0, 10.0, r_xz) * 0.24, 0.16, 0.62);
        let f0 = vec3<f32>(0.055);
        let f_ibl = fresnel_schlick(ndv, f0);

        // Overhead skylight reflection directly on the glossy circular floor
        let env_r = studio_env(refl, floor_rough, alert_mix);
        let sky_pool = exp(-r_xz * r_xz * 0.072);
        // Whisper-subtle concentric architectural floor inlay seams
        let dr_a = (r_xz - 4.10) * 18.0;
        let dr_b = (r_xz - 7.10) * 14.0;
        let ring_a = exp(-(dr_a * dr_a)) * 0.075;
        let ring_b = exp(-(dr_b * dr_b)) * 0.055;
        let seam = ring_a + ring_b;

        let key_l = normalize(frame.key_dir_alert.xyz);
        let ndl = max(dot(n, key_l), 0.0);
        let diff = base_col * (0.48 + 0.52 * shadow * ndl) * ao;
        // Soft broad diffuse-biased local bounce on floor (prevents sharp screen-edge specular streaks!)
        let local_pt = eval_local_point_light(in.world_pos, n, v, base_col, 0.06, max(floor_rough, 0.52), f0);

        // Soft glossy studio reflection + hero skylight bounce on floor
        let pool_tint = mix(vec3<f32>(0.088, 0.145, 0.205), vec3<f32>(0.15, 0.055, 0.055), alert_mix);
        let spec_refl = env_r * f_ibl * mix(0.95, 0.35, floor_rough) * (0.55 + 0.45 * shadow);
        var col = diff + spec_refl + pool_tint * sky_pool * (0.52 + 0.48 * shadow)
            + vec3<f32>(0.16, 0.24, 0.34) * seam * ao + local_pt;
        col = apply_chamber_fog(col, in.world_pos, alert_mix);
        return vec4<f32>(safe_hdr(col), 1.0);
    }

    // Kind 0: machined metal, satin ceramic and architecture
    // Skip triplanar brushed metal grain on non-metallic walls/architecture (metallic < 0.25).
    var gn = n;
    var rough_eff = stable_roughness(roughness, n);
    if metallic >= 0.25 {
        let grain = brushed_grain(in.part_pos, in.part_normal, n, 0.016 + 0.050 * metallic);
        gn = grain.normal;
        rough_eff = clamp(rough_eff + grain.gloss * 0.09 * metallic, 0.08, 0.98);
    }
    let gndv = clamp(dot(gn, v), 0.02, 1.0);
    let f0 = mix(vec3<f32>(0.048), base_col, metallic);
    let alpha_r = rough_eff * rough_eff;

    let lights_dir = array<vec3<f32>, 3>(
        normalize(frame.key_dir_alert.xyz),
        normalize(frame.rim_dir_mode.xyz),
        normalize(vec3<f32>(-0.52, -0.18, 0.83)),
    );
    let lights_col = array<vec3<f32>, 3>(
        vec3<f32>(2.55, 2.72, 2.95),
        vec3<f32>(1.10, 1.48, 1.82),
        vec3<f32>(0.34, 0.44, 0.58),
    );
    let lights_shad = array<f32, 3>(shadow, 1.0, 1.0);

    var lo = vec3<f32>(0.0);
    for (var i = 0; i < 3; i = i + 1) {
        let l = lights_dir[i];
        let h = normalize(v + l);
        let ndl = max(dot(gn, l), 0.0);
        let ndh = max(dot(gn, h), 0.0);
        let hdv = max(dot(h, v), 0.0);

        let d = distribution_ggx(ndh, alpha_r);
        let g = geometry_schlick(gndv, rough_eff) * geometry_schlick(ndl, rough_eff);
        let f = fresnel_schlick(hdv, f0);
        // The panorama already mirrors the lamps: these only add the heart of the highlight
        let spec = min((d * g * f) / max(4.0 * gndv * ndl, 0.05), vec3<f32>(2.4)) * 0.55;
        let kd = (vec3<f32>(1.0) - f) * (1.0 - metallic);
        let diffuse = kd * base_col / PI;
        lo += (diffuse + spec) * lights_col[i] * ndl * lights_shad[i];
    }

    // Cyan light of the Vault diamond on the inside of the petals
    lo += eval_local_point_light(in.world_pos, gn, v, base_col, metallic, rough_eff, f0);

    // Studio reflections, dimmed in cavities (Lagarde) and under the parts that shade this one
    let spec_ao = clamp(pow(gndv + ao, exp2(-16.0 * rough_eff - 1.0)) - 1.0 + ao, 0.12, 1.0);
    let env_spec = studio_env(reflect(-v, gn), rough_eff, alert_mix)
        * env_brdf(f0, rough_eff, gndv) * spec_ao * (0.74 + 0.26 * shadow) * 0.94;
    let env_diff = studio_irradiance(gn, alert_mix) * (1.0 - metallic) * base_col * 0.38 * ao;

    // Server discs (hover > 1.5): three status lights at the bottom of the light channel, which
    // the AO channel marks, and a faint glow running all around it
    var led_emit = vec3<f32>(0.0);
    if hover > 1.5 {
        let channel = smoothstep(0.42, 0.32, in.ao);
        let along = abs(in.uv.x - 0.25);
        let lights = smoothstep(0.0062, 0.0036, along) + smoothstep(0.0062, 0.0036, abs(along - 0.020));
        led_emit = mix(vec3<f32>(0.90, 0.98, 1.0), emissive_col, 0.45) * lights * channel * 2.6
            + emissive_col * channel * 0.16;
    }

    let hover_val = select(hover, 0.0, hover > 1.5);
    let rim_lift = pow(1.0 - ndv, 3.4) * (0.12 + hover_val * 0.48)
        * mix(vec3<f32>(0.58, 0.84, 1.0), emissive_col, 0.55) * ao;
    var color = lo + env_spec + env_diff + emissive_col * emissive_strength + rim_lift + led_emit;
    color = apply_chamber_fog(color, in.world_pos, alert_mix);
    return vec4<f32>(safe_hdr(color), base_alpha);
}

// ── TRANSPARENT / REFRACTIVE GLASS / VOLUMETRICS PASS FRAGMENT SHADER ───────
@fragment
fn fs_glass(in: VsOut, @builtin(front_facing) is_front: bool) -> @location(0) vec4<f32> {
    let mat_kind = draw.pbr_params.z;
    let base_col = draw.albedo_alpha.rgb;
    let base_alpha = draw.albedo_alpha.a;
    let metallic = clamp(draw.pbr_params.x, 0.0, 1.0);
    let roughness = clamp(draw.pbr_params.y, 0.04, 0.98);
    let emissive_strength = draw.pbr_params.w;
    let emissive_col = draw.emissive_hover.rgb;
    let hover = draw.emissive_hover.w;
    let t = frame.cam_pos_time.w;
    let alert_mix = frame.key_dir_alert.w;
    let ao = clamp(in.ao, 0.1, 1.0);
    let screen_uv = clamp(in.clip_pos.xy / max(frame.viewport_fog.xy, vec2<f32>(1.0)), vec2<f32>(0.002), vec2<f32>(0.998));

    // Kind 3: Floor radial contact shadow (emissive_strength < 0) OR luminous contact pool (>= 0)
    if mat_kind > 2.5 && mat_kind < 3.5 {
        let p = in.uv * 2.0 - 1.0;
        let d = length(p);
        if emissive_strength < 0.0 {
            // Below -1.5: ambient shadow of a floating prompt (flat core, slow falloff).
            let contact = pow(clamp(1.0 - d, 0.0, 1.0), 2.2);
            let ambient = smoothstep(1.0, 0.42, d) * smoothstep(1.0, 0.70, d);
            let occ = select(contact, ambient, emissive_strength < -1.5) * base_alpha;
            return vec4<f32>(0.004, 0.008, 0.016, clamp(occ, 0.0, 0.86));
        }
        let soft = pow(clamp(1.0 - d, 0.0, 1.0), 2.4);
        return vec4<f32>(safe_hdr(emissive_col * emissive_strength * soft), base_alpha * soft);
    }

    let n_len = length(in.world_normal);
    var n = select(vec3<f32>(0.0, 0.0, 1.0), in.world_normal / n_len, n_len > 1.0e-4);
    let v_raw = frame.cam_pos_time.xyz - in.world_pos;
    let v_len = length(v_raw);
    let v = select(vec3<f32>(0.0, 0.0, 1.0), v_raw / v_len, v_len > 1.0e-4);
    if dot(n, v) < 0.0 {
        n = -n;
    }
    let ndv = clamp(dot(n, v), 0.02, 1.0);

    // Kind 8: 3D Volumetric Skylight God-Ray Cone (pure soft additive light curtains!)
    if mat_kind > 7.5 {
        // Smooth grazing falloff eliminates any polygon edge visibility
        let edge_fade = pow(ndv, 1.85);
        // Vertical attenuation from bright skylight top (v=0) into misty chamber bottom (v=1)
        let vert_fade = smoothstep(0.0, 0.14, in.uv.y) * pow(clamp(1.0 - in.uv.y, 0.0, 1.0), 1.45);
        // Subtle layered volumetric light shafts streaming downward (compensated for single-sided culling)
        let shaft = 0.56
            + 0.28 * pow(0.5 + 0.5 * sin(in.uv.x * 6.28318 * 5.0 + 0.6), 2.0)
            + 0.16 * pow(0.5 + 0.5 * cos(in.uv.x * 6.28318 * 9.0 - 0.8), 2.6);
        let intensity = edge_fade * vert_fade * shaft * emissive_strength * 1.65;
        return vec4<f32>(safe_hdr(emissive_col * intensity), clamp(base_alpha * 1.45 * edge_fade * vert_fade, 0.0, 1.0));
    }

    // Kind 4: Bold luminous graduated arc gauge (60s dev ring / calibration ring)
    if mat_kind > 3.5 && mat_kind < 4.5 {
        let ratio = clamp(hover, 0.0, 1.0);
        let aa_u = max(fwidth(in.uv.x), 0.005);
        let active_mask = 1.0 - smoothstep(ratio - aa_u, ratio + aa_u, in.uv.x);
        let fine_tick = smoothstep(0.22, 0.05, abs(fract(in.uv.x * 60.0) - 0.5));
        let maj_tick = smoothstep(0.16, 0.04, abs(fract(in.uv.x * 12.0) - 0.5));
        let tick_boost = 0.92 + fine_tick * 0.14 + maj_tick * 0.28;
        let is_lit = mix(0.16, 1.0, active_mask);
        let col = mix(base_col, emissive_col, active_mask) * emissive_strength * is_lit * tick_boost;
        let alpha = base_alpha * mix(0.12, 1.0, active_mask);
        return vec4<f32>(safe_hdr(col), alpha);
    }

    // Kind 5: countdown crown, a thin open tube of polished glass. The AO channel names its parts:
    // 1.0 outer wall, 0.8 inner wall, 0.5 rounded lips.
    if mat_kind > 4.5 && mat_kind < 5.5 {
        let ratio = clamp(hover, 0.0, 1.0);
        let outer = smoothstep(0.86, 0.94, in.ao);
        let lip = 1.0 - smoothstep(0.55, 0.70, in.ao);
        let front = band(in.uv.x, 0.22, 0.78, 0.06);
        let fresnel = pow(1.0 - ndv, 3.0);
        let env = studio_env(reflect(-v, n), 0.05, alert_mix);

        // The wall is thin: it bends the view only where the tube turns away
        let bend = vec2<f32>(n.x, -n.y) * (0.003 + 0.013 * (1.0 - ndv));
        let behind = textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - bend, vec2<f32>(0.002), vec2<f32>(0.998)), 0.0).rgb;
        let body = mix(behind * vec3<f32>(0.90, 0.97, 1.02), base_col * 0.60, clamp(base_alpha * 0.62, 0.0, 0.60));

        // Hairline ruler engraved on the front, parted around the readout. It goes dark from both
        // ends towards the readout as time runs out.
        let fw = fwidth(in.uv.x);
        let from_axis = abs(in.uv.x - 0.5);
        let ruler = outer * smoothstep(0.100, 0.128, from_axis) * smoothstep(0.250, 0.205, from_axis);
        let minor = tick_line(in.uv.x * 180.0, fw * 180.0, 1.0) * band(in.uv.y, 0.40, 0.62, 0.05);
        let major = tick_line(in.uv.x * 36.0, fw * 36.0, 1.5) * band(in.uv.y, 0.29, 0.73, 0.05);
        let ticks = max(minor * 0.62, major) * ruler;
        let reach = (from_axis - 0.105) / 0.125;
        let lit = 1.0 - smoothstep(ratio - 0.04, ratio + 0.04, reach);
        let ink = mix(
            vec3<f32>(0.26, 0.33, 0.40),
            mix(vec3<f32>(0.94, 0.98, 1.0), emissive_col, 0.38) * 1.20,
            lit,
        );

        let wall = mix(0.55, 1.0, max(outer, lip));
        let col = body
            + env * (0.05 + 0.85 * fresnel) * wall
            + vec3<f32>(0.66, 0.78, 0.90) * lip * mix(0.10, 0.26, front)
            + ink * ticks
            + emissive_col * (emissive_strength * lip * front * 0.10);
        let alpha = clamp(
            base_alpha * mix(0.42, 0.66, front) + fresnel * 0.46 + lip * mix(0.20, 0.42, front) + ticks * 0.85,
            0.04,
            0.96,
        );
        return vec4<f32>(safe_hdr(col), alpha);
    }

    // Kind 2: soft light without any hard edge
    if mat_kind > 1.5 && mat_kind < 2.5 {
        let end_fade = select(
            1.0,
            smoothstep(0.0, 0.16, in.uv.x) * smoothstep(1.0, 0.84, in.uv.x),
            metallic > 0.5,
        );
        let stream = metallic > 0.5;
        let pulse = 1.0 + 0.85 * exp(-pow((fract(in.uv.x - t * 0.26) - 0.5) * 7.0, 2.0));
        if hover < -0.5 {
            // Bright at heart, gone at its own silhouette: mist, bokeh or the halo of a light stream
            // (slightly boosted to match two-sided energy with backface culling enabled)
            let heart = pow(ndv, 3.6) * end_fade;
            let col = emissive_col * (emissive_strength * 1.45) * heart * select(1.0, pulse, stream);
            return vec4<f32>(safe_hdr(col), clamp(base_alpha * 1.30 * heart, 0.0, 1.0));
        }
        if hover < -0.1 {
            // Thin optical ribbon, uv.y across: both edges melt away
            let across = clamp(4.0 * in.uv.y * (1.0 - in.uv.y), 0.0, 1.0);
            let veil = across * across * end_fade;
            let sheen = studio_env(reflect(-v, n), 0.18, alert_mix) * 0.22;
            let col = emissive_col * emissive_strength * (0.62 + 0.38 * across) + sheen;
            return vec4<f32>(safe_hdr(col), clamp(base_alpha * veil * (0.55 + 0.45 * (1.0 - ndv)), 0.0, 1.0));
        }
        let core_soft = mix(0.30, 1.10, ndv * ndv);
        let col = emissive_col * emissive_strength * core_soft * select(1.0, pulse, stream) * (1.0 + hover * 0.32);
        return vec4<f32>(safe_hdr(col), clamp(base_alpha * end_fade * mix(0.35, 1.0, ndv), 0.0, 1.0));
    }

    let refl = reflect(-v, n);

    // Kind 6: brilliant-cut crystal. Light enters through a facet, bounces on the opposite side and
    // leaves split into colours, so each flat facet mirrors its own part of the studio.
    if mat_kind > 5.5 && mat_kind < 6.5 {
        let fresnel = pow(1.0 - ndv, 4.0);
        let far_facet = normalize(vec3<f32>(-n.x, 0.62 - 0.35 * n.y, -n.z));
        var fire: vec3<f32>;
        if frame.quality_shadow.y > 0.5 {
            fire = studio_env(reflect(refract(-v, n, 1.0 / 2.15), far_facet), 0.02, alert_mix);
        } else {
            fire = vec3<f32>(
                studio_env(reflect(refract(-v, n, 1.0 / 1.95), far_facet), 0.02, alert_mix).r,
                studio_env(reflect(refract(-v, n, 1.0 / 2.15), far_facet), 0.02, alert_mix).g,
                studio_env(reflect(refract(-v, n, 1.0 / 2.40), far_facet), 0.02, alert_mix).b,
            );
        }
        let skin = studio_env(refl, 0.02, alert_mix);

        let refr_vec = vec2<f32>(n.x, -n.y);
        let behind = textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - refr_vec * 0.040, vec2<f32>(0.002), vec2<f32>(0.998)), 0.0).rgb;

        let key_l = normalize(frame.key_dir_alert.xyz);
        let glint = pow(max(dot(n, normalize(key_l + v)), 0.0), 220.0) * 2.6;
        // Its own cold light, stronger in the facets that look down into the stone
        let glow = emissive_col * emissive_strength * (0.22 + 0.46 * clamp(dot(far_facet, v) * 0.5 + 0.5, 0.0, 1.0));
        let depth = select(0.50, 1.0, is_front);
        let tint = mix(vec3<f32>(1.0), base_col, 0.45);
        let col = (behind * base_col * 0.55
            + fire * tint * 0.62
            + skin * (0.17 + 0.83 * fresnel)
            + glow
            + vec3<f32>(0.90, 0.98, 1.0) * glint) * depth;
        let safe_col = safe_hdr(col);
        let brightness = max(max(safe_col.r, safe_col.g), safe_col.b);
        let alpha = select(0.55, clamp(base_alpha + 0.30 * brightness + fresnel * 0.40, 0.45, 0.98), is_front);
        let safe_alpha = select(0.55, alpha, alpha == alpha);
        return vec4<f32>(safe_col, safe_alpha);
    }

    // Kind 1: thick optical glass. `metallic` tells the shapes apart:
    //   < 0.30      moulded crystal (Malo shield, prod shield, capsule dome)
    //   0.30..0.58  etched plates (folders, membranes)
    //   0.58..0.70  long ribbon of glass, both ends melting away
    //   > 0.70      blown bubble
    let is_etched = metallic > 0.30 && metallic < 0.70;
    let is_ribbon = metallic > 0.58 && metallic < 0.70;
    let is_bubble = metallic >= 0.70;

    let grazing = 1.0 - ndv;
    let fresnel = 0.04 + 0.96 * pow(grazing, select(4.4, 5.0, is_bubble));
    let edge = pow(grazing, select(2.6, 3.4, is_bubble));
    let env = studio_env(refl, stable_roughness(roughness * 0.72, n), alert_mix);

    // Taken before any early return, where neighbouring pixels still agree
    let px = max(fwidth(in.uv.y), 1.0e-4);

    // Rear wall of a closed crystal, seen through the front one
    if !is_front && !is_etched {
        let back_col = base_col * 0.32
            + env * (0.10 + 0.58 * edge)
            + emissive_col * (emissive_strength * (0.05 + 0.34 * edge));
        let back_a = clamp(base_alpha * 0.42 + edge * 0.32, 0.03, 0.58);
        return vec4<f32>(safe_hdr(back_col), back_a);
    }

    // What lies behind, bent by the glass. Colours part on the bevels only, as in a prism.
    let bend_power = select(select(0.034, 0.014, is_etched), 0.020, is_bubble);
    let n_view = vec2<f32>(n.x, -n.y);
    let bend = n_view * bend_power * (0.40 + 0.95 * grazing);
    let uv_min = vec2<f32>(0.002);
    let uv_max = vec2<f32>(0.998);
    var refracted: vec3<f32>;
    if frame.quality_shadow.y > 0.5 {
        refracted = textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - bend, uv_min, uv_max), 0.0).rgb;
    } else {
        let split = n_view * (0.0012 + 0.0085 * smoothstep(0.12, 0.80, grazing));
        refracted = vec3<f32>(
            textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - bend - split, uv_min, uv_max), 0.0).r,
            textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - bend, uv_min, uv_max), 0.0).g,
            textureSampleLevel(opaque_tex, opaque_samp, clamp(screen_uv - bend + split, uv_min, uv_max), 0.0).b,
        );
    }

    // Beer-Lambert: the longer the way through the glass, the deeper its tint
    let thickness = 0.35 + grazing * 1.45;
    let clarity = clamp(base_col * 2.2 + vec3<f32>(0.35), vec3<f32>(0.05), vec3<f32>(0.99));
    let transmitted = refracted * exp(-(vec3<f32>(1.0) - clarity) * thickness * select(0.75, 0.25, is_bubble));

    // Light gathered inside a thick moulded block
    let caustic = exp(-pow(((in.uv.x * 0.72 + in.uv.y * 0.68) - 0.88) * 6.5, 2.0)) * 0.15
        + exp(-pow(((in.uv.x * 0.65 - in.uv.y * 0.55) + 0.12) * 8.0, 2.0)) * 0.08;
    var engraved = select(caustic, 0.0, is_bubble || is_etched);
    var frost = 0.0;
    if is_etched && !is_ribbon {
        // Hairlines and rows of micro data, about one pixel thick at any size
        let wave_y = in.uv.y + sin(in.uv.x * 6.8 + 0.5) * 0.038;
        let curve_a = clamp(1.1 - abs(wave_y - 0.60) / px, 0.0, 1.0);
        let curve_b = clamp(1.0 - abs(wave_y - 0.48 + sin(in.uv.x * 4.5) * 0.028) / px, 0.0, 1.0);
        let curve_c = clamp(0.9 - abs(wave_y - 0.36 - cos(in.uv.x * 5.2) * 0.022) / px, 0.0, 1.0);
        let row = in.uv.y * 30.0;
        let cell = vec2<f32>(floor(in.uv.x * 26.0), floor(row));
        let word = step(0.34, fract(sin(dot(cell, vec2<f32>(12.9898, 78.233))) * 43758.547));
        let data = band(fract(row), 0.28, 0.72, 0.16) * word
            * band(in.uv.x, 0.10, 0.58, 0.03) * band(in.uv.y, 0.13, 0.40, 0.02)
            * smoothstep(0.55, 0.25, px * 30.0);
        engraved = (curve_a * 0.46 + curve_b * 0.34 + curve_c * 0.24) * band(in.uv.x, 0.05, 0.95, 0.14)
            + data * 0.20;
        // Sand-blasted upper edge
        let speckle = textureSampleLevel(
            grain_tex,
            studio_samp,
            in.part_pos.xy * 1.9 + in.part_pos.zz,
            clamp(log2(px * 480.0), 0.0, 6.0),
        ).w;
        frost = smoothstep(0.915, 0.985, in.uv.y) * (0.34 + 0.46 * speckle)
            + smoothstep(0.045, 0.0, in.uv.y) * 0.14;
    }

    let key_l = normalize(frame.key_dir_alert.xyz);
    let rim_l = normalize(frame.rim_dir_mode.xyz);
    let glint = min(pow(max(dot(n, normalize(key_l + v)), 0.0), mix(180.0, 48.0, roughness)), 1.0) * 0.55
        + min(pow(max(dot(n, normalize(rim_l + v)), 0.0), 90.0), 1.0) * 0.18;

    // Reflections sit on the surface: the transparency of the glass must not dim them
    let glare = env * (fresnel + 0.035) * ao
        + vec3<f32>(0.90, 0.96, 1.0) * (glint + engraved * 0.50 + frost);
    let safe_glare = safe_hdr(glare);
    let glare_peak = max(safe_glare.r, max(safe_glare.g, safe_glare.b));
    let rim_glow = select(0.06 + edge * 0.62 + hover * 0.35, edge * 0.30 + hover * 0.24, is_bubble);
    let fill = clamp(base_alpha * select(0.65, 0.28, is_bubble), 0.04, 0.55);
    let body = mix(transmitted, base_col * select(0.32, 0.12, is_bubble), fill)
        + emissive_col * (emissive_strength * rim_glow);

    let cover = select(
        clamp(base_alpha * 0.85 + edge * 0.50 + glare_peak * 0.42 + hover * 0.08, 0.06, 0.96),
        clamp(0.04 + edge * 0.46 + glare_peak * 0.40, 0.03, 0.78),
        is_bubble,
    );
    let safe_cover = select(select(0.06, 0.03, is_bubble), cover, cover == cover);
    let col = apply_chamber_fog(body + glare / max(safe_cover, 0.22), in.world_pos, alert_mix);
    let ends = select(1.0, band(in.uv.x, 0.0, 1.0, 0.28), is_ribbon);
    let safe_ends = select(0.0, clamp(ends, 0.0, 1.0), ends == ends);
    return vec4<f32>(safe_hdr(col), safe_cover * safe_ends);
}
