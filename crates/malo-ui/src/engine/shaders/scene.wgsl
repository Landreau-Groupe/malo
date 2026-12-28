// High-Precision Studio PBR + 9-Tap PCF Zenithal Shadow Map + Vertex AO + Local Point Light +
// High-Contrast Apple/Studio IBL + True Two-Pass Refractive Optical Crystal Glass +
// Semi-Reflective Architectural Chamber Floor + 3D Volumetric Skylight God-Rays.

struct FrameUniform {
    view_proj: mat4x4<f32>,
    light_view_proj: mat4x4<f32>,
    cam_pos_time: vec4<f32>,     // xyz = camera world pos, w = elapsed seconds
    key_dir_alert: vec4<f32>,    // xyz = key light dir (to light), w = alert mix
    rim_dir_mode: vec4<f32>,     // xyz = rim light dir, w = bg_mode (0=chamber, 1=calm, 2=critical)
    point_light_pos: vec4<f32>,  // xyz = local cyan vault diamond light pos, w = intensity
    point_light_col: vec4<f32>,  // rgb = linear light color, w = radius
    viewport_fog: vec4<f32>,     // xy = physical viewport px, z = fog_density, w = shadow_strength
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
//   2.0 = Soft emissive optical energy filament / light ribbon / bokeh orb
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
    return out;
}

// High-contrast studio procedural IBL: crisp white-glacier softbox bands separated by deep
// dark slate-indigo negative-fill horizon strips — produces authentic machined titanium & thick crystal!
fn studio_env(dir_in: vec3<f32>, roughness: f32, alert_mix: f32) -> vec3<f32> {
    let dir = normalize(dir_in);
    let r2 = roughness * roughness;
    let sharp = mix(1.0, 0.22, clamp(r2 * 1.45, 0.0, 1.0));

    // Deep dark negative-fill horizon band (gives chrome & brushed titanium dramatic contrast!)
    let horizon_dark = 1.0 - exp(-pow((dir.y + 0.02) * mix(5.8, 1.8, roughness), 2.0)) * mix(0.84, 0.30, roughness);
    let base_sky = mix(
        vec3<f32>(0.016, 0.026, 0.044),
        vec3<f32>(0.145, 0.215, 0.305),
        smoothstep(-0.30, 0.92, dir.y),
    ) * horizon_dark;

    // 1. Overhead circular bright white-glacier skylight oculus softbox
    let top_oculus = smoothstep(0.66 - roughness * 0.36, 0.92, dir.y)
        * smoothstep(0.84, 0.10, abs(dir.x - 0.04));

    // 2. Crisp upper-left diagonal key softbox strip (high-contrast silver-white)
    let left_dot = dot(dir, normalize(vec3<f32>(-0.74, 0.44, 0.50)));
    let left_strip = smoothstep(0.62 - roughness * 0.38, 0.94, left_dot);

    // 3. Crisp right cool glacier rim softbox strip
    let right_dot = dot(dir, normalize(vec3<f32>(0.80, 0.34, 0.48)));
    let right_strip = smoothstep(0.66 - roughness * 0.36, 0.95, right_dot);

    // 4. Tight upper-front gallery reflection bar (illuminates front chamfers & glass domes)
    let front_dot = dot(dir, normalize(vec3<f32>(-0.18, 0.62, 0.76)));
    let front_bar = smoothstep(0.72 - roughness * 0.36, 0.96, front_dot);

    // 5. Equatorial side fill (warm copper-coral in critical capsule mode, icy cyan in chamber)
    let side_band = exp(-pow((dir.y - 0.06) * 4.2, 2.0)) * smoothstep(0.45, 0.95, abs(dir.x));
    let side_tint = mix(
        vec3<f32>(0.24, 0.56, 0.78),
        vec3<f32>(0.92, 0.36, 0.28),
        alert_mix * 0.78,
    );

    // 6. Subtle reflective floor bounce below horizon
    let floor_bounce = smoothstep(-0.08, -0.78, dir.y)
        * mix(vec3<f32>(0.032, 0.072, 0.115), vec3<f32>(0.095, 0.036, 0.034), alert_mix * 0.55);

    return base_sky
        + vec3<f32>(2.45, 2.65, 2.90) * top_oculus * sharp
        + vec3<f32>(1.65, 1.90, 2.15) * left_strip * sharp
        + mix(vec3<f32>(0.95, 1.38, 1.75), vec3<f32>(1.40, 0.72, 0.62), alert_mix * 0.45) * right_strip * sharp
        + vec3<f32>(1.05, 1.25, 1.48) * front_bar * sharp * 0.68
        + side_tint * side_band * mix(0.62, 0.22, roughness)
        + floor_bounce;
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

    let texel = 1.65 / 1024.0;
    var acc = 0.0;
    let offsets = array<vec2<f32>, 9>(
        vec2<f32>(-1.0, -1.0), vec2<f32>(0.0, -1.0), vec2<f32>(1.0, -1.0),
        vec2<f32>(-1.0,  0.0), vec2<f32>(0.0,  0.0), vec2<f32>(1.0,  0.0),
        vec2<f32>(-1.0,  1.0), vec2<f32>(0.0,  1.0), vec2<f32>(1.0,  1.0),
    );
    let safe_uv = clamp(uv, vec2<f32>(0.005), vec2<f32>(0.995));
    let safe_depth = clamp(depth, 0.0, 1.0);
    for (var i = 0; i < 9; i = i + 1) {
        acc += textureSampleCompare(shadow_tex, shadow_samp, safe_uv + offsets[i] * texel, safe_depth);
    }
    let vis = acc / 9.0;
    let final_vis = select(1.0, vis, in_bounds);
    return mix(1.0, final_vis, strength);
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
    let base_col = draw.albedo_alpha.rgb;
    let base_alpha = draw.albedo_alpha.a;
    let metallic = clamp(draw.pbr_params.x, 0.0, 1.0);
    let roughness = clamp(draw.pbr_params.y, 0.08, 0.98);
    let emissive_strength = draw.pbr_params.w;
    let emissive_col = draw.emissive_hover.rgb;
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
        let ring_a = exp(-pow((r_xz - 4.10) * 18.0, 2.0)) * 0.075;
        let ring_b = exp(-pow((r_xz - 7.10) * 14.0, 2.0)) * 0.055;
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

    // Kind 2 (opaque emissive, e.g., oculus skylight dome)
    if mat_kind > 1.5 && mat_kind < 2.5 {
        let r_uv = length(in.uv * 2.0 - 1.0);
        let soft_dome = 1.0 - smoothstep(0.55, 1.02, r_uv) * 0.25;
        return vec4<f32>(safe_hdr(emissive_col * emissive_strength * soft_dome), 1.0);
    }

    // Kind 0: High-Contrast Machined Studio PBR
    let brush = sin(in.uv.x * 320.0 + in.uv.y * 22.0) * 0.011;
    let rough_eff = clamp(roughness + brush * metallic, 0.10, 0.96);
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
        let ndl = max(dot(n, l), 0.0);
        let ndh = max(dot(n, h), 0.0);
        let hdv = max(dot(h, v), 0.0);

        let d = distribution_ggx(ndh, alpha_r);
        let g = geometry_schlick(ndv, rough_eff) * geometry_schlick(ndl, rough_eff);
        let f = fresnel_schlick(hdv, f0);
        let spec = min((d * g * f) / max(4.0 * ndv * ndl, 0.05), vec3<f32>(2.8));
        let kd = (vec3<f32>(1.0) - f) * (1.0 - metallic);
        let diffuse = kd * base_col / PI;
        lo += (diffuse + spec) * lights_col[i] * ndl * lights_shad[i];
    }

    // Add real cyan point light from the Vault diamond (illuminates open petal interiors!)
    lo += eval_local_point_light(in.world_pos, n, v, base_col, metallic, rough_eff, f0);

    // Specular occlusion (Lagarde) + high-contrast IBL
    let spec_ao = clamp(pow(ndv + ao, exp2(-16.0 * rough_eff - 1.0)) - 1.0 + ao, 0.15, 1.0);
    let f_ibl = fresnel_schlick(ndv, f0);
    let env_spec = studio_env(refl, rough_eff, alert_mix) * f_ibl * mix(0.76, 0.28, rough_eff * rough_eff) * spec_ao;
    let env_diff = studio_env(n, 0.92, alert_mix) * (vec3<f32>(1.0) - f_ibl) * (1.0 - metallic) * base_col * 0.34 * ao;

    // Optional SSH Server Puck micro-LED dots along the front equatorial channel (hover > 1.5 tag!)
    var led_emit = vec3<f32>(0.0);
    if hover > 1.5 {
        let groove_band = smoothstep(0.08, 0.01, abs(in.uv.y - 0.46));
        let dot_a = smoothstep(0.018, 0.005, abs(in.uv.x - 0.21));
        let dot_b = smoothstep(0.018, 0.005, abs(in.uv.x - 0.25));
        let dot_c = smoothstep(0.018, 0.005, abs(in.uv.x - 0.29));
        let leds = (dot_a + dot_b + dot_c) * groove_band;
        led_emit = mix(vec3<f32>(0.90, 0.98, 1.0), emissive_col, 0.45) * leds * 2.2;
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
            let occ = pow(clamp(1.0 - d, 0.0, 1.0), 2.2) * base_alpha;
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
        // Subtle layered volumetric light shafts streaming downward
        let shaft = 0.56
            + 0.28 * pow(0.5 + 0.5 * sin(in.uv.x * 6.28318 * 5.0 + 0.6), 2.0)
            + 0.16 * pow(0.5 + 0.5 * cos(in.uv.x * 6.28318 * 9.0 - 0.8), 2.6);
        let intensity = edge_fade * vert_fade * shaft * emissive_strength;
        return vec4<f32>(safe_hdr(emissive_col * intensity), clamp(base_alpha * edge_fade * vert_fade, 0.0, 1.0));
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

    // Kind 5: Airy Sculpted Cylindrical Glass Countdown Crown (180 s / 102 s)
    if mat_kind > 4.5 && mat_kind < 5.5 {
        let ratio = clamp(hover, 0.0, 1.0);
        let front_f = select(0.0, 1.0, is_front);
        let fresnel = pow(1.0 - ndv, 2.1);
        let env = studio_env(reflect(-v, n), 0.12, alert_mix) * 0.34;

        // Real subtle glass refraction of background behind the cylindrical crown
        let view_off = vec2<f32>(n.x, -n.y) * 0.007;
        let bg_refr = textureSample(opaque_tex, opaque_samp, clamp(screen_uv + view_off, vec2<f32>(0.002), vec2<f32>(0.998))).rgb;

        // Crisp luminous white-glacier elliptical top & bottom cylinder lips (strong 3D oval perspective!)
        let rim_top = smoothstep(0.085, 0.0, in.uv.y);
        let rim_bot = smoothstep(0.915, 1.0, in.uv.y);
        let glass_rim = clamp(rim_top + rim_bot, 0.0, 1.0);

        // Delicate half-height vertical ruler graduations on FRONT wall only, gracefully parted around "180 s"
        let mid_band = smoothstep(0.32, 0.40, in.uv.y) * smoothstep(0.68, 0.60, in.uv.y);
        let center_gap = smoothstep(0.110, 0.155, abs(in.uv.x - 0.5)) * front_f;
        let edge_fade_x = smoothstep(0.04, 0.16, in.uv.x) * smoothstep(0.96, 0.84, in.uv.x);
        let tick_f = abs(fract(in.uv.x * 84.0) - 0.5);
        let tick_aa = max(fwidth(in.uv.x * 84.0), 0.09);
        let minor_tick = smoothstep(tick_aa * 0.55, 0.0, tick_f - 0.012) * mid_band * center_gap * edge_fade_x;
        let major_f = abs(fract(in.uv.x * 21.0) - 0.5);
        let major_tick = smoothstep(tick_aa * 0.22, 0.0, major_f - 0.010)
            * smoothstep(0.24, 0.33, in.uv.y) * smoothstep(0.76, 0.67, in.uv.y) * center_gap * edge_fade_x;

        // Two tiny luminous circular dots flanking the "180 s" gap (exact detail from concept!)
        let d_dot_l = length(vec2<f32>((in.uv.x - 0.348) * 5.8, in.uv.y - 0.50));
        let d_dot_r = length(vec2<f32>((in.uv.x - 0.652) * 5.8, in.uv.y - 0.50));
        let end_dots = (smoothstep(0.075, 0.025, abs(d_dot_l - 0.065)) + smoothstep(0.075, 0.025, abs(d_dot_r - 0.065))) * front_f;

        let sweep_d = abs(in.uv.x - 0.5) * 2.0;
        let prog_lit = 1.0 - smoothstep(ratio - 0.02, ratio + 0.02, sweep_d);
        let tick_col = mix(vec3<f32>(0.84, 0.92, 1.0), emissive_col, prog_lit * 0.32);

        // Airy frosted translucent optical glass cylinder (silky side glass frost + bright elliptical rims!)
        let body_mix = mix(bg_refr * vec3<f32>(1.04, 1.12, 1.20), base_col * 0.56, 0.30);
        let side_frost = pow(1.0 - ndv, 1.8) * 0.24;
        let col = body_mix
            + vec3<f32>(0.68, 0.80, 0.92) * side_frost
            + env * (0.16 + 0.82 * fresnel) * mix(0.45, 1.0, front_f)
            + vec3<f32>(0.94, 0.98, 1.0) * (glass_rim * mix(0.55, 1.15, front_f) + fresnel * 0.38)
            + tick_col * (minor_tick * 0.42 + major_tick * 0.78 + end_dots * 0.85)
            + emissive_col * (emissive_strength * rim_top * prog_lit * 0.22 * front_f);
        let alpha = clamp(
            base_alpha * mix(0.28, 0.48, front_f)
                + fresnel * mix(0.24, 0.42, front_f)
                + glass_rim * mix(0.48, 0.88, front_f)
                + minor_tick * 0.26
                + major_tick * 0.42
                + end_dots * 0.48,
            0.06,
            0.94,
        );
        return vec4<f32>(safe_hdr(col), alpha);
    }

    // Kind 2: Soft Emissive Optical Light Filament / Ribbon / Volumetric Mist Aura (hover < -0.5!)
    if mat_kind > 1.5 && mat_kind < 2.5 {
        if hover < -0.5 {
            // Pure silky volumetric aura sphere: brightest at center, fades seamlessly to 0.0 at rim!
            let radial_soft = pow(ndv, 3.6);
            let col = emissive_col * emissive_strength * radial_soft;
            return vec4<f32>(safe_hdr(col), clamp(base_alpha * radial_soft, 0.0, 1.0));
        }
        let core_soft = mix(0.50, 1.15, pow(ndv, 0.65));
        let end_fade = select(
            1.0,
            smoothstep(0.0, 0.16, in.uv.x) * smoothstep(1.0, 0.84, in.uv.x),
            metallic > 0.5,
        );
        let flow = 0.90 + 0.10 * sin(in.uv.x * 6.28318 * 2.0 - t * 2.2);
        let pulse = select(
            1.0,
            1.0 + 0.42 * exp(-pow((fract(in.uv.x - t * 0.34) - 0.5) * 9.0, 2.0)),
            emissive_strength > 1.05,
        );
        let col = emissive_col * emissive_strength * core_soft * flow * pulse * (1.0 + hover * 0.32);
        return vec4<f32>(safe_hdr(col), clamp(base_alpha * end_fade, 0.0, 1.0));
    }

    let refl = reflect(-v, n);

    // Kind 6: High-IOR Brilliant-Cut Refractive Crystal Diamond (Vault centerpiece!)
    if mat_kind > 5.5 && mat_kind < 6.5 {
        let fresnel = pow(1.0 - ndv, 3.0);
        let env = studio_env(refl, 0.04, alert_mix);
        // Strong diamond refraction + chromatic fire dispersion from opaque_tex
        let refr_vec = vec2<f32>(n.x, -n.y);
        let r_col = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - refr_vec * 0.052, vec2<f32>(0.002), vec2<f32>(0.998))).r;
        let g_col = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - refr_vec * 0.040, vec2<f32>(0.002), vec2<f32>(0.998))).g;
        let b_col = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - refr_vec * 0.028, vec2<f32>(0.002), vec2<f32>(0.998))).b;
        let refr = vec3<f32>(r_col, g_col, b_col);

        let key_l = normalize(frame.key_dir_alert.xyz);
        let rim_l = normalize(frame.rim_dir_mode.xyz);
        let spec_a = pow(max(dot(n, normalize(key_l + v)), 0.0), 160.0) * 2.4;
        let spec_b = pow(max(dot(n, normalize(rim_l + v)), 0.0), 96.0) * 1.4;
        let spec_c = pow(max(dot(n, normalize(vec3<f32>(0.0, 0.85, 0.52) + v)), 0.0), 64.0) * 1.2;

        // Internal icy-cyan diamond facet brilliance & dispersion fire
        let facet_glow = pow(ndv, 1.35) * 0.65 + (1.0 - ndv) * 0.35;
        let fire = vec3<f32>(0.78, 0.96, 1.0) * spec_a
            + vec3<f32>(0.55, 0.92, 1.0) * spec_b
            + vec3<f32>(0.92, 0.98, 1.0) * spec_c;
        let back_mult = select(0.52, 1.0, is_front);
        let col = (refr * base_col * 1.45 + emissive_col * emissive_strength * facet_glow
            + env * (0.28 + 1.15 * fresnel) + fire) * back_mult;
        let alpha = select(0.45, clamp(base_alpha + fresnel * 0.42 + spec_a * 0.35, 0.38, 0.96), is_front);
        return vec4<f32>(safe_hdr(col), alpha);
    }

    // Kind 1: TRUE TWO-PASS REFRACTIVE THICK OPTICAL CRYSTAL GLASS
    // metallic flags:
    //   metallic < 0.30  -> sculpted thick crystal (Malo Shield, Prod Shield, Capsule Dome)
    //   0.30..0.70       -> etched optical glass plates / sweeping ribbon (Files, LeftSweepRibbon)
    //   metallic > 0.70  -> blown crystal-clear glass dome (SSH bubbles — ultra-clean soft Fresnel!)
    let is_etched = metallic > 0.30 && metallic < 0.70;
    let is_bubble = metallic >= 0.70;

    let env = studio_env(refl, roughness * 0.55, alert_mix);
    let fresnel = pow(1.0 - ndv, select(2.9, 3.6, is_bubble));
    let sharp_rim = pow(1.0 - ndv, select(5.2, 5.8, is_bubble));

    // Dual studio softbox specular reflections (crisp razor highlights on curved glass!)
    let key_l = normalize(frame.key_dir_alert.xyz);
    let rim_l = normalize(frame.rim_dir_mode.xyz);
    let sky_l = normalize(vec3<f32>(-0.08, 0.88, 0.47));
    let spec_exp = mix(140.0, 32.0, roughness);
    let spec_key = min(pow(max(dot(n, normalize(key_l + v)), 0.0), spec_exp), 2.2);
    let spec_rim = min(pow(max(dot(n, normalize(rim_l + v)), 0.0), 68.0), 1.6);
    let spec_sky = min(pow(max(dot(n, normalize(sky_l + v)), 0.0), 42.0), 1.4);

    // Back-face pass of thick 2-pass crystal: shows internal rear bevel reflections & depth!
    if !is_front && !is_etched {
        let back_fres = pow(1.0 - ndv, 2.4);
        let back_col = base_col * 0.35
            + env * (0.14 + 0.52 * back_fres)
            + emissive_col * (emissive_strength * (0.08 + 0.42 * back_fres));
        let back_a = clamp(base_alpha * 0.42 + back_fres * 0.32, 0.04, 0.58);
        return vec4<f32>(safe_hdr(back_col), back_a);
    }

    // Real screen-space refraction + subtle RGB chromatic dispersion at bevels & grazing angles!
    let refr_strength = select(select(0.030, 0.016, is_etched), 0.022, is_bubble);
    let n_view = vec2<f32>(n.x, -n.y);
    let base_off = n_view * refr_strength * (0.45 + 0.85 * (1.0 - ndv));
    let disp_off = n_view * (0.0022 + 0.0042 * fresnel);
    let bg_r = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - base_off - disp_off, vec2<f32>(0.002), vec2<f32>(0.998))).r;
    let bg_g = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - base_off, vec2<f32>(0.002), vec2<f32>(0.998))).g;
    let bg_b = textureSample(opaque_tex, opaque_samp, clamp(screen_uv - base_off + disp_off, vec2<f32>(0.002), vec2<f32>(0.998))).b;
    let refracted = vec3<f32>(bg_r, bg_g, bg_b);

    // Beer-Lambert optical thickness absorption (thicker near grazing rim -> richer tinted crystal)
    let thickness = 0.35 + (1.0 - ndv) * 1.45;
    let absorb = exp(-(vec3<f32>(1.0) - clamp(base_col * 2.2 + vec3<f32>(0.35), vec3<f32>(0.05), vec3<f32>(0.99))) * thickness * select(0.75, 0.25, is_bubble));
    let transmitted = refracted * absorb;

    // Subtle internal optical caustic streak across thick sculpted crystal (Malo shield!)
    let caustic_band = exp(-pow(((in.uv.x * 0.72 + in.uv.y * 0.68) - 0.88) * 6.5, 2.0)) * 0.24
        + exp(-pow(((in.uv.x * 0.65 - in.uv.y * 0.55) + 0.12) * 8.0, 2.0)) * 0.14;
    let caustics = select(caustic_band * (1.0 - roughness), 0.0, is_bubble || is_etched);

    // Crisp etched holographic data curves + bright frosted top lip for Files plates & Left Sweep Ribbon
    var etched = 0.0;
    var top_lip = 0.0;
    if is_etched {
        let wave_y = in.uv.y + sin(in.uv.x * 6.8 + 0.5) * 0.038;
        let line1 = smoothstep(0.013, 0.0, abs(wave_y - 0.60));
        let line2 = smoothstep(0.010, 0.0, abs(wave_y - 0.48 + sin(in.uv.x * 4.5) * 0.028));
        let line3 = smoothstep(0.009, 0.0, abs(wave_y - 0.36 - cos(in.uv.x * 5.2) * 0.022));
        let bars = smoothstep(0.28, 0.0, abs(fract(in.uv.y * 15.0) - 0.5))
            * smoothstep(0.10, 0.22, in.uv.x) * smoothstep(0.62, 0.42, in.uv.x)
            * smoothstep(0.14, 0.24, in.uv.y) * smoothstep(0.42, 0.32, in.uv.y);
        etched = (line1 * 0.32 + line2 * 0.24 + line3 * 0.16 + bars * 0.18)
            * smoothstep(0.06, 0.18, in.uv.x) * smoothstep(0.94, 0.82, in.uv.x);
        // Razor-crisp bright frosted top bevel catch-light along folder upper edge
        top_lip = smoothstep(0.84, 0.99, in.uv.y) * 0.42 + smoothstep(0.12, 0.0, in.uv.y) * 0.18;
    }

    let edge_u = abs(in.uv.x - 0.5) * 2.0;
    let edge_v = abs(in.uv.y - 0.5) * 2.0;
    let border = select(pow(max(edge_u, edge_v), 15.0) * 0.38, 0.0, is_etched || is_bubble);

    let tint_fill = base_col * select(0.32, 0.12, is_bubble);
    let refl_weight = select(0.28 + 0.95 * fresnel, 0.16 + 0.88 * fresnel, is_bubble);
    let rim_emit_w = select(0.08 + border * 0.48 + sharp_rim * 0.72 + hover * 0.35, sharp_rim * 0.34 + hover * 0.24, is_bubble);

    var col = mix(transmitted, tint_fill, clamp(base_alpha * select(0.65, 0.28, is_bubble), 0.04, 0.55))
        + env * refl_weight * 0.44 * ao
        + vec3<f32>(0.90, 0.96, 1.0) * (spec_key * 0.82 + spec_rim * 0.40 + spec_sky * 0.42 + caustics * 0.46 + etched * 0.64 + top_lip * 0.78)
        + emissive_col * (emissive_strength * rim_emit_w);
    col = apply_chamber_fog(col, in.world_pos, alert_mix);

    // Optical glass blends smoothly: high opacity on Fresnel bevels & refracted crystal bodies,
    // ultra-clean airy transparency in the center of blown SSH bubbles!
    let alpha = select(
        clamp(base_alpha * 0.85 + fresnel * 0.52 + border * 0.24 + spec_key * 0.28 + etched * 0.24 + top_lip * 0.36 + hover * 0.08, 0.10, 0.95),
        clamp(0.05 + fresnel * 0.48 + spec_key * 0.34 + spec_sky * 0.22, 0.04, 0.72),
        is_bubble,
    );
    return vec4<f32>(safe_hdr(col), alpha);
}
