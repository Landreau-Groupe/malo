// Atmospheric deep backdrop for Malo — Direction C « Chambre Holographique ».
// Mode 0 (Workspace): Deep atmospheric gallery dome + luminous zenith skylight behind the
// REAL 3D architectural rotunda geometry (balconies, pilasters, floor, volumetric rays).
// Mode 1/2 (Prompt Capsules): Deep slate-teal cartographic radar backdrop with fine
// topographic contour isolines, crisp orbital reticles, side degree scale & waypoint nodes.
// Mode 3 (Pop-up window on a desktop that cannot blend alpha): plain dark stage, no radar.

struct BgUniform {
    resolution_time: vec4<f32>, // xy = size, z = time, w = mode (0=workspace, 1=capsule, 2=critical, 3=plain)
    camera_misc: vec4<f32>,     // x = yaw, y = pitch, z = alert_mix (0..1), w = aspect
};

@group(0) @binding(0)
var<uniform> u: BgUniform;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) idx: u32) -> VsOut {
    var positions = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -3.0),
        vec2<f32>(-1.0, 1.0),
        vec2<f32>(3.0, 1.0),
    );
    let p = positions[idx];
    var out: VsOut;
    out.pos = vec4<f32>(p, 0.9999, 1.0);
    out.uv = vec2<f32>(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5);
    return out;
}

fn hash21(p_in: vec2<f32>) -> f32 {
    var p = fract(p_in * vec2<f32>(123.34, 456.21));
    p += dot(p, p + 45.32);
    return fract(p.x * p.y);
}

fn noise2(p: vec2<f32>) -> f32 {
    let i = floor(p);
    let f = fract(p);
    let u2 = f * f * (3.0 - 2.0 * f);
    let a = hash21(i);
    let b = hash21(i + vec2<f32>(1.0, 0.0));
    let c = hash21(i + vec2<f32>(0.0, 1.0));
    let d = hash21(i + vec2<f32>(1.0, 1.0));
    return mix(mix(a, b, u2.x), mix(c, d, u2.x), u2.y);
}

fn fbm3(p_in: vec2<f32>) -> f32 {
    var p = p_in;
    var v = 0.0;
    var amp = 0.5;
    for (var i = 0; i < 3; i = i + 1) {
        v += amp * noise2(p);
        p = p * 2.02 + vec2<f32>(17.1, 31.7);
        amp *= 0.5;
    }
    return v;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let uv = in.uv;
    let t = u.resolution_time.z;
    let mode = u.resolution_time.w;
    let aspect = u.camera_misc.w;
    let alert_mix = clamp(u.camera_misc.z, 0.0, 1.0);
    let yaw_shift = u.camera_misc.x * 0.12;

    let centered = vec2<f32>((uv.x - 0.5) * aspect, uv.y - 0.5);
    let r = length(centered);

    if mode < 0.5 {
        // Deep architectural zenith sky visible through the 3D circular oculus & misty gallery void
        let deep_slate = vec3<f32>(0.0085, 0.0145, 0.0245);
        let horizon_slate = vec3<f32>(0.0220, 0.0365, 0.0560);
        var col = mix(deep_slate, horizon_slate, smoothstep(0.15, 0.72, uv.y));
        // Soft overhead skylight bloom behind the 3D oculus opening
        let top_d = length(vec2<f32>((uv.x - 0.5) * aspect * 0.60, uv.y + 0.06));
        let sky_glow = exp(-top_d * top_d * 2.4);
        col += mix(vec3<f32>(0.24, 0.34, 0.46), vec3<f32>(0.20, 0.10, 0.11), alert_mix * 0.40) * sky_glow * 0.95;
        return vec4<f32>(max(col, vec3<f32>(0.0)), 1.0);
    }

    if mode > 2.5 {
        var stage = mix(vec3<f32>(0.0150, 0.0240, 0.0370), vec3<f32>(0.0060, 0.0105, 0.0180), smoothstep(0.0, 1.0, uv.y));
        let warm = mix(vec3<f32>(0.016, 0.040, 0.062), vec3<f32>(0.052, 0.018, 0.018), alert_mix);
        stage += warm * exp(-r * r * 5.2);
        stage *= mix(1.0, 0.55, smoothstep(0.30, 1.05, r));
        return vec4<f32>(stage, 1.0);
    }

    // ── Precision dark slate-teal cartographic radar backdrop for Prompt Capsules ──
    let is_crit = select(0.0, 1.0, mode > 1.5);
    let top_col = vec3<f32>(0.0155, 0.0260, 0.0390);
    let mid_col = vec3<f32>(0.0240, 0.0395, 0.0565);
    let bot_col = vec3<f32>(0.0110, 0.0195, 0.0315);

    var col = mix(top_col, mid_col, smoothstep(0.0, 0.48, uv.y));
    col = mix(col, bot_col, smoothstep(0.54, 1.0, uv.y));

    // Soft smoky atmospheric clouds drifting delicately in the corners (concept look!)
    let cloud_a = fbm3(vec2<f32>(centered.x * 2.1 + 1.8, centered.y * 2.0 - 0.6 + t * 0.003));
    let cloud_b = fbm3(vec2<f32>(centered.x * 3.8 - 2.3, centered.y * 3.4 + 1.1));
    let dark_plume = smoothstep(0.36, 0.76, cloud_a) * smoothstep(0.22, 0.72, r);
    col = mix(col, vec3<f32>(0.0065, 0.0125, 0.0220), dark_plume * 0.64);
    col += vec3<f32>(0.012, 0.022, 0.032) * smoothstep(0.52, 0.84, cloud_b) * 0.45;

    // Fine whisper-delicate topographic elevation contour isolines in dark corners (matches concept!)
    let topo_field = fbm3(vec2<f32>(centered.x * 2.55 + 0.9, centered.y * 2.55 - 0.5)) * 11.5;
    let contour = abs(fract(topo_field) - 0.5);
    let contour_aa = max(fwidth(topo_field), 0.022);
    let quad_mask = smoothstep(-0.08, 0.60, centered.x * centered.y * -2.2 + 0.22);
    let contour_line = (1.0 - smoothstep(0.0, contour_aa * 1.15, contour))
        * (1.0 - smoothstep(0.36, 0.98, r)) * smoothstep(0.28, 0.46, r) * (0.20 + 0.80 * quad_mask);
    col += vec3<f32>(0.18, 0.30, 0.42) * contour_line * 0.085;

    // Crisp razor-sharp concentric orbital reticle rings + crosshairs + waypoint nodes
    let px_w = 1.05 / max(u.resolution_time.y, 1.0);
    let ring1 = 1.0 - smoothstep(0.0, px_w * 1.45, abs(r - 0.375));
    let ring2 = 1.0 - smoothstep(0.0, px_w * 1.25, abs(r - 0.505));
    let ring3 = 1.0 - smoothstep(0.0, px_w * 1.15, abs(r - 0.680));

    // Delicate fine horizontal & vertical reticle axes
    let cross_h = (1.0 - smoothstep(0.0, px_w * 1.1, abs(centered.y)))
        * (1.0 - smoothstep(0.30, 0.96, abs(centered.x)))
        * smoothstep(0.29, 0.35, abs(centered.x));
    let cross_v = (1.0 - smoothstep(0.0, px_w * 1.1, abs(centered.x)))
        * (1.0 - smoothstep(0.32, 0.68, abs(centered.y)))
        * smoothstep(0.30, 0.36, abs(centered.y));

    // Subtle precision degree tick scale along the right outer ring (horological instrument detail!)
    var ang = 0.0;
    if r > 0.0 {
        ang = atan2(centered.y, centered.x);
    }
    let tick_zone = (1.0 - smoothstep(0.0, 0.032, abs(r - 0.435))) * smoothstep(0.68, 0.88, cos(ang));
    let fine_tick = (1.0 - smoothstep(0.02, 0.16, abs(fract(ang * 38.0 / 3.14159) - 0.5))) * tick_zone;

    // 4 crisp luminous telemetry waypoint nodes resting cleanly along the outer orbital arcs
    let node_pts = array<vec2<f32>, 4>(
        vec2<f32>(-0.445, -0.242),
        vec2<f32>(0.448, -0.236),
        vec2<f32>(-0.432, 0.264),
        vec2<f32>(0.438, 0.262),
    );
    var nodes = 0.0;
    for (var i = 0; i < 4; i = i + 1) {
        let dn = length(centered - node_pts[i]);
        let core_dot = (1.0 - smoothstep(0.0014, 0.0052, dn)) * 0.58;
        let halo_dot = exp(-dn * dn * 1200.0) * 0.24;
        let outer_ring = (1.0 - smoothstep(0.0, px_w * 1.5, abs(dn - 0.0155))) * 0.22;
        nodes += core_dot + halo_dot + outer_ring;
    }

    // Subtle diagonal hairline spokes connecting the waypoints inward toward the capsule
    let diag_a = abs(centered.x * 0.55 - centered.y);
    let diag_b = abs(centered.x * 0.55 + centered.y);
    let spokes = ((1.0 - smoothstep(0.0, px_w * 1.3, diag_a)) + (1.0 - smoothstep(0.0, px_w * 1.3, diag_b)))
        * (1.0 - smoothstep(0.35, 0.56, r)) * smoothstep(0.32, 0.37, r) * 0.42;

    let reticle = ring1 * 0.095 + ring2 * 0.072 + ring3 * 0.034
        + (cross_h + cross_v) * 0.044 + spokes * 0.046 + fine_tick * 0.068 + nodes * 0.65;
    col += vec3<f32>(0.46, 0.64, 0.80) * reticle;

    // Restrained localized glow right behind the capsule silhouette (preserves cool dark surround!)
    let aura = exp(-r * r * 6.8);
    let aura_col = mix(vec3<f32>(0.022, 0.068, 0.115), vec3<f32>(0.088, 0.020, 0.018), is_crit);
    col += aura_col * aura * 0.72;

    // Ultra-fine sparse floating bokeh dust
    let p_grid = uv * vec2<f32>(32.0 * aspect, 22.0) + vec2<f32>(yaw_shift * 2.0, t * 0.010);
    let cell = floor(p_grid);
    let frac_p = fract(p_grid) - 0.5;
    let rnd = hash21(cell);
    if rnd > 0.962 {
        let off = vec2<f32>(fract(rnd * 13.7) - 0.5, fract(rnd * 29.3) - 0.5) * 0.50;
        let d = length(frac_p - off);
        let sparkle = (1.0 - smoothstep(0.0, 0.068, d)) * (0.45 + 0.55 * sin(t * 1.2 + rnd * 40.0));
        col += vec3<f32>(0.40, 0.62, 0.85) * sparkle * 0.20;
    }

    // Smooth gallery vignette
    let vig = 1.0 - smoothstep(0.24, 1.32, r);
    col *= mix(0.42, 1.0, vig);

    return vec4<f32>(max(col, vec3<f32>(0.0)), 1.0);
}
