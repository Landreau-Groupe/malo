// Subtle HDR bloom + Dual-Kawase frosted glass backdrop blur pyramid + ACES filmic composite.
// Keeps 3D geometry razor-sharp while producing silky-smooth visionOS frosted glass backdrop blur.
//
// Floating windows (transparent pop-ups) keep a premultiplied alpha channel from the HDR target to
// the screen: colour is tone-mapped "straight", then multiplied by coverage again, so soft edges
// never pick up a dark or bright fringe.

@group(0) @binding(0)
var tex_in: texture_2d<f32>;
@group(0) @binding(1)
var samp: sampler;

struct BloomUniform {
    dir_params: vec4<f32>, // xy = texel step direction / half-pixel offset, z = threshold / spread, w = unused
};
@group(0) @binding(2)
var<uniform> u: BloomUniform;

struct CompositeUniform {
    params: vec4<f32>, // x = bloom strength, y = exposure, z = floating window (0 or 1), w = encode_srgb
};
@group(0) @binding(0)
var scene_tex: texture_2d<f32>;
@group(0) @binding(1)
var bloom_tex: texture_2d<f32>;
@group(0) @binding(2)
var comp_samp: sampler;
@group(0) @binding(3)
var<uniform> comp_u: CompositeUniform;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

@vertex
fn vs_fullscreen(@builtin(vertex_index) idx: u32) -> VsOut {
    var positions = array<vec2<f32>, 3>(
        vec2<f32>(-1.0, -3.0),
        vec2<f32>(-1.0, 1.0),
        vec2<f32>(3.0, 1.0),
    );
    let p = positions[idx];
    var out: VsOut;
    out.pos = vec4<f32>(p, 0.0, 1.0);
    out.uv = vec2<f32>(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5);
    return out;
}

@fragment
fn fs_bright(in: VsOut) -> @location(0) vec4<f32> {
    // 4-tap bilinear box downsample (covers 4x4 full-res texels cleanly into W/4 x H/4 without shimmer).
    let d = u.dir_params.xy;
    let raw = (
        textureSample(tex_in, samp, in.uv + vec2<f32>(-d.x, -d.y)).rgb
        + textureSample(tex_in, samp, in.uv + vec2<f32>( d.x, -d.y)).rgb
        + textureSample(tex_in, samp, in.uv + vec2<f32>(-d.x,  d.y)).rgb
        + textureSample(tex_in, samp, in.uv + vec2<f32>( d.x,  d.y)).rgb
    ) * 0.25;
    let c = clamp(select(vec3<f32>(0.0), raw, raw == raw), vec3<f32>(0.0), vec3<f32>(2.4));
    let luma = dot(c, vec3<f32>(0.2126, 0.7152, 0.0722));
    let thresh = u.dir_params.z;
    let soft = clamp(luma - thresh + 0.25, 0.0, 0.5);
    let knee = (soft * soft) / 1.0;
    let contrib = max(luma - thresh, knee) / max(luma, 0.0001);
    return vec4<f32>(c * clamp(contrib, 0.0, 1.0), 1.0);
}

@fragment
fn fs_blur(in: VsOut) -> @location(0) vec4<f32> {
    let step_uv = u.dir_params.xy;
    // Bilinear-paired 5-tap separable Gaussian (exact 9-tap Gaussian equivalent, 44% fewer fetches).
    let w0 = 0.22702703;
    let w1 = 0.31621622;
    let w2 = 0.07027027;
    let o1 = 1.3846154;
    let o2 = 3.2307692;

    var acc = textureSample(tex_in, samp, in.uv) * w0;
    acc += textureSample(tex_in, samp, in.uv + step_uv * o1) * w1;
    acc += textureSample(tex_in, samp, in.uv - step_uv * o1) * w1;
    acc += textureSample(tex_in, samp, in.uv + step_uv * o2) * w2;
    acc += textureSample(tex_in, samp, in.uv - step_uv * o2) * w2;
    return acc;
}

// 5-tap Dual-Kawase downsample (artifact-free wide frosted glass blur pyramid)
@fragment
fn fs_kawase_down(in: VsOut) -> @location(0) vec4<f32> {
    let hp = u.dir_params.xy * u.dir_params.z;
    var sum = textureSample(tex_in, samp, in.uv) * 4.0;
    sum += textureSample(tex_in, samp, in.uv - hp);
    sum += textureSample(tex_in, samp, in.uv + hp);
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, -hp.y));
    sum += textureSample(tex_in, samp, in.uv - vec2<f32>(hp.x, -hp.y));
    return sum * 0.125;
}

// 8-tap Dual-Kawase upsample (eliminates any blocky grid artifacts in frosted glass)
@fragment
fn fs_kawase_up(in: VsOut) -> @location(0) vec4<f32> {
    let hp = u.dir_params.xy * u.dir_params.z;
    var sum = textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x * 2.0, 0.0));
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x, hp.y)) * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(0.0, hp.y * 2.0));
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, hp.y)) * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x * 2.0, 0.0));
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, -hp.y)) * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(0.0, -hp.y * 2.0));
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x, -hp.y)) * 2.0;
    return sum / 12.0;
}

fn aces_filmic(x: vec3<f32>) -> vec3<f32> {
    let safe_x = clamp(select(vec3<f32>(0.0), x, x == x), vec3<f32>(0.0), vec3<f32>(65504.0));
    let a = 2.51;
    let b = 0.03;
    let c = 2.43;
    let d = 0.59;
    let e = 0.14;
    return clamp((safe_x * (a * safe_x + b)) / (safe_x * (c * safe_x + d) + e), vec3<f32>(0.0), vec3<f32>(1.0));
}

fn linear_to_srgb(c: vec3<f32>) -> vec3<f32> {
    let lo = c * 12.92;
    let hi = 1.055 * pow(max(c, vec3<f32>(0.0)), vec3<f32>(1.0 / 2.4)) - 0.055;
    return select(hi, lo, c <= vec3<f32>(0.0031308));
}

fn max3(c: vec3<f32>) -> f32 {
    return max(c.r, max(c.g, c.b));
}

// Tone-mapped colour of the solid part of a floating window, before it is multiplied by coverage.
fn floating_body(scene: vec4<f32>, bloom: vec3<f32>, cov: f32) -> vec3<f32> {
    return aces_filmic((scene.rgb / max(cov, 0.002) + bloom) * comp_u.params.y);
}

@fragment
fn fs_composite(in: VsOut) -> @location(0) vec4<f32> {
    let scene = textureSample(scene_tex, comp_samp, in.uv);
    let bloom = textureSample(bloom_tex, comp_samp, in.uv).rgb * comp_u.params.x;
    let encode = comp_u.params.w > 0.5;
    if comp_u.params.z < 0.5 {
        let mapped = aces_filmic((scene.rgb + bloom) * comp_u.params.y);
        return vec4<f32>(select(mapped, linear_to_srgb(mapped), encode), 1.0);
    }

    let cov = clamp(scene.a, 0.0, 1.0);
    let body = floating_body(scene, bloom, cov);
    // Past the silhouette, bloom becomes a thin veil of light in its own colour.
    let glow = aces_filmic(bloom * comp_u.params.y);
    let glow_peak = max3(glow);
    let hue = glow / max(glow_peak, 0.001);
    let veil = (1.0 - cov) * clamp(glow_peak, 0.0, 0.62);
    let body_out = select(body, linear_to_srgb(body), encode);
    let hue_out = select(hue, linear_to_srgb(hue), encode);

    // Whatever reaches the border of the window dies out before it: no straight cut on the desktop.
    let dims = vec2<f32>(textureDimensions(scene_tex));
    let edge = min(min(in.pos.x, in.pos.y), min(dims.x - in.pos.x, dims.y - in.pos.y));
    let fade = smoothstep(0.0, 16.0, edge);
    return vec4<f32>(body_out * cov + hue_out * veil, cov + veil) * fade;
}

// Outputs linear ACES-mapped scene into quarter-res Rgba8Unorm to seed the frosted glass backdrop blur.
@fragment
fn fs_backdrop_seed(in: VsOut) -> @location(0) vec4<f32> {
    let scene = textureSample(scene_tex, comp_samp, in.uv);
    let bloom = textureSample(bloom_tex, comp_samp, in.uv).rgb * comp_u.params.x;
    if comp_u.params.z < 0.5 {
        return vec4<f32>(aces_filmic((scene.rgb + bloom) * comp_u.params.y), 1.0);
    }
    let cov = clamp(scene.a, 0.0, 1.0);
    return vec4<f32>(floating_body(scene, bloom, cov) * cov, cov);
}

// Last step for window compositors that multiply colour by alpha themselves (PostMultiplied).
@fragment
fn fs_unpremultiply(in: VsOut) -> @location(0) vec4<f32> {
    let c = textureSample(tex_in, samp, in.uv);
    return vec4<f32>(clamp(c.rgb / max(c.a, 0.0039), vec3<f32>(0.0), vec3<f32>(1.0)), c.a);
}
