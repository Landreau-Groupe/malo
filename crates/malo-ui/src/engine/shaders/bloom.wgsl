// Subtle HDR bloom + Dual-Kawase frosted glass backdrop blur pyramid + ACES filmic composite.
// Keeps 3D geometry razor-sharp while producing silky-smooth visionOS frosted glass backdrop blur.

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
    params: vec4<f32>, // x = bloom strength, y = exposure, z = saturation, w = encode_srgb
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
    let raw = textureSample(tex_in, samp, in.uv).rgb;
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
    // Continuous smooth 9-tap separable Gaussian kernel (zero blocky sparse-tap artifacts!)
    let w0 = 0.227027;
    let w1 = 0.1945946;
    let w2 = 0.1216216;
    let w3 = 0.054054;
    let w4 = 0.016216;

    var acc = textureSample(tex_in, samp, in.uv).rgb * w0;
    acc += textureSample(tex_in, samp, in.uv + step_uv * 1.15).rgb * w1;
    acc += textureSample(tex_in, samp, in.uv - step_uv * 1.15).rgb * w1;
    acc += textureSample(tex_in, samp, in.uv + step_uv * 2.35).rgb * w2;
    acc += textureSample(tex_in, samp, in.uv - step_uv * 2.35).rgb * w2;
    acc += textureSample(tex_in, samp, in.uv + step_uv * 3.65).rgb * w3;
    acc += textureSample(tex_in, samp, in.uv - step_uv * 3.65).rgb * w3;
    acc += textureSample(tex_in, samp, in.uv + step_uv * 5.05).rgb * w4;
    acc += textureSample(tex_in, samp, in.uv - step_uv * 5.05).rgb * w4;
    return vec4<f32>(acc, 1.0);
}

// 5-tap Dual-Kawase downsample (artifact-free wide frosted glass blur pyramid)
@fragment
fn fs_kawase_down(in: VsOut) -> @location(0) vec4<f32> {
    let hp = u.dir_params.xy * u.dir_params.z;
    var sum = textureSample(tex_in, samp, in.uv).rgb * 4.0;
    sum += textureSample(tex_in, samp, in.uv - hp).rgb;
    sum += textureSample(tex_in, samp, in.uv + hp).rgb;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, -hp.y)).rgb;
    sum += textureSample(tex_in, samp, in.uv - vec2<f32>(hp.x, -hp.y)).rgb;
    return vec4<f32>(sum * 0.125, 1.0);
}

// 8-tap Dual-Kawase upsample (eliminates any blocky grid artifacts in frosted glass)
@fragment
fn fs_kawase_up(in: VsOut) -> @location(0) vec4<f32> {
    let hp = u.dir_params.xy * u.dir_params.z;
    var sum = textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x * 2.0, 0.0)).rgb;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x, hp.y)).rgb * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(0.0, hp.y * 2.0)).rgb;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, hp.y)).rgb * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x * 2.0, 0.0)).rgb;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(hp.x, -hp.y)).rgb * 2.0;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(0.0, -hp.y * 2.0)).rgb;
    sum += textureSample(tex_in, samp, in.uv + vec2<f32>(-hp.x, -hp.y)).rgb * 2.0;
    return vec4<f32>(sum / 12.0, 1.0);
}

fn aces_filmic(x: vec3<f32>) -> vec3<f32> {
    let a = 2.51;
    let b = 0.03;
    let c = 2.43;
    let d = 0.59;
    let e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), vec3<f32>(0.0), vec3<f32>(1.0));
}

fn linear_to_srgb(c: vec3<f32>) -> vec3<f32> {
    let lo = c * 12.92;
    let hi = 1.055 * pow(max(c, vec3<f32>(0.0)), vec3<f32>(1.0 / 2.4)) - 0.055;
    return select(hi, lo, c <= vec3<f32>(0.0031308));
}

@fragment
fn fs_composite(in: VsOut) -> @location(0) vec4<f32> {
    let scene = textureSample(scene_tex, comp_samp, in.uv).rgb;
    let bloom = textureSample(bloom_tex, comp_samp, in.uv).rgb;
    let hdr = (scene + bloom * comp_u.params.x) * comp_u.params.y;
    let mapped = aces_filmic(hdr);
    let out_rgb = select(mapped, linear_to_srgb(mapped), comp_u.params.w > 0.5);
    return vec4<f32>(out_rgb, 1.0);
}

// Outputs linear ACES-mapped scene into half-res Rgba16Float to seed the frosted glass backdrop blur.
@fragment
fn fs_backdrop_seed(in: VsOut) -> @location(0) vec4<f32> {
    let scene = textureSample(scene_tex, comp_samp, in.uv).rgb;
    let bloom = textureSample(bloom_tex, comp_samp, in.uv).rgb;
    let hdr = (scene + bloom * comp_u.params.x) * comp_u.params.y;
    let mapped = aces_filmic(hdr);
    return vec4<f32>(mapped, 1.0);
}
