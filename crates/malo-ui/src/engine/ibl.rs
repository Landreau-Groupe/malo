//! Photo studio lighting and surface grain, computed once at start-up on the CPU: deterministic,
//! a few milliseconds, no external asset.
//!
//! * The studio is an equirectangular panorama (softboxes, dark horizon, cool and copper kickers).
//!   Mip level `n` holds the light gathered by a surface of roughness `n / 4`.
//! * The grain is a tileable map: brushed metal slopes, gloss variation and frosted speckle.

use std::f32::consts::{PI, TAU};

use super::math::Vec3;

const STUDIO_WIDTH: u32 = 256;
const STUDIO_HEIGHT: u32 = 128;
/// Roughness steps of the panorama, from a mirror to a fully rough surface (see `studio_env`).
const STUDIO_LEVELS: u32 = 5;
const GRAIN_SIZE: u32 = 256;
const GRAIN_LEVELS: u32 = 7;

/// Diffused light box around the object. Its half size is the tangent of the half angle it covers.
struct Softbox {
    toward: Vec3,
    right: Vec3,
    up: Vec3,
    half: [f32; 2],
    light: Vec3,
}

impl Softbox {
    fn new(toward: [f32; 3], half: [f32; 2], roll: f32, light: [f32; 3]) -> Self {
        let toward = Vec3::new(toward[0], toward[1], toward[2]).normalize();
        let reference = if toward.y.abs() < 0.95 {
            Vec3::UP
        } else {
            Vec3::new(0.0, 0.0, -1.0)
        };
        let right = reference.cross(toward).normalize();
        let up = toward.cross(right);
        let (s, c) = roll.sin_cos();
        Self {
            toward,
            right: right * c + up * s,
            up: up * c - right * s,
            half,
            light: Vec3::new(light[0], light[1], light[2]),
        }
    }

    /// Share of the box seen around `dir` by a reflection lobe `blur` wide.
    fn seen_from(&self, dir: Vec3, blur: f32) -> f32 {
        let facing = dir.dot(self.toward);
        if facing <= 0.0 {
            return 0.0;
        }
        let across = coverage(dir.dot(self.right) / facing, self.half[0], blur);
        let along = coverage(dir.dot(self.up) / facing, self.half[1], blur);
        across * along * smoothstep(0.0, 0.22, facing)
    }
}

/// Box of half width `half` blurred by `blur`: a smooth stand-in for a difference of `erf`, which
/// keeps the energy of the box whatever the blur.
fn coverage(x: f32, half: f32, blur: f32) -> f32 {
    0.5 * ((1.2 * (x + half) / blur).tanh() - (1.2 * (x - half) / blur).tanh())
}

fn smoothstep(from: f32, to: f32, x: f32) -> f32 {
    let t = ((x - from) / (to - from)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn studio_boxes() -> [Softbox; 6] {
    [
        // Zenith bank: the main light of the chamber.
        Softbox::new([0.04, 1.0, 0.1], [0.66, 0.44], 0.0, [3.1, 3.35, 3.65]),
        // Key strip, upper left.
        Softbox::new([-0.8, 0.46, 0.46], [0.23, 0.66], 0.2, [3.3, 3.65, 4.0]),
        // Cool rim strip, right.
        Softbox::new([0.86, 0.3, 0.42], [0.15, 0.7], -0.14, [2.0, 2.7, 3.3]),
        // Thin bar above the camera: the crisp line on domes and chamfers.
        Softbox::new([-0.16, 0.66, 0.74], [0.56, 0.085], 0.05, [2.7, 3.05, 3.45]),
        // Glacier and copper kickers behind the object: they only light up silhouettes.
        Softbox::new([0.52, 0.1, -0.85], [0.28, 0.46], 0.0, [1.05, 1.6, 2.1]),
        Softbox::new([-0.6, -0.06, -0.8], [0.2, 0.34], 0.0, [1.75, 0.95, 0.62]),
    ]
}

/// Light coming from `dir`, as gathered by a surface of the given roughness.
fn studio_light(dir: Vec3, roughness: f32, boxes: &[Softbox]) -> Vec3 {
    let lobe = roughness * roughness;
    let sky = Vec3::new(0.014, 0.022, 0.036).lerp(
        Vec3::new(0.160, 0.230, 0.320),
        smoothstep(-0.35, 0.95, dir.y),
    );
    // Dark horizon: the negative fill that gives polished metal its contrast.
    let band = (dir.y + 0.03) / (0.16 + 0.55 * lobe);
    let horizon = 1.0 - (-band * band).exp() * (0.86 - 0.56 * roughness);
    let floor = Vec3::new(0.034, 0.058, 0.088) * smoothstep(-0.10, -0.85, dir.y);
    // Broad fill on the camera side, or flat fronts would reflect a black room.
    let front = smoothstep(0.05, 1.0, dir.z) * smoothstep(-0.42 - 0.4 * lobe, 0.62, dir.y);
    let fill = Vec3::new(0.44, 0.54, 0.65) * front;

    let blur = 0.022 + 1.55 * lobe;
    boxes
        .iter()
        .fold(sky * horizon + floor + fill, |light, softbox| {
            light + softbox.light * softbox.seen_from(dir, blur)
        })
}

/// Half-precision bits of a positive radiance. Values under 6e-5 are flushed to zero.
fn half_bits(value: f32) -> u16 {
    let bits = value.clamp(0.0, 65_000.0).to_bits();
    let exponent = bits >> 23;
    if exponent <= 112 {
        return 0;
    }
    let half = ((exponent - 112) << 10) | ((bits >> 13) & 0x3FF);
    (half + ((bits >> 12) & 1)) as u16
}

/// One level of the panorama: width, height and `Rgba16Float` texels.
fn studio_level(level: u32) -> (u32, u32, Vec<u8>) {
    let (w, h) = (STUDIO_WIDTH >> level, STUDIO_HEIGHT >> level);
    let roughness = level as f32 / (STUDIO_LEVELS - 1) as f32;
    let boxes = studio_boxes();
    let mut texels = Vec::with_capacity(w as usize * h as usize * 8);
    for row in 0..h {
        let (ring, y) = ((row as f32 + 0.5) / h as f32 * PI).sin_cos();
        for col in 0..w {
            let (z, x) = (((col as f32 + 0.5) / w as f32 - 0.5) * TAU).sin_cos();
            let light = studio_light(Vec3::new(ring * x, y, ring * z), roughness, &boxes);
            for channel in [light.x, light.y, light.z, 1.0] {
                texels.extend_from_slice(&half_bits(channel).to_le_bytes());
            }
        }
    }
    (w, h, texels)
}

/// Random value of a lattice corner, between 0 and 1.
fn lattice(x: u32, y: u32, seed: u32) -> f32 {
    let mut h = x.wrapping_mul(0x9E37_79B1)
        ^ y.wrapping_mul(0x85EB_CA77)
        ^ seed.wrapping_mul(0xC2B2_AE3D);
    h = (h ^ (h >> 15)).wrapping_mul(0x2C1B_3C6D);
    h = (h ^ (h >> 12)).wrapping_mul(0x297A_2D39);
    (h ^ (h >> 15)) as f32 / u32::MAX as f32
}

/// Value noise covering the tile with `cells` lattice cells. It wraps, so the tile repeats.
fn tile_noise(x: u32, y: u32, cells: (u32, u32), seed: u32) -> f32 {
    let (fx, fy) = (x * cells.0, y * cells.1);
    let (ix, iy) = (fx / GRAIN_SIZE, fy / GRAIN_SIZE);
    let tx = smoothstep(0.0, GRAIN_SIZE as f32, (fx % GRAIN_SIZE) as f32);
    let ty = smoothstep(0.0, GRAIN_SIZE as f32, (fy % GRAIN_SIZE) as f32);
    let corner = |dx: u32, dy: u32| lattice((ix + dx) % cells.0, (iy + dy) % cells.1, seed);
    let low = corner(0, 0) + (corner(1, 0) - corner(0, 0)) * tx;
    let high = corner(0, 1) + (corner(1, 1) - corner(0, 1)) * tx;
    low + (high - low) * ty
}

/// Finest level of the grain: slopes of the brushing (R along, G across), gloss (B), frost (A).
fn grain_base() -> Vec<[f32; 4]> {
    let heights: Vec<f32> = (0..GRAIN_SIZE * GRAIN_SIZE)
        .map(|i| {
            let (x, y) = (i % GRAIN_SIZE, i / GRAIN_SIZE);
            0.55 * tile_noise(x, y, (4, 128), 1)
                + 0.30 * tile_noise(x, y, (8, 256), 2)
                + 0.15 * tile_noise(x, y, (32, 128), 3)
        })
        .collect();
    let height = |x: u32, y: u32| {
        let at = (y % GRAIN_SIZE) * GRAIN_SIZE + x % GRAIN_SIZE;
        heights.get(at as usize).copied().unwrap_or(0.5)
    };
    (0..GRAIN_SIZE * GRAIN_SIZE)
        .map(|i| {
            let (x, y) = (i % GRAIN_SIZE, i / GRAIN_SIZE);
            let along = height(x + 1, y) - height(x + GRAIN_SIZE - 1, y);
            let across = height(x, y + 1) - height(x, y + GRAIN_SIZE - 1);
            let gloss = 0.6 * tile_noise(x, y, (6, 40), 4) + 0.4 * height(x, y);
            let frost =
                0.6 * tile_noise(x, y, (128, 128), 5) + 0.4 * tile_noise(x, y, (256, 256), 6);
            [0.5 + 0.5 * along, 0.5 + 0.5 * across, gloss, frost]
        })
        .collect()
}

/// Next, twice smaller level of a square map of side `size`.
fn halve(texels: &[[f32; 4]], size: u32) -> Vec<[f32; 4]> {
    let half = size / 2;
    let at = |x: u32, y: u32| texels.get((y * size + x) as usize).copied();
    (0..half * half)
        .map(|i| {
            let (x, y) = (i % half * 2, i / half * 2);
            let mut mean = [0.0_f32; 4];
            for texel in [at(x, y), at(x + 1, y), at(x, y + 1), at(x + 1, y + 1)]
                .into_iter()
                .flatten()
            {
                for (sum, channel) in mean.iter_mut().zip(texel) {
                    *sum += channel * 0.25;
                }
            }
            mean
        })
        .collect()
}

/// Studio panorama and surface grain on the GPU, shared by every 3D material.
pub struct StudioMaps {
    studio: wgpu::TextureView,
    grain: wgpu::TextureView,
    sampler: wgpu::Sampler,
}

impl StudioMaps {
    #[must_use]
    pub fn new(device: &wgpu::Device, queue: &wgpu::Queue) -> Self {
        let studio = create_map(
            device,
            "studio_tex",
            (STUDIO_WIDTH, STUDIO_HEIGHT),
            STUDIO_LEVELS,
            wgpu::TextureFormat::Rgba16Float,
        );
        for level in 0..STUDIO_LEVELS {
            let (w, h, texels) = studio_level(level);
            write_level(queue, &studio, level, (w, h), &texels);
        }

        let grain = create_map(
            device,
            "grain_tex",
            (GRAIN_SIZE, GRAIN_SIZE),
            GRAIN_LEVELS,
            wgpu::TextureFormat::Rgba8Unorm,
        );
        let mut texels = grain_base();
        for level in 0..GRAIN_LEVELS {
            let size = GRAIN_SIZE >> level;
            let bytes: Vec<u8> = texels
                .iter()
                .flatten()
                .map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8)
                .collect();
            write_level(queue, &grain, level, (size, size), &bytes);
            texels = halve(&texels, size);
        }

        Self {
            studio: studio.create_view(&wgpu::TextureViewDescriptor::default()),
            grain: grain.create_view(&wgpu::TextureViewDescriptor::default()),
            sampler: device.create_sampler(&wgpu::SamplerDescriptor {
                label: Some("studio_sampler"),
                address_mode_u: wgpu::AddressMode::Repeat,
                address_mode_v: wgpu::AddressMode::Repeat,
                mag_filter: wgpu::FilterMode::Linear,
                min_filter: wgpu::FilterMode::Linear,
                mipmap_filter: wgpu::MipmapFilterMode::Linear,
                ..Default::default()
            }),
        }
    }

    /// Bindings 5 to 7 of the scene shader.
    #[must_use]
    pub fn layout_entries() -> [wgpu::BindGroupLayoutEntry; 3] {
        let entry = |binding: u32, ty: wgpu::BindingType| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::FRAGMENT,
            ty,
            count: None,
        };
        let map = wgpu::BindingType::Texture {
            sample_type: wgpu::TextureSampleType::Float { filterable: true },
            view_dimension: wgpu::TextureViewDimension::D2,
            multisampled: false,
        };
        [
            entry(5, map),
            entry(
                6,
                wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
            ),
            entry(7, map),
        ]
    }

    #[must_use]
    pub fn bind_entries(&self) -> [wgpu::BindGroupEntry<'_>; 3] {
        [
            wgpu::BindGroupEntry {
                binding: 5,
                resource: wgpu::BindingResource::TextureView(&self.studio),
            },
            wgpu::BindGroupEntry {
                binding: 6,
                resource: wgpu::BindingResource::Sampler(&self.sampler),
            },
            wgpu::BindGroupEntry {
                binding: 7,
                resource: wgpu::BindingResource::TextureView(&self.grain),
            },
        ]
    }
}

fn create_map(
    device: &wgpu::Device,
    label: &str,
    (width, height): (u32, u32),
    levels: u32,
    format: wgpu::TextureFormat,
) -> wgpu::Texture {
    device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
        mip_level_count: levels,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
        view_formats: &[],
    })
}

fn write_level(
    queue: &wgpu::Queue,
    texture: &wgpu::Texture,
    level: u32,
    (width, height): (u32, u32),
    texels: &[u8],
) {
    let row_bytes = texels.len() as u32 / height.max(1);
    queue.write_texture(
        wgpu::TexelCopyTextureInfo {
            texture,
            mip_level: level,
            origin: wgpu::Origin3d::ZERO,
            aspect: wgpu::TextureAspect::All,
        },
        texels,
        wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(row_bytes),
            rows_per_image: Some(height),
        },
        wgpu::Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Vec3) -> f32 {
        c.dot(Vec3::new(0.2126, 0.7152, 0.0722))
    }

    #[test]
    fn half_floats_match_reference_values() {
        for (value, bits) in [
            (0.0, 0x0000),
            (0.5, 0x3800),
            (1.0, 0x3C00),
            (2.0, 0x4000),
            (3.65, 0x434D),
        ] {
            assert_eq!(half_bits(value), bits, "{value}");
        }
    }

    #[test]
    fn studio_keeps_bright_ceiling_and_dark_horizon() {
        let boxes = studio_boxes();
        let seen = |dir: Vec3, roughness: f32| {
            luminance(studio_light(dir.normalize(), roughness, &boxes))
        };
        let (up, side) = (Vec3::UP, Vec3::new(1.0, -0.03, 0.0));
        assert!(seen(up, 0.0) > 3.0);
        assert!(seen(side, 0.0) < 0.1);
        // A rough surface blends both: dimmer ceiling, brighter horizon.
        assert!(seen(up, 1.0) < seen(up, 0.0));
        assert!(seen(side, 1.0) > seen(side, 0.0));
        for level in 0..STUDIO_LEVELS {
            let (w, h, texels) = studio_level(level);
            assert_eq!(texels.len(), (w * h * 8) as usize);
        }
    }

    #[test]
    fn grain_is_flat_on_average_at_every_level() {
        let mut texels = grain_base();
        let mut size = GRAIN_SIZE;
        for _ in 0..GRAIN_LEVELS {
            assert_eq!(texels.len(), (size * size) as usize);
            for channel in [0, 1] {
                let sum: f32 = texels.iter().filter_map(|t| t.get(channel)).sum();
                assert!((sum / texels.len() as f32 - 0.5).abs() < 0.01);
            }
            texels = halve(&texels, size);
            size /= 2;
        }
    }
}
