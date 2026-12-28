//! Complete HDR PBR + 9-Tap PCF Shadow Map + MSAA 4× + Two-Pass Refractive Optical Glass +
//! Additive Volumetrics + Bloom + Dual-Kawase Backdrop Blur + ACES + SDF HUD renderer.
//! Zero per-draw heap/buffer churn: uses a single 256-byte-aligned dynamic uniform buffer
//! for 3D scene draws and one instanced vertex buffer for frosted visionOS UI & crisp text.

use std::num::NonZeroU64;

use bytemuck::{Pod, Zeroable};
use wgpu::util::DeviceExt;

use super::ibl::StudioMaps;
use super::math::{Mat4, Vec3, Vec4};
use super::mesh::{self, MeshData, Vertex};
use super::text::TextEngine;

const HDR_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba16Float;
const DEPTH_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Depth32Float;
const SHADOW_SIZE: u32 = 1024;
const DRAW_ALIGN: u64 = 256;
const MAX_DRAWS: usize = 768;

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct BgUniform {
    resolution_time: [f32; 4],
    camera_misc: [f32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct FrameUniform {
    view_proj: [[f32; 4]; 4],
    light_view_proj: [[f32; 4]; 4],
    cam_pos_time: [f32; 4],
    key_dir_alert: [f32; 4],
    rim_dir_mode: [f32; 4],
    point_light_pos: [f32; 4],
    point_light_col: [f32; 4],
    viewport_fog: [f32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct DrawUniform {
    model: [[f32; 4]; 4],
    albedo_alpha: [f32; 4],
    pbr_params: [f32; 4], // x=metallic, y=roughness, z=mat_kind, w=emissive_strength
    emissive_hover: [f32; 4], // rgb=emissive, w=hover / ratio / special tag
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct BloomUniform {
    dir_params: [f32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct CompositeUniform {
    params: [f32; 4], // x=bloom_strength, y=exposure, z=floating, w=encode_srgb
}

#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable)]
struct HudUniform {
    viewport: [f32; 4], // xy=size, z=encode_srgb, w=floating
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct HudInstance {
    pub rect: [f32; 4],    // x, y, w, h (physical px)
    pub uv_rect: [f32; 4], // glyphs: u0,v0,u1,v1 | pills(0,2,3): frost,refract,bend,recess | lens(5): zenith,flank,rim,vig
    pub fill: [f32; 4],    // sRGB rgba
    pub border: [f32; 4],  // sRGB rgba
    pub params: [f32; 4],  // x=radius (glyphs: slope), y=border_width, z=kind, w=extra
}

#[derive(Clone, Debug)]
pub struct HudBatch {
    pub scissor: Option<[u32; 4]>,
    pub instances: Vec<HudInstance>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshId {
    ChamberRotunda,
    ChamberFloor,
    ChamberOculus,
    VolumetricCone,
    ShieldFrame,
    ShieldGlass,
    ShieldChevron,
    HaloBand,
    TorusThin,
    CountdownRing,
    GaugeArcRibbon,
    GlassMembrane,
    MembraneClamp,
    LeftSweepRibbon,
    LeftSweepRailTop,
    LeftSweepRailBot,
    VaultPetal,
    VaultPetalLiner,
    VaultPolarCap,
    VaultHingeRing,
    SecretShard,
    SshCapsule,
    SshLid,
    ProdShieldGlass,
    HexPrism,
    Sphere,
    CapsuleCrown,
    DecisionRibbon,
    DecisionRibbonRail,
    JawClampArc,
    JawInlay,
    JawShoulder,
    JawStrut,
    BoltSocket,
    JawBolt,
    JawStatusRing,
    Quad,
}

#[derive(Clone, Copy, Debug)]
pub struct DrawCall {
    pub mesh: MeshId,
    pub model: Mat4,
    pub albedo: Vec4, // linear RGB + alpha
    pub metallic: f32,
    pub roughness: f32,
    pub mat_kind: f32, // 0=PBR, 1=glass, 2=emissive, 3=pool/shadow, 4=gauge, 5=crown, 6=diamond, 7=floor, 8=volumetric
    pub emissive: Vec3,
    pub emissive_strength: f32,
    pub hover_or_ratio: f32,
    pub transparent: bool,
    pub two_pass_glass: bool,
    pub additive: bool,
    pub cast_shadow: bool,
    pub sort_depth: f32, // additive depth bias (+ farther back, - closer to camera)
    pub point_light: Option<(Vec3, f32, f32)>, // (linear_color, intensity, radius)
}

impl DrawCall {
    #[must_use]
    pub fn pbr(
        mesh: MeshId,
        model: Mat4,
        color_rgb: [f32; 3],
        metallic: f32,
        roughness: f32,
    ) -> Self {
        Self {
            mesh,
            model,
            albedo: Vec4::new(color_rgb[0], color_rgb[1], color_rgb[2], 1.0),
            metallic,
            roughness,
            mat_kind: 0.0,
            emissive: Vec3::ZERO,
            emissive_strength: 0.0,
            hover_or_ratio: 0.0,
            transparent: false,
            two_pass_glass: false,
            additive: false,
            cast_shadow: true,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    #[must_use]
    pub fn chamber_floor(model: Mat4, color_rgb: [f32; 3], roughness: f32) -> Self {
        Self {
            mesh: MeshId::ChamberFloor,
            model,
            albedo: Vec4::new(color_rgb[0], color_rgb[1], color_rgb[2], 1.0),
            metallic: 0.14,
            roughness,
            mat_kind: 7.0,
            emissive: Vec3::ZERO,
            emissive_strength: 0.0,
            hover_or_ratio: 0.0,
            transparent: false,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    #[must_use]
    pub fn volumetric_cone(model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        Self {
            mesh: MeshId::VolumetricCone,
            model,
            albedo: Vec4::new(rgb[0], rgb[1], rgb[2], alpha),
            metallic: 0.0,
            roughness: 1.0,
            mat_kind: 8.0,
            emissive: Vec3::new(rgb[0], rgb[1], rgb[2]),
            emissive_strength: strength,
            hover_or_ratio: 0.0,
            transparent: true,
            two_pass_glass: false,
            additive: true,
            cast_shadow: false,
            sort_depth: 12.0,
            point_light: None,
        }
    }

    #[must_use]
    pub fn glass(
        mesh: MeshId,
        model: Mat4,
        tint_rgb: [f32; 3],
        alpha: f32,
        rim_rgb: [f32; 3],
        rim_strength: f32,
    ) -> Self {
        Self {
            mesh,
            model,
            albedo: Vec4::new(tint_rgb[0], tint_rgb[1], tint_rgb[2], alpha),
            metallic: 0.10,
            roughness: 0.10,
            mat_kind: 1.0,
            emissive: Vec3::new(rim_rgb[0], rim_rgb[1], rim_rgb[2]),
            emissive_strength: rim_strength,
            hover_or_ratio: 0.0,
            transparent: true,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    /// Thick closed optical crystal rendered in 2 passes (back faces then front refractive faces).
    #[must_use]
    pub fn thick_glass(
        mesh: MeshId,
        model: Mat4,
        tint_rgb: [f32; 3],
        alpha: f32,
        rim_rgb: [f32; 3],
        rim_strength: f32,
    ) -> Self {
        let mut dc = Self::glass(mesh, model, tint_rgb, alpha, rim_rgb, rim_strength);
        dc.two_pass_glass = true;
        dc.roughness = 0.07;
        dc
    }

    /// Blown crystal-clear glass dome (SSH bubbles): soft Fresnel & refraction, zero marker edge.
    #[must_use]
    pub fn blown_glass_bubble(
        mesh: MeshId,
        model: Mat4,
        tint_rgb: [f32; 3],
        rim_rgb: [f32; 3],
        rim_strength: f32,
    ) -> Self {
        let mut dc = Self::glass(mesh, model, tint_rgb, 0.08, rim_rgb, rim_strength);
        dc.metallic = 0.85;
        dc.roughness = 0.05;
        dc.two_pass_glass = true;
        dc
    }

    /// High-IOR brilliant-cut refractive faceted diamond crystal (Vault centerpiece).
    #[must_use]
    pub fn diamond_crystal(
        mesh: MeshId,
        model: Mat4,
        tint_rgb: [f32; 3],
        glow_rgb: [f32; 3],
        glow_strength: f32,
    ) -> Self {
        Self {
            mesh,
            model,
            albedo: Vec4::new(tint_rgb[0], tint_rgb[1], tint_rgb[2], 0.56),
            metallic: 0.0,
            roughness: 0.04,
            mat_kind: 6.0,
            emissive: Vec3::new(glow_rgb[0], glow_rgb[1], glow_rgb[2]),
            emissive_strength: glow_strength,
            hover_or_ratio: 0.0,
            transparent: true,
            two_pass_glass: true,
            additive: false,
            cast_shadow: false,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    /// Optical glass with delicate etched internal horizontal data strata (Files plates & left ribbon).
    #[must_use]
    pub fn etched_glass(
        mesh: MeshId,
        model: Mat4,
        tint_rgb: [f32; 3],
        alpha: f32,
        rim_rgb: [f32; 3],
        rim_strength: f32,
    ) -> Self {
        let mut dc = Self::glass(mesh, model, tint_rgb, alpha, rim_rgb, rim_strength);
        dc.metallic = 0.50;
        dc.roughness = 0.12;
        dc
    }

    #[must_use]
    pub fn emissive(mesh: MeshId, model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        Self {
            mesh,
            model,
            albedo: Vec4::new(rgb[0], rgb[1], rgb[2], alpha),
            metallic: 0.0,
            roughness: 0.2,
            mat_kind: 2.0,
            emissive: Vec3::new(rgb[0], rgb[1], rgb[2]),
            emissive_strength: strength,
            hover_or_ratio: 0.0,
            transparent: alpha < 0.999,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    /// Pure additive optical light filament / orbital beam / particle (never darkens backdrop!).
    #[must_use]
    pub fn additive_emissive(
        mesh: MeshId,
        model: Mat4,
        rgb: [f32; 3],
        strength: f32,
        alpha: f32,
    ) -> Self {
        let mut dc = Self::emissive(mesh, model, rgb, strength, alpha);
        dc.transparent = true;
        dc.additive = true;
        dc
    }

    /// Silky soft volumetric mist sphere (bright center, fades to 0.0 at silhouette — zero hard ball edge!).
    #[must_use]
    pub fn soft_volumetric_aura(model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        let mut dc = Self::additive_emissive(MeshId::Sphere, model, rgb, strength, alpha);
        dc.hover_or_ratio = -1.0;
        dc
    }

    /// Optical light filament with soft endpoint taper (used for multi-strand SSH links & ribbons).
    #[must_use]
    pub fn filament(mesh: MeshId, model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        let mut dc = Self::emissive(mesh, model, rgb, strength, alpha);
        dc.metallic = 1.0;
        dc.transparent = true;
        dc.additive = true;
        dc
    }

    /// Organic stream of light between two points: no silhouette, both ends melt into what they join.
    #[must_use]
    pub fn light_stream(model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        let mut dc = Self::filament(MeshId::TorusThin, model, rgb, strength, alpha);
        dc.hover_or_ratio = -1.0;
        dc
    }

    /// Thin translucent ribbon circling an object, `width` wide, whose edges melt away.
    #[must_use]
    pub fn optical_ribbon(
        ring: Mat4,
        width: f32,
        rgb: [f32; 3],
        strength: f32,
        alpha: f32,
    ) -> Self {
        let model = ring.mul(Mat4::scale(Vec3::new(1.0, 1.0, width)));
        let mut dc = Self::emissive(MeshId::HaloBand, model, rgb, strength, alpha);
        dc.hover_or_ratio = -0.25;
        dc.transparent = true;
        dc
    }

    #[must_use]
    pub fn pool(model: Mat4, rgb: [f32; 3], strength: f32, alpha: f32) -> Self {
        Self {
            mesh: MeshId::Quad,
            model,
            albedo: Vec4::new(rgb[0], rgb[1], rgb[2], alpha),
            metallic: 0.0,
            roughness: 1.0,
            mat_kind: 3.0,
            emissive: Vec3::new(rgb[0], rgb[1], rgb[2]),
            emissive_strength: strength,
            hover_or_ratio: 0.0,
            transparent: true,
            two_pass_glass: false,
            additive: true,
            cast_shadow: false,
            sort_depth: 8.0,
            point_light: None,
        }
    }

    /// Soft dark ambient occlusion contact shadow resting on the 3D chamber floor under heroes.
    #[must_use]
    pub fn contact_shadow(model: Mat4, opacity: f32) -> Self {
        Self {
            mesh: MeshId::Quad,
            model,
            albedo: Vec4::new(0.0, 0.0, 0.0, opacity.clamp(0.0, 0.9)),
            metallic: 0.0,
            roughness: 1.0,
            mat_kind: 3.0,
            emissive: Vec3::ZERO,
            emissive_strength: -1.0,
            hover_or_ratio: 0.0,
            transparent: true,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: 10.0,
            point_light: None,
        }
    }

    /// Wide shadow with a flat core and a slow falloff, cast on the desktop by a floating prompt.
    #[must_use]
    pub fn ambient_shadow(model: Mat4, opacity: f32) -> Self {
        let mut dc = Self::contact_shadow(model, opacity);
        dc.emissive_strength = -2.0;
        dc
    }

    #[must_use]
    pub fn countdown_ring(
        model: Mat4,
        base_rgb: [f32; 3],
        active_rgb: [f32; 3],
        ratio: f32,
        strength: f32,
    ) -> Self {
        Self {
            mesh: MeshId::CountdownRing,
            model,
            albedo: Vec4::new(base_rgb[0], base_rgb[1], base_rgb[2], 0.95),
            metallic: 0.0,
            roughness: 0.2,
            mat_kind: 4.0,
            emissive: Vec3::new(active_rgb[0], active_rgb[1], active_rgb[2]),
            emissive_strength: strength,
            hover_or_ratio: ratio.clamp(0.0, 1.0),
            transparent: true,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: 0.0,
            point_light: None,
        }
    }

    /// Bold sculpted ribbon arc gauge (e.g., upright `60s` luminous ring around SSH `dev` node).
    #[must_use]
    pub fn gauge_arc(
        model: Mat4,
        base_rgb: [f32; 3],
        active_rgb: [f32; 3],
        ratio: f32,
        strength: f32,
    ) -> Self {
        let mut dc = Self::countdown_ring(model, base_rgb, active_rgb, ratio, strength);
        dc.mesh = MeshId::GaugeArcRibbon;
        dc
    }

    /// Airy vertical cylindrical frosted glass countdown crown (atop critical/normal capsules).
    #[must_use]
    pub fn crown(
        model: Mat4,
        base_rgb: [f32; 3],
        accent_rgb: [f32; 3],
        ratio: f32,
        strength: f32,
    ) -> Self {
        Self {
            mesh: MeshId::CapsuleCrown,
            model,
            albedo: Vec4::new(base_rgb[0], base_rgb[1], base_rgb[2], 0.30),
            metallic: 0.0,
            roughness: 0.12,
            mat_kind: 5.0,
            emissive: Vec3::new(accent_rgb[0], accent_rgb[1], accent_rgb[2]),
            emissive_strength: strength,
            hover_or_ratio: ratio.clamp(0.0, 1.0),
            transparent: true,
            two_pass_glass: false,
            additive: false,
            cast_shadow: false,
            sort_depth: -1.5,
            point_light: None,
        }
    }

    #[must_use]
    pub const fn with_sort_bias(mut self, bias: f32) -> Self {
        self.sort_depth = bias;
        self
    }

    /// Turns an etched plate into a long glass ribbon: no engraving, and both ends melt away.
    #[must_use]
    pub const fn as_ribbon(mut self) -> Self {
        self.metallic = 0.64;
        self
    }

    #[must_use]
    pub const fn with_opacity(mut self, alpha: f32) -> Self {
        self.albedo.w = alpha;
        self
    }

    #[must_use]
    pub const fn with_hover(mut self, hover: f32) -> Self {
        self.hover_or_ratio = hover;
        self
    }

    #[must_use]
    pub const fn with_cast_shadow(mut self, cast: bool) -> Self {
        self.cast_shadow = cast;
        self
    }

    #[must_use]
    pub const fn with_emissive_tint(mut self, rgb: [f32; 3], strength: f32) -> Self {
        self.emissive = Vec3::new(rgb[0], rgb[1], rgb[2]);
        self.emissive_strength = strength;
        self
    }

    #[must_use]
    pub const fn with_point_light(mut self, rgb: [f32; 3], intensity: f32, radius: f32) -> Self {
        self.point_light = Some((Vec3::new(rgb[0], rgb[1], rgb[2]), intensity, radius));
        self
    }
}

pub struct SceneFrame<'a> {
    pub width: u32,
    pub height: u32,
    pub time_secs: f32,
    pub bg_mode: f32, // 0=open gallery, 1=calm capsule, 2=critical capsule, 3=plain dark stage
    /// The window floats over the desktop: no backdrop is drawn and the alpha channel is kept.
    pub floating: bool,
    pub bg_yaw: f32,
    pub bg_pitch: f32,
    pub alert_mix: f32,
    pub cam_pos: Vec3,
    pub view_proj: Mat4,
    pub draws: &'a [DrawCall],
    pub extra_meshes: &'a [(MeshData, DrawCall)],
    pub hud_batches: &'a [HudBatch],
}

#[derive(Clone, Copy)]
struct DrawRec {
    slot: usize,
    transparent: bool,
    two_pass: bool,
    additive: bool,
    cast_shadow: bool,
    dist: f32,
    mesh_id: Option<MeshId>,
    dyn_idx: usize,
}

struct GpuMesh {
    vbuf: wgpu::Buffer,
    ibuf: wgpu::Buffer,
    index_count: u32,
}

impl GpuMesh {
    fn upload(device: &wgpu::Device, data: &MeshData, label: &str) -> Self {
        let vbuf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some(label),
            contents: bytemuck::cast_slice(&data.vertices),
            usage: wgpu::BufferUsages::VERTEX,
        });
        let ibuf = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some(label),
            contents: bytemuck::cast_slice(&data.indices),
            usage: wgpu::BufferUsages::INDEX,
        });
        Self {
            vbuf,
            ibuf,
            index_count: u32::try_from(data.indices.len()).unwrap_or(0),
        }
    }
}

struct RenderTargets {
    width: u32,
    height: u32,
    hdr_msaa_view: Option<wgpu::TextureView>,
    hdr_opaque_tex: wgpu::Texture,
    hdr_opaque_view: wgpu::TextureView,
    hdr_tex: wgpu::Texture,
    hdr_view: wgpu::TextureView,
    depth_view: wgpu::TextureView,
    bloom_a_view: wgpu::TextureView,
    bloom_b_view: wgpu::TextureView,
    backdrop_half_view: wgpu::TextureView,
    backdrop_q_a_view: wgpu::TextureView,
    backdrop_q_b_view: wgpu::TextureView,

    frame_glass_bind: wgpu::BindGroup,
    bg_bright: wgpu::BindGroup,
    bg_blur_h: wgpu::BindGroup,
    bg_blur_v: wgpu::BindGroup,
    bg_comp: wgpu::BindGroup,
    bg_backdrop_down: wgpu::BindGroup,
    bg_backdrop_h: wgpu::BindGroup,
    bg_backdrop_v: wgpu::BindGroup,
    bg_backdrop_up: wgpu::BindGroup,
    hud_bind: wgpu::BindGroup,
    /// Premultiplied image to convert when the window compositor expects straight alpha.
    premul_out: Option<(wgpu::TextureView, wgpu::BindGroup)>,
}

pub struct SpatialRenderer {
    device: wgpu::Device,
    queue: wgpu::Queue,
    target_format: wgpu::TextureFormat,
    encode_srgb_manually: bool,
    straight_alpha: bool,
    msaa_samples: u32,

    meshes: Vec<(MeshId, GpuMesh)>,

    bg_pipeline: wgpu::RenderPipeline,
    bg_ubo: wgpu::Buffer,
    bg_bind: wgpu::BindGroup,

    shadow_view: wgpu::TextureView,
    shadow_sampler: wgpu::Sampler,
    shadow_pipeline: wgpu::RenderPipeline,
    shadow_frame_bind: wgpu::BindGroup,

    scene_opaque: wgpu::RenderPipeline,
    scene_glass_back: wgpu::RenderPipeline,
    scene_glass_front: wgpu::RenderPipeline,
    scene_glass_twosided: wgpu::RenderPipeline,
    scene_additive: wgpu::RenderPipeline,
    frame_ubo: wgpu::Buffer,
    frame_opaque_bind: wgpu::BindGroup,
    frame_glass_bgl: wgpu::BindGroupLayout,
    draw_ubo: wgpu::Buffer,
    draw_bind: wgpu::BindGroup,

    bloom_bgl: wgpu::BindGroupLayout,
    bloom_bright: wgpu::RenderPipeline,
    bloom_blur: wgpu::RenderPipeline,
    kawase_down: wgpu::RenderPipeline,
    kawase_up: wgpu::RenderPipeline,
    bloom_bright_ubo: wgpu::Buffer,
    bloom_h_ubo: wgpu::Buffer,
    bloom_v_ubo: wgpu::Buffer,
    backdrop_down_ubo: wgpu::Buffer,
    backdrop_h_ubo: wgpu::Buffer,
    backdrop_v_ubo: wgpu::Buffer,
    backdrop_up_ubo: wgpu::Buffer,

    comp_bgl: wgpu::BindGroupLayout,
    comp_pipeline: wgpu::RenderPipeline,
    backdrop_seed_pipeline: wgpu::RenderPipeline,
    unpremul_pipeline: wgpu::RenderPipeline,
    comp_ubo: wgpu::Buffer,
    linear_sampler: wgpu::Sampler,
    studio: StudioMaps,

    hud_bgl: wgpu::BindGroupLayout,
    hud_pipeline: wgpu::RenderPipeline,
    hud_ubo: wgpu::Buffer,
    hud_atlas_tex: wgpu::Texture,
    hud_atlas_view: wgpu::TextureView,
    hud_inst_buf: wgpu::Buffer,
    hud_inst_cap: usize,

    targets: Option<RenderTargets>,
    pub text: TextEngine,
}

fn create_hdr_tex(
    device: &wgpu::Device,
    w: u32,
    h: u32,
    sample_count: u32,
    usage: wgpu::TextureUsages,
    label: &str,
) -> (wgpu::Texture, wgpu::TextureView) {
    let tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some(label),
        size: wgpu::Extent3d {
            width: w.max(1),
            height: h.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count,
        dimension: wgpu::TextureDimension::D2,
        format: HDR_FORMAT,
        usage,
        view_formats: &[],
    });
    let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
    (tex, view)
}

fn build_meshes(device: &wgpu::Device) -> Vec<(MeshId, GpuMesh)> {
    let shield_out = mesh::malo_shield_outline();
    let prod_out = mesh::prod_shield_outline();
    let hex_out = mesh::regular_polygon(1.0, 6);

    let specs: [(MeshId, MeshData, &str); 37] = [
        (
            MeshId::ChamberRotunda,
            mesh::chamber_rotunda(),
            "chamber_rotunda",
        ),
        (
            MeshId::ChamberFloor,
            mesh::chamber_floor(13.5, 16, 72),
            "chamber_floor",
        ),
        (
            MeshId::ChamberOculus,
            mesh::chamber_oculus_disc(3.25, 56),
            "chamber_oculus",
        ),
        (
            MeshId::VolumetricCone,
            mesh::volumetric_light_cone(2.65, 5.10, 5.20, 64),
            "volumetric_cone",
        ),
        (
            MeshId::ShieldFrame,
            mesh::bezel(&shield_out, 0.040, 0.040),
            "shield_frame",
        ),
        (
            MeshId::ShieldGlass,
            mesh::crystal_block(&shield_out, 0.125, 0.118, 0.15),
            "shield_glass",
        ),
        (
            MeshId::ShieldChevron,
            mesh::engraved_chevron(0.105),
            "shield_chevron",
        ),
        (MeshId::HaloBand, mesh::halo_band(160), "halo_band"),
        (
            MeshId::TorusThin,
            mesh::torus_arc(1.0, 0.0070, std::f32::consts::TAU, 0.0, 128, 10, 1.0),
            "torus_thin",
        ),
        (
            MeshId::CountdownRing,
            mesh::torus_arc(1.0, 0.015, std::f32::consts::TAU, 0.0, 128, 12, 0.35),
            "countdown_ring",
        ),
        (
            MeshId::GaugeArcRibbon,
            mesh::gauge_arc_ribbon(1.0, 0.052, 0.026, 96),
            "gauge_arc_ribbon",
        ),
        (
            MeshId::GlassMembrane,
            mesh::curved_folder_plate(1.22, 0.88, 0.032, 0.14, 0.095),
            "glass_membrane",
        ),
        (
            MeshId::MembraneClamp,
            mesh::curved_rail_bar(1.28, 0.032, 0.038, 0.145),
            "membrane_clamp",
        ),
        (
            MeshId::LeftSweepRibbon,
            mesh::left_sweep_ribbon(48),
            "left_sweep_ribbon",
        ),
        (
            MeshId::LeftSweepRailTop,
            mesh::left_sweep_rail(1.0, 0.0060, 48),
            "left_sweep_rail_top",
        ),
        (
            MeshId::LeftSweepRailBot,
            mesh::left_sweep_rail(-1.0, 0.0060, 48),
            "left_sweep_rail_bot",
        ),
        (
            MeshId::VaultPetal,
            mesh::vault_petal(0.78, 0.092, 0.496, 1.24),
            "vault_petal",
        ),
        (
            MeshId::VaultPetalLiner,
            mesh::vault_petal_liner(0.684, 0.472, 1.20),
            "vault_petal_liner",
        ),
        (
            MeshId::VaultPolarCap,
            mesh::vault_polar_cap(0.785, 0.078, 1.19),
            "vault_polar_cap",
        ),
        (
            MeshId::VaultHingeRing,
            mesh::lock_hinge_ring(0.24, 0.105, 0.095),
            "vault_hinge_ring",
        ),
        (
            MeshId::SecretShard,
            mesh::brilliant_gem(0.21, 0.52),
            "secret_shard",
        ),
        (
            MeshId::SshCapsule,
            mesh::server_disc(0.35, 0.21),
            "ssh_capsule",
        ),
        (MeshId::SshLid, mesh::lens(0.272, 0.014, 0.020), "ssh_lid"),
        (
            MeshId::ProdShieldGlass,
            mesh::crystal_block(&prod_out, 0.11, 0.095, 0.22),
            "prod_shield_glass",
        ),
        (
            MeshId::HexPrism,
            mesh::extruded_bevel(&hex_out, 0.24, 0.055, 0.08),
            "hex_prism",
        ),
        (MeshId::Sphere, mesh::sphere(0.5, 64, 40), "sphere"),
        (
            MeshId::CapsuleCrown,
            mesh::glass_crown(1.0, 0.46, 0.055, 128),
            "capsule_crown",
        ),
        (
            MeshId::DecisionRibbon,
            mesh::arc_ribbon(3.55, 0.34, 1.48, 72),
            "decision_ribbon",
        ),
        (
            MeshId::DecisionRibbonRail,
            mesh::arc_rail(3.55, 0.0065, 1.48, 72),
            "decision_ribbon_rail",
        ),
        (MeshId::JawClampArc, mesh::clamp_rail(), "jaw_clamp_arc"),
        (MeshId::JawInlay, mesh::clamp_inlays(), "jaw_inlay"),
        (MeshId::JawShoulder, mesh::clamp_sleeves(), "jaw_shoulder"),
        (MeshId::JawStrut, mesh::clamp_arms(), "jaw_strut"),
        (MeshId::BoltSocket, mesh::clamp_collars(), "bolt_socket"),
        (MeshId::JawBolt, mesh::clamp_bolts(), "jaw_bolt"),
        (
            MeshId::JawStatusRing,
            mesh::clamp_status_rings(),
            "jaw_status_ring",
        ),
        (MeshId::Quad, mesh::unit_quad(), "quad"),
    ];
    specs
        .into_iter()
        .map(|(id, data, lbl)| (id, GpuMesh::upload(device, &data, lbl)))
        .collect()
}

fn vertex_layout() -> wgpu::VertexBufferLayout<'static> {
    const ATTRS: [wgpu::VertexAttribute; 4] = [
        wgpu::VertexAttribute {
            offset: 0,
            shader_location: 0,
            format: wgpu::VertexFormat::Float32x3,
        },
        wgpu::VertexAttribute {
            offset: 12,
            shader_location: 1,
            format: wgpu::VertexFormat::Float32x3,
        },
        wgpu::VertexAttribute {
            offset: 24,
            shader_location: 2,
            format: wgpu::VertexFormat::Float32x2,
        },
        wgpu::VertexAttribute {
            offset: 32,
            shader_location: 3,
            format: wgpu::VertexFormat::Float32,
        },
    ];
    wgpu::VertexBufferLayout {
        array_stride: size_of::<Vertex>() as u64,
        step_mode: wgpu::VertexStepMode::Vertex,
        attributes: &ATTRS,
    }
}

fn scene_pipeline(
    device: &wgpu::Device,
    shader: &wgpu::ShaderModule,
    layout: &wgpu::PipelineLayout,
    frag_entry: &str,
    blend: wgpu::BlendState,
    cull_mode: Option<wgpu::Face>,
    depth_write: bool,
    msaa_samples: u32,
    label: &str,
) -> wgpu::RenderPipeline {
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some(label),
        layout: Some(layout),
        vertex: wgpu::VertexState {
            module: shader,
            entry_point: Some("vs_main"),
            buffers: &[Some(vertex_layout())],
            compilation_options: wgpu::PipelineCompilationOptions::default(),
        },
        fragment: Some(wgpu::FragmentState {
            module: shader,
            entry_point: Some(frag_entry),
            targets: &[Some(wgpu::ColorTargetState {
                format: HDR_FORMAT,
                blend: Some(blend),
                write_mask: wgpu::ColorWrites::ALL,
            })],
            compilation_options: wgpu::PipelineCompilationOptions::default(),
        }),
        primitive: wgpu::PrimitiveState {
            topology: wgpu::PrimitiveTopology::TriangleList,
            cull_mode,
            ..Default::default()
        },
        depth_stencil: Some(wgpu::DepthStencilState {
            format: DEPTH_FORMAT,
            depth_write_enabled: Some(depth_write),
            depth_compare: Some(wgpu::CompareFunction::LessEqual),
            stencil: wgpu::StencilState::default(),
            bias: wgpu::DepthBiasState::default(),
        }),
        multisample: wgpu::MultisampleState {
            count: msaa_samples,
            mask: !0,
            alpha_to_coverage_enabled: false,
        },
        multiview_mask: None,
        cache: None,
    })
}

impl SpatialRenderer {
    #[must_use]
    pub fn target_format(&self) -> wgpu::TextureFormat {
        self.target_format
    }

    #[must_use]
    pub fn msaa_samples(&self) -> u32 {
        self.msaa_samples
    }

    #[must_use]
    pub fn new(
        device: wgpu::Device,
        queue: wgpu::Queue,
        target_format: wgpu::TextureFormat,
        msaa_samples: u32,
    ) -> Self {
        let encode_srgb_manually = !target_format.is_srgb();
        let msaa_samples = if msaa_samples >= 4 { 4 } else { 1 };
        let text = TextEngine::new();
        let meshes = build_meshes(&device);

        // Background pipeline (runs inside scene_opaque pass with matching MSAA count)
        let bg_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("bg"),
            source: wgpu::ShaderSource::Wgsl(include_str!("shaders/bg.wgsl").into()),
        });
        let bg_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("bg_ubo"),
            size: size_of::<BgUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let bg_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("bg_bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let bg_bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("bg_bind"),
            layout: &bg_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: bg_ubo.as_entire_binding(),
            }],
        });
        let bg_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("bg_layout"),
            bind_group_layouts: &[Some(&bg_bgl)],
            immediate_size: 0,
        });
        let bg_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("bg_pipeline"),
            layout: Some(&bg_layout),
            vertex: wgpu::VertexState {
                module: &bg_shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &bg_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: HDR_FORMAT,
                    blend: Some(wgpu::BlendState::REPLACE),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: Some(wgpu::DepthStencilState {
                format: DEPTH_FORMAT,
                depth_write_enabled: Some(false),
                depth_compare: Some(wgpu::CompareFunction::Always),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState::default(),
            }),
            multisample: wgpu::MultisampleState {
                count: msaa_samples,
                mask: !0,
                alpha_to_coverage_enabled: false,
            },
            multiview_mask: None,
            cache: None,
        });

        // Shadow map texture & comparison sampler (1024×1024 Depth32Float PCF)
        let shadow_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("shadow_map_tex"),
            size: wgpu::Extent3d {
                width: SHADOW_SIZE,
                height: SHADOW_SIZE,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: DEPTH_FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
            view_formats: &[],
        });
        let shadow_view = shadow_tex.create_view(&wgpu::TextureViewDescriptor::default());
        let shadow_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("shadow_comp_sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            compare: Some(wgpu::CompareFunction::LessEqual),
            ..Default::default()
        });

        let linear_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("linear_sampler"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });

        let studio = StudioMaps::new(&device, &queue);
        let [studio_tex_entry, studio_samp_entry, grain_tex_entry] = StudioMaps::layout_entries();
        let [studio_tex_bind, studio_samp_bind, grain_tex_bind] = studio.bind_entries();

        // Scene shaders & bind group layouts
        let scene_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("scene"),
            source: wgpu::ShaderSource::Wgsl(include_str!("shaders/scene.wgsl").into()),
        });
        let frame_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("frame_ubo"),
            size: size_of::<FrameUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let draw_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("draw_ubo"),
            size: DRAW_ALIGN * MAX_DRAWS as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let draw_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("draw_bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: true,
                    min_binding_size: NonZeroU64::new(size_of::<DrawUniform>() as u64),
                },
                count: None,
            }],
        });
        let draw_bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("draw_bind"),
            layout: &draw_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                    buffer: &draw_ubo,
                    offset: 0,
                    size: NonZeroU64::new(size_of::<DrawUniform>() as u64),
                }),
            }],
        });

        // Shadow-only bind group layout (only binding 0 = frame_ubo)
        let shadow_frame_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("shadow_frame_bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let shadow_frame_bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("shadow_frame_bind"),
            layout: &shadow_frame_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: frame_ubo.as_entire_binding(),
            }],
        });
        let shadow_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("shadow_layout"),
            bind_group_layouts: &[Some(&shadow_frame_bgl), Some(&draw_bgl)],
            immediate_size: 0,
        });
        let shadow_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("shadow_pipeline"),
            layout: Some(&shadow_layout),
            vertex: wgpu::VertexState {
                module: &scene_shader,
                entry_point: Some("vs_shadow"),
                buffers: &[Some(vertex_layout())],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: None,
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                cull_mode: None,
                ..Default::default()
            },
            depth_stencil: Some(wgpu::DepthStencilState {
                format: DEPTH_FORMAT,
                depth_write_enabled: Some(true),
                depth_compare: Some(wgpu::CompareFunction::LessEqual),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState {
                    constant: 2,
                    slope_scale: 2.0,
                    clamp: 0.0,
                },
            }),
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        // Opaque scene BGL: frame_ubo (0) + shadow_tex (1) + shadow_samp (2)
        let frame_opaque_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("frame_opaque_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Depth,
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Comparison),
                    count: None,
                },
                studio_tex_entry,
                studio_samp_entry,
                grain_tex_entry,
            ],
        });
        let frame_opaque_bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("frame_opaque_bind"),
            layout: &frame_opaque_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: frame_ubo.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&shadow_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&shadow_sampler),
                },
                studio_tex_bind,
                studio_samp_bind,
                grain_tex_bind,
            ],
        });

        // Glass scene BGL: frame_ubo (0) + shadow_tex (1) + shadow_samp (2) + opaque_tex (3) + linear_samp (4)
        let frame_glass_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("frame_glass_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Depth,
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Comparison),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                studio_tex_entry,
                studio_samp_entry,
                grain_tex_entry,
            ],
        });

        let opaque_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("opaque_layout"),
            bind_group_layouts: &[Some(&frame_opaque_bgl), Some(&draw_bgl)],
            immediate_size: 0,
        });
        let glass_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("glass_layout"),
            bind_group_layouts: &[Some(&frame_glass_bgl), Some(&draw_bgl)],
            immediate_size: 0,
        });

        let additive_blend = wgpu::BlendState {
            color: wgpu::BlendComponent {
                src_factor: wgpu::BlendFactor::SrcAlpha,
                dst_factor: wgpu::BlendFactor::One,
                operation: wgpu::BlendOperation::Add,
            },
            // Added light counts as coverage, or it would vanish from a floating window.
            alpha: wgpu::BlendComponent {
                src_factor: wgpu::BlendFactor::One,
                dst_factor: wgpu::BlendFactor::OneMinusSrcAlpha,
                operation: wgpu::BlendOperation::Add,
            },
        };

        let scene_opaque = scene_pipeline(
            &device,
            &scene_shader,
            &opaque_layout,
            "fs_opaque",
            wgpu::BlendState::REPLACE,
            None,
            true,
            msaa_samples,
            "scene_opaque",
        );
        let scene_glass_back = scene_pipeline(
            &device,
            &scene_shader,
            &glass_layout,
            "fs_glass",
            wgpu::BlendState::ALPHA_BLENDING,
            Some(wgpu::Face::Front),
            false,
            msaa_samples,
            "scene_glass_back",
        );
        let scene_glass_front = scene_pipeline(
            &device,
            &scene_shader,
            &glass_layout,
            "fs_glass",
            wgpu::BlendState::ALPHA_BLENDING,
            Some(wgpu::Face::Back),
            false,
            msaa_samples,
            "scene_glass_front",
        );
        let scene_glass_twosided = scene_pipeline(
            &device,
            &scene_shader,
            &glass_layout,
            "fs_glass",
            wgpu::BlendState::ALPHA_BLENDING,
            None,
            false,
            msaa_samples,
            "scene_glass_twosided",
        );
        let scene_additive = scene_pipeline(
            &device,
            &scene_shader,
            &glass_layout,
            "fs_glass",
            additive_blend,
            None,
            false,
            msaa_samples,
            "scene_additive",
        );

        // Bloom + Dual-Kawase frosted backdrop + ACES composite pipelines
        let bloom_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("bloom"),
            source: wgpu::ShaderSource::Wgsl(include_str!("shaders/bloom.wgsl").into()),
        });
        let bloom_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("bloom_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });
        let bloom_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("bloom_layout"),
            bind_group_layouts: &[Some(&bloom_bgl)],
            immediate_size: 0,
        });
        let make_bloom_pipe = |entry: &str, format: wgpu::TextureFormat, label: &str| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(label),
                layout: Some(&bloom_layout),
                vertex: wgpu::VertexState {
                    module: &bloom_shader,
                    entry_point: Some("vs_fullscreen"),
                    buffers: &[],
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                },
                fragment: Some(wgpu::FragmentState {
                    module: &bloom_shader,
                    entry_point: Some(entry),
                    targets: &[Some(wgpu::ColorTargetState {
                        format,
                        blend: Some(wgpu::BlendState::REPLACE),
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                }),
                primitive: wgpu::PrimitiveState::default(),
                depth_stencil: None,
                multisample: wgpu::MultisampleState::default(),
                multiview_mask: None,
                cache: None,
            })
        };
        let bloom_bright = make_bloom_pipe("fs_bright", HDR_FORMAT, "bloom_bright");
        let bloom_blur = make_bloom_pipe("fs_blur", HDR_FORMAT, "bloom_blur");
        let kawase_down = make_bloom_pipe("fs_kawase_down", HDR_FORMAT, "kawase_down");
        let kawase_up = make_bloom_pipe("fs_kawase_up", HDR_FORMAT, "kawase_up");
        let unpremul_pipeline =
            make_bloom_pipe("fs_unpremultiply", target_format, "unpremul_pipeline");

        let make_bloom_ubo = |lbl: &str| {
            device.create_buffer(&wgpu::BufferDescriptor {
                label: Some(lbl),
                size: size_of::<BloomUniform>() as u64,
                usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            })
        };
        let bloom_bright_ubo = make_bloom_ubo("bloom_bright_ubo");
        let bloom_h_ubo = make_bloom_ubo("bloom_h_ubo");
        let bloom_v_ubo = make_bloom_ubo("bloom_v_ubo");
        let backdrop_down_ubo = make_bloom_ubo("backdrop_down_ubo");
        let backdrop_h_ubo = make_bloom_ubo("backdrop_h_ubo");
        let backdrop_v_ubo = make_bloom_ubo("backdrop_v_ubo");
        let backdrop_up_ubo = make_bloom_ubo("backdrop_up_ubo");

        let comp_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("comp_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });
        let comp_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("comp_layout"),
            bind_group_layouts: &[Some(&comp_bgl)],
            immediate_size: 0,
        });
        let make_comp_pipe = |entry: &str, format: wgpu::TextureFormat, label: &str| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(label),
                layout: Some(&comp_layout),
                vertex: wgpu::VertexState {
                    module: &bloom_shader,
                    entry_point: Some("vs_fullscreen"),
                    buffers: &[],
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                },
                fragment: Some(wgpu::FragmentState {
                    module: &bloom_shader,
                    entry_point: Some(entry),
                    targets: &[Some(wgpu::ColorTargetState {
                        format,
                        blend: Some(wgpu::BlendState::REPLACE),
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                    compilation_options: wgpu::PipelineCompilationOptions::default(),
                }),
                primitive: wgpu::PrimitiveState::default(),
                depth_stencil: None,
                multisample: wgpu::MultisampleState::default(),
                multiview_mask: None,
                cache: None,
            })
        };
        let comp_pipeline = make_comp_pipe("fs_composite", target_format, "comp_pipeline");
        let backdrop_seed_pipeline =
            make_comp_pipe("fs_backdrop_seed", HDR_FORMAT, "backdrop_seed_pipeline");
        let comp_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("comp_ubo"),
            size: size_of::<CompositeUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        // HUD SDF + Optical Lens Fusion + Frosted Backdrop + Glyph Atlas pipeline
        let hud_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("hud"),
            source: wgpu::ShaderSource::Wgsl(include_str!("shaders/hud.wgsl").into()),
        });
        let hud_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("hud_ubo"),
            size: size_of::<HudUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let hud_atlas_tex = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("hud_atlas"),
            size: wgpu::Extent3d {
                width: text.atlas_size,
                height: text.atlas_size,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::R8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        });
        let hud_atlas_view = hud_atlas_tex.create_view(&wgpu::TextureViewDescriptor::default());
        let hud_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("hud_bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
            ],
        });
        let hud_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("hud_layout"),
            bind_group_layouts: &[Some(&hud_bgl)],
            immediate_size: 0,
        });
        let hud_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("hud_pipeline"),
            layout: Some(&hud_layout),
            vertex: wgpu::VertexState {
                module: &hud_shader,
                entry_point: Some("vs_main"),
                buffers: &[Some(wgpu::VertexBufferLayout {
                    array_stride: size_of::<HudInstance>() as u64,
                    step_mode: wgpu::VertexStepMode::Instance,
                    attributes: &[
                        wgpu::VertexAttribute {
                            offset: 0,
                            shader_location: 0,
                            format: wgpu::VertexFormat::Float32x4,
                        },
                        wgpu::VertexAttribute {
                            offset: 16,
                            shader_location: 1,
                            format: wgpu::VertexFormat::Float32x4,
                        },
                        wgpu::VertexAttribute {
                            offset: 32,
                            shader_location: 2,
                            format: wgpu::VertexFormat::Float32x4,
                        },
                        wgpu::VertexAttribute {
                            offset: 48,
                            shader_location: 3,
                            format: wgpu::VertexFormat::Float32x4,
                        },
                        wgpu::VertexAttribute {
                            offset: 64,
                            shader_location: 4,
                            format: wgpu::VertexFormat::Float32x4,
                        },
                    ],
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &hud_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: target_format,
                    blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });
        let hud_inst_cap = 8192_usize;
        let hud_inst_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("hud_inst_buf"),
            size: (hud_inst_cap * size_of::<HudInstance>()) as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        Self {
            device,
            queue,
            target_format,
            encode_srgb_manually,
            straight_alpha: false,
            msaa_samples,
            meshes,
            bg_pipeline,
            bg_ubo,
            bg_bind,
            shadow_view,
            shadow_sampler,
            shadow_pipeline,
            shadow_frame_bind,
            scene_opaque,
            scene_glass_back,
            scene_glass_front,
            scene_glass_twosided,
            scene_additive,
            frame_ubo,
            frame_opaque_bind,
            frame_glass_bgl,
            draw_ubo,
            draw_bind,
            bloom_bgl,
            bloom_bright,
            bloom_blur,
            kawase_down,
            kawase_up,
            bloom_bright_ubo,
            bloom_h_ubo,
            bloom_v_ubo,
            backdrop_down_ubo,
            backdrop_h_ubo,
            backdrop_v_ubo,
            backdrop_up_ubo,
            comp_bgl,
            comp_pipeline,
            backdrop_seed_pipeline,
            unpremul_pipeline,
            comp_ubo,
            linear_sampler,
            studio,
            hud_bgl,
            hud_pipeline,
            hud_ubo,
            hud_atlas_tex,
            hud_atlas_view,
            hud_inst_buf,
            hud_inst_cap,
            targets: None,
            text,
        }
    }

    /// Some compositors multiply colour by alpha themselves (`PostMultiplied` surfaces): the image
    /// is then converted back to straight alpha just before it is presented.
    pub fn set_straight_alpha_output(&mut self, straight: bool) {
        if self.straight_alpha != straight {
            self.straight_alpha = straight;
            self.targets = None;
        }
    }

    fn ensure_targets(&mut self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        if self
            .targets
            .as_ref()
            .is_some_and(|t| t.width == w && t.height == h)
        {
            return;
        }
        let bw = (w / 2).max(1);
        let bh = (h / 2).max(1);
        let qw = (w / 4).max(1);
        let qh = (h / 4).max(1);

        let hdr_msaa_view = if self.msaa_samples > 1 {
            Some(
                create_hdr_tex(
                    &self.device,
                    w,
                    h,
                    self.msaa_samples,
                    wgpu::TextureUsages::RENDER_ATTACHMENT,
                    "hdr_msaa_tex",
                )
                .1,
            )
        } else {
            None
        };
        let (hdr_opaque_tex, hdr_opaque_view) = create_hdr_tex(
            &self.device,
            w,
            h,
            1,
            wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_SRC,
            "hdr_opaque_tex",
        );
        let (hdr_tex, hdr_view) = create_hdr_tex(
            &self.device,
            w,
            h,
            1,
            wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::COPY_DST,
            "hdr_resolve_tex",
        );
        let depth_tex = self.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("depth_tex"),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: self.msaa_samples,
            dimension: wgpu::TextureDimension::D2,
            format: DEPTH_FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            view_formats: &[],
        });
        let depth_view = depth_tex.create_view(&wgpu::TextureViewDescriptor::default());

        let rt_usage =
            wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING;
        let bloom_a_view = create_hdr_tex(&self.device, bw, bh, 1, rt_usage, "bloom_a").1;
        let bloom_b_view = create_hdr_tex(&self.device, bw, bh, 1, rt_usage, "bloom_b").1;
        let backdrop_half_view =
            create_hdr_tex(&self.device, bw, bh, 1, rt_usage, "backdrop_half").1;
        let backdrop_q_a_view = create_hdr_tex(&self.device, qw, qh, 1, rt_usage, "backdrop_q_a").1;
        let backdrop_q_b_view = create_hdr_tex(&self.device, qw, qh, 1, rt_usage, "backdrop_q_b").1;

        let [studio_tex_bind, studio_samp_bind, grain_tex_bind] = self.studio.bind_entries();
        let frame_glass_bind = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("frame_glass_bind"),
            layout: &self.frame_glass_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: self.frame_ubo.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&self.shadow_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&self.shadow_sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::TextureView(&hdr_opaque_view),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: wgpu::BindingResource::Sampler(&self.linear_sampler),
                },
                studio_tex_bind,
                studio_samp_bind,
                grain_tex_bind,
            ],
        });

        let make_bg = |lbl: &str, tex: &wgpu::TextureView, ubo: &wgpu::Buffer| {
            self.device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some(lbl),
                layout: &self.bloom_bgl,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: wgpu::BindingResource::TextureView(tex),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: wgpu::BindingResource::Sampler(&self.linear_sampler),
                    },
                    wgpu::BindGroupEntry {
                        binding: 2,
                        resource: ubo.as_entire_binding(),
                    },
                ],
            })
        };

        let bg_bright = make_bg("bg_bright", &hdr_view, &self.bloom_bright_ubo);
        let bg_blur_h = make_bg("bg_blur_h", &bloom_a_view, &self.bloom_h_ubo);
        let bg_blur_v = make_bg("bg_blur_v", &bloom_b_view, &self.bloom_v_ubo);
        let bg_backdrop_down = make_bg(
            "bg_backdrop_down",
            &backdrop_half_view,
            &self.backdrop_down_ubo,
        );
        let bg_backdrop_h = make_bg("bg_backdrop_h", &backdrop_q_a_view, &self.backdrop_h_ubo);
        let bg_backdrop_v = make_bg("bg_backdrop_v", &backdrop_q_b_view, &self.backdrop_v_ubo);
        let bg_backdrop_up = make_bg("bg_backdrop_up", &backdrop_q_a_view, &self.backdrop_up_ubo);

        let bg_comp = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("bg_comp"),
            layout: &self.comp_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&hdr_view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&bloom_a_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&self.linear_sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: self.comp_ubo.as_entire_binding(),
                },
            ],
        });

        let hud_bind = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("hud_bind"),
            layout: &self.hud_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: self.hud_ubo.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&self.hud_atlas_view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::Sampler(&self.linear_sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::TextureView(&backdrop_half_view),
                },
            ],
        });

        let premul_out = self.straight_alpha.then(|| {
            let tex = self.device.create_texture(&wgpu::TextureDescriptor {
                label: Some("premul_out"),
                size: wgpu::Extent3d {
                    width: w,
                    height: h,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: self.target_format,
                usage: rt_usage,
                view_formats: &[],
            });
            let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
            let bind = make_bg("bg_unpremultiply", &view, &self.bloom_bright_ubo);
            (view, bind)
        });

        self.targets = Some(RenderTargets {
            width: w,
            height: h,
            hdr_msaa_view,
            hdr_opaque_tex,
            hdr_opaque_view,
            hdr_tex,
            hdr_view,
            depth_view,
            bloom_a_view,
            bloom_b_view,
            backdrop_half_view,
            backdrop_q_a_view,
            backdrop_q_b_view,
            frame_glass_bind,
            bg_bright,
            bg_blur_h,
            bg_blur_v,
            bg_comp,
            bg_backdrop_down,
            bg_backdrop_h,
            bg_backdrop_v,
            bg_backdrop_up,
            hud_bind,
            premul_out,
        });
    }

    fn upload_atlas_if_dirty(&mut self) {
        if !self.text.dirty {
            return;
        }
        let s = self.text.atlas_size;
        self.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.hud_atlas_tex,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            self.text.atlas_bytes(),
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(s),
                rows_per_image: Some(s),
            },
            wgpu::Extent3d {
                width: s,
                height: s,
                depth_or_array_layers: 1,
            },
        );
        self.text.dirty = false;
    }

    fn lookup_mesh(&self, id: MeshId) -> Option<&GpuMesh> {
        self.meshes.iter().find(|(k, _)| *k == id).map(|(_, m)| m)
    }

    /// Renders a full 3D Shadow Map + MSAA 4× Opaque + Two-Pass Refractive Glass + Bloom +
    /// Dual-Kawase Frosted Backdrop + ACES + SDF HUD Optical Lens Fusion frame.
    pub fn render_to_view(&mut self, target_view: &wgpu::TextureView, frame: &SceneFrame<'_>) {
        self.ensure_targets(frame.width, frame.height);
        self.upload_atlas_if_dirty();
        let Some(targets) = self.targets.as_ref() else {
            return;
        };

        let w = frame.width.max(1) as f32;
        let h = frame.height.max(1) as f32;
        let aspect = w / h;

        self.queue.write_buffer(
            &self.bg_ubo,
            0,
            bytemuck::bytes_of(&BgUniform {
                resolution_time: [w, h, frame.time_secs, frame.bg_mode],
                camera_misc: [frame.bg_yaw, frame.bg_pitch, frame.alert_mix, aspect],
            }),
        );

        let is_chamber = frame.bg_mode < 0.5;
        let key_dir = if is_chamber {
            Vec3::new(-0.28, 0.86, 0.42).normalize()
        } else {
            Vec3::new(-0.34, 0.72, 0.60).normalize()
        };
        let rim_dir = Vec3::new(0.76, 0.40, -0.50).normalize();

        // Tight orthographic shadow frustum tuned per scene mode for razor-crisp soft PCF shadows
        let light_view_proj = if is_chamber {
            let light_eye = Vec3::new(-2.2, 8.2, 3.6);
            let light_tgt = Vec3::new(0.0, -0.5, -0.3);
            let lv = Mat4::look_at(light_eye, light_tgt, Vec3::UP);
            let lp = Mat4::orthographic(-6.6, 6.6, -5.2, 5.2, 1.0, 18.0);
            lp.mul(lv)
        } else {
            let light_eye = Vec3::new(-1.4, 3.8, 3.4);
            let lv = Mat4::look_at(light_eye, Vec3::ZERO, Vec3::UP);
            let lp = Mat4::orthographic(-3.2, 3.2, -3.2, 3.2, 0.5, 11.0);
            lp.mul(lv)
        };

        // Locate strongest dynamic local point light (e.g. Vault cyan crystal diamond!)
        let mut pt_pos_int = [0.0_f32; 4];
        let mut pt_col_rad = [0.0_f32, 0.0, 0.0, 2.0];
        for d in frame.draws {
            if let Some((col, intensity, radius)) = d.point_light
                && intensity > pt_pos_int[3]
            {
                let wp = d.model.transform_point(Vec3::ZERO);
                pt_pos_int = [wp.x, wp.y, wp.z, intensity];
                pt_col_rad = [col.x, col.y, col.z, radius];
            }
        }

        self.queue.write_buffer(
            &self.frame_ubo,
            0,
            bytemuck::bytes_of(&FrameUniform {
                view_proj: frame.view_proj.cols,
                light_view_proj: light_view_proj.cols,
                cam_pos_time: [
                    frame.cam_pos.x,
                    frame.cam_pos.y,
                    frame.cam_pos.z,
                    frame.time_secs,
                ],
                key_dir_alert: [key_dir.x, key_dir.y, key_dir.z, frame.alert_mix],
                rim_dir_mode: [rim_dir.x, rim_dir.y, rim_dir.z, frame.bg_mode],
                point_light_pos: pt_pos_int,
                point_light_col: pt_col_rad,
                viewport_fog: [
                    w,
                    h,
                    if is_chamber { 0.44 } else { 0.0 },
                    if is_chamber { 0.72 } else { 0.65 },
                ],
            }),
        );

        let bw = (frame.width / 2).max(1) as f32;
        let bh = (frame.height / 2).max(1) as f32;
        let qw = (frame.width / 4).max(1) as f32;
        let qh = (frame.height / 4).max(1) as f32;

        self.queue.write_buffer(
            &self.bloom_bright_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [0.0, 0.0, 0.94, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.bloom_h_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [1.0 / bw, 0.0, 1.0, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.bloom_v_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [0.0, 1.0 / bh, 1.0, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.backdrop_down_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [0.5 / bw, 0.5 / bh, 1.85, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.backdrop_h_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [1.55 / qw, 0.0, 1.0, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.backdrop_v_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [0.0, 1.55 / qh, 1.0, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.backdrop_up_ubo,
            0,
            bytemuck::bytes_of(&BloomUniform {
                dir_params: [0.5 / qw, 0.5 / qh, 1.45, 0.0],
            }),
        );
        self.queue.write_buffer(
            &self.comp_ubo,
            0,
            bytemuck::bytes_of(&CompositeUniform {
                params: [
                    0.36,
                    1.08,
                    f32::from(frame.floating),
                    f32::from(self.encode_srgb_manually),
                ],
            }),
        );
        self.queue.write_buffer(
            &self.hud_ubo,
            0,
            bytemuck::bytes_of(&HudUniform {
                viewport: [
                    w,
                    h,
                    f32::from(self.encode_srgb_manually),
                    f32::from(frame.floating),
                ],
            }),
        );

        let mut draw_records: Vec<DrawRec> =
            Vec::with_capacity(frame.draws.len() + frame.extra_meshes.len());
        let mut staging = vec![0_u8; MAX_DRAWS * DRAW_ALIGN as usize];
        let mut slot = 0_usize;
        let write_draw = |staging: &mut [u8], slot: &mut usize, d: &DrawCall| -> Option<usize> {
            if *slot >= MAX_DRAWS {
                return None;
            }
            let du = DrawUniform {
                model: d.model.cols,
                albedo_alpha: d.albedo.to_array(),
                pbr_params: [d.metallic, d.roughness, d.mat_kind, d.emissive_strength],
                emissive_hover: [d.emissive.x, d.emissive.y, d.emissive.z, d.hover_or_ratio],
            };
            let bytes = bytemuck::bytes_of(&du);
            let off = *slot * DRAW_ALIGN as usize;
            if let Some(dst) = staging.get_mut(off..off + bytes.len()) {
                dst.copy_from_slice(bytes);
            }
            let idx = *slot;
            *slot += 1;
            Some(idx)
        };

        for d in frame.draws {
            if let Some(s) = write_draw(&mut staging, &mut slot, d) {
                let p = d.model.transform_point(Vec3::ZERO);
                let dist = (p - frame.cam_pos).length_sq() + d.sort_depth;
                draw_records.push(DrawRec {
                    slot: s,
                    transparent: d.transparent,
                    two_pass: d.two_pass_glass,
                    additive: d.additive,
                    cast_shadow: d.cast_shadow,
                    dist,
                    mesh_id: Some(d.mesh),
                    dyn_idx: 0,
                });
            }
        }
        let mut dyn_meshes: Vec<GpuMesh> = Vec::with_capacity(frame.extra_meshes.len());
        for (md, d) in frame.extra_meshes {
            if md.indices.is_empty() {
                continue;
            }
            dyn_meshes.push(GpuMesh::upload(&self.device, md, "dyn_mesh"));
            if let Some(s) = write_draw(&mut staging, &mut slot, d) {
                let p = d.model.transform_point(Vec3::ZERO);
                let dist = (p - frame.cam_pos).length_sq() + d.sort_depth;
                draw_records.push(DrawRec {
                    slot: s,
                    transparent: d.transparent,
                    two_pass: d.two_pass_glass,
                    additive: d.additive,
                    cast_shadow: d.cast_shadow,
                    dist,
                    mesh_id: None,
                    dyn_idx: dyn_meshes.len() - 1,
                });
            }
        }
        if slot > 0 {
            let used = slot * DRAW_ALIGN as usize;
            if let Some(slice) = staging.get(..used) {
                self.queue.write_buffer(&self.draw_ubo, 0, slice);
            }
        }

        // Flatten HUD instances and grow buffer if ever needed
        let total_hud: usize = frame.hud_batches.iter().map(|b| b.instances.len()).sum();
        if total_hud > self.hud_inst_cap {
            self.hud_inst_cap = total_hud.next_power_of_two().max(1024);
            self.hud_inst_buf = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("hud_inst_buf"),
                size: (self.hud_inst_cap * size_of::<HudInstance>()) as u64,
                usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
        }
        let mut all_hud = Vec::with_capacity(total_hud);
        let mut batch_ranges = Vec::with_capacity(frame.hud_batches.len());
        for b in frame.hud_batches {
            if b.instances.is_empty() {
                continue;
            }
            let start = all_hud.len() as u32;
            all_hud.extend_from_slice(&b.instances);
            let count = b.instances.len() as u32;
            batch_ranges.push((b.scissor, start, count));
        }
        if !all_hud.is_empty() {
            self.queue
                .write_buffer(&self.hud_inst_buf, 0, bytemuck::cast_slice(&all_hud));
        }

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("malo_frame"),
            });

        // ── Pass 0: Zenithal Soft Shadow Map (1024×1024 Depth32Float) ──────────────
        {
            let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("shadow_pass"),
                color_attachments: &[],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &self.shadow_view,
                    depth_ops: Some(wgpu::Operations {
                        load: wgpu::LoadOp::Clear(1.0),
                        store: wgpu::StoreOp::Store,
                    }),
                    stencil_ops: None,
                }),
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            rp.set_pipeline(&self.shadow_pipeline);
            rp.set_bind_group(0, &self.shadow_frame_bind, &[]);
            for rec in &draw_records {
                if !rec.cast_shadow {
                    continue;
                }
                let gm = match rec.mesh_id {
                    Some(id) => self.lookup_mesh(id),
                    None => dyn_meshes.get(rec.dyn_idx),
                };
                if let Some(m) = gm {
                    rp.set_bind_group(1, &self.draw_bind, &[(rec.slot as u64 * DRAW_ALIGN) as u32]);
                    rp.set_vertex_buffer(0, m.vbuf.slice(..));
                    rp.set_index_buffer(m.ibuf.slice(..), wgpu::IndexFormat::Uint32);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                }
            }
        }

        // ── Pass 1A: Backdrop + Opaque 3D Chamber & PBR Heroes -> hdr_opaque_view ──
        {
            let (color_view, resolve_target) = match targets.hdr_msaa_view.as_ref() {
                Some(msaa) => (msaa, Some(&targets.hdr_opaque_view)),
                None => (&targets.hdr_opaque_view, None),
            };
            let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("scene_opaque_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: color_view,
                    depth_slice: None,
                    resolve_target,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::TRANSPARENT),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &targets.depth_view,
                    depth_ops: Some(wgpu::Operations {
                        load: wgpu::LoadOp::Clear(1.0),
                        store: wgpu::StoreOp::Store,
                    }),
                    stencil_ops: None,
                }),
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });

            // The backdrop fills the window with alpha 1: a floating window stays empty instead.
            if !frame.floating {
                rp.set_pipeline(&self.bg_pipeline);
                rp.set_bind_group(0, &self.bg_bind, &[]);
                rp.draw(0..3, 0..1);
            }

            rp.set_pipeline(&self.scene_opaque);
            rp.set_bind_group(0, &self.frame_opaque_bind, &[]);
            for rec in &draw_records {
                if rec.transparent {
                    continue;
                }
                let gm = match rec.mesh_id {
                    Some(id) => self.lookup_mesh(id),
                    None => dyn_meshes.get(rec.dyn_idx),
                };
                if let Some(m) = gm {
                    rp.set_bind_group(1, &self.draw_bind, &[(rec.slot as u64 * DRAW_ALIGN) as u32]);
                    rp.set_vertex_buffer(0, m.vbuf.slice(..));
                    rp.set_index_buffer(m.ibuf.slice(..), wgpu::IndexFormat::Uint32);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                }
            }
        }

        // If MSAA is 1×, copy hdr_opaque_tex -> hdr_tex so Pass 1B loads opaque colors while
        // sampling hdr_opaque_view safely for refraction!
        if targets.hdr_msaa_view.is_none() {
            encoder.copy_texture_to_texture(
                targets.hdr_opaque_tex.as_image_copy(),
                targets.hdr_tex.as_image_copy(),
                wgpu::Extent3d {
                    width: targets.width,
                    height: targets.height,
                    depth_or_array_layers: 1,
                },
            );
        }

        // ── Pass 1B: Back-to-Front Refractive Optical Glass + Volumetrics -> hdr_view ──
        {
            let (color_view, resolve_target) = match targets.hdr_msaa_view.as_ref() {
                Some(msaa) => (msaa, Some(&targets.hdr_view)),
                None => (&targets.hdr_view, None),
            };
            let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("scene_glass_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: color_view,
                    depth_slice: None,
                    resolve_target,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Load,
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &targets.depth_view,
                    depth_ops: Some(wgpu::Operations {
                        load: wgpu::LoadOp::Load,
                        store: wgpu::StoreOp::Discard,
                    }),
                    stencil_ops: None,
                }),
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });

            let mut trans_list: Vec<DrawRec> = draw_records
                .iter()
                .filter(|r| r.transparent)
                .copied()
                .collect();
            trans_list.sort_by(|a, b| b.dist.total_cmp(&a.dist));

            rp.set_bind_group(0, &targets.frame_glass_bind, &[]);
            for rec in trans_list {
                let gm = match rec.mesh_id {
                    Some(id) => self.lookup_mesh(id),
                    None => dyn_meshes.get(rec.dyn_idx),
                };
                let Some(m) = gm else { continue };
                rp.set_bind_group(1, &self.draw_bind, &[(rec.slot as u64 * DRAW_ALIGN) as u32]);
                rp.set_vertex_buffer(0, m.vbuf.slice(..));
                rp.set_index_buffer(m.ibuf.slice(..), wgpu::IndexFormat::Uint32);
                if rec.additive {
                    rp.set_pipeline(&self.scene_additive);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                } else if rec.two_pass {
                    // True 2-stage thick crystal: render rear internal bevels first, then front refraction!
                    rp.set_pipeline(&self.scene_glass_back);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                    rp.set_pipeline(&self.scene_glass_front);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                } else {
                    rp.set_pipeline(&self.scene_glass_twosided);
                    rp.draw_indexed(0..m.index_count, 0, 0..1);
                }
            }
        }

        // Helper for fullscreen post-process passes
        let run_fs = |encoder: &mut wgpu::CommandEncoder,
                      pipe: &wgpu::RenderPipeline,
                      view: &wgpu::TextureView,
                      bind: &wgpu::BindGroup,
                      label: &str| {
            let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some(label),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            rp.set_pipeline(pipe);
            rp.set_bind_group(0, bind, &[]);
            rp.draw(0..3, 0..1);
        };

        // Pass 2: Crisp Bloom (Extract -> Blur H -> Blur V)
        run_fs(
            &mut encoder,
            &self.bloom_bright,
            &targets.bloom_a_view,
            &targets.bg_bright,
            "bright",
        );
        run_fs(
            &mut encoder,
            &self.bloom_blur,
            &targets.bloom_b_view,
            &targets.bg_blur_h,
            "blur_h",
        );
        run_fs(
            &mut encoder,
            &self.bloom_blur,
            &targets.bloom_a_view,
            &targets.bg_blur_v,
            "blur_v",
        );

        // Pass 3: Frosted Glass Backdrop Blur Pyramid (ACES seed -> Kawase Down -> Gaussian H/V ×2 -> Kawase Up)
        run_fs(
            &mut encoder,
            &self.backdrop_seed_pipeline,
            &targets.backdrop_half_view,
            &targets.bg_comp,
            "backdrop_seed",
        );
        run_fs(
            &mut encoder,
            &self.kawase_down,
            &targets.backdrop_q_a_view,
            &targets.bg_backdrop_down,
            "backdrop_down",
        );
        for _ in 0..2 {
            run_fs(
                &mut encoder,
                &self.bloom_blur,
                &targets.backdrop_q_b_view,
                &targets.bg_backdrop_h,
                "backdrop_blur_h",
            );
            run_fs(
                &mut encoder,
                &self.bloom_blur,
                &targets.backdrop_q_a_view,
                &targets.bg_backdrop_v,
                "backdrop_blur_v",
            );
        }
        run_fs(
            &mut encoder,
            &self.kawase_up,
            &targets.backdrop_half_view,
            &targets.bg_backdrop_up,
            "backdrop_up",
        );

        // Pass 4: Final ACES filmic composite of crisp 3D + bloom into the presented image
        let out_view = targets
            .premul_out
            .as_ref()
            .map_or(target_view, |(view, _)| view);
        run_fs(
            &mut encoder,
            &self.comp_pipeline,
            out_view,
            &targets.bg_comp,
            "composite",
        );

        // Pass 5: Razor-sharp Frosted Glass SDF UI + Optical Lens Fusion & French Glyph Atlas
        if !batch_ranges.is_empty() {
            let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("hud_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: out_view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Load,
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            rp.set_pipeline(&self.hud_pipeline);
            rp.set_bind_group(0, &targets.hud_bind, &[]);
            rp.set_vertex_buffer(0, self.hud_inst_buf.slice(..));
            for (scissor, start, count) in batch_ranges {
                if let Some([sx, sy, sw, sh]) = scissor {
                    let cx = sx.min(frame.width);
                    let cy = sy.min(frame.height);
                    let cw = sw.min(frame.width.saturating_sub(cx));
                    let ch = sh.min(frame.height.saturating_sub(cy));
                    if cw == 0 || ch == 0 {
                        continue;
                    }
                    rp.set_scissor_rect(cx, cy, cw, ch);
                } else {
                    rp.set_scissor_rect(0, 0, frame.width.max(1), frame.height.max(1));
                }
                rp.draw(0..6, start..start + count);
            }
        }

        // Pass 6: straight-alpha conversion, only for `PostMultiplied` window compositors
        if let Some((_, bind)) = targets.premul_out.as_ref() {
            run_fs(
                &mut encoder,
                &self.unpremul_pipeline,
                target_view,
                bind,
                "unpremultiply",
            );
        }

        self.queue.submit(std::iter::once(encoder.finish()));
    }

    /// Renders a frame to an offscreen RGBA8 texture and returns the raw pixels.
    pub fn render_offscreen_rgba(&mut self, frame: &SceneFrame<'_>) -> Result<Vec<u8>, String> {
        let w = frame.width.max(1);
        let h = frame.height.max(1);
        let tex = self.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("offscreen_out"),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: self.target_format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
        self.render_to_view(&view, frame);

        let unpadded = w * 4;
        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let padded = unpadded.div_ceil(align) * align;
        let buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("readback_buf"),
            size: u64::from(padded) * u64::from(h),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("readback_enc"),
            });
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &tex,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &buf,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(padded),
                    rows_per_image: Some(h),
                },
            },
            wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
        );
        self.queue.submit(std::iter::once(encoder.finish()));

        let slice = buf.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        let _ = self.device.poll(wgpu::PollType::wait_indefinitely());
        let map_res = rx.recv().map_err(|e| format!("readback channel: {e}"))?;
        map_res.map_err(|e| format!("readback map: {e}"))?;
        let data = slice
            .get_mapped_range()
            .map_err(|e| format!("readback view: {e}"))?;
        let mut out = Vec::with_capacity((w * h * 4) as usize);
        let is_bgra = matches!(
            self.target_format,
            wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Bgra8UnormSrgb
        );
        for row in 0..h {
            let start = (row * padded) as usize;
            let end = start + unpadded as usize;
            if let Some(src) = data.get(start..end) {
                if is_bgra {
                    let (px_chunks, _) = src.as_chunks::<4>();
                    for &[b, g, r, a] in px_chunks {
                        out.extend_from_slice(&[r, g, b, a]);
                    }
                } else {
                    out.extend_from_slice(src);
                }
            }
        }
        drop(data);
        buf.unmap();
        Ok(out)
    }

    pub fn device(&self) -> &wgpu::Device {
        &self.device
    }

    pub fn queue(&self) -> &wgpu::Queue {
        &self.queue
    }
}
