//! Native `wgpu` 3D engine bootstrap for Malo (Direction C « Chambre Holographique »).
//! Prefers hardware acceleration (DX12 / Metal / Vulkan / WSL2 D3D12 GLES) and falls back cleanly
//! to software Vulkan (Lavapipe) so Malo renders anywhere without external setup.

pub mod math;
pub mod mesh;
pub mod renderer;
pub mod text;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use renderer::SpatialRenderer;

/// Zero-dependency synchronous poll helper for `wgpu`'s native instant futures.
fn noop_waker() -> Waker {
    // SAFETY: noop vtable never dereferences the null pointer.
    #[allow(
        unsafe_code,
        reason = "standard noop RawWaker for native wgpu init without async runtime"
    )]
    unsafe fn noop_clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    const VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, noop, noop, noop);
    #[allow(
        unsafe_code,
        reason = "standard noop Waker construction for synchronous wgpu init"
    )]
    // SAFETY: noop vtable never dereferences or retains the null data pointer.
    unsafe {
        Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE))
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    loop {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}

pub struct GpuContext {
    pub instance: wgpu::Instance,
    pub adapter: wgpu::Adapter,
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub adapter_name: String,
    pub backend_name: String,
}

impl GpuContext {
    pub fn create_headless() -> Result<Self, String> {
        let desc = wgpu::InstanceDescriptor::new_without_display_handle();
        let instance = wgpu::Instance::new(desc);
        Self::finish_init(instance, None)
    }

    pub fn create_with_instance_and_surface(
        mut desc: wgpu::InstanceDescriptor,
        make_surface: impl FnOnce(&wgpu::Instance) -> Result<wgpu::Surface<'static>, String>,
    ) -> Result<(Self, wgpu::Surface<'static>, wgpu::TextureFormat), String> {
        desc.backends = wgpu::Backends::VULKAN
            | wgpu::Backends::DX12
            | wgpu::Backends::METAL
            | wgpu::Backends::GL;
        let instance = wgpu::Instance::new(desc);
        let surface = make_surface(&instance)?;
        let ctx = Self::finish_init(instance, Some(&surface))?;
        let caps = surface.get_capabilities(&ctx.adapter);
        let format = caps
            .formats
            .iter()
            .copied()
            .find(wgpu::TextureFormat::is_srgb)
            .or_else(|| caps.formats.first().copied())
            .unwrap_or(wgpu::TextureFormat::Rgba8UnormSrgb);
        Ok((ctx, surface, format))
    }

    fn finish_init(
        instance: wgpu::Instance,
        surface: Option<&wgpu::Surface<'_>>,
    ) -> Result<Self, String> {
        let adapter = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            compatible_surface: surface,
            apply_limit_buckets: false,
        }))
        .or_else(|_| {
            block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::LowPower,
                force_fallback_adapter: true,
                compatible_surface: surface,
                apply_limit_buckets: false,
            }))
        })
        .map_err(|e| format!("aucun adaptateur GPU/Lavapipe compatible : {e}"))?;

        let info = adapter.get_info();
        let (device, queue) = block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("malo_3d_device"),
            required_features: wgpu::Features::empty(),
            required_limits:
                wgpu::Limits::downlevel_webgl2_defaults().using_resolution(adapter.limits()),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            trace: wgpu::Trace::Off,
        }))
        .map_err(|e| format!("échec init device wgpu : {e}"))?;

        Ok(Self {
            instance,
            adapter,
            device,
            queue,
            adapter_name: info.name,
            backend_name: format!("{:?}", info.backend),
        })
    }

    #[must_use]
    pub fn into_renderer(self, format: wgpu::TextureFormat) -> SpatialRenderer {
        let hdr_flags = self
            .adapter
            .get_texture_format_features(wgpu::TextureFormat::Rgba16Float)
            .flags;
        let depth_flags = self
            .adapter
            .get_texture_format_features(wgpu::TextureFormat::Depth32Float)
            .flags;
        let msaa_samples = if hdr_flags.contains(
            wgpu::TextureFormatFeatureFlags::MULTISAMPLE_X4
                | wgpu::TextureFormatFeatureFlags::MULTISAMPLE_RESOLVE,
        ) && depth_flags
            .contains(wgpu::TextureFormatFeatureFlags::MULTISAMPLE_X4)
        {
            4
        } else {
            1
        };
        SpatialRenderer::new(self.device, self.queue, format, msaa_samples)
    }
}

/// Saves an RGBA8 pixel buffer to PNG (used for automated real-engine screenshot verification).
pub fn save_rgba_png(
    path: &std::path::Path,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let file =
        std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let buf = std::io::BufWriter::new(file);
    let mut encoder = png::Encoder::new(buf, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("png header: {e}"))?;
    writer
        .write_image_data(rgba)
        .map_err(|e| format!("png write: {e}"))
}
