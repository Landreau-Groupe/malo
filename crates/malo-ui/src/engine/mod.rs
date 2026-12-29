//! Native `wgpu` 3D engine bootstrap for Malo (Direction C « Chambre Holographique »).
//! Prefers hardware acceleration (DX12 / Metal / Vulkan / WSL2 D3D12 GLES) and falls back cleanly
//! to software Vulkan (Lavapipe) so Malo renders anywhere without external setup.

pub mod ibl;
pub mod math;
pub mod mesh;
pub mod renderer;
pub mod text;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use renderer::SpatialRenderer;

/// On WSL2 (where `/dev/dxg` exists without `/dev/dri`), defaults Mesa's Gallium driver to
/// hardware-accelerated `d3d12` if the user has not explicitly configured `GALLIUM_DRIVER`.
///
/// Must be called once at process startup before `winit`/`wgpu` spawn worker threads.
#[cfg(target_os = "linux")]
fn is_wsl_without_dri() -> bool {
    std::path::Path::new("/dev/dxg").exists() && !std::path::Path::new("/dev/dri").exists()
}

pub fn prefer_wsl_hardware_gl() {
    #[cfg(target_os = "linux")]
    {
        // On WSL2 (`/dev/dxg` without `/dev/dri`), forcing Mesa `d3d12` triggers kernel
        // `dxgvmb_send_wait_sync_object_gpu` warnings and invisible RAIL ghost windows on
        // current WSL2/Intel drivers. Keep Vulkan (`llvmpipe`) as the safe default unless the
        // operator explicitly opts in via `GALLIUM_DRIVER=d3d12`.
        let _ = is_wsl_without_dri();
    }
}

/// Returns `true` when `info` describes a CPU/software rasterizer (Lavapipe, llvmpipe,
/// SwiftShader, Microsoft Basic Render Driver, etc.).
#[must_use]
pub fn is_software_adapter(info: &wgpu::AdapterInfo) -> bool {
    if info.device_type == wgpu::DeviceType::Cpu {
        return true;
    }
    let name = info.name.to_ascii_lowercase();
    name.contains("llvmpipe")
        || name.contains("lavapipe")
        || name.contains("swiftshader")
        || name.contains("basic render")
}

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

/// What the caller wants from the window surface, and what it knows about the desktop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SurfaceIntent {
    /// Empty pixels of the window should show the desktop behind it.
    pub transparent: bool,
    /// The window lives on a Wayland compositor.
    pub wayland: bool,
}

/// How the window compositor reads the alpha channel of the pixels Malo presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowAlpha {
    /// Alpha is ignored: every pixel has to be drawn fully opaque.
    Opaque,
    /// The compositor expects colour already multiplied by alpha.
    Premultiplied,
    /// The compositor multiplies colour by alpha itself.
    Straight,
}

impl WindowAlpha {
    #[must_use]
    pub const fn is_transparent(self) -> bool {
        !matches!(self, Self::Opaque)
    }
}

/// Surface parameters agreed between the adapter, the window compositor and the renderer.
#[derive(Clone, Copy, Debug)]
pub struct SurfaceSetup {
    pub format: wgpu::TextureFormat,
    pub alpha_mode: wgpu::CompositeAlphaMode,
    pub alpha: WindowAlpha,
}

/// Picks the alpha mode to configure on a surface, and what it really means for our pixels.
///
/// Two backends do not say exactly what they do:
/// - Metal only reports `PostMultiplied`, while Core Animation blends premultiplied colour;
/// - GLES only reports `Opaque`, although its EGL buffers carry 8 bits of alpha that a Wayland
///   compositor does blend. `egl_alpha_buffer` tells that case, the usual one under WSL2/WSLg.
#[must_use]
pub fn pick_window_alpha(
    modes: &[wgpu::CompositeAlphaMode],
    backend: wgpu::Backend,
    want_transparent: bool,
    egl_alpha_buffer: bool,
) -> (wgpu::CompositeAlphaMode, WindowAlpha) {
    use wgpu::CompositeAlphaMode as Mode;
    if want_transparent {
        if modes.contains(&Mode::PreMultiplied) {
            return (Mode::PreMultiplied, WindowAlpha::Premultiplied);
        }
        if modes.contains(&Mode::PostMultiplied) {
            let alpha = if backend == wgpu::Backend::Metal {
                WindowAlpha::Premultiplied
            } else {
                WindowAlpha::Straight
            };
            return (Mode::PostMultiplied, alpha);
        }
        if backend == wgpu::Backend::Gl && egl_alpha_buffer && modes.contains(&Mode::Opaque) {
            return (Mode::Opaque, WindowAlpha::Premultiplied);
        }
    }
    if modes.contains(&Mode::Opaque) {
        (Mode::Opaque, WindowAlpha::Opaque)
    } else {
        (Mode::Auto, WindowAlpha::Opaque)
    }
}

/// Combines the alpha mode with a texture format that can carry it.
///
/// A see-through window needs an 8-bit format *without* sRGB conversion: the compositor blends the
/// stored values as they are, and an sRGB target would store `encode(a * c)` instead of
/// `a * encode(c)`, which leaves bright fringes on every soft edge.
#[must_use]
pub fn negotiate_surface(
    formats: &[wgpu::TextureFormat],
    modes: &[wgpu::CompositeAlphaMode],
    backend: wgpu::Backend,
    intent: SurfaceIntent,
) -> SurfaceSetup {
    // wgpu only asks EGL for 8 bits of alpha when it also exposes sRGB framebuffers.
    let has_srgb = formats.iter().any(wgpu::TextureFormat::is_srgb);
    let egl_alpha_buffer = intent.wayland && has_srgb;
    let plain_8bit = formats.iter().copied().find(|f| {
        matches!(
            f,
            wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Rgba8Unorm
        )
    });
    if let Some(format) = plain_8bit {
        let (alpha_mode, alpha) =
            pick_window_alpha(modes, backend, intent.transparent, egl_alpha_buffer);
        if alpha.is_transparent() {
            return SurfaceSetup {
                format,
                alpha_mode,
                alpha,
            };
        }
    }
    let (alpha_mode, alpha) = pick_window_alpha(modes, backend, false, false);
    SurfaceSetup {
        format: formats
            .iter()
            .copied()
            .find(wgpu::TextureFormat::is_srgb)
            .or_else(|| formats.first().copied())
            .unwrap_or(wgpu::TextureFormat::Rgba8UnormSrgb),
        alpha_mode,
        alpha,
    }
}

pub struct GpuContext {
    pub instance: wgpu::Instance,
    pub adapter: wgpu::Adapter,
    pub device: wgpu::Device,
    pub queue: wgpu::Queue,
    pub adapter_name: String,
    pub backend_name: String,
    pub software_renderer: bool,
}

impl GpuContext {
    pub fn create_headless() -> Result<Self, String> {
        let desc = wgpu::InstanceDescriptor::new_without_display_handle();
        let instance = wgpu::Instance::new(desc);
        Self::finish_init(instance, None)
    }

    /// Opens the GPU for one window and negotiates its surface.
    ///
    /// On Windows only a DirectComposition swapchain (DX12) blends a window with the desktop, so a
    /// see-through window tries DX12 alone first, then every backend with an opaque surface.
    ///
    /// On Linux (notably WSL2 with Mesa D3D12 GLES), if primary backend selection yields a CPU
    /// software adapter on a non-GL backend while GL is enabled, retries with `Backends::GL` and
    /// keeps the GL result when it provides a hardware-accelerated adapter.
    pub fn create_for_window(
        make_desc: impl Fn() -> wgpu::InstanceDescriptor,
        make_surface: impl Fn(&wgpu::Instance) -> Result<wgpu::Surface<'static>, String>,
        intent: SurfaceIntent,
    ) -> Result<(Self, wgpu::Surface<'static>, SurfaceSetup), String> {
        if intent.transparent && cfg!(target_os = "windows") {
            let mut desc = make_desc();
            desc.backends = wgpu::Backends::DX12;
            desc.backend_options.dx12.presentation_system = wgpu::Dx12SwapchainKind::DxgiFromVisual;
            if let Ok(ready) = Self::open_surface(desc, &make_surface, intent) {
                return Ok(ready);
            }
        }
        let backends = wgpu::Backends::VULKAN
            | wgpu::Backends::DX12
            | wgpu::Backends::METAL
            | wgpu::Backends::GL;
        let mut desc = make_desc();
        desc.backends = backends;
        let first = Self::open_surface(desc, &make_surface, intent)?;

        #[cfg(target_os = "linux")]
        let allow_gl_retry = !is_wsl_without_dri()
            || std::env::var_os("GALLIUM_DRIVER").is_some_and(|v| v == "d3d12");
        #[cfg(target_os = "linux")]
        if allow_gl_retry
            && first.0.software_renderer
            && backends.contains(wgpu::Backends::GL)
            && first.0.adapter.get_info().backend != wgpu::Backend::Gl
        {
            // Release the non-GL surface/device before attaching an EGL surface to the same window.
            drop(first);
            let gl_try = {
                let mut gl_desc = make_desc();
                gl_desc.backends = wgpu::Backends::GL;
                Self::open_surface(gl_desc, &make_surface, intent)
            };
            match gl_try {
                Ok(gl_ready) if !gl_ready.0.software_renderer => return Ok(gl_ready),
                Ok(gl_soft) => drop(gl_soft),
                Err(_) => {}
            }
            let mut fallback_desc = make_desc();
            fallback_desc.backends = backends;
            return Self::open_surface(fallback_desc, &make_surface, intent);
        }

        Ok(first)
    }

    fn open_surface(
        desc: wgpu::InstanceDescriptor,
        make_surface: &impl Fn(&wgpu::Instance) -> Result<wgpu::Surface<'static>, String>,
        intent: SurfaceIntent,
    ) -> Result<(Self, wgpu::Surface<'static>, SurfaceSetup), String> {
        let instance = wgpu::Instance::new(desc);
        let surface = make_surface(&instance)?;
        let ctx = Self::finish_init(instance, Some(&surface))?;
        let caps = surface.get_capabilities(&ctx.adapter);
        let backend = ctx.adapter.get_info().backend;
        let setup = negotiate_surface(&caps.formats, &caps.alpha_modes, backend, intent);
        Ok((ctx, surface, setup))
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
        let software_renderer = is_software_adapter(&info);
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
            software_renderer,
        })
    }

    #[must_use]
    pub fn into_renderer(self, format: wgpu::TextureFormat) -> SpatialRenderer {
        let msaa_samples = if self.software_renderer {
            1
        } else {
            let hdr_flags = self
                .adapter
                .get_texture_format_features(wgpu::TextureFormat::Rgba16Float)
                .flags;
            let depth_flags = self
                .adapter
                .get_texture_format_features(wgpu::TextureFormat::Depth32Float)
                .flags;
            if hdr_flags.contains(
                wgpu::TextureFormatFeatureFlags::MULTISAMPLE_X4
                    | wgpu::TextureFormatFeatureFlags::MULTISAMPLE_RESOLVE,
            ) && depth_flags.contains(wgpu::TextureFormatFeatureFlags::MULTISAMPLE_X4)
            {
                4
            } else {
                1
            }
        };
        if std::env::var_os("MALO_GPU_INFO").is_some() {
            let line = format!(
                "[malo-gpu] adapter=\"{}\" backend={} software={} msaa={msaa_samples} format={format:?}\n",
                self.adapter_name, self.backend_name, self.software_renderer,
            );
            let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        }
        SpatialRenderer::new_with_tier(
            self.device,
            self.queue,
            format,
            msaa_samples,
            self.software_renderer,
        )
    }
}

/// Turns premultiplied RGBA8 pixels (what a floating window presents) into the straight alpha that
/// PNG files store. Fully transparent pixels become plain zero.
pub fn unpremultiply_rgba8(rgba: &mut [u8]) {
    let (pixels, _) = rgba.as_chunks_mut::<4>();
    for [r, g, b, a] in pixels {
        let alpha = u32::from(*a);
        for channel in [r, g, b] {
            let straight = (u32::from(*channel) * 255 + alpha / 2)
                .checked_div(alpha)
                .unwrap_or(0);
            *channel = u8::try_from(straight).unwrap_or(u8::MAX);
        }
    }
}

/// Lays premultiplied RGBA8 pixels over an opaque background, as a window compositor does.
#[must_use]
pub fn composite_over_rgba8(front: &[u8], back: &[u8]) -> Vec<u8> {
    let (front_px, _) = front.as_chunks::<4>();
    let (back_px, _) = back.as_chunks::<4>();
    let mut out = Vec::with_capacity(front.len());
    for (&[fr, fg, fb, fa], &[br, bg, bb, _]) in front_px.iter().zip(back_px) {
        let keep = 255 - u32::from(fa);
        for (f, b) in [(fr, br), (fg, bg), (fb, bb)] {
            let mixed = u32::from(f) + (u32::from(b) * keep + 127) / 255;
            out.push(u8::try_from(mixed).unwrap_or(u8::MAX));
        }
        out.push(u8::MAX);
    }
    out
}

/// Saves an RGBA8 pixel buffer to PNG (used for automated real-engine screenshot verification).
pub fn save_rgba_png(
    path: &std::path::Path,
    width: u32,
    height: u32,
    rgba: &[u8],
) -> Result<(), String> {
    let mut encoded = Vec::new();
    let mut encoder = png::Encoder::new(&mut encoded, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("png header: {e}"))?;
    writer
        .write_image_data(rgba)
        .map_err(|e| format!("png write: {e}"))?;
    writer.finish().map_err(|e| format!("png write: {e}"))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut file =
        std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, &encoded).map_err(|e| format!("png write: {e}"))
}

#[cfg(test)]
mod tests {
    use wgpu::{
        AdapterInfo, Backend, CompositeAlphaMode as Mode, DeviceType, TextureFormat as Format,
    };

    use super::{
        SurfaceIntent, WindowAlpha, composite_over_rgba8, is_software_adapter, negotiate_surface,
        pick_window_alpha, unpremultiply_rgba8,
    };

    const SEE_THROUGH: SurfaceIntent = SurfaceIntent {
        transparent: true,
        wayland: true,
    };

    #[test]
    fn premultiplied_wins_over_postmultiplied() {
        let modes = [Mode::Opaque, Mode::PostMultiplied, Mode::PreMultiplied];
        assert_eq!(
            pick_window_alpha(&modes, Backend::Vulkan, true, false),
            (Mode::PreMultiplied, WindowAlpha::Premultiplied)
        );
    }

    #[test]
    fn postmultiplied_is_straight_except_on_metal() {
        let modes = [Mode::Opaque, Mode::PostMultiplied];
        assert_eq!(
            pick_window_alpha(&modes, Backend::Vulkan, true, false),
            (Mode::PostMultiplied, WindowAlpha::Straight)
        );
        assert_eq!(
            pick_window_alpha(&modes, Backend::Metal, true, false),
            (Mode::PostMultiplied, WindowAlpha::Premultiplied)
        );
    }

    #[test]
    fn opaque_only_desktops_fall_back_to_an_opaque_window() {
        for backend in [Backend::Vulkan, Backend::Dx12, Backend::Gl] {
            assert_eq!(
                pick_window_alpha(&[Mode::Opaque], backend, true, false),
                (Mode::Opaque, WindowAlpha::Opaque)
            );
        }
        // X11 visuals with alpha do not list `Opaque`: let wgpu resolve it.
        let argb_visual = [Mode::PreMultiplied, Mode::Inherit];
        assert_eq!(
            pick_window_alpha(&argb_visual, Backend::Vulkan, false, false),
            (Mode::Auto, WindowAlpha::Opaque)
        );
    }

    #[test]
    fn wayland_egl_buffers_blend_even_though_wgpu_reports_opaque() {
        let formats = [Format::Rgba8Unorm, Format::Rgba8UnormSrgb];
        let setup = negotiate_surface(&formats, &[Mode::Opaque], Backend::Gl, SEE_THROUGH);
        assert_eq!(setup.alpha, WindowAlpha::Premultiplied);
        assert_eq!(setup.alpha_mode, Mode::Opaque);
        assert_eq!(setup.format, Format::Rgba8Unorm);

        let x11 = SurfaceIntent {
            wayland: false,
            ..SEE_THROUGH
        };
        let setup = negotiate_surface(&formats, &[Mode::Opaque], Backend::Gl, x11);
        assert_eq!(setup.alpha, WindowAlpha::Opaque);
        assert_eq!(setup.format, Format::Rgba8UnormSrgb);
    }

    #[test]
    fn a_transparent_window_never_uses_an_srgb_target() {
        let modes = [Mode::Opaque, Mode::PreMultiplied];
        let both = [Format::Bgra8UnormSrgb, Format::Bgra8Unorm];
        let setup = negotiate_surface(&both, &modes, Backend::Vulkan, SEE_THROUGH);
        assert_eq!(setup.format, Format::Bgra8Unorm);
        assert!(setup.alpha.is_transparent());

        let srgb_only = [Format::Bgra8UnormSrgb];
        let setup = negotiate_surface(&srgb_only, &modes, Backend::Vulkan, SEE_THROUGH);
        assert_eq!(setup.format, Format::Bgra8UnormSrgb);
        assert_eq!(setup.alpha, WindowAlpha::Opaque);
        assert_eq!(setup.alpha_mode, Mode::Opaque);
    }

    #[test]
    fn unpremultiply_restores_colour_and_clears_empty_pixels() {
        let mut px = [64_u8, 32, 0, 128, 0, 0, 0, 0, 10, 20, 30, 255];
        unpremultiply_rgba8(&mut px);
        assert_eq!(px, [128, 64, 0, 128, 0, 0, 0, 0, 10, 20, 30, 255]);
    }

    #[test]
    fn compositing_keeps_the_desktop_where_the_window_is_empty() {
        let front = [0, 0, 0, 0, 100, 50, 0, 255, 50, 50, 50, 127];
        let back = [200, 210, 220, 255, 9, 9, 9, 255, 255, 255, 255, 255];
        let expected = [200_u8, 210, 220, 255, 100, 50, 0, 255, 178, 178, 178, 255];
        assert_eq!(composite_over_rgba8(&front, &back), expected);
    }

    #[test]
    fn is_software_adapter_detects_cpu_and_known_software_drivers() {
        let mut cpu = AdapterInfo::new(DeviceType::Cpu, Backend::Vulkan);
        cpu.name = "Some Generic Renderer".to_owned();
        assert!(is_software_adapter(&cpu));

        for sw_name in [
            "llvmpipe (LLVM 19.1.0, 256 bits)",
            "Lavapipe",
            "SwiftShader Device",
            "Microsoft Basic Render Driver",
        ] {
            let mut info = AdapterInfo::new(DeviceType::Other, Backend::Gl);
            info.name = sw_name.to_owned();
            assert!(is_software_adapter(&info), "{sw_name} should be software");
        }

        let mut d3d12_gl = AdapterInfo::new(DeviceType::DiscreteGpu, Backend::Gl);
        d3d12_gl.name = "D3D12 (NVIDIA GeForce RTX 4070)".to_owned();
        assert!(!is_software_adapter(&d3d12_gl));

        let mut igpu = AdapterInfo::new(DeviceType::IntegratedGpu, Backend::Vulkan);
        igpu.name = "Intel(R) Iris(R) Xe Graphics".to_owned();
        assert!(!is_software_adapter(&igpu));
    }
}
