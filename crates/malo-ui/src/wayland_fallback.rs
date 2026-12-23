//! Fallback Wayland natif pur Rust (`winit` Wayland + `softbuffer` + Slint `MinimalSoftwareWindow`
//! + presse-papiers Wayland natif `smithay-clipboard` via `malo-os`).
//!
//! Activé automatiquement sous Linux/WSL2 uniquement lorsque `i-slint-backend-winit` forcerait X11
//! alors que `libxkbcommon-x11.so.0` est absent et qu'une session Wayland (`WAYLAND_DISPLAY`) est
//! active. Permet à `malo gui` et `malo popup` de s'ouvrir immédiatement sans installation système
//! supplémentaire (`sudo apt install libxkbcommon-x11-0`).

use std::cell::{Cell, RefCell};
use std::num::NonZeroU32;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use malo_core::error::{MaloError, Result};
use malo_os::linux::WaylandClipboard;
use slint::platform::software_renderer::{RepaintBufferType, SoftwareRenderer};
use slint::platform::{
    Clipboard, EventLoopProxy, Key, Platform, PlatformError, PointerEventButton, Renderer,
    WindowAdapter, WindowEvent, WindowProperties,
};
use slint::{
    EventLoopError, LogicalPosition, LogicalSize, PhysicalPosition, PhysicalSize, Rgb8Pixel,
    SharedString, WindowSize,
};
use winit::application::ApplicationHandler;
use winit::dpi::{LogicalSize as WinitLogicalSize, PhysicalSize as WinitPhysicalSize};
use winit::event::{
    ElementState, Ime, MouseButton, MouseScrollDelta, WindowEvent as WinitWindowEvent,
};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key as WinitKey, NamedKey};
use winit::platform::run_on_demand::EventLoopExtRunOnDemand;
use winit::platform::wayland::{EventLoopBuilderExtWayland, WindowAttributesExtWayland};
use winit::window::{
    Icon as WinitIcon, Theme as WinitTheme, Window as WinitWindow, WindowId, WindowLevel,
};

type ThemeObserver = Box<dyn Fn(bool)>;

thread_local! {
    static OS_THEME_OBSERVER: RefCell<Option<ThemeObserver>> = const { RefCell::new(None) };
    static MANAGED_WINDOWS: RefCell<Vec<Weak<ManagedWindow>>> = const { RefCell::new(Vec::new()) };
}

fn with_window_by_title(title: &str, f: impl FnOnce(&ManagedWindow)) {
    MANAGED_WINDOWS.with(|slot| {
        let mut list = slot.borrow_mut();
        list.retain(|w| w.strong_count() > 0);
        if let Some(mw) = list.iter().rev().find_map(|w| {
            let rc = w.upgrade()?;
            if rc.title.borrow().as_str() == title {
                Some(rc)
            } else {
                None
            }
        }) {
            f(&mw);
        }
    });
}

/// Starts an interactive compositor window move on WSL2 frameless windows matching `title`.
pub(crate) fn drag_window_by_title(title: &str) {
    with_window_by_title(title, |mw| {
        if let Some(ref w) = *mw.winit_win.borrow() {
            let _ = w.drag_window();
        }
    });
}

/// Minimizes the WSL2 frameless window matching `title`.
pub(crate) fn minimize_window_by_title(title: &str) {
    with_window_by_title(title, |mw| {
        if let Some(ref w) = *mw.winit_win.borrow() {
            w.set_minimized(true);
        }
    });
}

/// Requests fail-closed closure on the WSL2 frameless window matching `title`.
pub(crate) fn close_window_by_title(title: &str) {
    with_window_by_title(title, |mw| {
        mw.window.dispatch_event(WindowEvent::CloseRequested);
    });
}

/// Registers a callback invoked on the UI thread whenever Wayland/WSLg reports an initial OS
/// theme or a live `ThemeChanged` event (enabling bidirectional dark/light sync in Slint).
pub(crate) fn set_theme_change_handler(cb: impl Fn(bool) + 'static) {
    OS_THEME_OBSERVER.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(cb));
    });
}

fn notify_os_theme(is_dark: bool) {
    OS_THEME_OBSERVER.with(|slot| {
        if let Some(ref cb) = *slot.borrow() {
            cb(is_dark);
        }
    });
}

/// Pre-decoded 32x32 RGBA Malo shield icon (~4 KB) for Wayland/WSLg window & taskbar identity.
const MALO_WINDOW_ICON_RGBA: &[u8] = include_bytes!("../assets/malo-icon-32.rgba");

fn load_malo_window_icon() -> Option<WinitIcon> {
    WinitIcon::from_rgba(MALO_WINDOW_ICON_RGBA.to_vec(), 32, 32).ok()
}

type SoftSurface = softbuffer::Surface<Rc<WinitWindow>, Rc<WinitWindow>>;

static PLATFORM_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Installs the native Wayland fallback platform if required on this Linux/WSL2 host.
/// Safe to call repeatedly (idempotent).
///
/// # Errors
/// Returns `MaloError::LevelUnavailable` if no usable GUI backend or session is available.
pub fn ensure_linux_gui_platform() -> Result<()> {
    let backend = malo_os::linux::detect_linux_gui_backend()?;
    if backend == malo_os::linux::LinuxGuiBackend::WaylandFallback
        && !PLATFORM_INSTALLED.swap(true, Ordering::AcqRel)
    {
        let platform = WaylandFallbackPlatform::new();
        if let Err(err) = slint::platform::set_platform(Box::new(platform)) {
            return Err(MaloError::LevelUnavailable(format!(
                "échec initialisation plateforme Wayland native : {err}"
            )));
        }
    }
    Ok(())
}

struct ManagedWindow {
    window: slint::Window,
    renderer: SoftwareRenderer,
    size: Cell<PhysicalSize>,
    position: Cell<Option<PhysicalPosition>>,
    visible: Cell<bool>,
    needs_redraw: Cell<bool>,
    always_on_top: Cell<bool>,
    dark_theme: Cell<bool>,
    title: RefCell<String>,
    preferred_size: Cell<(u32, u32)>,
    min_size: Cell<Option<(u32, u32)>>,
    max_size: Cell<Option<(u32, u32)>>,
    winit_win: RefCell<Option<Rc<WinitWindow>>>,
    surface: RefCell<Option<SoftSurface>>,
    cursor_pos: Cell<LogicalPosition>,
    rgb_scratch: RefCell<Vec<Rgb8Pixel>>,
    last_dims: Cell<(u32, u32)>,
}

impl ManagedWindow {
    fn new_rc() -> Rc<Self> {
        Rc::new_cyclic(|weak| {
            let adapter_weak: Weak<dyn WindowAdapter> = weak.clone();
            Self {
                window: slint::Window::new(adapter_weak),
                renderer: SoftwareRenderer::new_with_repaint_buffer_type(
                    RepaintBufferType::NewBuffer,
                ),
                size: Cell::new(PhysicalSize::new(1140, 740)),
                position: Cell::new(None),
                visible: Cell::new(false),
                needs_redraw: Cell::new(true),
                always_on_top: Cell::new(false),
                dark_theme: Cell::new(true),
                title: RefCell::new("Malo".to_owned()),
                preferred_size: Cell::new((1140, 740)),
                min_size: Cell::new(None),
                max_size: Cell::new(None),
                winit_win: RefCell::new(None),
                surface: RefCell::new(None),
                cursor_pos: Cell::new(LogicalPosition::new(0.0, 0.0)),
                rgb_scratch: RefCell::new(Vec::new()),
                last_dims: Cell::new((0, 0)),
            }
        })
    }

    fn request_winit_redraw(&self) {
        self.needs_redraw.set(true);
        if let Some(ref w) = *self.winit_win.borrow() {
            w.request_redraw();
        }
    }

    fn apply_physical_size(&self, w: u32, h: u32) {
        let sw = w.max(1);
        let sh = h.max(1);
        let phys = PhysicalSize::new(sw, sh);
        self.size.set(phys);
        self.last_dims.set((sw, sh));
        let scale = self.window.scale_factor().max(0.25);
        #[allow(
            clippy::cast_precision_loss,
            reason = "dimensions fenêtres <= 16384 px"
        )]
        let logical = LogicalSize::new((sw as f32) / scale, (sh as f32) / scale);
        self.window
            .dispatch_event(WindowEvent::Resized { size: logical });
        self.needs_redraw.set(true);
    }

    fn window_id(&self) -> Option<WindowId> {
        self.winit_win.borrow().as_ref().map(|w| w.id())
    }

    fn close_native(&self) {
        *self.surface.borrow_mut() = None;
        *self.winit_win.borrow_mut() = None;
        self.rgb_scratch.borrow_mut().clear();
        self.rgb_scratch.borrow_mut().shrink_to_fit();
        self.last_dims.set((0, 0));
    }

    fn ensure_native_created(&self, event_loop: &ActiveEventLoop) -> bool {
        if self.winit_win.borrow().is_some() {
            return true;
        }
        let (pw, ph) = self.preferred_size.get();
        let initial_theme = if self.dark_theme.get() {
            WinitTheme::Dark
        } else {
            WinitTheme::Light
        };
        let is_wsl2 = malo_os::linux::detect_wsl2();
        let mut attrs = WinitWindow::default_attributes()
            .with_title(self.title.borrow().clone())
            .with_name("malo", "Malo")
            .with_window_icon(load_malo_window_icon())
            .with_inner_size(WinitLogicalSize::new(f64::from(pw), f64::from(ph)))
            .with_transparent(false)
            .with_visible(true);
        // On WSLg (Weston 9.0.0 rdprail-shell), `sctk-adwaita`'s 5 CSD `wl_subsurface` buffers
        // + `wl_shm_pool.resize()` trigger a deterministic SIGSEGV in Weston. Disable CSD on WSL2.
        if is_wsl2 {
            attrs = attrs
                .with_decorations(false)
                .with_theme(Some(initial_theme));
        }
        if let Some((mw, mh)) = self.min_size.get() {
            attrs = attrs.with_min_inner_size(WinitLogicalSize::new(f64::from(mw), f64::from(mh)));
        }
        if let Some((xw, xh)) = self.max_size.get() {
            attrs = attrs.with_max_inner_size(WinitLogicalSize::new(f64::from(xw), f64::from(xh)));
        }
        if self.always_on_top.get() {
            attrs = attrs.with_window_level(WindowLevel::AlwaysOnTop);
        }
        let Ok(win) = event_loop.create_window(attrs) else {
            self.visible.set(false);
            return false;
        };
        let win_rc = Rc::new(win);
        if let Some(os_theme) = win_rc.theme() {
            let is_dark = matches!(os_theme, WinitTheme::Dark);
            self.dark_theme.set(is_dark);
            notify_os_theme(is_dark);
        } else if !is_wsl2 {
            win_rc.set_theme(Some(initial_theme));
        }
        win_rc.set_ime_allowed(true);
        let scale = f64_to_f32_clamped(win_rc.scale_factor());
        let phys = win_rc.inner_size();
        self.window.dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: scale,
        });
        self.apply_physical_size(phys.width, phys.height);

        let Ok(ctx) = softbuffer::Context::new(Rc::clone(&win_rc)) else {
            self.visible.set(false);
            return false;
        };
        let Ok(surface) = softbuffer::Surface::new(&ctx, Rc::clone(&win_rc)) else {
            self.visible.set(false);
            return false;
        };
        *self.surface.borrow_mut() = Some(surface);
        win_rc.focus_window();
        self.needs_redraw.set(true);
        win_rc.request_redraw();
        *self.winit_win.borrow_mut() = Some(win_rc);
        true
    }

    fn render_frame(&self) {
        let Some(win_rc) = self.winit_win.borrow().clone() else {
            return;
        };
        let phys: WinitPhysicalSize<u32> = win_rc.inner_size();
        let (Some(nz_w), Some(nz_h)) = (NonZeroU32::new(phys.width), NonZeroU32::new(phys.height))
        else {
            return;
        };
        let w = usize::try_from(phys.width).unwrap_or(0);
        let h = usize::try_from(phys.height).unwrap_or(0);
        let Some(total_px) = w.checked_mul(h) else {
            return;
        };

        if self.last_dims.get() != (phys.width, phys.height) {
            self.apply_physical_size(phys.width, phys.height);
        }

        let mut rgb = self.rgb_scratch.borrow_mut();
        if rgb.len() != total_px {
            rgb.resize(total_px, Rgb8Pixel::new(0, 0, 0));
            self.needs_redraw.set(true);
        }
        if !self.needs_redraw.get() {
            return;
        }
        self.needs_redraw.set(false);
        let _ = self.renderer.render(&mut rgb, w);

        let mut surf_opt = self.surface.borrow_mut();
        let Some(surface) = surf_opt.as_mut() else {
            drop(surf_opt);
            self.close_native();
            self.visible.set(false);
            self.window.dispatch_event(WindowEvent::CloseRequested);
            return;
        };
        if surface.resize(nz_w, nz_h).is_err() {
            drop(surf_opt);
            self.close_native();
            self.visible.set(false);
            self.window.dispatch_event(WindowEvent::CloseRequested);
            return;
        }
        let Ok(mut buf) = surface.buffer_mut() else {
            drop(surf_opt);
            self.close_native();
            self.visible.set(false);
            self.window.dispatch_event(WindowEvent::CloseRequested);
            return;
        };
        for (dst, src) in buf.iter_mut().zip(rgb.iter()) {
            *dst =
                0xFF00_0000 | (u32::from(src.r) << 16) | (u32::from(src.g) << 8) | u32::from(src.b);
        }
        win_rc.pre_present_notify();
        if buf.present().is_err() {
            drop(surf_opt);
            self.close_native();
            self.visible.set(false);
            self.window.dispatch_event(WindowEvent::CloseRequested);
        }
    }
}

impl WindowAdapter for ManagedWindow {
    fn window(&self) -> &slint::Window {
        &self.window
    }

    fn size(&self) -> PhysicalSize {
        self.size.get()
    }

    fn set_size(&self, size: WindowSize) {
        let scale = self.window.scale_factor().max(0.25);
        let phys = size.to_physical(scale);
        self.apply_physical_size(phys.width, phys.height);
    }

    fn renderer(&self) -> &dyn Renderer {
        &self.renderer
    }

    fn request_redraw(&self) {
        self.request_winit_redraw();
    }

    fn position(&self) -> Option<PhysicalPosition> {
        self.position.get()
    }

    fn set_position(&self, position: slint::WindowPosition) {
        let scale = self.window.scale_factor().max(0.25);
        self.position.set(Some(position.to_physical(scale)));
    }

    fn set_visible(&self, visible: bool) -> std::result::Result<(), PlatformError> {
        self.visible.set(visible);
        if visible {
            self.request_winit_redraw();
        }
        // Never drop `WinitWindow` synchronously inside `set_visible(false)` (which is typically
        // called from inside `WinitWindowEvent::MouseInput`/`KeyboardInput`); `WaylandApp::sync_windows`
        // closes hidden native windows safely in `about_to_wait` after event dispatch completes.
        Ok(())
    }

    fn update_window_properties(&self, properties: WindowProperties<'_>) {
        let title = properties.title().to_string();
        if !title.is_empty() {
            let on_top = title.starts_with("Malo — ") && !title.contains("Suite SI");
            self.always_on_top.set(on_top);
            if let Some(ref w) = *self.winit_win.borrow() {
                w.set_title(&title);
                w.set_window_level(if on_top {
                    WindowLevel::AlwaysOnTop
                } else {
                    WindowLevel::Normal
                });
            }
            *self.title.borrow_mut() = title;
        }
        let bg = properties.background().color();
        let is_dark = u16::from(bg.red())
            .saturating_add(u16::from(bg.green()))
            .saturating_add(u16::from(bg.blue()))
            < 384;
        if self.dark_theme.replace(is_dark) != is_dark
            && let Some(ref w) = *self.winit_win.borrow()
        {
            w.set_theme(Some(if is_dark {
                WinitTheme::Dark
            } else {
                WinitTheme::Light
            }));
        }
        let constraints = properties.layout_constraints();
        let pref_w = f32_to_u32_clamped(constraints.preferred.width, 560);
        let pref_h = f32_to_u32_clamped(constraints.preferred.height, 480);
        if pref_w >= 200 && pref_h >= 80 {
            self.preferred_size.set((pref_w, pref_h));
        }
        if let Some(min_sz) = constraints.min {
            let mw = f32_to_u32_clamped(min_sz.width, 320);
            let mh = f32_to_u32_clamped(min_sz.height, 80);
            self.min_size.set(Some((mw, mh)));
            if let Some(ref w) = *self.winit_win.borrow() {
                w.set_min_inner_size(Some(WinitLogicalSize::new(f64::from(mw), f64::from(mh))));
            }
        }
        if let Some(max_sz) = constraints.max {
            let xw = f32_to_u32_clamped(max_sz.width, 4096);
            let xh = f32_to_u32_clamped(max_sz.height, 4096);
            self.max_size.set(Some((xw, xh)));
            if let Some(ref w) = *self.winit_win.borrow() {
                w.set_max_inner_size(Some(WinitLogicalSize::new(f64::from(xw), f64::from(xh))));
            }
        }
    }
}

type PendingCallbacks = Arc<Mutex<Vec<Box<dyn FnOnce() + Send>>>>;

struct WaylandEventLoopProxy {
    quit_requested: Arc<AtomicBool>,
    pending_callbacks: PendingCallbacks,
}

impl EventLoopProxy for WaylandEventLoopProxy {
    fn quit_event_loop(&self) -> std::result::Result<(), EventLoopError> {
        self.quit_requested.store(true, Ordering::Release);
        Ok(())
    }

    fn invoke_from_event_loop(
        &self,
        event: Box<dyn FnOnce() + Send>,
    ) -> std::result::Result<(), EventLoopError> {
        let Ok(mut guard) = self.pending_callbacks.lock() else {
            return Err(EventLoopError::EventLoopTerminated);
        };
        guard.push(event);
        Ok(())
    }
}

struct SharedState {
    start: Instant,
    windows: RefCell<Vec<Rc<ManagedWindow>>>,
    quit_requested: Arc<AtomicBool>,
    pending_callbacks: PendingCallbacks,
    /// Native Wayland `wl_data_device` clipboard bound to an `OwnedDisplayHandle`.
    clipboard: RefCell<Option<WaylandClipboard<winit::event_loop::OwnedDisplayHandle>>>,
    /// Reused across sequential `win.run()` invocations via `run_app_on_demand` (never recreates `EventLoop`).
    event_loop: RefCell<Option<EventLoop<()>>>,
}

impl Drop for SharedState {
    fn drop(&mut self) {
        // Strictly drop clipboard before EventLoop so `wl_display` outlives `smithay-clipboard`.
        *self.clipboard.borrow_mut() = None;
        *self.event_loop.borrow_mut() = None;
    }
}

struct WaylandFallbackPlatform {
    state: Rc<SharedState>,
}

impl WaylandFallbackPlatform {
    fn new() -> Self {
        Self {
            state: Rc::new(SharedState {
                start: Instant::now(),
                windows: RefCell::new(Vec::new()),
                quit_requested: Arc::new(AtomicBool::new(false)),
                pending_callbacks: Arc::new(Mutex::new(Vec::new())),
                clipboard: RefCell::new(None),
                event_loop: RefCell::new(None),
            }),
        }
    }
}

impl Platform for WaylandFallbackPlatform {
    fn create_window_adapter(&self) -> std::result::Result<Rc<dyn WindowAdapter>, PlatformError> {
        let mw = ManagedWindow::new_rc();
        MANAGED_WINDOWS.with(|slot| {
            let mut list = slot.borrow_mut();
            list.retain(|w| w.strong_count() > 0);
            list.push(Rc::downgrade(&mw));
        });
        self.state.windows.borrow_mut().push(Rc::clone(&mw));
        Ok(mw)
    }

    fn duration_since_start(&self) -> Duration {
        self.state.start.elapsed()
    }

    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(WaylandEventLoopProxy {
            quit_requested: Arc::clone(&self.state.quit_requested),
            pending_callbacks: Arc::clone(&self.state.pending_callbacks),
        }))
    }

    fn run_event_loop(&self) -> std::result::Result<(), PlatformError> {
        self.state.quit_requested.store(false, Ordering::Release);
        let mut loop_slot = self.state.event_loop.borrow_mut();
        if loop_slot.is_none() {
            let mut builder = EventLoop::builder();
            builder.with_wayland();
            let ev_loop = builder
                .build()
                .map_err(|err| PlatformError::Other(format!("échec boucle Wayland : {err}")))?;
            if let Some(cb) = WaylandClipboard::new(ev_loop.owned_display_handle()) {
                *self.state.clipboard.borrow_mut() = Some(cb);
            }
            *loop_slot = Some(ev_loop);
        }
        let Some(event_loop) = loop_slot.as_mut() else {
            return Err(PlatformError::Other(
                "boucle Wayland non initialisée".to_owned(),
            ));
        };
        let mut app = WaylandApp {
            state: Rc::clone(&self.state),
            ever_shown: false,
            creation_failed: false,
            modifiers: winit::keyboard::ModifiersState::empty(),
        };
        event_loop
            .run_app_on_demand(&mut app)
            .map_err(|err| PlatformError::Other(format!("erreur exécution Wayland : {err}")))?;
        if app.creation_failed {
            return Err(PlatformError::Other(
                "échec création de fenêtre Wayland".to_owned(),
            ));
        }
        Ok(())
    }

    fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
        if let Some(ref cb) = *self.state.clipboard.borrow() {
            match clipboard {
                Clipboard::DefaultClipboard => cb.store(text),
                Clipboard::SelectionClipboard => cb.store_primary(text),
                _ => {}
            }
        }
    }

    fn clipboard_text(&self, clipboard: Clipboard) -> Option<String> {
        let cb_guard = self.state.clipboard.borrow();
        let cb = cb_guard.as_ref()?;
        match clipboard {
            Clipboard::DefaultClipboard => cb.load(),
            Clipboard::SelectionClipboard => cb.load_primary(),
            _ => None,
        }
    }
}

struct WaylandApp {
    state: Rc<SharedState>,
    ever_shown: bool,
    creation_failed: bool,
    modifiers: winit::keyboard::ModifiersState,
}

impl WaylandApp {
    fn sync_windows(&mut self, event_loop: &ActiveEventLoop) {
        let wins: Vec<Rc<ManagedWindow>> = self.state.windows.borrow().clone();
        let mut visible_count = 0_usize;
        for mw in &wins {
            if mw.visible.get() {
                if !mw.ensure_native_created(event_loop) {
                    self.creation_failed = true;
                    self.state.quit_requested.store(true, Ordering::Release);
                    break;
                }
                visible_count = visible_count.saturating_add(1);
                self.ever_shown = true;
            } else if mw.winit_win.borrow().is_some() {
                mw.close_native();
            }
        }
        // Purge hidden/dropped windows whose only remaining strong reference is in `state.windows`.
        self.state
            .windows
            .borrow_mut()
            .retain(|mw| mw.visible.get() || Rc::strong_count(mw) > 2);

        if self.state.quit_requested.load(Ordering::Acquire)
            || (self.ever_shown && visible_count == 0)
        {
            for mw in &wins {
                mw.close_native();
            }
            event_loop.exit();
        }
    }

    fn find_window(&self, id: WindowId) -> Option<Rc<ManagedWindow>> {
        self.state
            .windows
            .borrow()
            .iter()
            .find(|mw| mw.window_id() == Some(id))
            .cloned()
    }

    fn dispatch_mouse_input(mw: &ManagedWindow, state: ElementState, button: MouseButton) {
        let position = mw.cursor_pos.get();
        let slint_btn = match button {
            MouseButton::Left => PointerEventButton::Left,
            MouseButton::Right => PointerEventButton::Right,
            MouseButton::Middle => PointerEventButton::Middle,
            MouseButton::Back => PointerEventButton::Back,
            MouseButton::Forward => PointerEventButton::Forward,
            MouseButton::Other(_) => PointerEventButton::Other,
        };
        let ev = match state {
            ElementState::Pressed => WindowEvent::PointerPressed {
                position,
                button: slint_btn,
            },
            ElementState::Released => WindowEvent::PointerReleased {
                position,
                button: slint_btn,
            },
        };
        mw.window.dispatch_event(ev);
        mw.request_winit_redraw();
    }

    fn dispatch_key(&self, mw: &ManagedWindow, key_ev: &winit::event::KeyEvent) {
        let Some(text) = map_winit_key(key_ev, self.modifiers) else {
            return;
        };
        let ev = match key_ev.state {
            ElementState::Pressed if key_ev.repeat => WindowEvent::KeyPressRepeated { text },
            ElementState::Pressed => WindowEvent::KeyPressed { text },
            ElementState::Released => WindowEvent::KeyReleased { text },
        };
        mw.window.dispatch_event(ev);
        mw.request_winit_redraw();
    }

    fn dispatch_mouse_wheel(mw: &ManagedWindow, delta: MouseScrollDelta) {
        let position = mw.cursor_pos.get();
        let (dx, dy) = match delta {
            MouseScrollDelta::LineDelta(x, y) => (x * 40.0, y * 40.0),
            MouseScrollDelta::PixelDelta(pos) => {
                (f64_to_f32_clamped(pos.x), f64_to_f32_clamped(pos.y))
            }
        };
        mw.window.dispatch_event(WindowEvent::PointerScrolled {
            position,
            delta_x: dx,
            delta_y: dy,
        });
        mw.request_winit_redraw();
    }

    fn handle_modifiers_changed(
        &mut self,
        mw: &ManagedWindow,
        next: winit::keyboard::ModifiersState,
    ) {
        let prev = self.modifiers;
        self.modifiers = next;
        for (was_on, now_on, key) in [
            (prev.control_key(), next.control_key(), Key::Control),
            (prev.shift_key(), next.shift_key(), Key::Shift),
            (prev.alt_key(), next.alt_key(), Key::Alt),
            (prev.super_key(), next.super_key(), Key::Meta),
        ] {
            if was_on && !now_on {
                mw.window.dispatch_event(WindowEvent::KeyReleased {
                    text: SharedString::from(key),
                });
            }
        }
    }
}

impl ApplicationHandler for WaylandApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        slint::platform::update_timers_and_animations();
        self.sync_windows(event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let queued: Vec<Box<dyn FnOnce() + Send>> = self
            .state
            .pending_callbacks
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        for cb in queued {
            cb();
        }
        slint::platform::update_timers_and_animations();
        self.sync_windows(event_loop);
        if event_loop.exiting() {
            return;
        }
        let wins: Vec<Rc<ManagedWindow>> = self.state.windows.borrow().clone();
        let mut has_anim = false;
        for mw in &wins {
            if mw.visible.get() {
                if mw.window.has_active_animations() {
                    has_anim = true;
                    mw.request_winit_redraw();
                } else if mw.needs_redraw.get()
                    && let Some(ref w) = *mw.winit_win.borrow()
                {
                    w.request_redraw();
                }
            }
        }
        if has_anim {
            event_loop.set_control_flow(ControlFlow::WaitUntil(
                Instant::now() + Duration::from_millis(16),
            ));
        } else if let Some(dur) = slint::platform::duration_until_next_timer_update() {
            event_loop.set_control_flow(ControlFlow::WaitUntil(Instant::now() + dur));
        } else {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WinitWindowEvent,
    ) {
        let Some(mw) = self.find_window(window_id) else {
            return;
        };
        match event {
            WinitWindowEvent::CloseRequested => {
                mw.window.dispatch_event(WindowEvent::CloseRequested);
                self.sync_windows(event_loop);
            }
            WinitWindowEvent::Resized(phys) => {
                mw.apply_physical_size(phys.width, phys.height);
                mw.request_winit_redraw();
            }
            WinitWindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                mw.window.dispatch_event(WindowEvent::ScaleFactorChanged {
                    scale_factor: f64_to_f32_clamped(scale_factor),
                });
                mw.request_winit_redraw();
            }
            WinitWindowEvent::RedrawRequested => {
                slint::platform::update_timers_and_animations();
                mw.render_frame();
            }
            WinitWindowEvent::CursorMoved { position, .. } => {
                let scale = mw
                    .winit_win
                    .borrow()
                    .as_ref()
                    .map_or(1.0, |w| w.scale_factor());
                let lp = LogicalPosition::new(
                    f64_to_f32_clamped(position.x / scale),
                    f64_to_f32_clamped(position.y / scale),
                );
                mw.cursor_pos.set(lp);
                mw.window
                    .dispatch_event(WindowEvent::PointerMoved { position: lp });
                mw.request_winit_redraw();
            }
            WinitWindowEvent::CursorLeft { .. } => {
                mw.window.dispatch_event(WindowEvent::PointerExited);
                mw.request_winit_redraw();
            }
            WinitWindowEvent::MouseInput { state, button, .. } => {
                Self::dispatch_mouse_input(&mw, state, button);
            }
            WinitWindowEvent::MouseWheel { delta, .. } => {
                Self::dispatch_mouse_wheel(&mw, delta);
            }
            WinitWindowEvent::ModifiersChanged(mods) => {
                self.handle_modifiers_changed(&mw, mods.state());
            }
            WinitWindowEvent::KeyboardInput {
                event: key_ev,
                is_synthetic,
                ..
            } if !is_synthetic => {
                self.dispatch_key(&mw, &key_ev);
            }
            WinitWindowEvent::Ime(Ime::Commit(text)) => {
                let s = SharedString::from(text.as_str());
                mw.window
                    .dispatch_event(WindowEvent::KeyPressed { text: s.clone() });
                mw.window
                    .dispatch_event(WindowEvent::KeyReleased { text: s });
                mw.request_winit_redraw();
            }
            WinitWindowEvent::Focused(active) => {
                mw.window
                    .dispatch_event(WindowEvent::WindowActiveChanged(active));
                mw.request_winit_redraw();
            }
            WinitWindowEvent::ThemeChanged(theme) => {
                let is_dark = matches!(theme, WinitTheme::Dark);
                mw.dark_theme.set(is_dark);
                notify_os_theme(is_dark);
                mw.request_winit_redraw();
            }
            _ => {}
        }
    }
}

fn map_winit_key(
    ev: &winit::event::KeyEvent,
    mods: winit::keyboard::ModifiersState,
) -> Option<SharedString> {
    match &ev.logical_key {
        WinitKey::Named(named) => map_named_key(*named, mods),
        WinitKey::Character(s) => Some(SharedString::from(s.as_str())),
        _ => ev.text.as_ref().map(|t| SharedString::from(t.as_str())),
    }
}

fn map_named_key(named: NamedKey, mods: winit::keyboard::ModifiersState) -> Option<SharedString> {
    let k = match named {
        NamedKey::Enter => Key::Return,
        NamedKey::Escape => Key::Escape,
        NamedKey::Backspace => Key::Backspace,
        NamedKey::Tab if mods.shift_key() => Key::Backtab,
        NamedKey::Tab => Key::Tab,
        NamedKey::Delete => Key::Delete,
        NamedKey::ArrowLeft => Key::LeftArrow,
        NamedKey::ArrowRight => Key::RightArrow,
        NamedKey::ArrowUp => Key::UpArrow,
        NamedKey::ArrowDown => Key::DownArrow,
        NamedKey::Home => Key::Home,
        NamedKey::End => Key::End,
        NamedKey::PageUp => Key::PageUp,
        NamedKey::PageDown => Key::PageDown,
        NamedKey::Space => Key::Space,
        NamedKey::Shift => Key::Shift,
        NamedKey::Control => Key::Control,
        NamedKey::Alt => Key::Alt,
        NamedKey::Super => Key::Meta,
        _ => return None,
    };
    Some(SharedString::from(k))
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "facteur d'échelle / coordonnée fenêtre bornée dans les limites f32"
)]
fn f64_to_f32_clamped(v: f64) -> f32 {
    if v.is_finite() { v as f32 } else { 1.0 }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "dimensions fenêtre bornées positivement avant conversion u32"
)]
fn f32_to_u32_clamped(v: f32, fallback: u32) -> u32 {
    if v.is_finite() && v > 0.0 && v <= 8192.0 {
        v.round() as u32
    } else {
        fallback
    }
}
