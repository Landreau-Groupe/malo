//! Lean `winit` 0.30.13 event loop driving Malo's `wgpu` 3D engine.
//! - Uses `ControlFlow::Wait` when idle -> **0 % CPU/GPU when nothing moves**.
//! - Uses `ControlFlow::WaitUntil` only while animating, dragging, ticking countdowns, or blinking cursor.
//! - Cross-platform clipboard paste (`malo_os::linux::WaylandClipboard` on WSL2/Wayland, `arboard` otherwise).
//! - Complete `Zeroizing`-safe text editing (`Left`/`Right`, `Home`/`End`, `Backspace`, `Delete`,
//!   `Ctrl+A`, `Ctrl+U`, `Ctrl+V`, click-to-place-cursor) without ever copying secrets out of `Zeroizing<String>`.
//! - Pop-ups are borderless see-through windows floating over the desktop, dragged by their glass or
//!   chassis; they fall back to a plain dark stage when the desktop cannot blend window alpha.

use std::sync::Arc;
use std::time::{Duration, Instant};

use malo_core::ipc_proto::{
    ApprovalRequest, ApprovalResponse, SecretPromptRequest, SecretPromptResponse,
    SshHostPromptRequest, SshHostPromptResponse,
};
use winit::application::ApplicationHandler;
use winit::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key, ModifiersState, NamedKey};
use winit::window::{CursorIcon, Icon, Window, WindowAttributes, WindowId, WindowLevel};

use crate::backend::MaloBackend;
use crate::engine::renderer::{SceneFrame, SpatialRenderer};
use crate::engine::{GpuContext, SurfaceIntent, WindowAlpha};
use crate::scene_main::{DemoRequest, Domain, MainScene};
use crate::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
use crate::ui_canvas::{Rect, UiInput};

const MALO_ICON_32_RGBA: &[u8] = include_bytes!("../assets/malo-icon-32.rgba");

fn load_icon() -> Option<Icon> {
    Icon::from_rgba(MALO_ICON_32_RGBA.to_vec(), 32, 32).ok()
}

fn read_clipboard_text(
    #[cfg(target_os = "linux")] wl_clip: Option<&malo_os::linux::WaylandClipboard<Arc<Window>>>,
) -> Option<String> {
    #[cfg(target_os = "linux")]
    if let Some(clip) = wl_clip
        && let Some(txt) = clip.load()
    {
        return Some(txt);
    }
    arboard::Clipboard::new()
        .ok()
        .and_then(|mut c| c.get_text().ok())
}

fn char_to_byte(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_i, _)| byte_i)
}

/// Tells whether the pixels Malo leaves empty can show the desktop behind the window.
fn surface_intent(event_loop: &ActiveEventLoop, floating: bool) -> SurfaceIntent {
    #[cfg(target_os = "linux")]
    {
        use winit::platform::wayland::ActiveEventLoopExtWayland as _;

        let wayland = event_loop.is_wayland();
        SurfaceIntent {
            transparent: floating && (wayland || x11_compositor_running()),
            wayland,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = event_loop;
        SurfaceIntent {
            transparent: floating,
            wayland: false,
        }
    }
}

/// X11 only blends window alpha while a compositing manager owns the `_NET_WM_CM_Sn` selection.
#[cfg(target_os = "linux")]
fn x11_compositor_running() -> bool {
    use x11rb::protocol::xproto::ConnectionExt as _;

    let Ok((conn, screen)) = x11rb::connect(None) else {
        return false;
    };
    let name = format!("_NET_WM_CM_S{screen}");
    let Ok(cookie) = conn.intern_atom(false, name.as_bytes()) else {
        return false;
    };
    let Ok(selection) = cookie.reply() else {
        return false;
    };
    let Ok(cookie) = conn.get_selection_owner(selection.atom) else {
        return false;
    };
    cookie.reply().is_ok_and(|r| r.owner != x11rb::NONE)
}

/// Top-left corner that centres a window on a monitor without ever leaving that monitor.
fn centered_origin(
    monitor_pos: PhysicalPosition<i32>,
    monitor_size: PhysicalSize<u32>,
    window_size: PhysicalSize<u32>,
) -> PhysicalPosition<i32> {
    let margin = |outer: u32, inner: u32| {
        let half = outer.saturating_sub(inner) / 2;
        i32::try_from(half).unwrap_or(0)
    };
    let dx = margin(monitor_size.width, window_size.width);
    let dy = margin(monitor_size.height, window_size.height);
    PhysicalPosition::new(
        monitor_pos.x.saturating_add(dx),
        monitor_pos.y.saturating_add(dy),
    )
}

/// Wayland compositors place windows themselves and ignore this.
fn center_on_active_monitor(window: &Window) {
    let monitor = window
        .current_monitor()
        .or_else(|| window.primary_monitor());
    if let Some(m) = monitor {
        let origin = centered_origin(m.position(), m.size(), window.outer_size());
        window.set_outer_position(origin);
    }
}

/// Interactive control under the pointer, if any (disabled ones count too).
fn control_at(controls: &[(&'static str, Rect)], x: f32, y: f32) -> Option<&'static str> {
    controls
        .iter()
        .rev()
        .find(|(_, rect)| rect.contains(x, y))
        .map(|&(id, _)| id)
}

/// A prompt only takes a click that starts and ends on the same control: moving the window, or
/// sliding onto « Autoriser » with the button already held, can never validate anything.
fn is_prompt_click(pressed: Option<&'static str>, released: Option<&'static str>) -> bool {
    pressed.is_some() && pressed == released
}

pub enum ActiveApp {
    Main(Box<MainScene>),
    Approval(Box<ApprovalScene>),
    Secret(Box<SecretPromptScene>),
    SshHost(Box<SshHostPromptScene>),
}

impl ActiveApp {
    /// Standalone authorization windows (`malo popup`), as opposed to `malo gui`.
    const fn is_prompt(&self) -> bool {
        !matches!(self, Self::Main(_))
    }
}

struct WindowState {
    window: Arc<Window>,
    surface: wgpu::Surface<'static>,
    config: wgpu::SurfaceConfiguration,
    renderer: SpatialRenderer,
    scale_factor: f32,
    /// The desktop shows through the empty pixels of this window.
    floating: bool,
    #[cfg(target_os = "linux")]
    wayland_clip: Option<malo_os::linux::WaylandClipboard<Arc<Window>>>,
}

struct MaloRunner {
    title: String,
    initial_size: (f64, f64),
    min_size: (f64, f64),
    always_on_top: bool,
    app: ActiveApp,
    win: Option<WindowState>,
    started_at: Instant,
    last_frame: Instant,
    next_frame_at: Instant,
    redraw_pending: bool,
    window_focused: bool,
    pressed_on_hud: bool,
    last_cursor: CursorIcon,
    mouse_x: f32,
    mouse_y: f32,
    mouse_down: bool,
    mouse_clicked: bool,
    dragging: bool,
    drag_start: (f32, f32),
    drag_orbit: (f32, f32),
    /// Prompt control that received the last button press.
    pressed_control: Option<&'static str>,
    scroll_delta: f32,
    mods: ModifiersState,
    text_cursor_char: usize,
    text_select_all: bool,
    last_focused: Option<&'static str>,
    err: Option<String>,
    /// Optional stacked preview window when clicking "Tester une capsule" inside `malo gui`.
    overlay_approval: Option<ApprovalScene>,
    overlay_secret: Option<SecretPromptScene>,
    overlay_ssh: Option<SshHostPromptScene>,
}

impl MaloRunner {
    fn new(
        title: &str,
        size: (f64, f64),
        min_size: (f64, f64),
        always_on_top: bool,
        app: ActiveApp,
    ) -> Self {
        let now = Instant::now();
        Self {
            title: title.to_owned(),
            initial_size: size,
            min_size,
            always_on_top,
            app,
            win: None,
            started_at: now,
            last_frame: now,
            next_frame_at: now,
            redraw_pending: false,
            window_focused: true,
            pressed_on_hud: false,
            last_cursor: CursorIcon::Default,
            mouse_x: 0.0,
            mouse_y: 0.0,
            mouse_down: false,
            mouse_clicked: false,
            dragging: false,
            drag_start: (0.0, 0.0),
            drag_orbit: (0.0, 0.0),
            pressed_control: None,
            scroll_delta: 0.0,
            mods: ModifiersState::empty(),
            text_cursor_char: 0,
            text_select_all: false,
            last_focused: None,
            err: None,
            overlay_approval: None,
            overlay_secret: None,
            overlay_ssh: None,
        }
    }

    fn has_overlay(&self) -> bool {
        self.overlay_approval.is_some()
            || self.overlay_secret.is_some()
            || self.overlay_ssh.is_some()
    }

    /// Control of the active prompt under the pointer; always `None` for the workspace itself.
    fn prompt_control_under_pointer(&self) -> Option<&'static str> {
        let controls = if let Some(s) = &self.overlay_approval {
            &s.controls
        } else if let Some(s) = &self.overlay_secret {
            &s.controls
        } else if let Some(s) = &self.overlay_ssh {
            &s.controls
        } else {
            match &self.app {
                ActiveApp::Main(_) => return None,
                ActiveApp::Approval(s) => &s.controls,
                ActiveApp::Secret(s) => &s.controls,
                ActiveApp::SshHost(s) => &s.controls,
            }
        };
        control_at(controls, self.mouse_x, self.mouse_y)
    }

    fn current_focused(&self) -> Option<&'static str> {
        if let Some(s) = &self.overlay_approval {
            s.focused
        } else if let Some(s) = &self.overlay_secret {
            s.focused
        } else if let Some(s) = &self.overlay_ssh {
            s.focused
        } else {
            match &self.app {
                ActiveApp::Main(s) => s.focused,
                ActiveApp::Approval(s) => s.focused,
                ActiveApp::Secret(s) => s.focused,
                ActiveApp::SshHost(s) => s.focused,
            }
        }
    }

    fn sync_cursor_on_focus_change(&mut self) {
        let cur = self.current_focused();
        if cur != self.last_focused {
            self.last_focused = cur;
            self.text_select_all = false;
            self.text_cursor_char = self.active_text_slot().map_or(0, |s| s.chars().count());
        }
    }

    fn cycle_focus(&mut self, reverse: bool) {
        let (order, cur) = if let Some(s) = self.overlay_approval.as_mut() {
            (&s.tab_order, &mut s.focused)
        } else if let Some(s) = self.overlay_secret.as_mut() {
            (&s.tab_order, &mut s.focused)
        } else if let Some(s) = self.overlay_ssh.as_mut() {
            (&s.tab_order, &mut s.focused)
        } else {
            match &mut self.app {
                ActiveApp::Main(s) => (&s.tab_order, &mut s.focused),
                ActiveApp::Approval(s) => (&s.tab_order, &mut s.focused),
                ActiveApp::Secret(s) => (&s.tab_order, &mut s.focused),
                ActiveApp::SshHost(s) => (&s.tab_order, &mut s.focused),
            }
        };
        if order.is_empty() {
            return;
        }
        let pos = cur.and_then(|c| order.iter().position(|&id| id == c));
        let next = match (pos, reverse) {
            (Some(i), false) => (i + 1) % order.len(),
            (Some(i), true) => (i + order.len() - 1) % order.len(),
            (None, false) => 0,
            (None, true) => order.len() - 1,
        };
        *cur = order.get(next).copied();
        self.sync_cursor_on_focus_change();
    }

    fn active_text_slot(&mut self) -> Option<&mut String> {
        if let Some(s) = self.overlay_approval.as_mut() {
            s.active_text_mut()
        } else if let Some(s) = self.overlay_secret.as_mut() {
            s.active_text_mut()
        } else if let Some(s) = self.overlay_ssh.as_mut() {
            s.active_text_mut()
        } else {
            match &mut self.app {
                ActiveApp::Main(s) => s.active_text_mut(),
                ActiveApp::Approval(s) => s.active_text_mut(),
                ActiveApp::Secret(s) => s.active_text_mut(),
                ActiveApp::SshHost(s) => s.active_text_mut(),
            }
        }
    }

    fn notify_active_text_mutated(&mut self) {
        if let Some(s) = self.overlay_secret.as_mut() {
            s.validate_live();
        } else if let ActiveApp::Main(s) = &mut self.app {
            s.on_text_changed();
        } else if let ActiveApp::Secret(s) = &mut self.app {
            s.validate_live();
        }
    }

    fn request_redraw_coalesced(&mut self) {
        if !self.redraw_pending
            && let Some(ws) = self.win.as_ref()
        {
            self.redraw_pending = true;
            ws.window.request_redraw();
        }
    }

    fn has_active_prompt_countdown(&self) -> bool {
        self.app.is_prompt() || self.has_overlay()
    }

    fn has_unfocused_work(&self) -> bool {
        if self.has_active_prompt_countdown() {
            return true;
        }
        match &self.app {
            ActiveApp::Main(s) => s.is_transitioning(),
            ActiveApp::Approval(_) | ActiveApp::Secret(_) | ActiveApp::SshHost(_) => true,
        }
    }

    fn frame_interval(&self) -> Duration {
        if !self.window_focused && self.has_unfocused_work() {
            return Duration::from_millis(120);
        }
        let is_sw = self
            .win
            .as_ref()
            .is_some_and(|ws| ws.renderer.is_software_renderer());
        if is_sw {
            Duration::from_millis(33)
        } else {
            Duration::from_millis(16)
        }
    }

    fn render_frame(&mut self, event_loop: &ActiveEventLoop) -> bool {
        self.sync_cursor_on_focus_change();
        let focused = self.current_focused();
        let cursor_char = self.text_cursor_char;
        let select_all = self.text_select_all;
        let has_overlay = self.has_overlay();

        let Some(ws) = self.win.as_mut() else {
            return false;
        };
        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f32().clamp(0.001, 0.12);
        self.last_frame = now;
        let t = (now - self.started_at).as_secs_f32();
        let width_px = ws.config.width.max(1);
        let height_px = ws.config.height.max(1);
        let lw = width_px as f32 / ws.scale_factor;
        let lh = height_px as f32 / ws.scale_factor;
        let floating = ws.floating;

        let input = UiInput {
            mouse_x: self.mouse_x,
            mouse_y: self.mouse_y,
            mouse_down: self.mouse_down,
            mouse_clicked: self.mouse_clicked,
            scroll_y: self.scroll_delta,
            scale: ws.scale_factor,
            focused_id: focused,
            cursor_char,
            select_all,
            time_secs: t,
        };
        self.mouse_clicked = false;
        self.scroll_delta = 0.0;

        let mut close_now = false;
        let mut launch_demo: Option<DemoRequest> = None;
        let mut need_followup_redraw = input.mouse_clicked;
        let clicked_cursor_update: Option<usize>;
        let pointer_interactive: bool;

        let surface_tex = match ws.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(t)
            | wgpu::CurrentSurfaceTexture::Suboptimal(t) => t,
            wgpu::CurrentSurfaceTexture::Lost | wgpu::CurrentSurfaceTexture::Outdated => {
                ws.surface.configure(ws.renderer.device(), &ws.config);
                return false;
            }
            wgpu::CurrentSurfaceTexture::Timeout | wgpu::CurrentSurfaceTexture::Occluded => {
                return false;
            }
            wgpu::CurrentSurfaceTexture::Validation => {
                self.err = Some("erreur surface wgpu validation".to_owned());
                event_loop.exit();
                return false;
            }
        };
        let view = surface_tex
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        let (bg_mode, bg_yaw, bg_pitch, alert_mix, cam_pos, vp, draws, extras, hud_batches) =
            if let Some(ov) = self.overlay_approval.as_mut() {
                let (ratio, secs) = ov.tick(dt);
                let (draws, cam_pos, vp, bm) = ov.build_3d(t, ratio, lw, lh);
                let (hud, hov) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
                pointer_interactive = hov;
                (
                    bm,
                    0.0,
                    0.0,
                    f32::from(ov.is_critical),
                    cam_pos,
                    vp,
                    draws,
                    Vec::new(),
                    hud,
                )
            } else if let Some(ov) = self.overlay_secret.as_mut() {
                let (ratio, secs) = ov.tick();
                let (draws, cam_pos, vp, bm) = ov.build_3d(t, ratio, lw, lh);
                let (hud, hov) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
                pointer_interactive = hov;
                (bm, 0.0, 0.0, 0.0, cam_pos, vp, draws, Vec::new(), hud)
            } else if let Some(ov) = self.overlay_ssh.as_mut() {
                let (ratio, secs) = ov.tick();
                let (draws, cam_pos, vp, bm) = ov.build_3d(t, ratio, lw, lh);
                let (hud, hov) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
                pointer_interactive = hov;
                (
                    bm,
                    0.0,
                    0.0,
                    if ov.env_idx == 2 { 1.0 } else { 0.0 },
                    cam_pos,
                    vp,
                    draws,
                    Vec::new(),
                    hud,
                )
            } else {
                match &mut self.app {
                    ActiveApp::Main(s) => {
                        s.tick(dt);
                        let (draws, extras, vp) = s.build_3d(t, lw, lh);
                        s.update_hover_3d(input.mouse_x, input.mouse_y);
                        let (hud, hud_hit) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, vp, false);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        if input.mouse_clicked
                            && !hud_hit
                            && matches!(s.domain, Domain::Home | Domain::Ssh | Domain::Grants)
                            && s.handle_world_click(input.mouse_x, input.mouse_y)
                        {
                            need_followup_redraw = true;
                        }
                        pointer_interactive = s.is_hud_interactive_hover() || s.is_hovering_3d();
                        launch_demo = s.pending_demo.take();
                        let am = if s.snap.alert_mode { 1.0 } else { 0.0 };
                        (
                            0.0,
                            s.orbit_yaw,
                            s.orbit_pitch,
                            am,
                            s.cam_eye,
                            vp,
                            draws,
                            extras,
                            hud,
                        )
                    }
                    ActiveApp::Approval(s) => {
                        s.floating = floating;
                        let (ratio, secs) = s.tick(dt);
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, hov) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        pointer_interactive = hov;
                        if s.decision.is_some() {
                            close_now = true;
                        }
                        (
                            bm,
                            0.0,
                            0.0,
                            f32::from(s.is_critical),
                            cam_pos,
                            vp,
                            draws,
                            Vec::new(),
                            hud,
                        )
                    }
                    ActiveApp::Secret(s) => {
                        s.floating = floating;
                        let (ratio, secs) = s.tick();
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, hov) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        pointer_interactive = hov;
                        if s.decision.is_some() {
                            close_now = true;
                        }
                        (bm, 0.0, 0.0, 0.0, cam_pos, vp, draws, Vec::new(), hud)
                    }
                    ActiveApp::SshHost(s) => {
                        s.floating = floating;
                        let (ratio, secs) = s.tick();
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, hov) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        pointer_interactive = hov;
                        if s.decision.is_some() {
                            close_now = true;
                        }
                        (
                            bm,
                            0.0,
                            0.0,
                            if s.env_idx == 2 { 1.0 } else { 0.0 },
                            cam_pos,
                            vp,
                            draws,
                            Vec::new(),
                            hud,
                        )
                    }
                }
            };

        let desired_cursor = if self.dragging && !self.app.is_prompt() && !has_overlay {
            CursorIcon::Grabbing
        } else if pointer_interactive {
            CursorIcon::Pointer
        } else {
            CursorIcon::Default
        };
        if desired_cursor != self.last_cursor {
            ws.window.set_cursor(desired_cursor);
            self.last_cursor = desired_cursor;
        }

        // Without window alpha, a prompt stands on a plain dark stage instead of the radar backdrop.
        let opaque_prompt = self.app.is_prompt() && !floating;
        let frame = SceneFrame {
            width: width_px,
            height: height_px,
            time_secs: t,
            bg_mode: if opaque_prompt { 3.0 } else { bg_mode },
            floating,
            bg_yaw,
            bg_pitch,
            alert_mix,
            cam_pos,
            view_proj: vp,
            draws: &draws,
            extra_meshes: &extras,
            hud_batches: &hud_batches,
        };
        ws.renderer.render_to_view(&view, &frame);
        ws.renderer.queue().present(surface_tex);

        if let Some(pos) = clicked_cursor_update {
            self.last_focused = self.current_focused();
            self.text_cursor_char = pos;
            self.text_select_all = false;
        } else {
            self.sync_cursor_on_focus_change();
        }

        // Collect completed simulation overlay inside `malo gui`
        if let Some(done) = self
            .overlay_approval
            .as_ref()
            .and_then(|o| o.decision.clone())
        {
            self.overlay_approval = None;
            need_followup_redraw = true;
            if let ActiveApp::Main(s) = &mut self.app {
                s.notify_approval_demo(done.decision, &done.human_reason);
            }
        }
        if let Some(done) = self
            .overlay_secret
            .as_ref()
            .and_then(|o| o.decision.clone())
        {
            self.overlay_secret = None;
            need_followup_redraw = true;
            if let ActiveApp::Main(s) = &mut self.app {
                s.notify_secret_demo(done.decision, &done.human_reason);
            }
        }
        if let Some(done) = self.overlay_ssh.as_ref().and_then(|o| o.decision.clone()) {
            self.overlay_ssh = None;
            need_followup_redraw = true;
            if let ActiveApp::Main(s) = &mut self.app {
                s.notify_ssh_demo(done.decision, &done.alias);
            }
        }

        if let Some(demo) = launch_demo {
            need_followup_redraw = true;
            match demo {
                DemoRequest::Approval => {
                    if let Ok(req) = crate::popup::demo_popup_request() {
                        self.overlay_approval = Some(ApprovalScene::new(req));
                    }
                }
                DemoRequest::Secret => {
                    if let Ok(req) = crate::secret_popup::demo_secret_prompt_request() {
                        self.overlay_secret = Some(SecretPromptScene::new(req));
                    }
                }
                DemoRequest::SshHost => {
                    if let Ok(req) = crate::ssh_host_popup::demo_ssh_host_prompt_request() {
                        self.overlay_ssh = Some(SshHostPromptScene::new(req));
                    }
                }
            }
            self.sync_cursor_on_focus_change();
        }

        if close_now {
            event_loop.exit();
            return false;
        }
        need_followup_redraw
    }

    fn needs_continuous_animation(&self) -> bool {
        if self.has_overlay() {
            return true;
        }
        match &self.app {
            ActiveApp::Main(s) => s.is_animating(),
            ActiveApp::Approval(_) | ActiveApp::Secret(_) | ActiveApp::SshHost(_) => true,
        }
    }
}

impl ApplicationHandler for MaloRunner {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.win.is_some() {
            return;
        }
        let is_prompt = self.app.is_prompt();
        let intent = surface_intent(event_loop, is_prompt);
        let mut attrs = WindowAttributes::default()
            .with_title(self.title.clone())
            .with_inner_size(LogicalSize::new(self.initial_size.0, self.initial_size.1))
            .with_min_inner_size(LogicalSize::new(self.min_size.0, self.min_size.1))
            .with_window_icon(load_icon())
            .with_transparent(intent.transparent)
            .with_decorations(!is_prompt);
        if self.always_on_top {
            attrs = attrs.with_window_level(WindowLevel::AlwaysOnTop);
        }
        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                self.err = Some(format!("échec création fenêtre : {e}"));
                event_loop.exit();
                return;
            }
        };
        if is_prompt {
            center_on_active_monitor(&window);
        }
        let init_res = GpuContext::create_for_window(
            || {
                wgpu::InstanceDescriptor::new_with_display_handle(Box::new(
                    event_loop.owned_display_handle(),
                ))
            },
            |inst| {
                inst.create_surface(Arc::clone(&window))
                    .map_err(|e| format!("surface wgpu : {e}"))
            },
            intent,
        );
        let (gpu, surface, setup) = match init_res {
            Ok(v) => v,
            Err(e) => {
                self.err = Some(e);
                event_loop.exit();
                return;
            }
        };
        let size = window.inner_size();
        let scale_factor = window.scale_factor() as f32;
        let caps = surface.get_capabilities(&gpu.adapter);
        let present_mode = if caps.present_modes.contains(&wgpu::PresentMode::Mailbox) {
            wgpu::PresentMode::Mailbox
        } else {
            wgpu::PresentMode::AutoVsync
        };
        let mut renderer = gpu.into_renderer(setup.format);
        renderer.set_straight_alpha_output(setup.alpha == WindowAlpha::Straight);
        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: setup.format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode,
            desired_maximum_frame_latency: 1,
            alpha_mode: setup.alpha_mode,
            view_formats: vec![],
        };
        surface.configure(renderer.device(), &config);
        #[cfg(target_os = "linux")]
        let wayland_clip = malo_os::linux::WaylandClipboard::new(Arc::clone(&window));
        self.win = Some(WindowState {
            window,
            surface,
            config,
            renderer,
            scale_factor,
            floating: setup.alpha.is_transparent(),
            #[cfg(target_os = "linux")]
            wayland_clip,
        });
        self.next_frame_at = Instant::now();
        self.redraw_pending = false;
        self.request_redraw_coalesced();
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => {
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.finish_deny("simulation fermée");
                    self.request_redraw_coalesced();
                } else if let Some(ov) = self.overlay_secret.as_mut() {
                    ov.finish_deny("simulation fermée");
                    self.request_redraw_coalesced();
                } else if let Some(ov) = self.overlay_ssh.as_mut() {
                    ov.finish_deny("simulation fermée");
                    self.request_redraw_coalesced();
                } else {
                    match &mut self.app {
                        ActiveApp::Main(s) => s.wipe_secrets(),
                        ActiveApp::Approval(s) => {
                            s.finish_deny("fenêtre fermée sans autorisation (fail-closed)")
                        }
                        ActiveApp::Secret(s) => {
                            s.finish_deny("fenêtre fermée sans saisie (fail-closed)")
                        }
                        ActiveApp::SshHost(s) => {
                            s.finish_deny("fenêtre fermée sans validation (fail-closed)")
                        }
                    }
                    event_loop.exit();
                }
            }
            WindowEvent::Focused(focused) => {
                self.window_focused = focused;
                if focused {
                    self.request_redraw_coalesced();
                }
            }
            WindowEvent::Resized(new_size) => {
                if let Some(ws) = self.win.as_mut() {
                    ws.config.width = new_size.width.max(1);
                    ws.config.height = new_size.height.max(1);
                    ws.surface.configure(ws.renderer.device(), &ws.config);
                }
                self.request_redraw_coalesced();
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                let new_scale = scale_factor as f32;
                if let Some(ws) = self.win.as_mut() {
                    let old_scale = ws.scale_factor;
                    if old_scale > 0.0 && new_scale > 0.0 {
                        let ratio = old_scale / new_scale;
                        self.mouse_x *= ratio;
                        self.mouse_y *= ratio;
                        self.drag_start.0 *= ratio;
                        self.drag_start.1 *= ratio;
                    }
                    ws.scale_factor = new_scale;
                }
                self.request_redraw_coalesced();
            }
            WindowEvent::ModifiersChanged(m) => {
                self.mods = m.state();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let scale = self.win.as_ref().map_or(1.0, |w| w.scale_factor);
                self.mouse_x = position.x as f32 / scale;
                self.mouse_y = position.y as f32 / scale;
                if self.mouse_down
                    && !self.pressed_on_hud
                    && !self.has_overlay()
                    && let ActiveApp::Main(s) = &mut self.app
                {
                    let dx = self.mouse_x - self.drag_start.0;
                    let dy = self.mouse_y - self.drag_start.1;
                    if dx.abs() + dy.abs() > 8.0 {
                        self.dragging = true;
                        s.orbit_yaw = (self.drag_orbit.0 + dx * 0.005).clamp(-0.65, 0.65);
                        s.orbit_pitch = (self.drag_orbit.1 - dy * 0.004).clamp(-0.35, 0.35);
                        if self.last_cursor != CursorIcon::Grabbing
                            && let Some(ws) = self.win.as_ref()
                        {
                            ws.window.set_cursor(CursorIcon::Grabbing);
                            self.last_cursor = CursorIcon::Grabbing;
                        }
                    }
                }
                self.request_redraw_coalesced();
            }
            WindowEvent::MouseInput {
                state,
                button: MouseButton::Left,
                ..
            } => {
                match state {
                    ElementState::Pressed => {
                        self.mouse_down = true;
                        self.dragging = false;
                        self.pressed_on_hud = false;
                        self.drag_start = (self.mouse_x, self.mouse_y);
                        self.pressed_control = self.prompt_control_under_pointer();
                        let has_overlay = self.has_overlay();
                        if let ActiveApp::Main(s) = &self.app {
                            if !has_overlay {
                                self.drag_orbit = (s.orbit_yaw, s.orbit_pitch);
                                self.pressed_on_hud = s.is_point_on_hud(self.mouse_x, self.mouse_y);
                            }
                        } else if self.pressed_control.is_none()
                            && let Some(ws) = self.win.as_ref()
                            && ws.window.drag_window().is_ok()
                        {
                            // The window manager owns the pointer now, and may keep the release.
                            self.mouse_down = false;
                            self.dragging = true;
                        }
                    }
                    ElementState::Released => {
                        let on_prompt = self.app.is_prompt() || self.has_overlay();
                        let accepted = !on_prompt
                            || is_prompt_click(
                                self.pressed_control,
                                self.prompt_control_under_pointer(),
                            );
                        if !self.dragging && accepted {
                            self.mouse_clicked = true;
                        }
                        self.mouse_down = false;
                        self.dragging = false;
                        self.pressed_on_hud = false;
                        self.pressed_control = None;
                    }
                }
                self.request_redraw_coalesced();
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let dy = match delta {
                    MouseScrollDelta::LineDelta(_, y) => y * 36.0,
                    MouseScrollDelta::PixelDelta(p) => p.y as f32,
                };
                self.scroll_delta += dy;
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.scroll_y = (ov.scroll_y - dy).clamp(0.0, ov.max_scroll);
                } else {
                    match &mut self.app {
                        ActiveApp::Main(s) => {
                            s.scroll_y = (s.scroll_y - dy).clamp(0.0, s.max_scroll.max(0.0))
                        }
                        ActiveApp::Approval(s) => {
                            s.scroll_y = (s.scroll_y - dy).clamp(0.0, s.max_scroll)
                        }
                        _ => {}
                    }
                }
                self.request_redraw_coalesced();
            }
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                self.handle_key(&event.logical_key);
                self.request_redraw_coalesced();
            }
            WindowEvent::RedrawRequested => {
                self.redraw_pending = false;
                let frame_start = Instant::now();
                let interval = self.frame_interval();
                let followup = self.render_frame(event_loop);
                let now = Instant::now();
                self.next_frame_at = (frame_start + interval).max(now + Duration::from_millis(4));
                if followup {
                    self.request_redraw_coalesced();
                }
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if self.win.is_none() {
            return;
        }
        let continuous =
            self.needs_continuous_animation() && (self.window_focused || self.has_unfocused_work());
        if continuous {
            let now = Instant::now();
            let interval = self.frame_interval();
            if self.redraw_pending {
                event_loop.set_control_flow(ControlFlow::WaitUntil(
                    self.next_frame_at.max(now + interval),
                ));
            } else if now >= self.next_frame_at {
                self.request_redraw_coalesced();
                event_loop.set_control_flow(ControlFlow::WaitUntil(now + interval));
            } else {
                event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_frame_at));
            }
        } else {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
    }
}

impl MaloRunner {
    fn handle_key(&mut self, key: &Key) {
        self.sync_cursor_on_focus_change();
        let ctrl = self.mods.control_key() || self.mods.super_key();
        match key {
            Key::Named(NamedKey::Escape) => {
                self.text_select_all = false;
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.finish_deny("");
                } else if let Some(ov) = self.overlay_secret.as_mut() {
                    ov.finish_deny("");
                } else if let Some(ov) = self.overlay_ssh.as_mut() {
                    ov.finish_deny("");
                } else {
                    match &mut self.app {
                        ActiveApp::Main(s) => s.handle_escape(),
                        ActiveApp::Approval(s) => s.finish_deny(""),
                        ActiveApp::Secret(s) => s.finish_deny(""),
                        ActiveApp::SshHost(s) => s.finish_deny(""),
                    }
                }
            }
            Key::Named(NamedKey::Tab) => self.cycle_focus(self.mods.shift_key()),
            Key::Named(NamedKey::Enter) => {
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.activate_focused();
                } else if let Some(ov) = self.overlay_secret.as_mut() {
                    ov.activate_focused();
                } else if let Some(ov) = self.overlay_ssh.as_mut() {
                    ov.activate_focused();
                } else {
                    match &mut self.app {
                        ActiveApp::Approval(s) => s.activate_focused(),
                        ActiveApp::Secret(s) => s.activate_focused(),
                        ActiveApp::SshHost(s) => s.activate_focused(),
                        ActiveApp::Main(_) => {}
                    }
                }
            }
            Key::Named(NamedKey::PageDown) => {
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.scroll_y = (ov.scroll_y + 120.0).min(ov.max_scroll);
                } else if let ActiveApp::Approval(s) = &mut self.app {
                    s.scroll_y = (s.scroll_y + 120.0).min(s.max_scroll);
                } else if let ActiveApp::Main(s) = &mut self.app {
                    s.scroll_y = (s.scroll_y + 120.0).min(s.max_scroll);
                }
            }
            Key::Named(NamedKey::PageUp) => {
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.scroll_y = (ov.scroll_y - 120.0).max(0.0);
                } else if let ActiveApp::Approval(s) = &mut self.app {
                    s.scroll_y = (s.scroll_y - 120.0).max(0.0);
                } else if let ActiveApp::Main(s) = &mut self.app {
                    s.scroll_y = (s.scroll_y - 120.0).max(0.0);
                }
            }
            Key::Named(NamedKey::Home) => {
                if self.active_text_slot().is_some() {
                    self.text_cursor_char = 0;
                    self.text_select_all = false;
                }
            }
            Key::Named(NamedKey::End) => {
                if let Some(buf) = self.active_text_slot() {
                    self.text_cursor_char = buf.chars().count();
                    self.text_select_all = false;
                }
            }
            Key::Named(NamedKey::ArrowLeft) => {
                if self.active_text_slot().is_some() {
                    if self.text_select_all {
                        self.text_cursor_char = 0;
                        self.text_select_all = false;
                    } else {
                        self.text_cursor_char = self.text_cursor_char.saturating_sub(1);
                    }
                } else if !self.has_overlay()
                    && let ActiveApp::Main(s) = &mut self.app
                {
                    s.orbit_yaw = (s.orbit_yaw - 0.12).clamp(-0.65, 0.65);
                }
            }
            Key::Named(NamedKey::ArrowRight) => {
                if let Some(buf) = self.active_text_slot() {
                    let len = buf.chars().count();
                    if self.text_select_all {
                        self.text_cursor_char = len;
                        self.text_select_all = false;
                    } else {
                        self.text_cursor_char = (self.text_cursor_char + 1).min(len);
                    }
                } else if !self.has_overlay()
                    && let ActiveApp::Main(s) = &mut self.app
                {
                    s.orbit_yaw = (s.orbit_yaw + 0.12).clamp(-0.65, 0.65);
                }
            }
            Key::Named(NamedKey::Backspace) => {
                let sel = self.text_select_all;
                let mut cur = self.text_cursor_char;
                let mut changed = false;
                if let Some(buf) = self.active_text_slot() {
                    if sel {
                        buf.clear();
                        cur = 0;
                        changed = true;
                    } else {
                        let len = buf.chars().count();
                        cur = cur.min(len);
                        if cur > 0 {
                            let b0 = char_to_byte(buf, cur - 1);
                            let b1 = char_to_byte(buf, cur);
                            buf.drain(b0..b1);
                            cur -= 1;
                            changed = true;
                        }
                    }
                }
                self.text_cursor_char = cur;
                self.text_select_all = false;
                if changed {
                    self.notify_active_text_mutated();
                }
            }
            Key::Named(NamedKey::Delete) => {
                let sel = self.text_select_all;
                let mut cur = self.text_cursor_char;
                let mut changed = false;
                if let Some(buf) = self.active_text_slot() {
                    if sel {
                        buf.clear();
                        cur = 0;
                        changed = true;
                    } else {
                        let len = buf.chars().count();
                        cur = cur.min(len);
                        if cur < len {
                            let b0 = char_to_byte(buf, cur);
                            let b1 = char_to_byte(buf, cur + 1);
                            buf.drain(b0..b1);
                            changed = true;
                        }
                    }
                }
                self.text_cursor_char = cur;
                self.text_select_all = false;
                if changed {
                    self.notify_active_text_mutated();
                }
            }
            Key::Character(txt) if ctrl && (txt.as_str() == "a" || txt.as_str() == "A") => {
                if let Some((len, non_empty)) = self
                    .active_text_slot()
                    .map(|buf| (buf.chars().count(), !buf.is_empty()))
                {
                    self.text_cursor_char = len;
                    self.text_select_all = non_empty;
                }
            }
            Key::Character(txt) if ctrl && (txt.as_str() == "u" || txt.as_str() == "U") => {
                let sel = self.text_select_all;
                let cur = self.text_cursor_char;
                let mut changed = false;
                if let Some(buf) = self.active_text_slot()
                    && !buf.is_empty()
                {
                    if sel || cur == 0 {
                        buf.clear();
                    } else {
                        let b = char_to_byte(buf, cur.min(buf.chars().count()));
                        buf.drain(..b);
                    }
                    changed = true;
                }
                self.text_cursor_char = 0;
                self.text_select_all = false;
                if changed {
                    self.notify_active_text_mutated();
                }
            }
            Key::Character(txt) if ctrl && (txt.as_str() == "v" || txt.as_str() == "V") => {
                #[cfg(target_os = "linux")]
                let clip_opt =
                    read_clipboard_text(self.win.as_ref().and_then(|w| w.wayland_clip.as_ref()));
                #[cfg(not(target_os = "linux"))]
                let clip_opt = read_clipboard_text();
                if let Some(clip) = clip_opt {
                    let clean: String = clip.chars().filter(|c| *c != '\r' && *c != '\n').collect();
                    let added = clean.chars().count();
                    let sel = self.text_select_all;
                    let mut cur = self.text_cursor_char;
                    let mut changed = false;
                    if let Some(buf) = self.active_text_slot() {
                        if sel {
                            buf.clear();
                            cur = 0;
                        }
                        let b = char_to_byte(buf, cur.min(buf.chars().count()));
                        buf.insert_str(b, &clean);
                        cur = cur.min(buf.chars().count()) + added;
                        changed = true;
                    }
                    self.text_cursor_char = cur;
                    self.text_select_all = false;
                    if changed {
                        self.notify_active_text_mutated();
                    }
                }
            }
            Key::Named(NamedKey::Space) => {
                let sel = self.text_select_all;
                let mut cur = self.text_cursor_char;
                if let Some(buf) = self.active_text_slot() {
                    if sel {
                        buf.clear();
                        cur = 0;
                    }
                    let b = char_to_byte(buf, cur.min(buf.chars().count()));
                    buf.insert(b, ' ');
                    self.text_cursor_char = cur + 1;
                    self.text_select_all = false;
                    self.notify_active_text_mutated();
                } else if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.activate_focused();
                } else if let ActiveApp::Approval(s) = &mut self.app {
                    s.activate_focused();
                } else if let ActiveApp::Main(s) = &mut self.app {
                    s.exploded = !s.exploded;
                }
            }
            Key::Character(txt) if !ctrl => {
                let sel = self.text_select_all;
                let mut cur = self.text_cursor_char;
                let ins = txt.as_str();
                if let Some(buf) = self.active_text_slot() {
                    if sel {
                        buf.clear();
                        cur = 0;
                    }
                    let b = char_to_byte(buf, cur.min(buf.chars().count()));
                    buf.insert_str(b, ins);
                    self.text_cursor_char = cur + ins.chars().count();
                    self.text_select_all = false;
                    self.notify_active_text_mutated();
                } else if !self.has_overlay()
                    && let ActiveApp::Main(s) = &mut self.app
                {
                    match ins {
                        "1" => s.switch_domain(Domain::Home),
                        "2" => s.switch_domain(Domain::Files),
                        "3" => s.switch_domain(Domain::Ssh),
                        "4" => s.switch_domain(Domain::Vault),
                        "5" => s.switch_domain(Domain::Gov),
                        "6" => s.switch_domain(Domain::Audit),
                        "7" => s.switch_domain(Domain::Settings),
                        "e" | "E" => s.exploded = !s.exploded,
                        "r" | "R" => {
                            s.orbit_yaw = 0.0;
                            s.orbit_pitch = 0.0;
                            s.exploded = false;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// Builds the `winit` event loop, preferring X11/XWayland on WSL2 when `DISPLAY` and
/// `libxkbcommon-x11.so.0` are present: WSLg `weston-rdprail-shell` rejects `wayland-csd-frame`
/// subsurfaces (`does not have appId, or not top level window`), leaving decorated Wayland windows
/// without any Windows `HWND` (taskbar icon only). Set `WINIT_UNIX_BACKEND=wayland` to override.
fn create_event_loop() -> Result<EventLoop<()>, String> {
    #[cfg(target_os = "linux")]
    {
        use winit::platform::x11::EventLoopBuilderExtX11 as _;

        let force_wayland = std::env::var_os("WINIT_UNIX_BACKEND").is_some_and(|v| v == "wayland");
        let has_x11_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        if !force_wayland
            && has_x11_display
            && malo_os::current_platform_info().is_wsl2
            && malo_os::linux::has_xkbcommon_x11()
            && let Ok(el) = EventLoop::builder().with_x11().build()
        {
            return Ok(el);
        }
    }
    EventLoop::new().map_err(|e| format!("échec init event loop winit : {e}"))
}

fn run_loop(mut runner: MaloRunner) -> Result<(), String> {
    let event_loop = create_event_loop()?;
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("erreur boucle graphique : {e}"))?;
    if let Some(e) = runner.err {
        Err(e)
    } else {
        Ok(())
    }
}

pub fn run_main_gui(backend: MaloBackend) -> Result<(), String> {
    crate::engine::prefer_wsl_hardware_gl();
    let runner = MaloRunner::new(
        "Malo — Chambre Holographique",
        (1240.0, 820.0),
        (860.0, 620.0),
        false,
        ActiveApp::Main(Box::new(MainScene::new(backend))),
    );
    run_loop(runner)
}

pub fn run_approval_window(req: ApprovalRequest) -> Result<Option<ApprovalResponse>, String> {
    crate::engine::prefer_wsl_hardware_gl();
    let is_crit = req.kind.is_critical();
    let title = if is_crit {
        "Malo — ACTION CRITIQUE REQUISE"
    } else {
        "Malo — Approbation requise"
    };
    let has_opt_switch = req.can_remember_dev() || req.allow_until_reboot;
    let h = if is_crit {
        if has_opt_switch { 720.0 } else { 660.0 }
    } else if has_opt_switch {
        640.0
    } else {
        580.0
    };
    let mut runner = MaloRunner::new(
        title,
        (760.0, h),
        (560.0, 500.0),
        true,
        ActiveApp::Approval(Box::new(ApprovalScene::new(req))),
    );
    let event_loop = create_event_loop()?;
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("erreur boucle graphique : {e}"))?;
    if let Some(e) = runner.err {
        return Err(e);
    }
    Ok(match runner.app {
        ActiveApp::Approval(s) => s.decision,
        _ => None,
    })
}

pub fn run_secret_window(req: SecretPromptRequest) -> Result<Option<SecretPromptResponse>, String> {
    crate::engine::prefer_wsl_hardware_gl();
    let mut runner = MaloRunner::new(
        "Malo — Saisie sécurisée d'un secret",
        (680.0, 620.0),
        (520.0, 520.0),
        true,
        ActiveApp::Secret(Box::new(SecretPromptScene::new(req))),
    );
    let event_loop = create_event_loop()?;
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("erreur boucle graphique : {e}"))?;
    if let Some(e) = runner.err {
        return Err(e);
    }
    Ok(match runner.app {
        ActiveApp::Secret(s) => s.decision,
        _ => None,
    })
}

pub fn run_ssh_host_window(
    req: SshHostPromptRequest,
) -> Result<Option<SshHostPromptResponse>, String> {
    crate::engine::prefer_wsl_hardware_gl();
    let mut runner = MaloRunner::new(
        "Malo — Enregistrement d'un hôte SSH",
        (700.0, 660.0),
        (540.0, 540.0),
        true,
        ActiveApp::SshHost(Box::new(SshHostPromptScene::new(req))),
    );
    let event_loop = create_event_loop()?;
    event_loop
        .run_app(&mut runner)
        .map_err(|e| format!("erreur boucle graphique : {e}"))?;
    if let Some(e) = runner.err {
        return Err(e);
    }
    Ok(match runner.app {
        ActiveApp::SshHost(s) => s.decision,
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use winit::dpi::{PhysicalPosition, PhysicalSize};

    use super::{centered_origin, control_at, is_prompt_click};
    use crate::ui_canvas::Rect;

    const BUTTONS: [(&str, Rect); 2] = [
        ("btn_allow", Rect::new(40.0, 600.0, 200.0, 48.0)),
        ("btn_deny", Rect::new(260.0, 600.0, 200.0, 48.0)),
    ];

    #[test]
    fn popups_are_centred_on_their_monitor() {
        let origin = centered_origin(
            PhysicalPosition::new(1920, -200),
            PhysicalSize::new(2560, 1440),
            PhysicalSize::new(760, 720),
        );
        assert_eq!(origin, PhysicalPosition::new(1920 + 900, -200 + 360));
    }

    #[test]
    fn a_popup_larger_than_the_monitor_keeps_its_corner_visible() {
        let origin = centered_origin(
            PhysicalPosition::new(0, 0),
            PhysicalSize::new(640, 480),
            PhysicalSize::new(760, 720),
        );
        assert_eq!(origin, PhysicalPosition::new(0, 0));
    }

    #[test]
    fn dragging_the_glass_or_sliding_onto_a_button_never_clicks() {
        let glass = control_at(&BUTTONS, 380.0, 300.0);
        let allow = control_at(&BUTTONS, 100.0, 620.0);
        let deny = control_at(&BUTTONS, 300.0, 620.0);
        assert_eq!(glass, None);
        assert_eq!(allow, Some("btn_allow"));
        assert_eq!(deny, Some("btn_deny"));

        assert!(is_prompt_click(allow, allow));
        assert!(!is_prompt_click(glass, allow));
        assert!(!is_prompt_click(deny, allow));
        assert!(!is_prompt_click(allow, glass));
        assert!(!is_prompt_click(glass, glass));
    }
}
