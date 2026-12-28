//! Lean `winit` 0.30.13 event loop driving Malo's `wgpu` 3D engine.
//! - Uses `ControlFlow::Wait` when idle -> **0 % CPU/GPU when nothing moves**.
//! - Uses `ControlFlow::WaitUntil` only while animating, dragging, ticking countdowns, or blinking cursor.
//! - Cross-platform clipboard paste (`malo_os::linux::WaylandClipboard` on WSL2/Wayland, `arboard` otherwise).
//! - Complete `Zeroizing`-safe text editing (`Left`/`Right`, `Home`/`End`, `Backspace`, `Delete`,
//!   `Ctrl+A`, `Ctrl+U`, `Ctrl+V`, click-to-place-cursor) without ever copying secrets out of `Zeroizing<String>`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use malo_core::ipc_proto::{
    ApprovalRequest, ApprovalResponse, SecretPromptRequest, SecretPromptResponse,
    SshHostPromptRequest, SshHostPromptResponse,
};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{Key, ModifiersState, NamedKey};
use winit::window::{Icon, Window, WindowAttributes, WindowId, WindowLevel};

use crate::backend::MaloBackend;
use crate::engine::GpuContext;
use crate::engine::renderer::{SceneFrame, SpatialRenderer};
use crate::scene_main::{DemoRequest, Domain, MainScene};
use crate::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
use crate::ui_canvas::UiInput;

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

pub enum ActiveApp {
    Main(Box<MainScene>),
    Approval(Box<ApprovalScene>),
    Secret(Box<SecretPromptScene>),
    SshHost(Box<SshHostPromptScene>),
}

struct WindowState {
    window: Arc<Window>,
    surface: wgpu::Surface<'static>,
    config: wgpu::SurfaceConfiguration,
    renderer: SpatialRenderer,
    scale_factor: f32,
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
    mouse_x: f32,
    mouse_y: f32,
    mouse_down: bool,
    mouse_clicked: bool,
    dragging: bool,
    drag_start: (f32, f32),
    drag_orbit: (f32, f32),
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
            mouse_x: 0.0,
            mouse_y: 0.0,
            mouse_down: false,
            mouse_clicked: false,
            dragging: false,
            drag_start: (0.0, 0.0),
            drag_orbit: (0.0, 0.0),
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

    fn render_frame(&mut self, event_loop: &ActiveEventLoop) {
        self.sync_cursor_on_focus_change();
        let focused = self.current_focused();
        let cursor_char = self.text_cursor_char;
        let select_all = self.text_select_all;

        let Some(ws) = self.win.as_mut() else {
            return;
        };
        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f32().clamp(0.001, 0.08);
        self.last_frame = now;
        let t = (now - self.started_at).as_secs_f32();
        let width_px = ws.config.width.max(1);
        let height_px = ws.config.height.max(1);
        let lw = width_px as f32 / ws.scale_factor;
        let lh = height_px as f32 / ws.scale_factor;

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
        let clicked_cursor_update: Option<usize>;

        let surface_tex = match ws.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(t)
            | wgpu::CurrentSurfaceTexture::Suboptimal(t) => t,
            wgpu::CurrentSurfaceTexture::Lost | wgpu::CurrentSurfaceTexture::Outdated => {
                ws.surface.configure(ws.renderer.device(), &ws.config);
                return;
            }
            wgpu::CurrentSurfaceTexture::Timeout | wgpu::CurrentSurfaceTexture::Occluded => return,
            wgpu::CurrentSurfaceTexture::Validation => {
                self.err = Some("erreur surface wgpu validation".to_owned());
                event_loop.exit();
                return;
            }
        };
        let view = surface_tex
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        let (bg_mode, bg_yaw, bg_pitch, alert_mix, cam_pos, vp, draws, extras, hud_batches) =
            if let Some(ov) = self.overlay_approval.as_mut() {
                let (ratio, secs) = ov.tick(dt);
                let (draws, cam_pos, vp, bm) = ov.build_3d(t, ratio, lw, lh);
                let (hud, _) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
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
                let (hud, _) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
                (bm, 0.0, 0.0, 0.0, cam_pos, vp, draws, Vec::new(), hud)
            } else if let Some(ov) = self.overlay_ssh.as_mut() {
                let (ratio, secs) = ov.tick();
                let (draws, cam_pos, vp, bm) = ov.build_3d(t, ratio, lw, lh);
                let (hud, _) = ov.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                clicked_cursor_update = ov.last_clicked_cursor.take();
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
                        s.update_hover_3d(input.mouse_x, input.mouse_y);
                        let (draws, extras, vp) = s.build_3d(t, lw, lh);
                        let (hud, hud_hit) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, vp, false);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        if input.mouse_clicked
                            && !self.dragging
                            && !hud_hit
                            && (s.domain == Domain::Home || s.domain == Domain::Ssh)
                        {
                            let _ = s.handle_world_click(input.mouse_x, input.mouse_y);
                        }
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
                        let (ratio, secs) = s.tick(dt);
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, _) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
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
                        let (ratio, secs) = s.tick();
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, _) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
                        if s.decision.is_some() {
                            close_now = true;
                        }
                        (bm, 0.0, 0.0, 0.0, cam_pos, vp, draws, Vec::new(), hud)
                    }
                    ActiveApp::SshHost(s) => {
                        let (ratio, secs) = s.tick();
                        let (draws, cam_pos, vp, bm) = s.build_3d(t, ratio, lw, lh);
                        let (hud, _) =
                            s.build_hud(&mut ws.renderer.text, lw, lh, &input, ratio, secs);
                        clicked_cursor_update = s.last_clicked_cursor.take();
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

        let frame = SceneFrame {
            width: width_px,
            height: height_px,
            time_secs: t,
            bg_mode,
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
            if let ActiveApp::Main(s) = &mut self.app {
                s.notify_secret_demo(done.decision, &done.human_reason);
            }
        }
        if let Some(done) = self.overlay_ssh.as_ref().and_then(|o| o.decision.clone()) {
            self.overlay_ssh = None;
            if let ActiveApp::Main(s) = &mut self.app {
                s.notify_ssh_demo(done.decision, &done.alias);
            }
        }

        if let Some(demo) = launch_demo {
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
        }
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
        let mut attrs = WindowAttributes::default()
            .with_title(self.title.clone())
            .with_inner_size(LogicalSize::new(self.initial_size.0, self.initial_size.1))
            .with_min_inner_size(LogicalSize::new(self.min_size.0, self.min_size.1))
            .with_window_icon(load_icon());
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
        let desc = wgpu::InstanceDescriptor::new_with_display_handle(Box::new(
            event_loop.owned_display_handle(),
        ));
        let win_clone = Arc::clone(&window);
        let init_res = GpuContext::create_with_instance_and_surface(desc, move |inst| {
            inst.create_surface(win_clone)
                .map_err(|e| format!("surface wgpu : {e}"))
        });
        let (gpu, surface, format) = match init_res {
            Ok(v) => v,
            Err(e) => {
                self.err = Some(e);
                event_loop.exit();
                return;
            }
        };
        let size = window.inner_size();
        let scale_factor = window.scale_factor() as f32;
        let renderer = gpu.into_renderer(format);
        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode: wgpu::PresentMode::AutoVsync,
            desired_maximum_frame_latency: 2,
            alpha_mode: wgpu::CompositeAlphaMode::Auto,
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
            #[cfg(target_os = "linux")]
            wayland_clip,
        });
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => {
                if let Some(ov) = self.overlay_approval.as_mut() {
                    ov.finish_deny("simulation fermée");
                } else if let Some(ov) = self.overlay_secret.as_mut() {
                    ov.finish_deny("simulation fermée");
                } else if let Some(ov) = self.overlay_ssh.as_mut() {
                    ov.finish_deny("simulation fermée");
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
            WindowEvent::Resized(new_size) => {
                if let Some(ws) = self.win.as_mut() {
                    ws.config.width = new_size.width.max(1);
                    ws.config.height = new_size.height.max(1);
                    ws.surface.configure(ws.renderer.device(), &ws.config);
                    ws.window.request_redraw();
                }
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                if let Some(ws) = self.win.as_mut() {
                    ws.scale_factor = scale_factor as f32;
                    ws.window.request_redraw();
                }
            }
            WindowEvent::ModifiersChanged(m) => {
                self.mods = m.state();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let scale = self.win.as_ref().map_or(1.0, |w| w.scale_factor);
                self.mouse_x = position.x as f32 / scale;
                self.mouse_y = position.y as f32 / scale;
                if self.mouse_down
                    && !self.has_overlay()
                    && let ActiveApp::Main(s) = &mut self.app
                {
                    let dx = self.mouse_x - self.drag_start.0;
                    let dy = self.mouse_y - self.drag_start.1;
                    if dx.abs() + dy.abs() > 8.0 {
                        self.dragging = true;
                        s.orbit_yaw = (self.drag_orbit.0 + dx * 0.005).clamp(-0.65, 0.65);
                        s.orbit_pitch = (self.drag_orbit.1 - dy * 0.004).clamp(-0.35, 0.35);
                    }
                }
                if let Some(ws) = self.win.as_ref() {
                    ws.window.request_redraw();
                }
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
                        self.drag_start = (self.mouse_x, self.mouse_y);
                        if let ActiveApp::Main(s) = &self.app {
                            self.drag_orbit = (s.orbit_yaw, s.orbit_pitch);
                        }
                    }
                    ElementState::Released => {
                        if !self.dragging {
                            self.mouse_clicked = true;
                        }
                        self.mouse_down = false;
                        self.dragging = false;
                    }
                }
                if let Some(ws) = self.win.as_ref() {
                    ws.window.request_redraw();
                }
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
                if let Some(ws) = self.win.as_ref() {
                    ws.window.request_redraw();
                }
            }
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                self.handle_key(&event.logical_key);
                if let Some(ws) = self.win.as_ref() {
                    ws.window.request_redraw();
                }
            }
            WindowEvent::RedrawRequested => {
                self.render_frame(event_loop);
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(ws) = self.win.as_ref() {
            if self.needs_continuous_animation() {
                ws.window.request_redraw();
                event_loop.set_control_flow(ControlFlow::WaitUntil(
                    Instant::now() + Duration::from_millis(16),
                ));
            } else {
                event_loop.set_control_flow(ControlFlow::Wait);
            }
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

fn run_loop(mut runner: MaloRunner) -> Result<(), String> {
    let event_loop = EventLoop::new().map_err(|e| format!("échec init event loop winit : {e}"))?;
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
    let is_crit = req.kind.is_critical();
    let title = if is_crit {
        "Malo — ACTION CRITIQUE REQUISE"
    } else {
        "Malo — Approbation requise"
    };
    let h = if is_crit {
        if req.can_remember_dev() { 720.0 } else { 660.0 }
    } else if req.can_remember_dev() {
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
    let event_loop = EventLoop::new().map_err(|e| format!("échec init event loop : {e}"))?;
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
    let mut runner = MaloRunner::new(
        "Malo — Saisie sécurisée d'un secret",
        (680.0, 620.0),
        (520.0, 520.0),
        true,
        ActiveApp::Secret(Box::new(SecretPromptScene::new(req))),
    );
    let event_loop = EventLoop::new().map_err(|e| format!("échec init event loop : {e}"))?;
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
    let mut runner = MaloRunner::new(
        "Malo — Enregistrement d'un hôte SSH",
        (700.0, 660.0),
        (540.0, 540.0),
        true,
        ActiveApp::SshHost(Box::new(SshHostPromptScene::new(req))),
    );
    let event_loop = EventLoop::new().map_err(|e| format!("échec init event loop : {e}"))?;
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
