//! Autonomous 3D prompt objects for Malo — Direction C « Chambre Holographique ».
//!
//! 1. **Critical Quarantine Capsule** (`ProdSshExec`, `RawSshExec`, `SudoExec`, `DevSqlRead`):
//!    Pixel-synchronized 3D spherical double-shell optical glass chamber clasped by two curved
//!    titanium-and-coral hydraulic C-clamp rails, 4 mechanically anchored corner struts & pivot
//!    bolts, a vertical graduated cylindrical glass countdown crown (`180 s`), seamless circular
//!    frosted optical glass interior (zero rectangular slab!), carved command trough, visionOS
//!    metallic-knob tactile switches, and sculpted matte-coral `Refuser (défaut)`.
//! 2. **Normal Approval Lens** (`FileAccess` read-only, `DevSshRead`, `SshExec`, `VaultExec`):
//!    Calm open frosted optical glass lens with a single slender glacier-silver perimeter bezel
//!    and clean top countdown crown — NO containment jaws, NO intersecting rings!
//! 3. **Secret Prompt Orb** (`SecretPromptScene`):
//!    Brilliant-cut crystal diamond cradled in titanium petals above a frosted blind-entry deck.
//! 4. **SSH Host Registration Deck** (`SshHostPromptScene`):
//!    Glass-domed 3D SSH server capsule whose volumetric shield reacts live to `dev`/`staging`/`prod`.

use std::f32::consts::{FRAC_PI_2, PI};
use std::time::{Duration, Instant};

use malo_core::config::{Environment, build_ssh_target_from_parts, validate_ssh_identity_file};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    SecretPromptDecision, SecretPromptRequest, SecretPromptResponse, SshHostPromptDecision,
    SshHostPromptRequest, SshHostPromptResponse,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use malo_core::vault::validate_secret_value;
use zeroize::Zeroizing;

use crate::engine::math::{Mat4, Vec3, hex_linear, smooth_lerp};
use crate::engine::renderer::{DrawCall, HudBatch, MeshId};
use crate::engine::text::{FontStyle, TextEngine};
use crate::ui_canvas::{Rect, UiFrame, UiInput, palette, rgba_hex};

const ANTI_REFLEX_MS: u64 = 500;
const MAX_REASON_BYTES: usize = 512;
const PROMPT_FOV_Y: f32 = 0.68;
const PROMPT_CAM_Z: f32 = 6.6;

/// Sideways travel of the clamp jaws once the target is acknowledged, in glass sphere radii.
const CLAMP_OPEN_TRAVEL: f32 = 0.075;

/// Soft shadow detaching a floating prompt from the desktop. It faces the camera, stays densest
/// behind the object and dies out before the border of the window.
fn desktop_shadow(center: Vec3, half_w: f32, half_h: f32) -> DrawCall {
    const DEPTH: f32 = -1.2;
    // Farther than the object, so scaled up to cover the size asked for on screen.
    let k = (PROMPT_CAM_Z - DEPTH) / PROMPT_CAM_Z;
    let m = Mat4::translate(Vec3::new(center.x * k, center.y * k, DEPTH))
        .mul(Mat4::rotate_x(FRAC_PI_2))
        .mul(Mat4::scale(Vec3::new(
            half_w * 2.0 * k,
            1.0,
            half_h * 2.0 * k,
        )));
    DrawCall::ambient_shadow(m, 0.46)
}

/// Smoked density of the countdown crown: thicker when only the desktop lies behind it.
fn crown_opacity(floating: bool) -> f32 {
    if floating { 0.78 } else { 0.30 }
}

fn risk_badge_label(req: &ApprovalRequest) -> &'static str {
    match req.kind {
        ApprovalKind::ProdSshExec => "PROD — CRITIQUE",
        ApprovalKind::DevSqlRead => {
            if req
                .commands
                .first()
                .is_some_and(|c| c.starts_with("docker compose "))
            {
                "DOCKER — CRITIQUE"
            } else {
                "SQL — CRITIQUE"
            }
        }
        ApprovalKind::RawSshExec => "RAW — CRITIQUE",
        ApprovalKind::SudoExec => "SUDO — CRITIQUE",
        _ => req.risk.label_fr(),
    }
}

fn action_label_fr(action: &str) -> &str {
    match action {
        "read" => "lecture unique",
        "write" => "écriture",
        "ssh_exec" => "exécution SSH",
        "sudo_exec" => "sudo local",
        "injection_aveugle" => "injection aveugle",
        other => other,
    }
}

fn title_for(req: &ApprovalRequest) -> &'static str {
    match req.kind {
        ApprovalKind::FileAccess if req.action == "read" && req.allow_ttl_seconds == 0 => {
            "Lecture unique d’un fichier"
        }
        ApprovalKind::FileAccess => "Accès fichier protégé",
        ApprovalKind::DevSshRead => "Exécution SSH · Dev",
        ApprovalKind::DevSqlRead => {
            if req
                .commands
                .first()
                .is_some_and(|c| c.starts_with("docker compose "))
            {
                "Docker Compose · Dev"
            } else {
                "MariaDB · Dev"
            }
        }
        ApprovalKind::SshExec => "Exécution SSH distante",
        ApprovalKind::ProdSshExec => "Exécution PRODUCTION",
        ApprovalKind::RawSshExec => "SSH avancé hors filtre",
        ApprovalKind::SudoExec => "Élévation sudo locale",
        ApprovalKind::SshOp => "Opération SSH distante",
        ApprovalKind::VaultExec => "Injection aveugle de secret",
    }
}

pub fn format_ttl_label(ttl_seconds: u64) -> String {
    if ttl_seconds == 0 {
        return String::new();
    }
    let m = ttl_seconds / 60;
    let s = ttl_seconds % 60;
    if m == 0 {
        format!("Autoriser {s} s")
    } else if s == 0 {
        format!("Autoriser {m} min")
    } else {
        format!("Autoriser {m} min {s} s")
    }
}

/// Shared pixel↔world layout ensuring exact 3D↔2D alignment across all window sizes (`560×500`..`760×720+`).
#[derive(Clone, Copy)]
struct CapsuleGeom {
    cx: f32,
    cy: f32,
    radius_px: f32,
    crown_cy: f32,
    crown_h_px: f32,
    sw_y: f32,
    sw_w: f32,
    sw_h1: f32,
    sw_h2: f32,
    sw_gap: f32,
    sw_stack_h: f32,
    btn_y: f32,
    btn_h: f32,
    refusal_y: f32,
    refusal_h: f32,
    compact: bool,
}

impl CapsuleGeom {
    fn compute(width: f32, height: f32, is_critical: bool, has_remember: bool) -> Self {
        let compact = height < 560.0 || width < 620.0;
        let refusal_h = if compact { 30.0 } else { 34.0 };
        let refusal_y = height - refusal_h - if compact { 8.0 } else { 12.0 };
        let btn_h = if compact { 36.0 } else { 42.0 };
        let btn_y = refusal_y - btn_h - if compact { 7.0 } else { 10.0 };

        let sw_h1 = if compact { 30.0 } else { 34.0 };
        let sw_h2 = if compact { 28.0 } else { 30.0 };
        let sw_gap = if compact { 5.0 } else { 6.0 };
        let sw_stack_h = if is_critical {
            sw_h1 + if has_remember { sw_gap + sw_h2 } else { 0.0 }
        } else if has_remember {
            sw_h2
        } else {
            0.0
        };
        let sw_btn_gap = if compact { 12.0 } else { 14.0 };
        let sw_y = btn_y - sw_btn_gap - sw_stack_h;
        let sw_w = (width - 180.0).clamp(340.0, 404.0).min(width - 40.0);

        let crown_h_px = if compact { 42.0 } else { 56.0 };

        let (cy, radius_px) = if is_critical {
            let top_margin = if compact { 50.0 } else { 74.0 };
            // Guarantee lower 3D C-clamp bolt collars (`cy + 0.651 * r`) stay strictly ABOVE `sw_y`
            // with generous clearance across every window size (`560×500`, `760×660`, `760×720+`).
            let r_bolt = (sw_y - top_margin) / 1.71;
            let r_bot = (btn_y - 10.0 - top_margin) * 0.5;
            let max_r_w = (width - if compact { 112.0 } else { 168.0 }) * 0.5;
            let r = r_bolt.min(r_bot).min(max_r_w).clamp(148.0, 244.0);
            let cy_min = top_margin + r;
            let cy_max = (sw_y - 0.72 * r).min(btn_y - 12.0 - r).max(cy_min);
            let cy = cy_min + (cy_max - cy_min) * 0.45;
            (cy, r)
        } else {
            let top_margin = if compact { 54.0 } else { 74.0 };
            let bot_limit = btn_y - if compact { 10.0 } else { 14.0 };
            let avail_h = (bot_limit - top_margin).max(240.0);
            let max_r_w = (width - 80.0) * 0.5;
            let r = (avail_h * 0.5).min(max_r_w).clamp(155.0, 240.0);
            (top_margin + avail_h * 0.5, r)
        };
        let crown_cy = (cy - radius_px - crown_h_px * 0.22).max(38.0);

        Self {
            cx: width * 0.5,
            cy,
            radius_px,
            crown_cy,
            crown_h_px,
            sw_y,
            sw_w,
            sw_h1,
            sw_h2,
            sw_gap,
            sw_stack_h,
            btn_y,
            btn_h,
            refusal_y,
            refusal_h,
            compact,
        }
    }

    fn px_to_world(height: f32) -> f32 {
        let world_half_h = PROMPT_CAM_Z * (PROMPT_FOV_Y * 0.5).tan();
        (2.0 * world_half_h) / height.max(1.0)
    }

    fn world_center(self, width: f32, height: f32) -> (Vec3, f32) {
        let s = Self::px_to_world(height);
        let wx = (self.cx - width * 0.5) * s;
        let wy = (height * 0.5 - self.cy) * s;
        (Vec3::new(wx, wy, 0.0), self.radius_px * s)
    }
}

pub struct ApprovalScene {
    pub req: ApprovalRequest,
    pub started_at: Instant,
    pub is_critical: bool,
    pub allow_unlocked: bool,
    pub critical_ack: bool,
    pub remember_dev: bool,
    pub until_reboot: bool,
    pub refusal_reason: String,
    pub scroll_y: f32,
    pub max_scroll: f32,
    pub focused: Option<&'static str>,
    pub decision: Option<ApprovalResponse>,
    jaw_open_anim: f32,
    pub tab_order: Vec<&'static str>,
    pub active_input: Option<&'static str>,
    pub last_clicked_cursor: Option<usize>,
    /// Controls of the last frame: anywhere else, the pointer drags the window.
    pub controls: Vec<(&'static str, Rect)>,
    /// The prompt floats over the desktop, without a backdrop of its own.
    pub floating: bool,
}

impl ApprovalScene {
    #[must_use]
    pub fn new(req: ApprovalRequest) -> Self {
        let is_critical = req.kind.is_critical();
        Self {
            req,
            started_at: Instant::now(),
            is_critical,
            allow_unlocked: false,
            critical_ack: false,
            remember_dev: false,
            until_reboot: false,
            refusal_reason: String::new(),
            scroll_y: 0.0,
            max_scroll: 0.0,
            focused: Some("btn_deny"),
            decision: None,
            jaw_open_anim: 0.0,
            tab_order: Vec::new(),
            active_input: None,
            last_clicked_cursor: None,
            controls: Vec::new(),
            floating: false,
        }
    }

    pub fn tick(&mut self, dt: f32) -> (f32, u64) {
        let elapsed = self.started_at.elapsed();
        if elapsed >= Duration::from_millis(ANTI_REFLEX_MS) {
            self.allow_unlocked = true;
        }
        let total = Duration::from_secs(self.req.timeout_seconds.max(1));
        let rem = total.saturating_sub(elapsed);
        let ratio = (rem.as_secs_f32() / total.as_secs_f32()).clamp(0.0, 1.0);
        let secs = rem
            .as_secs()
            .saturating_add(u64::from(rem.subsec_nanos() > 0));
        if rem.is_zero() && self.decision.is_none() {
            self.finish_deny("délai d'approbation expiré (fail-closed)");
        }
        let target_open = if self.critical_ack { 1.0 } else { 0.0 };
        self.jaw_open_anim = smooth_lerp(self.jaw_open_anim, target_open, 7.0, dt);
        (ratio, secs)
    }

    pub fn finish_deny(&mut self, reason: &str) {
        if self.decision.is_some() {
            return;
        }
        let r = if reason.is_empty() {
            self.refusal_reason.as_str()
        } else {
            reason
        };
        self.decision = Some(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: ApprovalDecision::Deny,
            human_reason: truncate_utf8(&strip_unsafe_display_chars(r), MAX_REASON_BYTES),
        });
    }

    pub fn finish_allow(&mut self, ttl: bool) {
        if self.decision.is_some() || !self.allow_unlocked {
            return;
        }
        if self.is_critical && !self.critical_ack {
            return;
        }
        let dec = if self.req.allow_until_reboot && self.until_reboot {
            ApprovalDecision::AllowUntilReboot
        } else if ttl
            && !self.is_critical
            && self.req.allow_ttl_seconds > 0
            && !self.req.can_remember_dev()
        {
            ApprovalDecision::AllowTtl
        } else if self.req.can_remember_dev() && self.remember_dev {
            ApprovalDecision::RememberDev
        } else {
            ApprovalDecision::AllowOnce
        };
        self.decision = Some(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: dec,
            human_reason: String::new(),
        });
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        if self.focused == Some("input_refusal") {
            Some(&mut self.refusal_reason)
        } else {
            None
        }
    }

    pub fn build_3d(
        &self,
        time_secs: f32,
        ratio: f32,
        width: f32,
        height: f32,
    ) -> (Vec<DrawCall>, Vec3, Mat4, f32) {
        let mut draws = Vec::with_capacity(32);
        let cam_pos = Vec3::new(0.0, 0.0, PROMPT_CAM_Z);
        let view = Mat4::look_at(cam_pos, Vec3::ZERO, Vec3::UP);
        let aspect = (width / height.max(1.0)).max(0.5);
        let vp = Mat4::perspective(PROMPT_FOV_Y, aspect, 0.1, 60.0).mul(view);

        let has_opt_switch = self.req.can_remember_dev() || self.req.allow_until_reboot;
        let geom = CapsuleGeom::compute(width, height, self.is_critical, has_opt_switch);
        let (center, r_w) = geom.world_center(width, height);
        let px_w = CapsuleGeom::px_to_world(height);
        let crown_wy = (height * 0.5 - geom.crown_cy) * px_w;

        let brushed_titanium = hex_linear(0xB8CCDE);
        let cool_silver = hex_linear(0xD4E2EE);
        let dark_titanium = hex_linear(0x263446);
        let coral_copper = hex_linear(0xC65B4E);
        let coral_glow = hex_linear(0xE86C5C);
        let cyan = hex_linear(0x67D9F4);
        let glacier = hex_linear(0xE4F7FF);
        let accent = if self.is_critical { coral_glow } else { cyan };

        let breath = (time_secs * 1.1).sin() * 0.010;

        if self.floating {
            draws.push(desktop_shadow(
                Vec3::new(center.x, center.y, 0.0),
                (geom.radius_px * 1.62).min(geom.cx - 6.0).max(0.0) * px_w,
                (geom.radius_px * 1.62)
                    .min(geom.cy.min(height - geom.cy) - 6.0)
                    .max(0.0)
                    * px_w,
            ));
        } else {
            // Soft behind-capsule atmospheric energy pool
            let pool_m = Mat4::translate(Vec3::new(center.x, center.y, -2.2))
                .mul(Mat4::rotate_x(FRAC_PI_2))
                .mul(Mat4::scale(Vec3::new(r_w * 3.0, 1.0, r_w * 3.0)));
            draws.push(DrawCall::pool(
                pool_m,
                accent,
                if self.is_critical { 0.34 } else { 0.24 },
                0.30,
            ));
        }

        if self.is_critical {
            // ── 1. DOUBLE-SHELL THICK REFRACTIVE OPTICAL GLASS SPHERE ──────────────
            // Floating over a white page, the inner shell becomes a dense smoked core: about 88 %
            // opaque behind the text, before the 2D lens adds its own share.
            let (core_alpha, shell_alpha) = if self.floating {
                (0.88, 0.22)
            } else {
                (0.20, 0.15)
            };
            let inner_d = r_w * 1.92;
            draws.push(
                DrawCall::thick_glass(
                    MeshId::Sphere,
                    Mat4::translate(Vec3::new(center.x, center.y + breath, -0.22))
                        .mul(Mat4::scale(Vec3::new(inner_d, inner_d, inner_d * 0.44))),
                    hex_linear(0x0A1422),
                    core_alpha,
                    coral_glow,
                    0.90,
                )
                .with_sort_bias(1.4),
            );
            let outer_d = r_w * 2.04;
            draws.push(
                DrawCall::thick_glass(
                    MeshId::Sphere,
                    Mat4::translate(Vec3::new(center.x, center.y + breath, -0.02))
                        .mul(Mat4::scale(Vec3::new(outer_d, outer_d, outer_d * 0.50))),
                    hex_linear(0x102033),
                    shell_alpha,
                    glacier,
                    0.85,
                )
                .with_sort_bias(0.5),
            );

            // ── 2. TITANIUM & SATIN COPPER C-CLAMP: TWO RIGID JAWS GRIPPING THE GLASS ──
            // Every part of a jaw shares one matrix, so nothing can drift apart: the jaws tighten
            // as time runs out and slide away once the target has been acknowledged.
            let grip = r_w * (1.0 - (1.0 - ratio) * 0.022);
            let open = self.jaw_open_anim * CLAMP_OPEN_TRAVEL * r_w;
            let parts = [
                (MeshId::JawClampArc, cool_silver, 0.92, 0.27, 0.02),
                (MeshId::JawInlay, coral_copper, 0.88, 0.25, 0.16),
                (MeshId::JawShoulder, brushed_titanium, 0.93, 0.24, 0.0),
                (MeshId::JawStrut, cool_silver, 0.92, 0.20, 0.0),
                (MeshId::BoltSocket, brushed_titanium, 0.92, 0.22, 0.0),
                (MeshId::JawBolt, dark_titanium, 0.88, 0.30, 0.0),
                (MeshId::JawStatusRing, dark_titanium, 0.20, 0.50, 1.55),
            ];
            for (rot_z, side) in [(0.0_f32, 1.0_f32), (PI, -1.0)] {
                let hub = Vec3::new(center.x + side * open, center.y + breath, 0.0);
                let jaw = Mat4::translate(hub)
                    .mul(Mat4::rotate_z(rot_z))
                    .mul(Mat4::scale(Vec3::new(grip, grip, grip)));
                for (mesh, rgb, metallic, roughness, glow) in parts {
                    draws.push(
                        DrawCall::pbr(mesh, jaw, rgb, metallic, roughness)
                            .with_emissive_tint(coral_glow, glow),
                    );
                }
            }

            // ── 3. AIRY SCULPTED VERTICAL GRADUATED GLASS COUNTDOWN CROWN ON TOP ───
            let crown_rx = r_w * 0.54;
            let crown_ry = (geom.crown_h_px * px_w) * 1.54;
            let crown_rz = r_w * 0.36;
            let crown_m = Mat4::translate(Vec3::new(center.x, crown_wy, 0.12))
                .mul(Mat4::rotate_x(0.38))
                .mul(Mat4::scale(Vec3::new(crown_rx, crown_ry, crown_rz)));
            draws.push(
                DrawCall::crown(crown_m, hex_linear(0x182C42), coral_glow, ratio, 1.18)
                    .with_opacity(crown_opacity(self.floating)),
            );
        } else {
            // ── CALM NORMAL / SINGLE-FILE LENS SILHOUETTE (NO JAWS, NO STRAY CIRCLE!) ─
            let crown_rx = r_w * 0.48;
            let crown_ry = (geom.crown_h_px * px_w) * 1.44;
            let crown_rz = r_w * 0.32;
            let crown_m = Mat4::translate(Vec3::new(center.x, crown_wy, 0.12))
                .mul(Mat4::rotate_x(0.38))
                .mul(Mat4::scale(Vec3::new(crown_rx, crown_ry, crown_rz)));
            draws.push(
                DrawCall::crown(crown_m, hex_linear(0x12283E), cyan, ratio, 1.18)
                    .with_opacity(crown_opacity(self.floating)),
            );
        }

        let bg_mode = if self.is_critical { 2.0 } else { 1.0 };
        (draws, cam_pos, vp, bg_mode)
    }

    pub fn build_hud(
        &mut self,
        text: &mut TextEngine,
        width: f32,
        height: f32,
        input: &UiInput,
        ratio: f32,
        secs: u64,
    ) -> (Vec<HudBatch>, bool) {
        let mut ui = UiFrame::new(text, input);
        let crit = self.is_critical;
        let has_remember = self.req.can_remember_dev();
        let has_reboot = self.req.allow_until_reboot;
        let has_opt_switch = has_remember || has_reboot;
        let geom = CapsuleGeom::compute(width, height, crit, has_opt_switch);
        let cx = geom.cx;
        let accent_hex = if crit || secs <= 5 {
            palette::CORAL
        } else {
            palette::CYAN
        };

        // ── 1. COUNTDOWN READOUT CENTERED INSIDE THE 3D GRADUATED GLASS CROWN ───────
        let timer_sz = if geom.compact { 22.0 } else { 28.0 };
        let timer_r = Rect::new(
            cx - 86.0,
            geom.crown_cy - timer_sz * 0.79,
            172.0,
            timer_sz * 1.24,
        );
        // Compact smoked-glass pill aligned directly on `timer_r` so the 3D glass crown sides and
        // graduated ticks stay clear while digits hold > 10:1 contrast over `#FFFFFF` desktops.
        let pill_w = if geom.compact { 92.0 } else { 112.0 };
        let timer_pill = Rect::new(cx - pill_w * 0.5, timer_r.y + 1.0, pill_w, timer_r.h - 2.0);
        ui.shadow(
            Rect::new(timer_pill.x, timer_pill.y + 2.0, timer_pill.w, timer_pill.h),
            timer_pill.h * 0.5,
            8.0,
            rgba_hex(0x03070F, 0.42),
        );
        ui.glass_panel(
            timer_pill,
            timer_pill.h * 0.5,
            rgba_hex(0x070F1C, if self.floating { 0.90 } else { 0.86 }),
            rgba_hex(accent_hex, 0.45),
            1.0,
            0.30,
        );
        ui.text_centered(
            timer_pill,
            &format!("{secs} s"),
            FontStyle::Bold,
            timer_sz,
            rgba_hex(
                if crit || secs <= 5 {
                    0xFFD5CE
                } else {
                    0xE4F8FF
                },
                1.0,
            ),
        );

        // ── 2. SEAMLESS OPTICAL GLASS CHAMBER (RADIAL-FEATHERED CORE — ZERO FLAT 2D SEAM!) ─
        let (content_x, content_w, inner_top, inner_bot) = if crit {
            // Smooth radial-feathered smoked glass interior: crisp dark readability in the center,
            // feathering invisibly to 0.0 before the 4 metallic 3D corner bolt sockets at r ≈ 0.86!
            ui.feathered_frosted_disc(
                cx,
                geom.cy,
                geom.radius_px * 0.90,
                rgba_hex(0x0B1524, 0.66),
                0.94,
            );
            // Soft optical radial smoked-glass inner lens veil across the text band: preserves the
            // bright white zenithal crescent at the top dome edge (`0.76r..0.96r`) and crisp 3D
            // metallic corner bolts while guaranteeing deep > 7:1 contrast over `#FFFFFF` desktops.
            let veil_w = geom.radius_px * 1.16;
            let veil_h = geom.radius_px * 1.12;
            let veil_cy = geom.cy - geom.radius_px * 0.02;
            let veil_r = Rect::new(cx - veil_w * 0.5, veil_cy - veil_h * 0.5, veil_w, veil_h);
            ui.shadow(
                veil_r,
                veil_h * 0.45,
                geom.radius_px * 0.24,
                rgba_hex(0x09111E, if self.floating { 0.76 } else { 0.72 }),
            );
            let cw = (geom.radius_px * 1.44).min(width - 140.0);
            let top_y = geom.cy - geom.radius_px * if geom.compact { 0.78 } else { 0.76 };
            let bot_y = (geom.sw_y - if geom.compact { 8.0 } else { 12.0 })
                .min(geom.cy + geom.radius_px * 0.70);
            (cx - cw * 0.5, cw, top_y, bot_y)
        } else {
            // Calm open rounded optical lens (wide, snug vertical height, unmistakably calm!)
            let lens_w = (width - 76.0).clamp(440.0, 580.0);
            let lens_h = (geom.radius_px * 1.66).clamp(250.0, 326.0);
            let lens_r = Rect::new(cx - lens_w * 0.5, geom.cy - lens_h * 0.5, lens_w, lens_h);
            let corner = 34.0_f32;
            if self.floating {
                ui.drop_shadow(lens_r, corner);
            }
            ui.shadow(lens_r, corner, 28.0, rgba_hex(palette::CYAN, 0.16));
            ui.frosted_panel(
                lens_r,
                corner,
                rgba_hex(0x0B1626, 0.76),
                rgba_hex(palette::GLACIER, 0.46),
                1.3,
                0.78,
                0.985,
                0.55,
            );
            // Delicate top progress hairline inside normal lens
            let bar_w = lens_w - 92.0;
            let bar_r = Rect::new(lens_r.x + 46.0, lens_r.y + 11.0, bar_w, 2.5);
            ui.glass_panel(
                bar_r,
                1.25,
                rgba_hex(0x283A50, 0.55),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            ui.glass_panel(
                Rect::new(bar_r.x, bar_r.y, (bar_w * ratio).max(0.0), 2.5),
                1.25,
                rgba_hex(palette::CYAN, 0.92),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            (
                lens_r.x + 28.0,
                lens_w - 56.0,
                lens_r.y + 26.0,
                lens_r.y + lens_h - 18.0,
            )
        };

        // ── 3. INTERIOR VERIFIED DETAILS (UNCLUTTERED — CRITICAL SWITCHES DOCKED BELOW BOLTS) ─
        // For non-critical requests that expose `sw_rem` / `sw_reboot`, keep room inside the normal lens.
        let inner_sw_h = if !crit && has_opt_switch {
            geom.sw_h2 + 10.0
        } else {
            0.0
        };
        let hdr_h = if geom.compact { 68.0 } else { 86.0 };
        let avail_inner_h = (inner_bot - inner_top).max(160.0);
        let target_sz = if geom.compact {
            13.8
        } else if crit {
            15.0
        } else {
            14.5
        };
        let target_lines = ui.text.wrap(
            &self.req.target,
            FontStyle::Bold,
            target_sz * input.scale,
            (content_w - 8.0) * input.scale,
        );
        let est_body_h = if self.req.commands.is_empty() {
            128.0
        } else {
            154.0
        };
        let more_target_h = target_lines.len().saturating_sub(1) as f32 * target_sz * 1.32;
        let extra_v = (avail_inner_h - (hdr_h + est_body_h + more_target_h + inner_sw_h)).max(0.0);
        let top_pad = if crit {
            extra_v * if geom.compact { 0.24 } else { 0.42 }
        } else {
            extra_v * 0.36
        };

        let mut y = inner_top + top_pad;
        let badge_txt = risk_badge_label(&self.req);
        let badge_w = (ui.text_width(badge_txt, FontStyle::Bold, 12.0) + 32.0).clamp(104.0, 236.0);
        let badge_h = if geom.compact { 22.0 } else { 24.0 };
        ui.pill_badge(
            Rect::new(cx - badge_w * 0.5, y, badge_w, badge_h),
            badge_txt,
            if crit { 0xFFD5D0 } else { palette::GLACIER },
            if crit { palette::CORAL_BG } else { 0x163348 },
            accent_hex,
        );
        y += if geom.compact { 25.0 } else { 32.0 };

        // Title + PID/PPID meta
        let title_sz = if geom.compact { 16.0 } else { 18.5 };
        ui.text_centered(
            Rect::new(content_x, y, content_w, 24.0),
            title_for(&self.req),
            FontStyle::Bold,
            title_sz,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        y += if geom.compact { 20.0 } else { 25.0 };
        ui.text_centered(
            Rect::new(content_x, y, content_w, 18.0),
            &format!(
                "{}  ·  PID {} · PPID {}",
                action_label_fr(&self.req.action),
                self.req.caller_pid,
                self.req.caller_ppid
            ),
            FontStyle::Regular,
            12.2,
            rgba_hex(palette::TEXT_SECONDARY, 0.98),
        );
        y += if geom.compact { 19.0 } else { 26.0 };

        let scroll_bot = (inner_bot - inner_sw_h - 4.0).max(y + 72.0);
        let scroll_r = Rect::new(content_x, y, content_w, (scroll_bot - y).max(64.0));

        ui.push_clip(scroll_r);
        let mut sy = scroll_r.y - self.scroll_y;

        // Exact target, always in full: a long path takes as many lines as it needs
        let t_lh = ui.whole(target_sz * 1.32);
        for line in &target_lines {
            ui.text_centered(
                Rect::new(scroll_r.x, sy, scroll_r.w, t_lh),
                line,
                FontStyle::Bold,
                target_sz,
                rgba_hex(palette::TEXT_PRIMARY, 1.0),
            );
            sy += t_lh;
        }
        sy += if geom.compact { 6.0 } else { 9.0 };

        // High-contrast carved obsidian-slate optical glass command trough
        if !self.req.commands.is_empty() {
            let cmd_joined = self
                .req
                .commands
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if self.req.commands.len() > 1 {
                        format!("{}. {c}", i + 1)
                    } else {
                        c.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let cmd_sz = if geom.compact { 13.2 } else { 14.5 };
            let cmd_inner_w = (scroll_r.w - 36.0).max(60.0);
            let wrapped = ui.text.wrap(
                &cmd_joined,
                FontStyle::Mono,
                cmd_sz * input.scale,
                cmd_inner_w * input.scale,
            );
            let lh = ui.whole(cmd_sz * 1.42);
            let min_box_h = if geom.compact { 42.0 } else { 50.0 };
            let box_h = (wrapped.len() as f32 * lh + 20.0).max(min_box_h);
            let cmd_r = Rect::new(scroll_r.x + 4.0, sy, scroll_r.w - 8.0, box_h);
            ui.recessed_panel(
                cmd_r,
                12.0,
                rgba_hex(0x060C16, 0.94),
                rgba_hex(accent_hex, 0.50),
                1.2,
                0.88,
            );
            ui.glass_panel(
                Rect::new(
                    cmd_r.x + 14.0,
                    cmd_r.y + 1.2,
                    (cmd_r.w - 28.0).max(4.0),
                    1.0,
                ),
                0.5,
                rgba_hex(palette::GLACIER, 0.24),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            let mut cy_t = cmd_r.y + (cmd_r.h - wrapped.len() as f32 * lh) * 0.5;
            let multiline = wrapped.len() > 1;
            for line in &wrapped {
                let lr = Rect::new(cmd_r.x + 14.0, cy_t, cmd_r.w - 28.0, lh);
                if multiline {
                    ui.text_left(lr, line, FontStyle::Mono, cmd_sz, rgba_hex(0xF8FCFF, 1.0));
                } else {
                    ui.text_centered(lr, line, FontStyle::Mono, cmd_sz, rgba_hex(0xF8FCFF, 1.0));
                }
                cy_t += lh;
            }
            sy += box_h + if geom.compact { 8.0 } else { 12.0 };
        } else if self.req.kind == ApprovalKind::FileAccess {
            ui.text_centered(
                Rect::new(scroll_r.x, sy, scroll_r.w, 20.0),
                "Un seul fichier en lecture · Le dossier reste bloqué · Aucune écriture.",
                FontStyle::Regular,
                12.4,
                rgba_hex(palette::CYAN, 0.98),
            );
            sy += 26.0;
        }

        // Warm deep amber-slate unverified caller statement capsule
        let reason_txt = if self.req.reason_unverified.trim().is_empty() {
            "Aucun motif déclaré. Vérifiez la cible avant toute autorisation."
        } else {
            self.req.reason_unverified.as_str()
        };
        let reason_full = format!("Motif non vérifié : {reason_txt}");
        let r_sz = if geom.compact { 12.0 } else { 12.2 };
        let r_lines = ui.text.wrap(
            &reason_full,
            FontStyle::Regular,
            r_sz * input.scale,
            (scroll_r.w - 36.0) * input.scale,
        );
        let r_lh = ui.whole(r_sz * 1.38);
        let rh = (r_lines.len() as f32 * r_lh + 14.0).max(32.0);
        let reason_r = Rect::new(scroll_r.x + 6.0, sy, scroll_r.w - 12.0, rh);
        ui.glass_panel(
            reason_r,
            (rh * 0.5).min(16.0),
            rgba_hex(0x362412, 0.86),
            rgba_hex(palette::AMBER, 0.68),
            1.05,
            0.35,
        );
        let mut ry = reason_r.y + (reason_r.h - r_lines.len() as f32 * r_lh) * 0.5;
        for line in &r_lines {
            ui.text_centered(
                Rect::new(reason_r.x + 12.0, ry, reason_r.w - 24.0, r_lh),
                line,
                FontStyle::Regular,
                r_sz,
                rgba_hex(0xFFF0D4, 1.0),
            );
            ry += r_lh;
        }
        sy += rh + 8.0;

        if !self.req.caller_cmd_untrusted.is_empty() {
            let caller_w = if crit && geom.compact {
                (geom.radius_px * 1.12).min(scroll_r.w)
            } else {
                scroll_r.w
            };
            ui.text_block(
                Rect::new(geom.cx - caller_w * 0.5, sy, caller_w, 18.0),
                &format!("Appelant déclaré : {}", self.req.caller_cmd_untrusted),
                FontStyle::Regular,
                12.0,
                1,
                rgba_hex(palette::TEXT_SECONDARY, 0.96),
            );
            sy += 20.0;
        }

        let content_h = (sy + self.scroll_y) - scroll_r.y;
        self.max_scroll = (content_h - scroll_r.h).max(0.0);
        if self.scroll_y > self.max_scroll {
            self.scroll_y = self.max_scroll;
        }
        ui.pop_clip();
        ui.scrollbar(scroll_r, self.scroll_y, content_h);

        let cd = self.req.effective_dev_grant_cooldown_seconds();
        let remember_lbl = format!("Mémoriser · dev · {cd} s min");
        let remember_short_lbl = format!("Dev ({cd} s)");
        // Non-critical session/dev switches sit cleanly inside the calm open lens
        if !crit && has_opt_switch {
            let sw_y = (scroll_r.y + content_h.min(scroll_r.h) + 8.0).min(inner_bot - geom.sw_h2);
            if has_reboot && has_remember {
                let total_w = content_w.min(390.0);
                let gap = 8.0;
                let half_w = (total_w - gap) * 0.5;
                let x0 = cx - total_w * 0.5;
                if ui.tactile_switch(
                    "sw_reboot",
                    Rect::new(x0, sw_y, half_w, geom.sw_h2),
                    "Jusqu’au reboot",
                    self.until_reboot,
                    false,
                ) {
                    self.until_reboot = !self.until_reboot;
                    if self.until_reboot {
                        self.remember_dev = false;
                    }
                }
                if ui.tactile_switch(
                    "sw_rem",
                    Rect::new(x0 + half_w + gap, sw_y, half_w, geom.sw_h2),
                    &remember_short_lbl,
                    self.remember_dev,
                    false,
                ) {
                    self.remember_dev = !self.remember_dev;
                    if self.remember_dev {
                        self.until_reboot = false;
                    }
                }
            } else if has_reboot {
                let sw_w = content_w.min(320.0);
                if ui.tactile_switch(
                    "sw_reboot",
                    Rect::new(cx - sw_w * 0.5, sw_y, sw_w, geom.sw_h2),
                    "Jusqu’au redémarrage du PC",
                    self.until_reboot,
                    false,
                ) {
                    self.until_reboot = !self.until_reboot;
                }
            } else {
                let sw_w = content_w.min(290.0);
                if ui.tactile_switch(
                    "sw_rem",
                    Rect::new(cx - sw_w * 0.5, sw_y, sw_w, geom.sw_h2),
                    &remember_lbl,
                    self.remember_dev,
                    false,
                ) {
                    self.remember_dev = !self.remember_dev;
                }
            }
        }

        // ── 3B. SPHERICAL OPTICAL GLASS LENS OVERLAY ON TOP OF CAPSULE HUD! ─────────
        // Draws curved zenithal skylight crescent, warm copper-coral flank wall refractions,
        // double optical glass rims, and subtle spherical curvature depth OVER the interior UI
        // so everything reads as genuinely suspended INSIDE a thick optical crystal sphere!
        if crit {
            ui.optical_lens_overlay(
                cx,
                geom.cy,
                geom.radius_px * 1.005,
                self.jaw_open_anim * CLAMP_OPEN_TRAVEL,
                0.94,
                0.92,
                1.0,
                0.76,
                rgba_hex(0xE06E5B, 1.0),
                rgba_hex(0xEAF8FF, 1.0),
            );

            // ── 3C. FLOATING SMOKED-GLASS CRITICAL SWITCH STRIP BELOW LOWER BOLTS ───
            // Placed strictly below the lower 3D C-clamp bolt collars (`cy + 0.651 * r`) and
            // above the action buttons so zero collision and zero label truncation occur at any size.
            let tray_pad_x = 8.0;
            let tray_pad_y = 4.0;
            let tray_r = Rect::new(
                cx - geom.sw_w * 0.5 - tray_pad_x,
                geom.sw_y - tray_pad_y,
                geom.sw_w + tray_pad_x * 2.0,
                geom.sw_stack_h + tray_pad_y * 2.0,
            );
            let tray_rad = if has_opt_switch { 20.0 } else { tray_r.h * 0.5 };
            if self.floating {
                ui.shadow(
                    Rect::new(tray_r.x, tray_r.y + 3.0, tray_r.w, tray_r.h),
                    tray_rad,
                    14.0,
                    rgba_hex(0x02060C, 0.56),
                );
            }
            ui.frosted_panel(
                tray_r,
                tray_rad,
                rgba_hex(0x08111E, 0.90),
                rgba_hex(
                    if self.critical_ack {
                        palette::CORAL
                    } else {
                        palette::GLACIER
                    },
                    0.42,
                ),
                1.1,
                0.45,
                0.98,
                0.28,
            );
            let mut sw_y = geom.sw_y;
            if ui.tactile_switch(
                "sw_ack",
                Rect::new(cx - geom.sw_w * 0.5, sw_y, geom.sw_w, geom.sw_h1),
                "J’ai vérifié la cible et la commande",
                self.critical_ack,
                true,
            ) {
                self.critical_ack = !self.critical_ack;
            }
            if has_opt_switch {
                sw_y += geom.sw_h1 + geom.sw_gap;
                if has_reboot && has_remember {
                    let gap = 8.0;
                    let half_w = (geom.sw_w - gap) * 0.5;
                    let x0 = cx - geom.sw_w * 0.5;
                    if ui.tactile_switch(
                        "sw_reboot",
                        Rect::new(x0, sw_y, half_w, geom.sw_h2),
                        "Jusqu’au reboot",
                        self.until_reboot,
                        false,
                    ) {
                        self.until_reboot = !self.until_reboot;
                        if self.until_reboot {
                            self.remember_dev = false;
                        }
                    }
                    if ui.tactile_switch(
                        "sw_rem",
                        Rect::new(x0 + half_w + gap, sw_y, half_w, geom.sw_h2),
                        &remember_short_lbl,
                        self.remember_dev,
                        false,
                    ) {
                        self.remember_dev = !self.remember_dev;
                        if self.remember_dev {
                            self.until_reboot = false;
                        }
                    }
                } else if has_reboot {
                    if ui.tactile_switch(
                        "sw_reboot",
                        Rect::new(cx - geom.sw_w * 0.5, sw_y, geom.sw_w, geom.sw_h2),
                        "Jusqu’au redémarrage du PC",
                        self.until_reboot,
                        false,
                    ) {
                        self.until_reboot = !self.until_reboot;
                    }
                } else if ui.tactile_switch(
                    "sw_rem",
                    Rect::new(cx - geom.sw_w * 0.5, sw_y, geom.sw_w, geom.sw_h2),
                    &remember_lbl,
                    self.remember_dev,
                    false,
                ) {
                    self.remember_dev = !self.remember_dev;
                }
            }
        }

        // ── 4. ACTION PILLS: ONE SHARED ARC ANSWERING THE LOWER CURVE OF THE CAPSULE ─
        let allow_ok = self.allow_unlocked && (!crit || self.critical_ack);
        let show_ttl = !crit && self.req.allow_ttl_seconds > 0 && !self.req.can_remember_dev();
        let allow_lbl = if has_reboot && self.until_reboot {
            "Autoriser · session"
        } else if has_remember && self.remember_dev {
            "Autoriser et mémoriser"
        } else {
            "Autoriser une fois"
        };

        if show_ttl {
            let total_w = 500.0_f32.min(width - 40.0);
            let bw = (total_w - 20.0) / 3.0;
            let bx = cx - total_w * 0.5;
            if ui.button_smoked_glass(
                "btn_ttl",
                Rect::new(bx, geom.btn_y, bw, geom.btn_h),
                &format_ttl_label(self.req.allow_ttl_seconds),
                !allow_ok,
            ) {
                self.finish_allow(true);
            }
            if ui.button_smoked_glass(
                "btn_allow",
                Rect::new(bx + bw + 10.0, geom.btn_y, bw, geom.btn_h),
                allow_lbl,
                !allow_ok,
            ) {
                self.finish_allow(false);
            }
            if ui.button_primary(
                "btn_deny",
                Rect::new(bx + (bw + 10.0) * 2.0, geom.btn_y, bw, geom.btn_h),
                "Refuser (défaut)",
                false,
                true,
            ) {
                self.finish_deny("");
            }
        } else {
            let bw_allow = if geom.compact { 174.0 } else { 192.0 };
            let bw_deny = if geom.compact { 174.0 } else { 192.0 };
            let gap = 16.0;
            let bx = cx - (bw_allow + bw_deny + gap) * 0.5;
            let arc = match (crit, geom.compact) {
                (false, _) => 0.0,
                (true, true) => 3.5,
                (true, false) => 5.5,
            };
            ui.bend = -arc;
            if ui.button_smoked_glass(
                "btn_allow",
                Rect::new(bx, geom.btn_y, bw_allow, geom.btn_h),
                allow_lbl,
                !allow_ok,
            ) {
                self.finish_allow(false);
            }
            ui.bend = arc;
            if ui.button_primary(
                "btn_deny",
                Rect::new(bx + bw_allow + gap, geom.btn_y, bw_deny, geom.btn_h),
                "Refuser (défaut)",
                false,
                true,
            ) {
                self.finish_deny("");
            }
            ui.bend = 0.0;
        }

        // Minimal refusal reason input bar at bottom edge
        let inp_w = 420.0_f32.min(width - 48.0);
        let inp_r = Rect::new(cx - inp_w * 0.5, geom.refusal_y, inp_w, geom.refusal_h);
        if self.floating {
            // The field itself is a translucent trough: give it a dense dark glass slab to sit on.
            ui.frosted_panel(
                inp_r,
                11.0,
                rgba_hex(0x08101D, 0.92),
                rgba_hex(0, 0.0),
                0.0,
                0.18,
                0.98,
                0.0,
            );
        }
        ui.text_input(
            "input_refusal",
            inp_r,
            &self.refusal_reason,
            "Motif du refus (facultatif) · Échap pour refuser",
            false,
            Some("Esc"),
        );

        if let Some(cid) = ui.clicked_id {
            self.focused = Some(cid);
        }
        self.last_clicked_cursor = ui.clicked_text_cursor;
        self.controls = ui.hits.iter().map(|h| (h.id, h.rect)).collect();
        self.tab_order = ui.tab_order;
        self.active_input = self.focused.filter(|&id| id == "input_refusal");
        (ui.batches, ui.any_hovered)
    }

    pub fn activate_focused(&mut self) {
        match self.focused {
            Some("sw_ack") => self.critical_ack = !self.critical_ack,
            Some("sw_rem") => self.remember_dev = !self.remember_dev,
            Some("btn_allow") => self.finish_allow(false),
            Some("btn_ttl") => self.finish_allow(true),
            Some("btn_deny") | Some("input_refusal") | None => self.finish_deny(""),
            _ => {}
        }
    }
}

pub struct SecretPromptScene {
    pub req: SecretPromptRequest,
    pub started_at: Instant,
    pub allow_unlocked: bool,
    pub secret_input: Zeroizing<String>,
    pub refusal_reason: String,
    pub error_text: String,
    pub focused: Option<&'static str>,
    pub decision: Option<SecretPromptResponse>,
    pub tab_order: Vec<&'static str>,
    pub last_clicked_cursor: Option<usize>,
    /// Controls of the last frame: anywhere else, the pointer drags the window.
    pub controls: Vec<(&'static str, Rect)>,
    /// The prompt floats over the desktop, without a backdrop of its own.
    pub floating: bool,
}

impl SecretPromptScene {
    #[must_use]
    pub fn new(req: SecretPromptRequest) -> Self {
        Self {
            req,
            started_at: Instant::now(),
            allow_unlocked: false,
            secret_input: Zeroizing::new(String::new()),
            refusal_reason: String::new(),
            error_text: String::new(),
            focused: Some("input_secret"),
            decision: None,
            tab_order: Vec::new(),
            last_clicked_cursor: None,
            controls: Vec::new(),
            floating: false,
        }
    }

    pub fn tick(&mut self) -> (f32, u64) {
        let elapsed = self.started_at.elapsed();
        if elapsed >= Duration::from_millis(ANTI_REFLEX_MS) {
            self.allow_unlocked = true;
        }
        let total = Duration::from_secs(self.req.timeout_seconds.max(1));
        let rem = total.saturating_sub(elapsed);
        let ratio = (rem.as_secs_f32() / total.as_secs_f32()).clamp(0.0, 1.0);
        let secs = rem
            .as_secs()
            .saturating_add(u64::from(rem.subsec_nanos() > 0));
        if rem.is_zero() && self.decision.is_none() {
            self.finish_deny("délai de saisie expiré (fail-closed)");
        }
        (ratio, secs)
    }

    pub fn validate_live(&mut self) {
        if self.secret_input.is_empty() {
            self.error_text.clear();
        } else if let Err(err) = validate_secret_value(&self.secret_input) {
            self.error_text = strip_unsafe_display_chars(&err.to_string());
        } else {
            self.error_text.clear();
        }
    }

    pub fn finish_deny(&mut self, reason: &str) {
        if self.decision.is_some() {
            return;
        }
        self.secret_input = Zeroizing::new(String::new());
        let r = if reason.is_empty() {
            self.refusal_reason.as_str()
        } else {
            reason
        };
        self.decision = Some(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: SecretPromptDecision::Deny,
            secret_value: String::new(),
            human_reason: truncate_utf8(&strip_unsafe_display_chars(r), MAX_REASON_BYTES),
        });
    }

    pub fn finish_submit(&mut self, save: bool) {
        if self.decision.is_some() || !self.allow_unlocked || self.secret_input.is_empty() {
            return;
        }
        self.validate_live();
        if !self.error_text.is_empty() {
            return;
        }
        let val = std::mem::take(&mut *self.secret_input);
        self.decision = Some(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: if save && self.req.allow_save {
                SecretPromptDecision::SaveAndUse
            } else {
                SecretPromptDecision::UseOnce
            },
            secret_value: val,
            human_reason: String::new(),
        });
    }

    pub fn build_3d(
        &self,
        time_secs: f32,
        ratio: f32,
        width: f32,
        height: f32,
    ) -> (Vec<DrawCall>, Vec3, Mat4, f32) {
        let mut draws = Vec::new();
        let cam_pos = Vec3::new(0.0, 0.0, PROMPT_CAM_Z);
        let view = Mat4::look_at(cam_pos, Vec3::ZERO, Vec3::UP);
        let aspect = (width / height.max(1.0)).max(0.5);
        let vp = Mat4::perspective(PROMPT_FOV_Y, aspect, 0.1, 60.0).mul(view);

        let px_w = CapsuleGeom::px_to_world(height);
        let orb_cy_px = (height * 0.11).clamp(52.0, 72.0);
        let orb_y = (height * 0.5 - orb_cy_px) * px_w;
        let bob = (time_secs * 1.4).sin() * 0.03;

        let cyan = hex_linear(0x67D9F4);
        let glacier = hex_linear(0xE2F7FF);
        let satin_ceramic = hex_linear(0xC4D2E0);
        let dark_titan = hex_linear(0x223042);

        if self.floating {
            draws.push(desktop_shadow(
                Vec3::new(0.0, orb_y - 0.04, 0.0),
                170.0 * px_w,
                (orb_cy_px - 4.0) * px_w,
            ));
        }

        // Brilliant-cut stone: its cold light reaches the ribs of the petals around it
        let shard_m = Mat4::translate(Vec3::new(0.0, orb_y + bob, 0.0))
            .mul(Mat4::rotate_y(time_secs * 0.65))
            .mul(Mat4::scale(Vec3::new(1.12, 1.18, 1.12)));
        draws.push(
            DrawCall::diamond_crystal(
                MeshId::SecretShard,
                shard_m,
                hex_linear(0xA6EEFF),
                cyan,
                0.78,
            )
            .with_point_light(cyan, 3.4, 2.8),
        );
        // Tight jewel-like core glint + whisper-soft outer aura so crystal facets stay razor-crisp
        for (size, strength, veil) in [(0.26_f32, 0.72_f32, 0.30_f32), (0.64, 0.22, 0.24)] {
            draws.push(DrawCall::soft_volumetric_aura(
                Mat4::translate(Vec3::new(0.0, orb_y, -0.05)).mul(Mat4::scale(Vec3::new(
                    size,
                    size,
                    size * 0.55,
                ))),
                cyan,
                strength,
                veil,
            ));
        }
        // Two petals of the vault, with their ribbed inner side, cradle the stone
        for side in [-1.0_f32, 1.0_f32] {
            let pm = Mat4::translate(Vec3::new(side * 0.36, orb_y - 0.04, -0.05))
                .mul(Mat4::rotate_y(side * 1.48))
                .mul(Mat4::rotate_x(0.32))
                .mul(Mat4::scale(Vec3::new(0.48, 0.48, 0.48)));
            draws.push(DrawCall::pbr(
                MeshId::VaultPetal,
                pm,
                satin_ceramic,
                0.56,
                0.40,
            ));
            draws.push(DrawCall::pbr(
                MeshId::VaultPetalLiner,
                pm,
                dark_titan,
                0.72,
                0.40,
            ));
        }
        // Graduated horological ring orbiting smoothly below the diamond
        let ring_m = Mat4::translate(Vec3::new(0.0, orb_y - 0.14, 0.0))
            .mul(Mat4::rotate_x(1.30))
            .mul(Mat4::scale(Vec3::new(0.68, 0.68, 0.68)));
        draws.push(DrawCall::countdown_ring(
            ring_m,
            hex_linear(0x1F3147),
            glacier,
            ratio,
            1.30,
        ));
        (draws, cam_pos, vp, 1.0)
    }

    pub fn build_hud(
        &mut self,
        text: &mut TextEngine,
        width: f32,
        height: f32,
        input: &UiInput,
        ratio: f32,
        secs: u64,
    ) -> (Vec<HudBatch>, bool) {
        let mut ui = UiFrame::new(text, input);
        let cx = width * 0.5;
        let compact = height < 560.0 || width < 620.0;
        let top_y = (height * 0.21).clamp(108.0, 132.0);
        let cw = (width - 52.0).clamp(420.0, 560.0);
        let ch = (height - top_y - 28.0).clamp(396.0, 428.0);
        let card = Rect::new(cx - cw * 0.5, top_y, cw, ch);

        if self.floating {
            ui.drop_shadow(card, 28.0);
        }
        ui.shadow(card, 28.0, 28.0, rgba_hex(palette::CYAN, 0.16));
        ui.frosted_panel(
            card,
            28.0,
            rgba_hex(0x0A1424, 0.78),
            rgba_hex(palette::CYAN, 0.52),
            1.3,
            0.80,
            0.985,
            0.55,
        );
        // Top thin progress hairline
        let bar_w = cw - 80.0;
        ui.glass_panel(
            Rect::new(card.x + 40.0, card.y + 11.0, bar_w, 2.5),
            1.25,
            rgba_hex(0x283A50, 0.55),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );
        ui.glass_panel(
            Rect::new(card.x + 40.0, card.y + 11.0, (bar_w * ratio).max(0.0), 2.5),
            1.25,
            rgba_hex(palette::CYAN, 0.92),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );

        let mut y = card.y + 22.0;
        let badge_txt = format!("{} · {secs} s", self.req.kind.label_fr());
        let badge_w = (ui.text_width(&badge_txt, FontStyle::Bold, 12.0) + 32.0).clamp(124.0, 224.0);
        ui.pill_badge(
            Rect::new(cx - badge_w * 0.5, y, badge_w, 24.0),
            &badge_txt,
            palette::GLACIER,
            0x163348,
            palette::CYAN,
        );
        y += 30.0;
        ui.text_centered(
            Rect::new(card.x + 20.0, y, cw - 40.0, 24.0),
            "Saisie aveugle d’un secret",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        y += 28.0;
        ui.text_block(
            Rect::new(card.x + 20.0, y, cw - 40.0, 22.0),
            &format!("{}  ·  ${}", self.req.secret_name, self.req.env_var),
            FontStyle::Bold,
            14.5,
            1,
            rgba_hex(palette::CYAN, 1.0),
        );
        y += 28.0;

        // High-contrast obsidian-slate command trough (>= 12.6 px Mono, 50-56 px height)
        let cmd_inner_w = (cw - 80.0).max(120.0);
        let one_line =
            ui.text_width(&self.req.command_preview, FontStyle::Mono, 13.4) <= cmd_inner_w;
        let cmd_sz = if one_line { 13.4 } else { 12.6 };
        let mut cmd_lines = ui.text.wrap(
            &self.req.command_preview,
            FontStyle::Mono,
            cmd_sz * input.scale,
            cmd_inner_w * input.scale,
        );
        if cmd_lines.len() > 2 {
            cmd_lines.truncate(2);
            if let Some(last) = cmd_lines.last_mut() {
                let cut = format!("{last} …");
                *last = ui.text.elide(
                    &cut,
                    FontStyle::Mono,
                    cmd_sz * input.scale,
                    cmd_inner_w * input.scale,
                );
            }
        }
        let cmd_lh = ui.whole(cmd_sz * 1.40);
        let cmd_h = (cmd_lines.len() as f32 * cmd_lh + 20.0).clamp(50.0, 56.0);
        let cmd_r = Rect::new(card.x + 26.0, y, cw - 52.0, cmd_h);
        ui.recessed_panel(
            cmd_r,
            12.0,
            rgba_hex(0x060C16, 0.94),
            rgba_hex(palette::CYAN, 0.50),
            1.2,
            0.88,
        );
        ui.glass_panel(
            Rect::new(
                cmd_r.x + 14.0,
                cmd_r.y + 1.2,
                (cmd_r.w - 28.0).max(4.0),
                1.0,
            ),
            0.5,
            rgba_hex(palette::GLACIER, 0.24),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );
        let mut cy_cmd = cmd_r.y + (cmd_r.h - cmd_lines.len() as f32 * cmd_lh) * 0.5;
        let cmd_multiline = cmd_lines.len() > 1;
        for line in &cmd_lines {
            let lr = Rect::new(cmd_r.x + 14.0, cy_cmd, cmd_r.w - 28.0, cmd_lh);
            if cmd_multiline {
                ui.text_left(lr, line, FontStyle::Mono, cmd_sz, rgba_hex(0xF8FCFF, 1.0));
            } else {
                ui.text_centered(lr, line, FontStyle::Mono, cmd_sz, rgba_hex(0xF8FCFF, 1.0));
            }
            cy_cmd += cmd_lh;
        }
        y += cmd_h + 10.0;

        let reason_r = Rect::new(card.x + 26.0, y, cw - 52.0, 36.0);
        ui.glass_panel(
            reason_r,
            16.0,
            rgba_hex(0x362412, 0.86),
            rgba_hex(palette::AMBER, 0.68),
            1.05,
            0.35,
        );
        ui.text_block(
            Rect::new(reason_r.x + 14.0, reason_r.y, reason_r.w - 28.0, reason_r.h),
            &format!("Motif non vérifié : {}", self.req.reason_unverified),
            FontStyle::Regular,
            12.2,
            1,
            rgba_hex(0xFFF0D4, 1.0),
        );
        y += 46.0;

        let (hint, hint_hex) = if self.error_text.is_empty() {
            (
                "Valeur masquée (Ctrl+V pour coller · effacée au refus)",
                palette::TEXT_SECONDARY,
            )
        } else {
            (self.error_text.as_str(), 0xFF9E94)
        };
        ui.text_elided(
            card.x + 28.0,
            y,
            cw - 56.0,
            hint,
            FontStyle::Bold,
            12.2,
            rgba_hex(hint_hex, 1.0),
        );
        y += 20.0;
        ui.text_input(
            "input_secret",
            Rect::new(card.x + 26.0, y, cw - 52.0, 38.0),
            &self.secret_input,
            "Clé API, jeton ou mot de passe",
            true,
            None,
        );

        let refusal_h = if compact { 30.0 } else { 34.0 };
        let refusal_y = card.y + card.h - refusal_h - 14.0;
        let by = refusal_y - 48.0;
        let can_ok =
            self.allow_unlocked && !self.secret_input.is_empty() && self.error_text.is_empty();
        let inner_bw = cw - 52.0;
        let gap = 10.0;
        let w1 = (inner_bw - gap * 2.0) * 0.30;
        let w2 = (inner_bw - gap * 2.0) * 0.38;
        let w3 = inner_bw - gap * 2.0 - w1 - w2;
        if ui.button_smoked_glass(
            "btn_once",
            Rect::new(card.x + 26.0, by, w1, 38.0),
            "Utiliser une fois",
            !can_ok || !self.req.allow_use_once,
        ) {
            self.finish_submit(false);
        }
        if ui.button_primary(
            "btn_save",
            Rect::new(card.x + 26.0 + w1 + gap, by, w2, 38.0),
            "Enregistrer & utiliser",
            !can_ok || !self.req.allow_save,
            false,
        ) {
            self.finish_submit(true);
        }
        if ui.button_primary(
            "btn_deny",
            Rect::new(card.x + 26.0 + w1 + w2 + gap * 2.0, by, w3, 38.0),
            "Refuser",
            false,
            true,
        ) {
            self.finish_deny("");
        }
        let ref_r = Rect::new(card.x + 26.0, refusal_y, cw - 52.0, refusal_h);
        if self.floating {
            ui.glass_panel(
                ref_r,
                11.0,
                rgba_hex(0x08101D, 0.92),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
        }
        ui.text_input(
            "input_refusal",
            ref_r,
            &self.refusal_reason,
            "Motif du refus (facultatif) · Échap",
            false,
            Some("Esc"),
        );

        if let Some(cid) = ui.clicked_id {
            self.focused = Some(cid);
        }
        self.last_clicked_cursor = ui.clicked_text_cursor;
        self.controls = ui.hits.iter().map(|h| (h.id, h.rect)).collect();
        self.tab_order = ui.tab_order;
        (ui.batches, ui.any_hovered)
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.focused {
            Some("input_secret") => Some(&mut self.secret_input),
            Some("input_refusal") => Some(&mut self.refusal_reason),
            _ => None,
        }
    }

    pub fn activate_focused(&mut self) {
        match self.focused {
            Some("btn_once") => self.finish_submit(false),
            Some("btn_save") | Some("input_secret") => self.finish_submit(self.req.allow_save),
            Some("btn_deny") | Some("input_refusal") | None => self.finish_deny(""),
            _ => {}
        }
    }
}

pub struct SshHostPromptScene {
    pub req: SshHostPromptRequest,
    pub started_at: Instant,
    pub allow_unlocked: bool,
    pub env_idx: usize,
    pub user: String,
    pub host: String,
    pub port: String,
    pub identity: String,
    pub password: Zeroizing<String>,
    pub refusal_reason: String,
    pub error_text: String,
    pub focused: Option<&'static str>,
    pub decision: Option<SshHostPromptResponse>,
    pub tab_order: Vec<&'static str>,
    pub last_clicked_cursor: Option<usize>,
    /// Controls of the last frame: anywhere else, the pointer drags the window.
    pub controls: Vec<(&'static str, Rect)>,
    /// The prompt floats over the desktop, without a backdrop of its own.
    pub floating: bool,
}

impl SshHostPromptScene {
    #[must_use]
    pub fn new(req: SshHostPromptRequest) -> Self {
        let (u, h, p) = malo_core::ssh_ops::split_ssh_target(&req.suggested_target);
        let user = u.unwrap_or("").to_owned();
        let host = h.to_owned();
        let port = p.unwrap_or("").to_owned();
        let env_idx = match req.suggested_env {
            Environment::Dev => 0,
            Environment::Staging => 1,
            Environment::Prod => 2,
        };
        Self {
            req,
            started_at: Instant::now(),
            allow_unlocked: false,
            env_idx,
            user,
            host,
            port,
            identity: String::new(),
            password: Zeroizing::new(String::new()),
            refusal_reason: String::new(),
            error_text: String::new(),
            focused: Some("btn_deny"),
            decision: None,
            tab_order: Vec::new(),
            last_clicked_cursor: None,
            controls: Vec::new(),
            floating: false,
        }
    }

    pub fn tick(&mut self) -> (f32, u64) {
        let elapsed = self.started_at.elapsed();
        if elapsed >= Duration::from_millis(ANTI_REFLEX_MS) {
            self.allow_unlocked = true;
        }
        let total = Duration::from_secs(self.req.timeout_seconds.max(1));
        let rem = total.saturating_sub(elapsed);
        let ratio = (rem.as_secs_f32() / total.as_secs_f32()).clamp(0.0, 1.0);
        let secs = rem
            .as_secs()
            .saturating_add(u64::from(rem.subsec_nanos() > 0));
        if rem.is_zero() && self.decision.is_none() {
            self.finish_deny("délai expiré (fail-closed)");
        }
        (ratio, secs)
    }

    pub fn validate(&mut self) -> Option<(String, Option<String>)> {
        let target = match build_ssh_target_from_parts(&self.user, &self.host, &self.port) {
            Ok(t) => t,
            Err(e) => {
                self.error_text = strip_unsafe_display_chars(&e.to_string());
                return None;
            }
        };
        let id = self.identity.trim();
        let identity_file = if id.is_empty() {
            None
        } else if let Err(e) = validate_ssh_identity_file(id) {
            self.error_text = strip_unsafe_display_chars(&e.to_string());
            return None;
        } else {
            Some(id.to_owned())
        };
        if !self.password.is_empty()
            && let Err(e) = validate_secret_value(&self.password)
        {
            self.error_text = strip_unsafe_display_chars(&e.to_string());
            return None;
        }
        self.error_text.clear();
        Some((target, identity_file))
    }

    pub fn finish_deny(&mut self, reason: &str) {
        if self.decision.is_some() {
            return;
        }
        self.password = Zeroizing::new(String::new());
        let r = if reason.is_empty() {
            self.refusal_reason.as_str()
        } else {
            reason
        };
        self.decision = Some(SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: SshHostPromptDecision::Deny,
            alias: self.req.alias.clone(),
            environment: self.req.suggested_env,
            target: String::new(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: truncate_utf8(&strip_unsafe_display_chars(r), MAX_REASON_BYTES),
        });
    }

    pub fn finish_save(&mut self) {
        if self.decision.is_some() || !self.allow_unlocked {
            return;
        }
        let Some((target, identity_file)) = self.validate() else {
            return;
        };
        let env = crate::backend::index_to_env(self.env_idx);
        let pwd = std::mem::take(&mut *self.password);
        self.decision = Some(SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: self.req.id.clone(),
            nonce: self.req.nonce.clone(),
            decision: SshHostPromptDecision::SaveHost,
            alias: self.req.alias.clone(),
            environment: env,
            target,
            identity_file,
            ssh_password: pwd,
            human_reason: String::new(),
        });
    }

    pub fn build_3d(
        &self,
        time_secs: f32,
        ratio: f32,
        width: f32,
        height: f32,
    ) -> (Vec<DrawCall>, Vec3, Mat4, f32) {
        let mut draws = Vec::new();
        let cam_pos = Vec3::new(0.0, 0.0, PROMPT_CAM_Z);
        let view = Mat4::look_at(cam_pos, Vec3::ZERO, Vec3::UP);
        let aspect = (width / height.max(1.0)).max(0.5);
        let vp = Mat4::perspective(PROMPT_FOV_Y, aspect, 0.1, 60.0).mul(view);

        let px_w = CapsuleGeom::px_to_world(height);
        let node_cy_px = (height * 0.11).clamp(52.0, 74.0);
        let node_y = (height * 0.5 - node_cy_px) * px_w;

        if self.floating {
            draws.push(desktop_shadow(
                Vec3::new(0.0, node_y, 0.0),
                180.0 * px_w,
                (node_cy_px - 4.0) * px_w,
            ));
        }

        let col = match self.env_idx {
            1 => hex_linear(0xF2B86B),
            2 => hex_linear(0xE86A60),
            _ => hex_linear(0x67D9F4),
        };
        let m = Mat4::translate(Vec3::new(0.0, node_y, 0.0))
            .mul(Mat4::rotate_x(0.22))
            .mul(Mat4::rotate_y((time_secs * 0.45).sin() * 0.30))
            .mul(Mat4::scale(Vec3::new(1.18, 1.18, 1.18)));
        draws.push(
            DrawCall::pbr(MeshId::SshCapsule, m, hex_linear(0xD4E2F0), 0.88, 0.26)
                .with_emissive_tint(col, 0.02)
                .with_hover(2.0),
        );
        // Status lens set in the recessed deck of the disc, lit in the colour of the environment
        let deck = m.mul(Mat4::translate(Vec3::new(0.0, 0.082, 0.0)));
        draws.push(DrawCall::glass(MeshId::SshLid, deck, col, 0.48, col, 0.96));
        draws.push(
            DrawCall::soft_volumetric_aura(
                deck.mul(Mat4::scale(Vec3::new(0.38, 0.09, 0.38))),
                col,
                0.72,
                0.40,
            )
            .with_sort_bias(-0.05),
        );
        // Delicate blown crystal optical bubble with integrated rim reflection
        let bubble_rim = match self.env_idx {
            1 => hex_linear(0xE8C994),
            2 => hex_linear(0xDF918A),
            _ => hex_linear(0xA6D8EC),
        };
        draws.push(
            DrawCall::blown_glass_bubble(
                MeshId::Sphere,
                Mat4::translate(Vec3::new(0.0, node_y, 0.0))
                    .mul(Mat4::scale(Vec3::new(1.16, 0.76, 1.16))),
                hex_linear(0x0E2236),
                bubble_rim,
                0.28,
            )
            .with_sort_bias(-0.3),
        );
        if self.env_idx == 2 {
            let sm = Mat4::translate(Vec3::new(0.0, node_y, 0.0))
                .mul(Mat4::scale(Vec3::new(0.78, 0.78, 0.78)));
            draws.push(
                DrawCall::thick_glass(
                    MeshId::ProdShieldGlass,
                    sm,
                    hex_linear(0x6A1D24),
                    0.26,
                    col,
                    0.78,
                )
                .with_sort_bias(-0.4),
            );
        }
        // Subtle 3D orbital horological collar hugging the chassis base (integrated, not a flat wire)
        let ring_accent = match self.env_idx {
            1 => hex_linear(0xD6A868),
            2 => hex_linear(0xD46E66),
            _ => hex_linear(0x88C6DE),
        };
        let rm = Mat4::translate(Vec3::new(0.0, node_y - 0.12, 0.0))
            .mul(Mat4::rotate_x(1.22))
            .mul(Mat4::scale(Vec3::new(0.74, 0.74, 0.74)));
        draws.push(DrawCall::countdown_ring(
            rm,
            hex_linear(0x1B2B3E),
            ring_accent,
            ratio,
            0.42,
        ));
        (
            draws,
            cam_pos,
            vp,
            if self.env_idx == 2 { 2.0 } else { 1.0 },
        )
    }

    pub fn build_hud(
        &mut self,
        text: &mut TextEngine,
        width: f32,
        height: f32,
        input: &UiInput,
        ratio: f32,
        secs: u64,
    ) -> (Vec<HudBatch>, bool) {
        let mut ui = UiFrame::new(text, input);
        let cx = width * 0.5;
        let compact = height < 560.0 || width < 620.0;
        let top_y = (height * 0.21).clamp(112.0, 140.0);
        let cw = (width - 52.0).clamp(440.0, 590.0);
        let ch = (height - top_y - 28.0).clamp(408.0, 434.0);
        let card = Rect::new(cx - cw * 0.5, top_y, cw, ch);
        let accent = match self.env_idx {
            1 => palette::AMBER,
            2 => palette::CORAL,
            _ => palette::CYAN,
        };
        if self.floating {
            ui.drop_shadow(card, 26.0);
        }
        ui.shadow(card, 26.0, 26.0, rgba_hex(accent, 0.18));
        ui.frosted_panel(
            card,
            26.0,
            rgba_hex(0x0A1424, 0.78),
            rgba_hex(accent, 0.58),
            1.3,
            0.80,
            0.985,
            0.55,
        );
        let bar_w = cw - 76.0;
        ui.glass_panel(
            Rect::new(card.x + 38.0, card.y + 11.0, bar_w, 2.5),
            1.25,
            rgba_hex(0x283A50, 0.55),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );
        ui.glass_panel(
            Rect::new(card.x + 38.0, card.y + 11.0, (bar_w * ratio).max(0.0), 2.5),
            1.25,
            rgba_hex(accent, 0.92),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );

        ui.text_block(
            Rect::new(card.x + 20.0, card.y + 20.0, cw - 40.0, 24.0),
            &format!("Nouvel hôte SSH · {}  ({secs} s)", self.req.alias),
            FontStyle::Bold,
            17.5,
            1,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        ui.text_block(
            Rect::new(card.x + 28.0, card.y + 47.0, cw - 56.0, 20.0),
            &format!("En attente : {}", self.req.command_preview),
            FontStyle::Mono,
            12.2,
            1,
            rgba_hex(palette::TEXT_SECONDARY, 0.98),
        );

        if let Some(sel) = ui.segmented_3(
            ["env_0", "env_1", "env_2"],
            Rect::new(card.x + 28.0, card.y + 74.0, cw - 56.0, 34.0),
            ["dev", "staging", "prod"],
            self.env_idx,
        ) {
            self.env_idx = sel;
        }
        let mut y = card.y + 118.0;
        if self.env_idx == 2 {
            ui.text_centered(
                Rect::new(card.x + 24.0, y, cw - 48.0, 20.0),
                "Production : l’enregistrement n’autorise aucune commande.",
                FontStyle::Bold,
                12.2,
                rgba_hex(0xFFB4AC, 1.0),
            );
            y += 24.0;
        }
        let x0 = card.x + 26.0;
        let fw = cw - 52.0;
        let w_user = fw * 0.27;
        let w_port = 72.0;
        let w_host = fw - w_user - w_port - 16.0;
        let lbl_col = rgba_hex(palette::TEXT_SECONDARY, 0.96);
        ui.text_raw(x0, y, "Utilisateur", FontStyle::Bold, 12.2, lbl_col);
        ui.text_raw(
            x0 + w_user + 8.0,
            y,
            "Hôte / Adresse",
            FontStyle::Bold,
            12.2,
            lbl_col,
        );
        ui.text_raw(
            x0 + w_user + w_host + 16.0,
            y,
            "Port",
            FontStyle::Bold,
            12.2,
            lbl_col,
        );
        y += 18.0;
        ui.text_input(
            "ssh_user",
            Rect::new(x0, y, w_user, 36.0),
            &self.user,
            "deploy",
            false,
            None,
        );
        ui.text_input(
            "ssh_host",
            Rect::new(x0 + w_user + 8.0, y, w_host, 36.0),
            &self.host,
            "10.0.0.9",
            false,
            None,
        );
        ui.text_input(
            "ssh_port",
            Rect::new(x0 + w_user + w_host + 16.0, y, w_port, 36.0),
            &self.port,
            "22",
            false,
            None,
        );
        y += 48.0;
        let hw = (fw - 10.0) * 0.5;
        ui.text_raw(
            x0,
            y,
            "Clé SSH (-i, optionnel)",
            FontStyle::Bold,
            12.2,
            lbl_col,
        );
        ui.text_raw(
            x0 + hw + 10.0,
            y,
            "Mot de passe SSH (coffre)",
            FontStyle::Bold,
            12.2,
            lbl_col,
        );
        y += 18.0;
        ui.text_input(
            "ssh_key",
            Rect::new(x0, y, hw, 36.0),
            &self.identity,
            "~/.ssh/id_ed25519",
            false,
            None,
        );
        ui.text_input(
            "ssh_pwd",
            Rect::new(x0 + hw + 10.0, y, hw, 36.0),
            &self.password,
            "Chiffré coffre",
            true,
            None,
        );
        y += 44.0;
        if !self.error_text.is_empty() {
            ui.text_elided(
                x0 + 2.0,
                y,
                fw - 4.0,
                &self.error_text,
                FontStyle::Bold,
                12.2,
                rgba_hex(0xFF9E94, 1.0),
            );
        }
        let refusal_h = if compact { 30.0 } else { 34.0 };
        let refusal_y = card.y + card.h - refusal_h - 14.0;
        let by = refusal_y - 48.0;
        let ok_enabled = self.allow_unlocked && !self.host.trim().is_empty();
        let bw = ((fw - 16.0) * 0.5).min(192.0);
        let save_clicked = if ok_enabled {
            ui.button_primary(
                "btn_save",
                Rect::new(cx - bw - 8.0, by, bw, 38.0),
                "Enregistrer l’hôte",
                false,
                false,
            )
        } else {
            ui.button_smoked_glass(
                "btn_save",
                Rect::new(cx - bw - 8.0, by, bw, 38.0),
                "Enregistrer l’hôte",
                true,
            )
        };
        if save_clicked {
            self.finish_save();
        }
        if ui.button_primary(
            "btn_deny",
            Rect::new(cx + 8.0, by, bw, 38.0),
            "Refuser (défaut)",
            false,
            true,
        ) {
            self.finish_deny("");
        }
        let ref_r = Rect::new(x0, refusal_y, fw, refusal_h);
        if self.floating {
            ui.glass_panel(
                ref_r,
                11.0,
                rgba_hex(0x08101D, 0.92),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
        }
        ui.text_input(
            "input_refusal",
            ref_r,
            &self.refusal_reason,
            "Motif du refus (facultatif) · Échap",
            false,
            Some("Esc"),
        );

        if let Some(cid) = ui.clicked_id {
            self.focused = Some(cid);
        }
        self.last_clicked_cursor = ui.clicked_text_cursor;
        self.controls = ui.hits.iter().map(|h| (h.id, h.rect)).collect();
        self.tab_order = ui.tab_order;
        (ui.batches, ui.any_hovered)
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.focused {
            Some("ssh_user") => Some(&mut self.user),
            Some("ssh_host") => Some(&mut self.host),
            Some("ssh_port") => Some(&mut self.port),
            Some("ssh_key") => Some(&mut self.identity),
            Some("ssh_pwd") => Some(&mut self.password),
            Some("input_refusal") => Some(&mut self.refusal_reason),
            _ => None,
        }
    }

    pub fn activate_focused(&mut self) {
        match self.focused {
            Some("btn_save") => self.finish_save(),
            Some("btn_deny") | Some("input_refusal") | None => self.finish_deny(""),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn rects_intersect(a: Rect, b: Rect) -> bool {
        a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y
    }

    fn control_rect(controls: &[(&'static str, Rect)], id: &str) -> Result<Rect, String> {
        controls
            .iter()
            .find(|(cid, _)| *cid == id)
            .map(|(_, r)| *r)
            .ok_or_else(|| format!("missing control `{id}`"))
    }

    #[test]
    fn critical_switches_clear_lower_bolts_and_buttons_without_truncation() -> TestResult {
        let req = crate::popup::demo_popup_request()?;
        let mut text = TextEngine::new();
        let input = UiInput {
            mouse_x: -10.0,
            mouse_y: -10.0,
            mouse_down: false,
            mouse_clicked: false,
            scroll_y: 0.0,
            scale: 1.0,
            focused_id: Some("btn_deny"),
            cursor_char: 0,
            select_all: false,
            time_secs: 1.4,
        };

        for (w, h) in [(760.0_f32, 720.0_f32), (760.0, 660.0), (560.0, 500.0)] {
            // Case 1: dev critical request with BOTH "Jusqu'au reboot" and "Dev (60 s)" side by side.
            let mut scene = ApprovalScene::new(req.clone());
            scene.floating = true;
            let _ = scene.build_hud(&mut text, w, h, &input, 0.75, 180);

            let has_opt = scene.req.can_remember_dev() || scene.req.allow_until_reboot;
            let geom = CapsuleGeom::compute(w, h, true, has_opt);
            let r = geom.radius_px;
            let bolt_w = (0.73 - 0.514) * r;
            let bolt_y = geom.cy + 0.433 * r;
            let bolt_h = (0.651 - 0.433) * r;
            let left_bolt = Rect::new(geom.cx - 0.73 * r, bolt_y, bolt_w, bolt_h);
            let right_bolt = Rect::new(geom.cx + 0.514 * r, bolt_y, bolt_w, bolt_h);

            let sw_ack = control_rect(&scene.controls, "sw_ack")?;
            let sw_reboot = control_rect(&scene.controls, "sw_reboot")?;
            let sw_rem = control_rect(&scene.controls, "sw_rem")?;
            let btn_allow = control_rect(&scene.controls, "btn_allow")?;
            let btn_deny = control_rect(&scene.controls, "btn_deny")?;

            for (name, sw) in [
                ("sw_ack", sw_ack),
                ("sw_reboot", sw_reboot),
                ("sw_rem", sw_rem),
            ] {
                assert!(
                    !rects_intersect(sw, left_bolt) && !rects_intersect(sw, right_bolt),
                    "{w}x{h}: {name} {sw:?} overlaps lower 3D C-clamp bolts ({left_bolt:?}, {right_bolt:?})"
                );
            }
            assert!(
                sw_ack.y > geom.cy + 0.651 * r,
                "{w}x{h}: sw_ack top ({}) should sit strictly below lower bolt band ({})",
                sw_ack.y,
                geom.cy + 0.651 * r
            );
            assert!(
                !rects_intersect(sw_reboot, sw_rem),
                "{w}x{h}: sw_reboot {sw_reboot:?} overlaps sw_rem {sw_rem:?}"
            );
            let reboot_label_w = text.measure("Jusqu’au reboot", FontStyle::Regular, 12.2);
            let rem_label_w = text.measure("Dev (60 s)", FontStyle::Regular, 12.2);
            assert!(
                sw_ack.w >= 280.0
                    && sw_reboot.w >= reboot_label_w + 64.0
                    && sw_rem.w >= rem_label_w + 64.0,
                "{w}x{h}: switch widths ({}, {}, {}) too narrow for full French labels",
                sw_ack.w,
                sw_reboot.w,
                sw_rem.w
            );
            assert!(
                sw_ack.y + sw_ack.h < sw_reboot.y && sw_ack.y + sw_ack.h < sw_rem.y,
                "{w}x{h}: sw_ack overlaps second switch row"
            );
            assert!(
                sw_reboot.y + sw_reboot.h + 10.0 <= btn_allow.y
                    && sw_rem.y + sw_rem.h + 10.0 <= btn_deny.y,
                "{w}x{h}: second switch row bottom ({}) does not leave >= 10 px gap above buttons ({}, {})",
                sw_rem.y + sw_rem.h,
                btn_allow.y,
                btn_deny.y
            );

            // Case 2: prod/critical request without dev-remember (full-width "Jusqu'au redémarrage du PC").
            let mut prod_req = req.clone();
            prod_req.kind = ApprovalKind::ProdSshExec;
            prod_req.action = "ssh [prod]".to_owned();
            prod_req.allow_until_reboot = true;
            let mut prod_scene = ApprovalScene::new(prod_req);
            prod_scene.floating = true;
            let _ = prod_scene.build_hud(&mut text, w, h, &input, 0.75, 180);
            let prod_reboot = control_rect(&prod_scene.controls, "sw_reboot")?;
            let full_reboot_w =
                text.measure("Jusqu’au redémarrage du PC", FontStyle::Regular, 12.2);
            assert!(
                prod_reboot.w >= 280.0 && prod_reboot.w >= full_reboot_w + 64.0,
                "{w}x{h}: prod sw_reboot width ({}) too narrow for full French label",
                prod_reboot.w
            );
        }
        Ok(())
    }
}
