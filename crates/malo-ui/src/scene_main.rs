//! Main 3D spatial workspace for Malo — Direction C « Chambre Holographique ».
//! Every screen inhabits the same continuous architectural gallery with smooth camera
//! fly-throughs, sculpted multi-layer 3D objects, clickable 3D portals/SSH nodes/audit ribbon,
//! true visionOS frosted-glass layered decks, full SSH host editing, and responsive `860×620` UX.

use std::f32::consts::{FRAC_PI_2, PI, TAU};
use std::time::Instant;

use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use zeroize::Zeroizing;

use crate::backend::{FindingView, HostView, MaloBackend, Snapshot, ToastKind, toast_kind_for};
use crate::engine::math::{
    Mat4, Vec2, Vec3, hex_linear, project_to_screen, smooth_lerp, smooth_vec3,
};
use crate::engine::mesh::{MeshData, bezier_tube};
use crate::engine::renderer::{DrawCall, HudBatch, MeshId};
use crate::engine::text::{FontStyle, TextEngine};
use crate::ui_canvas::{IconKind, Rect, UiFrame, UiInput, palette, rgba_hex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    Home,
    Files,
    Ssh,
    Grants,
    Vault,
    Gov,
    Audit,
    Settings,
}

#[derive(Clone, Debug)]
enum ConfirmAction {
    RemoveRule { kind: &'static str, index: usize },
    RemoveHost { index: usize },
    RemoveSecret { name: String },
    RevokeGrant { id: String },
    ApplyLevel { level: u8 },
}

pub enum DemoRequest {
    Approval,
    Secret,
    SshHost,
}

pub struct MainScene {
    pub backend: MaloBackend,
    pub snap: Snapshot,
    pub domain: Domain,
    pub cam_eye: Vec3,
    pub cam_target: Vec3,
    pub orbit_yaw: f32,
    pub orbit_pitch: f32,
    pub exploded: bool,
    explode_anim: f32,
    vault_open_anim: f32,
    files_slide_anim: f32,
    pub hover_domain: Option<Domain>,
    pub scroll_y: f32,
    pub max_scroll: f32,
    pub focused: Option<&'static str>,
    pub tab_order: Vec<&'static str>,
    pub last_clicked_cursor: Option<usize>,

    // Toast feedback
    pub toast: Option<(String, ToastKind, Instant)>,
    // Confirm modal
    confirm: Option<(String, String, ConfirmAction)>,
    // Pending demo popup launch requested by UI button
    pub pending_demo: Option<DemoRequest>,

    // Interactive fields
    pub guard_search: String,
    pub new_rule_value: String,
    pub new_rule_label: String,
    pub new_rule_glob: bool,
    pub new_rule_strict: bool,
    pub rule_test_path: String,
    pub rule_test_write: bool,
    pub rule_test_verdict: String,
    pub rule_test_status: u8,

    pub ssh_search: String,
    pub editing_host_idx: Option<usize>,
    pub editing_host_has_pwd: bool,
    pub selected_ssh_alias: Option<String>,
    pub new_host_alias: String,
    pub new_host_env: usize,
    pub new_host_user: String,
    pub new_host_addr: String,
    pub new_host_port: String,
    pub new_host_id: String,
    pub new_host_pwd: Zeroizing<String>,
    pub sim_alias: String,
    pub sim_cmd: String,
    pub sim_result: String,
    pub sim_blocked: bool,

    pub vault_search: String,
    pub new_sec_name: String,
    pub new_sec_kind: usize,
    pub new_sec_env: String,
    pub new_sec_desc: String,
    pub new_sec_val: Zeroizing<String>,

    pub repo_path: String,
    pub init_strict: bool,
    pub gov_summary: String,
    pub gov_level: u8,
    pub findings: Vec<FindingView>,

    pub audit_search: String,
    pub timeout_input: String,
    pub sudo_secret_input: String,
    pub preview_level: u8,
    pub level_preview_text: String,

    // Projected screen anchors for clickable 3D portals, SSH constellation nodes & audit ribbon
    portal_hits: Vec<(Domain, Vec2, f32)>,
    ssh_node_hits: Vec<(String, String, Vec2, f32)>,
    dev_gauge_anchor: Option<Vec2>,
    ribbon_anchors: Vec<Vec2>,
}

impl MainScene {
    #[must_use]
    pub fn new(backend: MaloBackend) -> Self {
        let snap = backend.snapshot();
        let preview_level = snap.security_level;
        let level_preview_text = backend.preview_level(preview_level);
        let timeout_input = snap.timeout_str.clone();
        let sudo_secret_input = snap.sudo_secret_name.clone();
        let toast = backend
            .initial_alert
            .clone()
            .map(|m| (m, ToastKind::Error, Instant::now()));
        Self {
            backend,
            snap,
            domain: Domain::Home,
            cam_eye: Vec3::new(0.0, 0.70, 7.55),
            cam_target: Vec3::new(0.0, 0.08, 0.0),
            orbit_yaw: 0.0,
            orbit_pitch: 0.0,
            exploded: false,
            explode_anim: 0.0,
            vault_open_anim: 0.27,
            files_slide_anim: 0.0,
            hover_domain: None,
            scroll_y: 0.0,
            max_scroll: 0.0,
            focused: None,
            tab_order: Vec::new(),
            last_clicked_cursor: None,
            toast,
            confirm: None,
            pending_demo: None,
            guard_search: String::new(),
            new_rule_value: String::new(),
            new_rule_label: String::new(),
            new_rule_glob: false,
            new_rule_strict: true,
            rule_test_path: String::new(),
            rule_test_write: false,
            rule_test_verdict: String::new(),
            rule_test_status: 0,
            ssh_search: String::new(),
            editing_host_idx: None,
            editing_host_has_pwd: false,
            selected_ssh_alias: None,
            new_host_alias: String::new(),
            new_host_env: 0,
            new_host_user: String::new(),
            new_host_addr: String::new(),
            new_host_port: String::new(),
            new_host_id: String::new(),
            new_host_pwd: Zeroizing::new(String::new()),
            sim_alias: String::new(),
            sim_cmd: String::new(),
            sim_result: String::new(),
            sim_blocked: false,
            vault_search: String::new(),
            new_sec_name: String::new(),
            new_sec_kind: 0,
            new_sec_env: String::new(),
            new_sec_desc: String::new(),
            new_sec_val: Zeroizing::new(String::new()),
            repo_path: ".".to_owned(),
            init_strict: false,
            gov_summary: String::new(),
            gov_level: 0,
            findings: Vec::new(),
            audit_search: String::new(),
            timeout_input,
            sudo_secret_input,
            preview_level,
            level_preview_text,
            portal_hits: Vec::new(),
            ssh_node_hits: Vec::new(),
            dev_gauge_anchor: None,
            ribbon_anchors: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn open_demo_confirm(&mut self) {
        self.confirm = Some((
            "Retirer cet hôte SSH ?".to_owned(),
            "L’hôte « prod-api » (ops@prod.example.test:22) sera retiré de la configuration."
                .to_owned(),
            ConfirmAction::RemoveHost { index: 2 },
        ));
    }

    pub fn switch_domain(&mut self, next: Domain) {
        if self.domain != next {
            self.new_sec_val = Zeroizing::new(String::new());
            self.new_host_pwd = Zeroizing::new(String::new());
            self.domain = next;
            self.scroll_y = 0.0;
            self.max_scroll = 0.0;
            self.focused = None;
            if next == Domain::Grants {
                self.backend.refresh_grants();
            }
        }
    }

    pub fn wipe_secrets(&mut self) {
        self.new_sec_val = Zeroizing::new(String::new());
        self.new_host_pwd = Zeroizing::new(String::new());
    }

    pub fn flash(&mut self, msg: String) {
        let kind = toast_kind_for(&msg);
        self.toast = Some((msg, kind, Instant::now()));
    }

    pub fn select_ssh_host_by_alias(&mut self, alias: &str) {
        self.selected_ssh_alias = Some(alias.to_owned());
        alias.clone_into(&mut self.sim_alias);
        if let Some(hv) = self.snap.hosts.iter().find(|h| h.alias == alias).cloned() {
            self.begin_edit_host(&hv);
        }
    }

    fn begin_edit_host(&mut self, h: &HostView) {
        self.editing_host_idx = Some(h.index);
        self.editing_host_has_pwd = h.has_password;
        self.selected_ssh_alias = Some(h.alias.clone());
        self.sim_alias.clone_from(&h.alias);
        self.new_host_alias.clone_from(&h.alias);
        self.new_host_env = match h.environment.as_str() {
            "staging" => 1,
            "prod" => 2,
            _ => 0,
        };
        self.new_host_user.clone_from(&h.user);
        self.new_host_addr.clone_from(&h.addr);
        self.new_host_port.clone_from(&h.port);
        self.new_host_id.clone_from(&h.identity_file);
        self.new_host_pwd = Zeroizing::new(String::new());
    }

    fn cancel_edit_host(&mut self) {
        self.editing_host_idx = None;
        self.editing_host_has_pwd = false;
        self.new_host_alias.clear();
        self.new_host_env = 0;
        self.new_host_user.clear();
        self.new_host_addr.clear();
        self.new_host_port.clear();
        self.new_host_id.clear();
        self.new_host_pwd = Zeroizing::new(String::new());
    }

    pub fn notify_approval_demo(&mut self, dec: ApprovalDecision, reason: &str) {
        let lbl = match dec {
            ApprovalDecision::Deny => "Refusé",
            ApprovalDecision::AllowOnce => "Autorisé une fois",
            ApprovalDecision::AllowTtl => "Autorisé temporairement",
            ApprovalDecision::RememberDev => "Accord dev simulé (non enregistré)",
        };
        let tail = if reason.is_empty() {
            String::new()
        } else {
            format!(" ({reason})")
        };
        self.flash(format!(
            "Simulation : {lbl}{tail} · aucune exécution réelle."
        ));
    }

    pub fn notify_secret_demo(&mut self, dec: SecretPromptDecision, reason: &str) {
        let lbl = match dec {
            SecretPromptDecision::Deny => "Refusé",
            SecretPromptDecision::UseOnce => "Utilisé une fois (non enregistré)",
            SecretPromptDecision::SaveAndUse => "Enregistré & prêt à l'injection aveugle",
        };
        let tail = if reason.is_empty() {
            String::new()
        } else {
            format!(" ({reason})")
        };
        self.flash(format!("Simulation secret : {lbl}{tail}."));
    }

    pub fn notify_ssh_demo(&mut self, dec: SshHostPromptDecision, alias: &str) {
        let lbl = match dec {
            SshHostPromptDecision::Deny => "Refusé",
            SshHostPromptDecision::SaveHost => "Enregistrement simulé (non persisté)",
        };
        self.flash(format!("Simulation hôte '{alias}' : {lbl}."));
    }

    pub fn refresh_snap(&mut self) {
        self.snap = self.backend.snapshot();
    }

    pub fn is_animating(&self) -> bool {
        let (target_eye, target_tgt) = self.desired_camera();
        let cam_moving = (self.cam_eye - target_eye).length() > 0.015
            || (self.cam_target - target_tgt).length() > 0.015;
        let vault_target = if self.domain == Domain::Vault {
            1.0
        } else if self.hover_domain == Some(Domain::Vault) {
            0.40
        } else {
            0.27
        };
        let files_target = if self.domain == Domain::Files {
            0.78
        } else if self.hover_domain == Some(Domain::Files) {
            0.42
        } else {
            0.0
        };
        let exp_target = if self.exploded { 1.0 } else { 0.0 };
        cam_moving
            || (self.vault_open_anim - vault_target).abs() > 0.005
            || (self.files_slide_anim - files_target).abs() > 0.005
            || (self.explode_anim - exp_target).abs() > 0.005
            || self.toast.is_some()
            || self.domain == Domain::Home
            || self.domain == Domain::Vault
            || self.domain == Domain::Ssh
    }

    fn desired_camera(&self) -> (Vec3, Vec3) {
        let (base_eye, base_tgt) = match self.domain {
            Domain::Home => (Vec3::new(0.0, 0.68, 7.55), Vec3::new(0.0, 0.04, 0.0)),
            Domain::Files => (Vec3::new(-1.15, 0.56, 5.15), Vec3::new(-1.95, 0.36, -0.90)),
            Domain::Ssh | Domain::Grants => {
                (Vec3::new(1.35, 0.62, 5.25), Vec3::new(2.05, 0.28, -0.82))
            }
            Domain::Vault => (Vec3::new(-1.15, -0.22, 4.75), Vec3::new(-1.95, -0.45, 0.20)),
            Domain::Gov => (Vec3::new(-0.20, 1.15, 6.20), Vec3::new(-0.15, 0.45, -1.60)),
            Domain::Audit => (Vec3::new(0.0, 0.35, 6.80), Vec3::new(0.0, 0.0, -0.50)),
            Domain::Settings => (Vec3::new(0.42, 0.72, 5.85), Vec3::new(-0.42, 0.16, -0.25)),
        };
        let yaw = if self.domain == Domain::Home {
            self.orbit_yaw
        } else {
            self.orbit_yaw * 0.22
        };
        let pitch = if self.domain == Domain::Home {
            self.orbit_pitch
        } else {
            self.orbit_pitch * 0.22
        };
        let rel = (base_eye - base_tgt).rotate_x(pitch).rotate_y(yaw);
        (base_tgt + rel, base_tgt)
    }

    pub fn tick(&mut self, dt: f32) {
        let (target_eye, target_tgt) = self.desired_camera();
        self.cam_eye = smooth_vec3(self.cam_eye, target_eye, 5.2, dt);
        self.cam_target = smooth_vec3(self.cam_target, target_tgt, 5.2, dt);

        let vault_target = if self.domain == Domain::Vault {
            1.0
        } else if self.hover_domain == Some(Domain::Vault) {
            0.40
        } else {
            0.27
        };
        self.vault_open_anim = smooth_lerp(self.vault_open_anim, vault_target, 4.5, dt);

        let files_target = if self.domain == Domain::Files {
            if self.rule_test_path.is_empty() {
                0.76
            } else {
                1.0
            }
        } else if self.hover_domain == Some(Domain::Files) {
            0.44
        } else {
            0.0
        };
        self.files_slide_anim = smooth_lerp(self.files_slide_anim, files_target, 5.0, dt);

        let exp_target = if self.exploded { 1.0 } else { 0.0 };
        self.explode_anim = smooth_lerp(self.explode_anim, exp_target, 5.0, dt);

        if let Some((_, _, t0)) = &self.toast
            && t0.elapsed().as_secs_f32() >= 6.0
        {
            self.toast = None;
        }
    }

    pub fn active_text_mut(&mut self) -> Option<&mut String> {
        if self.confirm.is_some() {
            return None;
        }
        match self.focused {
            Some("guard_search") => Some(&mut self.guard_search),
            Some("rule_val") => Some(&mut self.new_rule_value),
            Some("rule_lbl") => Some(&mut self.new_rule_label),
            Some("rule_test") => Some(&mut self.rule_test_path),
            Some("ssh_search") => Some(&mut self.ssh_search),
            Some("host_alias") => Some(&mut self.new_host_alias),
            Some("host_user") => Some(&mut self.new_host_user),
            Some("host_addr") => Some(&mut self.new_host_addr),
            Some("host_port") => Some(&mut self.new_host_port),
            Some("host_id") => Some(&mut self.new_host_id),
            Some("host_pwd") => Some(&mut self.new_host_pwd),
            Some("sim_alias") => Some(&mut self.sim_alias),
            Some("sim_cmd") => Some(&mut self.sim_cmd),
            Some("vault_search") => Some(&mut self.vault_search),
            Some("sec_name") => Some(&mut self.new_sec_name),
            Some("sec_env") => Some(&mut self.new_sec_env),
            Some("sec_desc") => Some(&mut self.new_sec_desc),
            Some("sec_val") => Some(&mut self.new_sec_val),
            Some("repo_path") => Some(&mut self.repo_path),
            Some("audit_search") => Some(&mut self.audit_search),
            Some("timeout_inp") => Some(&mut self.timeout_input),
            Some("sudo_sec") => Some(&mut self.sudo_secret_input),
            _ => None,
        }
    }

    pub fn on_text_changed(&mut self) {
        match self.focused {
            Some("guard_search") => {
                self.backend.guard_search.clone_from(&self.guard_search);
                self.refresh_snap();
            }
            Some("ssh_search") => {
                self.backend.ssh_search.clone_from(&self.ssh_search);
                self.refresh_snap();
            }
            Some("vault_search") => {
                self.backend.vault_search.clone_from(&self.vault_search);
                self.refresh_snap();
            }
            Some("audit_search") => {
                self.backend.audit_search.clone_from(&self.audit_search);
                self.refresh_snap();
            }
            _ => {}
        }
    }

    pub fn handle_escape(&mut self) {
        if self.confirm.is_some() {
            self.confirm = None;
        } else if self.domain == Domain::Ssh && self.editing_host_idx.is_some() {
            self.cancel_edit_host();
        } else if self.domain == Domain::Grants {
            self.switch_domain(Domain::Ssh);
        } else if self.domain != Domain::Home {
            self.switch_domain(Domain::Home);
        }
    }

    pub fn handle_world_click(&mut self, mx: f32, my: f32) -> bool {
        if self.confirm.is_some() {
            return false;
        }
        if self.domain == Domain::Home {
            for &(dom, pos, r) in &self.portal_hits {
                let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                if d <= r {
                    if dom == Domain::Home {
                        self.exploded = !self.exploded;
                    } else {
                        self.switch_domain(dom);
                    }
                    return true;
                }
            }
        } else if self.domain == Domain::Ssh {
            let hit = self.ssh_node_hits.iter().find_map(|(alias, _, pos, r)| {
                let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                (d <= *r).then(|| alias.clone())
            });
            if let Some(alias) = hit {
                self.select_ssh_host_by_alias(&alias);
                return true;
            }
        }
        false
    }

    pub fn update_hover_3d(&mut self, mx: f32, my: f32) {
        if self.domain != Domain::Home {
            self.hover_domain = None;
            return;
        }
        self.hover_domain = self.portal_hits.iter().find_map(|&(dom, pos, r)| {
            let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
            (d <= r).then_some(dom)
        });
    }

    pub fn build_3d(
        &mut self,
        time_secs: f32,
        width: f32,
        height: f32,
    ) -> (Vec<DrawCall>, Vec<(MeshData, DrawCall)>, Mat4) {
        let aspect = (width / height.max(1.0)).max(0.5);
        let proj = Mat4::perspective(0.72, aspect, 0.1, 60.0);
        let view = Mat4::look_at(self.cam_eye, self.cam_target, Vec3::UP);
        let vp = proj.mul(view);

        let mut draws = Vec::with_capacity(220);
        let mut extras = Vec::with_capacity(32);

        let brushed_titanium = hex_linear(0xA6BCCF);
        let cool_silver = hex_linear(0xC8DAE8);
        let porcelain_silver = hex_linear(0xDCE8F4);
        let dark_titan = hex_linear(0x223042);
        let chamber_slate = hex_linear(0x2F4154);
        let floor_slate = hex_linear(0x1D2C3D);
        let cyan = hex_linear(0x67D9F4);
        let glacier = hex_linear(0xE2F7FF);
        let coral = hex_linear(0xE9695E);
        let amber = hex_linear(0xF2B86B);
        let alert_col = if self.snap.alert_mode { coral } else { cyan };
        let exp = self.explode_anim;
        let bob = (time_secs * 1.1).sin() * 0.035;
        let floor_y = -1.78_f32;

        // ── 0. REAL 3D ARCHITECTURAL HOLOGRAPHIC CHAMBER (Rotunda + Floor + Oculus + God-Rays) ──
        let chamber_m = Mat4::translate(Vec3::new(0.0, 0.0, -1.55));
        draws.push(
            DrawCall::pbr(MeshId::ChamberRotunda, chamber_m, chamber_slate, 0.10, 0.64)
                .with_cast_shadow(false),
        );
        draws.push(DrawCall::chamber_floor(
            Mat4::translate(Vec3::new(0.0, floor_y, -1.55)),
            floor_slate,
            0.22,
        ));
        // Soft overcast frosted skylight diffuser (cool atmospheric silver-blue — NEVER clips brand text!)
        draws.push(
            DrawCall::emissive(
                MeshId::ChamberOculus,
                Mat4::translate(Vec3::new(0.0, 3.36, -1.55)),
                if self.snap.alert_mode {
                    hex_linear(0xC69EA0)
                } else {
                    hex_linear(0x8EACC4)
                },
                0.68,
                1.0,
            )
            .with_cast_shadow(false),
        );
        // Layered 3D volumetric skylight god-rays streaming down from the visible oculus onto Malo
        let cone_tint = if self.snap.alert_mode {
            hex_linear(0xFF9088)
        } else {
            hex_linear(0xB8E4FF)
        };
        draws.push(
            DrawCall::volumetric_cone(
                Mat4::translate(Vec3::new(0.0, floor_y, -0.80))
                    .mul(Mat4::rotate_y(time_secs * 0.02)),
                cone_tint,
                0.38,
                0.38,
            )
            .with_sort_bias(18.0),
        );
        draws.push(
            DrawCall::volumetric_cone(
                Mat4::translate(Vec3::new(0.0, floor_y, -0.45))
                    .mul(Mat4::rotate_y(-time_secs * 0.015 + 1.1))
                    .mul(Mat4::scale(Vec3::new(0.66, 1.0, 0.66))),
                glacier,
                0.28,
                0.30,
            )
            .with_sort_bias(16.0),
        );

        // ── 1. CENTERPIECE: Sculpted Multi-Layer Optical Crystal Malo Shield ──────
        let show_center = self.domain == Domain::Home || self.domain == Domain::Settings;
        let core_pos = if self.domain == Domain::Settings {
            Vec3::new(-1.82, 0.22 + bob, -0.30)
        } else {
            Vec3::new(0.0, 0.42 + bob, 0.0)
        };
        let core_scale = if self.domain == Domain::Settings {
            0.96
        } else {
            1.02
        };
        if show_center {
            let core_rot = Mat4::rotate_y((time_secs * 0.16).sin() * 0.14);
            let core_m = Mat4::translate(core_pos)
                .mul(core_rot)
                .mul(Mat4::scale(Vec3::new(core_scale, core_scale, core_scale)));

            // Floor contact occlusion shadow + soft luminous floor reflection pool beneath the shield
            draws.push(DrawCall::contact_shadow(
                Mat4::translate(Vec3::new(core_pos.x, floor_y + 0.015, core_pos.z))
                    .mul(Mat4::scale(Vec3::new(3.2, 1.0, 2.4))),
                0.48,
            ));
            draws.push(DrawCall::pool(
                Mat4::translate(Vec3::new(core_pos.x, floor_y + 0.022, core_pos.z))
                    .mul(Mat4::scale(Vec3::new(5.0, 1.0, 4.2))),
                alert_col,
                0.34,
                0.28,
            ));

            // Slim recessed brushed-titanium perimeter spine behind the optical crystal body
            draws.push(DrawCall::pbr(
                MeshId::ShieldFrame,
                core_m
                    .mul(Mat4::translate(Vec3::new(0.0, 0.0, -0.05 - exp * 0.45)))
                    .mul(Mat4::scale(Vec3::new(0.975, 0.975, 0.86))),
                cool_silver,
                0.94,
                0.18,
            ));

            // Deeply sculpted recessed dark-slate-blue anodized chevron carved INTO the bright crystal!
            draws.push(
                DrawCall::pbr(
                    MeshId::ShieldChevron,
                    core_m.mul(Mat4::translate(Vec3::new(0.0, -0.02, 0.06 + exp * 0.58))),
                    hex_linear(0x2A4560),
                    0.76,
                    0.22,
                )
                .with_emissive_tint(if self.snap.alert_mode { coral } else { glacier }, 0.14),
            );

            // True 2-pass thick refractive optical crystal shield body (back bevels visible through front!)
            draws.push(
                DrawCall::thick_glass(
                    MeshId::ShieldGlass,
                    core_m,
                    if self.snap.alert_mode {
                        hex_linear(0x46151B)
                    } else {
                        hex_linear(0x1C4266)
                    },
                    0.34,
                    if self.snap.alert_mode { coral } else { glacier },
                    1.05,
                )
                .with_sort_bias(-0.2),
            );

            // Subtle inner recessed crystal catch-light bevel (clean glass glint, zero neon outline!)
            draws.push(
                DrawCall::additive_emissive(
                    MeshId::ShieldRim,
                    core_m
                        .mul(Mat4::translate(Vec3::new(0.0, 0.0, 0.14 + exp * 0.25)))
                        .mul(Mat4::scale(Vec3::new(0.86, 0.86, 0.88))),
                    if self.snap.alert_mode { coral } else { glacier },
                    0.46,
                    0.56,
                )
                .with_sort_bias(-0.4),
            );
            draws.push(
                DrawCall::additive_emissive(
                    MeshId::ShieldRim,
                    core_m
                        .mul(Mat4::translate(Vec3::new(0.0, 0.0, 0.09)))
                        .mul(Mat4::scale(Vec3::new(0.99, 0.99, 0.90))),
                    if self.snap.alert_mode { coral } else { glacier },
                    0.34,
                    0.48,
                )
                .with_sort_bias(-0.35),
            );

            // Tight cohesive refractive glass orbital band + delicate ethereal additive light streams
            // (tighter radii avoid overlapping SSH · dev on Accueil and match Concept 1!)
            let ring_count = self.snap.security_level.clamp(1, 3);
            let main_band_m = Mat4::translate(Vec3::new(
                core_pos.x,
                core_pos.y - 0.28 * core_scale,
                core_pos.z,
            ))
            .mul(Mat4::rotate_x(1.38))
            .mul(Mat4::rotate_z(0.03))
            .mul(Mat4::rotate_y(time_secs * 0.12))
            .mul(Mat4::scale(Vec3::new(
                1.28 * core_scale,
                1.28 * core_scale,
                1.28 * core_scale,
            )));
            draws.push(
                DrawCall::thick_glass(
                    MeshId::TorusWide,
                    main_band_m,
                    hex_linear(0x183D5B),
                    0.22,
                    glacier,
                    0.85,
                )
                .with_sort_bias(0.15),
            );
            for dz in [-0.022_f32, 0.022_f32] {
                draws.push(
                    DrawCall::additive_emissive(
                        MeshId::TorusThin,
                        main_band_m
                            .mul(Mat4::translate(Vec3::new(0.0, 0.0, dz)))
                            .mul(Mat4::scale(Vec3::new(1.022, 1.022, 1.0))),
                        glacier,
                        0.64,
                        0.55,
                    )
                    .with_sort_bias(0.10),
                );
            }

            let orbit_specs: [(f32, f32, f32, f32, bool); 2] = [
                (1.44 * core_scale, 1.24, -0.10, -0.14, ring_count >= 2),
                (
                    1.60 * core_scale,
                    1.42,
                    0.08,
                    0.12,
                    ring_count >= 3 || self.snap.system_shield_state == "active",
                ),
            ];
            for (i, &(rad, tilt_x, speed_y, tilt_z, active)) in orbit_specs.iter().enumerate() {
                let rm = Mat4::translate(Vec3::new(
                    core_pos.x,
                    core_pos.y - 0.24 * core_scale,
                    core_pos.z,
                ))
                .mul(Mat4::rotate_x(tilt_x))
                .mul(Mat4::rotate_z(tilt_z))
                .mul(Mat4::rotate_y(time_secs * speed_y))
                .mul(Mat4::scale(Vec3::new(rad, rad, rad)));
                draws.push(
                    DrawCall::additive_emissive(
                        MeshId::TorusThin,
                        rm,
                        if active {
                            alert_col
                        } else {
                            hex_linear(0x3B5670)
                        },
                        if active { 0.68 } else { 0.24 },
                        if active { 0.62 } else { 0.22 },
                    )
                    .with_sort_bias(0.25 + i as f32 * 0.1),
                );
                if active {
                    draws.push(
                        DrawCall::glass(
                            MeshId::TorusWide,
                            rm.mul(Mat4::scale(Vec3::new(0.985, 0.985, 0.85))),
                            hex_linear(0x14334D),
                            0.09,
                            glacier,
                            0.48,
                        )
                        .with_sort_bias(0.32 + i as f32 * 0.1),
                    );
                }
            }

            // 24 twinkling micro-particles streaming along the orbital ribbons
            for k in 0..24_usize {
                let kf = k as f32;
                let a = time_secs * (0.22 + (k % 5) as f32 * 0.04) + kf * 0.62;
                let orbit_r = (1.20 + (k % 4) as f32 * 0.14) * core_scale;
                let tilt_y = ((a * 1.0 + kf * 0.9).sin() * 0.22 - 0.24) * core_scale;
                let z_depth = a.sin() * orbit_r * 0.40;
                let mp = core_pos + Vec3::new(a.cos() * orbit_r, tilt_y, z_depth);
                let sz = (0.016 + (k % 4) as f32 * 0.0075) * core_scale;
                draws.push(DrawCall::additive_emissive(
                    MeshId::Sphere,
                    Mat4::translate(mp).mul(Mat4::scale(Vec3::new(sz, sz, sz))),
                    if k % 3 == 0 { glacier } else { alert_col },
                    1.55,
                    0.85,
                ));
            }
        }

        // ── 2. LEFT WING: Sculpted Curved Optical Folder Plates + Sweeping Left Glass Ribbon ──
        let files_pos = Vec3::new(-2.82, 0.74 + bob * 0.55, -0.92);
        if self.domain == Domain::Home || self.domain == Domain::Files {
            // Floor grounding shadow beneath Files wing
            draws.push(DrawCall::contact_shadow(
                Mat4::translate(Vec3::new(files_pos.x, floor_y + 0.015, files_pos.z))
                    .mul(Mat4::scale(Vec3::new(2.2, 1.0, 1.8))),
                0.32,
            ));

            // Great sweeping curved lateral optical glass ribbon connecting Files -> Left Perimeter -> Coffre!
            if self.domain == Domain::Home {
                draws.push(
                    DrawCall::etched_glass(
                        MeshId::LeftSweepRibbon,
                        Mat4::IDENTITY,
                        hex_linear(0x102840),
                        0.15,
                        glacier,
                        0.92,
                    )
                    .with_sort_bias(1.4),
                );
                draws.push(
                    DrawCall::filament(
                        MeshId::LeftSweepRailTop,
                        Mat4::IDENTITY,
                        glacier,
                        0.95,
                        0.72,
                    )
                    .with_sort_bias(1.2),
                );
                draws.push(
                    DrawCall::filament(MeshId::LeftSweepRailBot, Mat4::IDENTITY, cyan, 0.78, 0.58)
                        .with_sort_bias(1.2),
                );
            }

            let slide = self.files_slide_anim;
            for i in 0..3_usize {
                let fi = i as f32;
                let is_front = i == 2;
                let z_pull = if is_front {
                    slide * 0.42 + exp * 0.32
                } else {
                    0.0
                };
                let y_lift = if is_front { slide * 0.08 } else { 0.0 };
                let x_pull = if is_front { slide * 0.18 } else { 0.0 };
                let pm = Mat4::translate(
                    files_pos
                        + Vec3::new(
                            -0.17 * (2.0 - fi) + x_pull,
                            0.08 * (2.0 - fi) + y_lift,
                            -0.26 * (2.0 - fi) + z_pull,
                        ),
                )
                .mul(Mat4::rotate_y(0.44))
                .mul(Mat4::rotate_x(-0.04))
                .mul(Mat4::scale(Vec3::new(0.96, 0.94, 1.0)));

                draws.push(
                    DrawCall::etched_glass(
                        MeshId::GlassMembrane,
                        pm,
                        if is_front {
                            hex_linear(0x163957)
                        } else {
                            hex_linear(0x0B1E32)
                        },
                        0.14 + fi * 0.10,
                        if is_front { glacier } else { cyan },
                        0.72 + fi * 0.24 + if is_front { slide * 0.40 } else { 0.0 },
                    )
                    .with_sort_bias((2 - i) as f32 * 0.38),
                );
            }
            // Sleek curved satin-anodized titanium cradle rail resting beneath the folder stack
            let rail_m = Mat4::translate(files_pos + Vec3::new(-0.06, -0.50, -0.18))
                .mul(Mat4::rotate_y(0.44))
                .mul(Mat4::rotate_x(-0.04))
                .mul(Mat4::scale(Vec3::new(0.95, 1.0, 1.0)));
            draws.push(DrawCall::pbr(
                MeshId::MembraneClamp,
                rail_m,
                hex_linear(0x6C839A),
                0.82,
                0.36,
            ));
        }

        // ── 3. LOWER-LEFT: Precision Mechanical Vault Orb (« Coffre ») ───────────
        let vault_pos = if self.domain == Domain::Vault {
            Vec3::new(-2.35, -0.34 + bob * 0.38, 0.35)
        } else {
            Vec3::new(-2.55, -0.88 + bob * 0.38, 0.48)
        };
        let open = self.vault_open_anim;
        if self.domain == Domain::Home || self.domain == Domain::Vault {
            let orb_sc = if self.domain == Domain::Vault {
                0.98
            } else {
                0.80
            };
            let orb_spin = time_secs * 0.05;

            // Crisp dark floor contact shadow directly beneath the Vault Orb + subtle cyan bounce!
            draws.push(DrawCall::contact_shadow(
                Mat4::translate(Vec3::new(vault_pos.x, floor_y + 0.016, vault_pos.z))
                    .mul(Mat4::scale(Vec3::new(1.75 * orb_sc, 1.0, 1.35 * orb_sc))),
                0.58,
            ));
            draws.push(DrawCall::pool(
                Mat4::translate(Vec3::new(vault_pos.x, floor_y + 0.022, vault_pos.z))
                    .mul(Mat4::scale(Vec3::new(1.55 * orb_sc, 1.0, 1.35 * orb_sc))),
                cyan,
                0.20 + open * 0.28,
                0.24,
            ));

            // Real refractive brilliant-cut crystal diamond sparkling clearly through the ajar seams!
            let diamond_sc = (0.78 + open * 0.44) * orb_sc;
            let main_sm =
                Mat4::translate(vault_pos + Vec3::new(0.0, (time_secs * 1.4).sin() * 0.035, 0.0))
                    .mul(Mat4::rotate_y(time_secs * 0.65))
                    .mul(Mat4::scale(Vec3::new(
                        diamond_sc,
                        diamond_sc * 1.14,
                        diamond_sc,
                    )));
            // Bright inner icy-cyan diamond heart emitting real local cyan point light onto the petals!
            draws.push(
                DrawCall::additive_emissive(
                    MeshId::SecretShard,
                    main_sm.mul(Mat4::scale(Vec3::new(0.54, 0.54, 0.54))),
                    glacier,
                    1.65 + open * 0.45,
                    0.95,
                )
                .with_point_light(cyan, 1.6 + open * 4.8, 3.6)
                .with_sort_bias(0.25),
            );
            // Outer high-IOR faceted refractive diamond shell with dispersion fire
            draws.push(
                DrawCall::diamond_crystal(
                    MeshId::SecretShard,
                    main_sm,
                    hex_linear(0x88E8FF),
                    cyan,
                    0.88 + open * 0.35,
                )
                .with_sort_bias(0.15),
            );
            // Silky Fresnel-soft volumetric cyan mist glowing around the diamond (ZERO hard ball edge!)
            draws.push(
                DrawCall::soft_volumetric_aura(
                    Mat4::translate(vault_pos).mul(Mat4::scale(Vec3::new(
                        (0.76 + open * 0.22) * orb_sc,
                        (0.76 + open * 0.22) * orb_sc,
                        (0.76 + open * 0.22) * orb_sc,
                    ))),
                    cyan,
                    0.55 + open * 0.35,
                    0.58,
                )
                .with_sort_bias(0.30),
            );
            // Delicate inner glowing calibration ring framing the crystal chamber
            draws.push(DrawCall::additive_emissive(
                MeshId::TorusThin,
                Mat4::translate(vault_pos)
                    .mul(Mat4::rotate_x(FRAC_PI_2))
                    .mul(Mat4::scale(Vec3::new(
                        (0.58 + open * 0.16) * orb_sc,
                        (0.58 + open * 0.16) * orb_sc,
                        (0.58 + open * 0.16) * orb_sc,
                    ))),
                glacier,
                1.05 + open * 0.40,
                0.78,
            ));

            // Orbiting secondary crystal facets floating inside the chamber
            let extra_shards = self.snap.vault_count.saturating_sub(1).min(4);
            for i in 0..extra_shards {
                let a = time_secs * 0.62 + i as f32 / extra_shards.max(1) as f32 * TAU;
                let rad = (0.24 + open * 0.22) * orb_sc;
                let sp = vault_pos
                    + Vec3::new(
                        a.cos() * rad,
                        (time_secs * 1.5 + i as f32 * 1.4).sin() * (0.08 + open * 0.08),
                        a.sin() * rad,
                    );
                let sm = Mat4::translate(sp)
                    .mul(Mat4::rotate_y(time_secs * 1.1 + i as f32))
                    .mul(Mat4::rotate_z(0.32))
                    .mul(Mat4::scale(Vec3::new(
                        (0.24 + open * 0.16) * orb_sc,
                        (0.28 + open * 0.20) * orb_sc,
                        (0.24 + open * 0.16) * orb_sc,
                    )));
                draws.push(DrawCall::diamond_crystal(
                    MeshId::SecretShard,
                    sm,
                    hex_linear(0x70DDF8),
                    glacier,
                    0.85,
                ));
            }

            // 6 precision-stepped silver-titanium petals + recessed dark-anodized mechanical inner liners!
            let petal_spin = if self.domain == Domain::Vault {
                0.0
            } else {
                orb_spin
            };
            for i in 0..6 {
                let lon = (i as f32 + 0.5) / 6.0 * TAU + petal_spin;
                let push = (0.04 + open * 0.40) * orb_sc;
                let tilt = 0.07 + open * 0.48;
                let dir = Vec3::new(lon.sin(), 0.0, lon.cos());
                let pm = Mat4::translate(vault_pos + dir * push)
                    .mul(Mat4::rotate_y(lon))
                    .mul(Mat4::rotate_x(tilt))
                    .mul(Mat4::scale(Vec3::new(orb_sc, orb_sc, orb_sc)));
                // Satin bead-blasted titanium-ceramic outer petal (silky Concept 1 metallic sheen!)
                draws.push(DrawCall::pbr(
                    MeshId::VaultPetal,
                    pm,
                    brushed_titanium,
                    0.74,
                    0.31,
                ));
                // Dark anodized recessed internal mechanical rib liner (catches the cyan point light!)
                draws.push(DrawCall::pbr(
                    MeshId::VaultPetalLiner,
                    pm,
                    dark_titan,
                    0.78,
                    0.38,
                ));
            }

            // North & South stepped polar end-caps (retract smoothly as orb opens wide)
            if open < 0.60 {
                let cap_t = (1.0 - open / 0.60).clamp(0.0, 1.0);
                let cap_sc = orb_sc * (0.72 + 0.28 * cap_t);
                let cap_lift = open * 0.16 * orb_sc;
                for flip in [false, true] {
                    let sign_y = if flip { -1.0 } else { 1.0 };
                    let cm = Mat4::translate(vault_pos + Vec3::new(0.0, sign_y * cap_lift, 0.0))
                        .mul(Mat4::rotate_y(petal_spin))
                        .mul(if flip {
                            Mat4::rotate_x(PI)
                        } else {
                            Mat4::IDENTITY
                        })
                        .mul(Mat4::scale(Vec3::new(cap_sc, cap_sc, cap_sc)));
                    draws.push(DrawCall::pbr(
                        MeshId::VaultPolarCap,
                        cm,
                        brushed_titanium,
                        0.74,
                        0.31,
                    ));
                }
            }

            // Left & right stepped aerospace bearing lock hubs with 6 micro-fastener studs & cyan core
            for side in [-1.0_f32, 1.0_f32] {
                let hr_pos = vault_pos + Vec3::new(side * (0.78 + open * 0.32) * orb_sc, 0.0, 0.04);
                let hm = Mat4::translate(hr_pos)
                    .mul(Mat4::rotate_y(side * FRAC_PI_2))
                    .mul(Mat4::scale(Vec3::new(orb_sc, orb_sc, orb_sc)));
                draws.push(DrawCall::pbr(
                    MeshId::VaultHingeRing,
                    hm,
                    brushed_titanium,
                    0.92,
                    0.22,
                ));
                let led_m = Mat4::translate(hr_pos + Vec3::new(side * 0.025, 0.0, 0.0)).mul(
                    Mat4::scale(Vec3::new(0.11 * orb_sc, 0.11 * orb_sc, 0.11 * orb_sc)),
                );
                draws.push(DrawCall::additive_emissive(
                    MeshId::Sphere,
                    led_m,
                    cyan,
                    1.45,
                    0.95,
                ));
            }
        }

        // ── 4. RIGHT WING: Blown-Glass 3D SSH Constellation (« Garde SSH ») ───────
        let ssh_origin = Vec3::new(2.75, 0.36 + bob * 0.42, -0.82);
        self.ssh_node_hits.clear();
        self.dev_gauge_anchor = None;
        if self.domain == Domain::Home
            || self.domain == Domain::Ssh
            || self.domain == Domain::Grants
        {
            // Subtle grounding contact shadow under the SSH wing
            draws.push(DrawCall::contact_shadow(
                Mat4::translate(Vec3::new(
                    ssh_origin.x + 0.25,
                    floor_y + 0.015,
                    ssh_origin.z,
                ))
                .mul(Mat4::scale(Vec3::new(3.2, 1.0, 2.2))),
                0.28,
            ));

            let max_nodes = self.snap.hosts.len().clamp(1, 6);
            let mut node_positions: Vec<(Vec3, &str, &str)> = Vec::with_capacity(max_nodes);
            let default_slots: [Vec3; 6] = [
                Vec3::new(-0.34, -0.14, 0.42),
                Vec3::new(0.32, 0.80, -0.34),
                Vec3::new(1.06, 0.18, 0.08),
                Vec3::new(-0.88, 0.62, -0.48),
                Vec3::new(0.36, -0.86, 0.34),
                Vec3::new(1.18, 0.56, -0.46),
            ];
            if self.snap.hosts.is_empty() {
                node_positions.push((ssh_origin + default_slots[0], "dev", "dev"));
                node_positions.push((ssh_origin + default_slots[1], "staging", "staging"));
                node_positions.push((ssh_origin + default_slots[2], "prod", "prod"));
            } else {
                for (i, h) in self.snap.hosts.iter().take(6).enumerate() {
                    let off = default_slots.get(i).copied().unwrap_or(Vec3::ZERO);
                    node_positions.push((
                        ssh_origin + off,
                        h.environment.as_str(),
                        h.alias.as_str(),
                    ));
                }
            }
            let hub_pos = node_positions.first().map_or(ssh_origin, |&(p, _, _)| p);

            for (idx, &(np, env, alias)) in node_positions.iter().enumerate() {
                if (self.domain == Domain::Ssh || self.domain == Domain::Grants)
                    && let Some((sp, _)) = project_to_screen(vp, np, width, height)
                {
                    self.ssh_node_hits
                        .push((alias.to_owned(), env.to_owned(), sp, 46.0));
                }
                let is_selected = self
                    .selected_ssh_alias
                    .as_deref()
                    .is_some_and(|a| a == alias);
                let n_col = match env {
                    "prod" => coral,
                    "staging" => amber,
                    _ => cyan,
                };
                let sc = if is_selected { 0.96 } else { 0.88 };
                let nm = Mat4::translate(np)
                    .mul(Mat4::rotate_x(0.20))
                    .mul(Mat4::scale(Vec3::new(sc, sc, sc)));

                // Precision porcelain-titanium server chassis with 3 micro-LEDs on front waist (hover=2.0 tag!)
                draws.push(
                    DrawCall::pbr(
                        MeshId::SshCapsule,
                        nm,
                        if env == "prod" {
                            hex_linear(0x988890)
                        } else {
                            porcelain_silver
                        },
                        0.86,
                        0.20,
                    )
                    .with_emissive_tint(n_col, 0.04)
                    .with_hover(2.0),
                );
                // Soft luminous translucent top status diffuser deck
                draws.push(DrawCall::glass(
                    MeshId::SshLid,
                    nm.mul(Mat4::translate(Vec3::new(0.0, 0.115, 0.0))),
                    n_col,
                    0.54,
                    if env == "prod" { coral } else { glacier },
                    1.25,
                ));
                // Blown crystal-clear refractive optical glass bubble (ZERO harsh marker outline!)
                draws.push(
                    DrawCall::blown_glass_bubble(
                        MeshId::Sphere,
                        Mat4::translate(np).mul(Mat4::scale(Vec3::new(
                            0.96 * sc,
                            0.64 * sc,
                            0.96 * sc,
                        ))),
                        hex_linear(0x102438),
                        if is_selected { glacier } else { n_col },
                        if is_selected { 0.85 } else { 0.42 },
                    )
                    .with_sort_bias(-0.2),
                );

                // Selection halo when clicked in Garde SSH
                if is_selected {
                    draws.push(DrawCall::additive_emissive(
                        MeshId::TorusThin,
                        Mat4::translate(np + Vec3::new(0.0, -0.14, 0.0))
                            .mul(Mat4::rotate_x(FRAC_PI_2))
                            .mul(Mat4::scale(Vec3::new(0.56, 0.56, 0.56))),
                        glacier,
                        1.35,
                        0.88,
                    ));
                }

                // Sleek upright luminous 60s gauge arc framing `dev` cleanly (open gap centered at 6 o'clock!)
                if env == "dev" && !self.backend.dev_grants.is_empty() {
                    let prog = (1.0 - ((time_secs * 0.05) % 0.25)).clamp(0.64, 0.70);
                    draws.push(
                        DrawCall::gauge_arc(
                            Mat4::translate(np + Vec3::new(0.0, 0.04, 0.04))
                                .mul(Mat4::rotate_y(-0.18))
                                .mul(Mat4::rotate_z(2.13))
                                .mul(Mat4::rotate_x(0.14))
                                .mul(Mat4::scale(Vec3::new(0.55 * sc, 0.55 * sc, 0.55 * sc))),
                            hex_linear(0x283E56),
                            glacier,
                            prog,
                            0.96,
                        )
                        .with_sort_bias(-0.35),
                    );
                    if let Some((gsp, _)) =
                        project_to_screen(vp, np + Vec3::new(0.0, -0.46 * sc, 0.05), width, height)
                    {
                        self.dev_gauge_anchor = Some(gsp);
                    }
                }

                // True 3D curved volumetric ruby-coral containment shield + silky internal coral mist!
                if env == "prod" {
                    let sm = Mat4::translate(np + Vec3::new(0.0, 0.02, 0.06))
                        .mul(Mat4::rotate_y(-0.24 + (time_secs * 0.22).sin() * 0.12))
                        .mul(Mat4::scale(Vec3::new(0.72, 0.72, 0.72)));
                    // Silky Fresnel-soft volumetric internal coral mist (ZERO hard circle edge!)
                    draws.push(
                        DrawCall::soft_volumetric_aura(
                            Mat4::translate(np + Vec3::new(0.0, 0.0, -0.02))
                                .mul(Mat4::scale(Vec3::new(0.95, 1.05, 0.52))),
                            coral,
                            0.72,
                            0.62,
                        )
                        .with_sort_bias(0.1),
                    );
                    // 2-pass refractive ruby-coral crystal shield body
                    draws.push(
                        DrawCall::thick_glass(
                            MeshId::ProdShieldGlass,
                            sm,
                            hex_linear(0x52151B),
                            0.24,
                            coral,
                            1.08,
                        )
                        .with_sort_bias(-0.35),
                    );
                    // Slender luminous coral specular rim
                    draws.push(
                        DrawCall::additive_emissive(MeshId::ProdShieldRim, sm, coral, 0.85, 0.76)
                            .with_sort_bias(-0.45),
                    );
                }

                // Multi-strand additive optical energy streams + drifting photon particles!
                if np != hub_pos {
                    let mid_lift = Vec3::new(0.0, 0.42, 0.20);
                    let strands: [(Vec3, f32, f32, [f32; 3]); 3] = [
                        (Vec3::ZERO, 0.0075, 1.25, glacier),
                        (Vec3::new(0.0, 0.08, 0.06), 0.0045, 0.72, n_col),
                        (Vec3::new(0.04, -0.06, -0.05), 0.0042, 0.65, n_col),
                    ];
                    for (off, rad, strg, s_col) in strands {
                        let tube = bezier_tube(
                            hub_pos,
                            hub_pos + mid_lift + off,
                            np + mid_lift + off * 1.15,
                            np,
                            rad,
                            26,
                            6,
                        );
                        extras.push((
                            tube,
                            DrawCall::filament(
                                MeshId::TorusThin,
                                Mat4::IDENTITY,
                                s_col,
                                strg,
                                0.80,
                            ),
                        ));
                    }
                    // 3 bright travelling micro-photon particles gliding along the energy stream
                    for p_i in 0..3_usize {
                        let pt = ((time_secs * 0.28 + idx as f32 * 0.37 + p_i as f32 * 0.31) % 1.0)
                            .clamp(0.06, 0.94);
                        let p_bead = crate::engine::math::cubic_bezier(
                            hub_pos,
                            hub_pos + mid_lift,
                            np + mid_lift,
                            np,
                            pt,
                        );
                        let bsz = if p_i == 0 { 0.046 } else { 0.028 };
                        draws.push(DrawCall::additive_emissive(
                            MeshId::Sphere,
                            Mat4::translate(p_bead).mul(Mat4::scale(Vec3::new(bsz, bsz, bsz))),
                            if p_i == 0 { glacier } else { n_col },
                            1.85,
                            0.95,
                        ));
                    }
                }
            }
        }

        // ── 5. GOVERNANCE CRYSTAL (Dépôts view) ──────────────────────────────────
        if self.domain == Domain::Gov {
            let gov_pos = Vec3::new(-0.20, 1.05 + bob * 0.3, -2.55);
            let gm = Mat4::translate(gov_pos).mul(Mat4::rotate_y(time_secs * 0.14));
            draws.push(DrawCall::thick_glass(
                MeshId::HexPrism,
                gm,
                hex_linear(0x13324E),
                0.34,
                glacier,
                1.15,
            ));
            draws.push(DrawCall::additive_emissive(
                MeshId::TorusThin,
                gm.mul(Mat4::rotate_x(1.22))
                    .mul(Mat4::scale(Vec3::new(1.42, 1.42, 1.42))),
                cyan,
                1.05,
                0.76,
            ));
        }

        // ── 6. LOWER FOREGROUND: Curved Optical Decision Ribbon (Accueil ONLY!) ──
        self.ribbon_anchors.clear();
        if self.domain == Domain::Home {
            let rib_origin = Vec3::new(0.0, -1.26, 0.18);
            let rib_m = Mat4::translate(rib_origin).mul(Mat4::rotate_x(0.06));
            draws.push(
                DrawCall::glass(
                    MeshId::DecisionRibbon,
                    rib_m,
                    hex_linear(0x0E2136),
                    0.18,
                    glacier,
                    0.90,
                )
                .with_sort_bias(0.5),
            );
            // Crisp upper & lower glass edge rails + central glowing timeline fiber
            for (y_off, col_r, strength, alpha) in [
                (0.17, glacier, 1.05, 0.72),
                (-0.17, cyan, 0.85, 0.56),
                (0.0, glacier, 0.78, 0.42),
            ] {
                draws.push(DrawCall::filament(
                    MeshId::DecisionRibbonRail,
                    rib_m.mul(Mat4::translate(Vec3::new(0.0, y_off, 0.01))),
                    col_r,
                    strength,
                    alpha,
                ));
            }
            // Project 3 exact world points ON the curved ribbon for the clickable audit pills!
            let rib_radius = 3.55_f32;
            for &ang in &[-0.44_f32, 0.0_f32, 0.44_f32] {
                let (sa, ca) = ang.sin_cos();
                let local_p =
                    Vec3::new(sa * rib_radius, 0.0, (1.0 - ca) * rib_radius * 0.65 + 0.03);
                let wp = rib_m.transform_point(local_p);
                draws.push(DrawCall::additive_emissive(
                    MeshId::Sphere,
                    Mat4::translate(wp).mul(Mat4::scale(Vec3::new(0.065, 0.065, 0.065))),
                    glacier,
                    1.65,
                    0.96,
                ));
                if let Some((sp, _)) = project_to_screen(vp, wp, width, height) {
                    self.ribbon_anchors.push(sp);
                }
            }
        }

        // Update clickable 3D portal anchors for Home view
        self.portal_hits.clear();
        for (dom, world_p, radius_px) in [
            (Domain::Home, core_pos, 108.0),
            (Domain::Files, files_pos, 86.0),
            (Domain::Vault, vault_pos, 80.0),
            (Domain::Ssh, ssh_origin + Vec3::new(0.25, 0.04, 0.0), 112.0),
        ] {
            if let Some((sp, _)) = project_to_screen(vp, world_p, width, height) {
                self.portal_hits.push((dom, sp, radius_px));
            }
        }

        (draws, extras, vp)
    }

    pub fn build_hud(
        &mut self,
        text: &mut TextEngine,
        width: f32,
        height: f32,
        input: &UiInput,
        vp: Mat4,
        show_wsl_bar: bool,
    ) -> (Vec<HudBatch>, bool) {
        let mut ui = UiFrame::new(text, input);

        // Minimal floating brand & security status (top-left)
        ui.text_raw(
            26.0,
            20.0,
            "Malo",
            FontStyle::Bold,
            21.0,
            rgba_hex(palette::TEXT_PRIMARY, 0.98),
        );
        ui.text_raw(
            86.0,
            25.0,
            &format!(
                "Niveau {} · {}",
                self.snap.security_level, self.snap.level_label
            ),
            FontStyle::Regular,
            12.2,
            rgba_hex(palette::TEXT_SECONDARY, 0.92),
        );
        let shield_col = if self.snap.system_shield_state == "active" {
            palette::OK
        } else if self.snap.alert_mode {
            palette::CORAL
        } else {
            palette::TEXT_MUTED
        };
        ui.pill_badge(
            Rect::new(26.0, 48.0, 174.0, 22.0),
            &format!("Bouclier N3 : {}", self.snap.system_shield_badge),
            shield_col,
            0x122234,
            shield_col,
        );
        if self.snap.alert_mode {
            ui.pill_badge(
                Rect::new(208.0, 48.0, 128.0, 22.0),
                "Alerte intégrité",
                0xFFD2CD,
                palette::CORAL_BG,
                palette::CORAL,
            );
        }

        // Top-right action capsule + optional WSL window controls
        let mut rx = width - 26.0;
        if show_wsl_bar {
            rx -= 30.0;
            ui.button_glass(
                "wsl_close",
                Rect::new(rx, 18.0, 26.0, 26.0),
                "×",
                false,
                false,
            );
            rx -= 34.0;
            ui.button_glass(
                "wsl_min",
                Rect::new(rx, 18.0, 26.0, 26.0),
                "−",
                false,
                false,
            );
            rx -= 12.0;
        }
        if ui.button_primary(
            "top_demo",
            Rect::new(rx - 158.0, 18.0, 158.0, 32.0),
            "Tester une capsule",
            false,
            false,
        ) {
            self.pending_demo = Some(DemoRequest::Approval);
        }

        // Active domain overlay
        match self.domain {
            Domain::Home => self.hud_home(&mut ui, width, height, vp),
            Domain::Files => self.hud_files(&mut ui, width, height),
            Domain::Ssh => self.hud_ssh(&mut ui, width, height),
            Domain::Grants => self.hud_grants(&mut ui, width, height),
            Domain::Vault => self.hud_vault(&mut ui, width, height),
            Domain::Gov => self.hud_gov(&mut ui, width, height),
            Domain::Audit => self.hud_audit(&mut ui, width, height),
            Domain::Settings => self.hud_settings(&mut ui, width, height),
        }

        // Floating frosted-glass navigation dock at bottom center
        let nav_items: [(Domain, &'static str, &str, IconKind); 7] = [
            (Domain::Home, "nav_0", "Accueil", IconKind::Home),
            (Domain::Files, "nav_1", "Fichiers", IconKind::Files),
            (Domain::Ssh, "nav_2", "SSH", IconKind::Ssh),
            (Domain::Vault, "nav_3", "Coffre", IconKind::Vault),
            (Domain::Gov, "nav_4", "Dépôts", IconKind::Git),
            (Domain::Audit, "nav_5", "Journal", IconKind::Audit),
            (Domain::Settings, "nav_6", "Réglages", IconKind::Settings),
        ];
        let nav_w = 574.0_f32.min(width - 36.0);
        let nav_h = 54.0_f32;
        let nav_r = Rect::new((width - nav_w) * 0.5, height - nav_h - 14.0, nav_w, nav_h);
        ui.shadow(nav_r, nav_h * 0.5, 24.0, rgba_hex(0x030812, 0.54));
        ui.frosted_panel(
            nav_r,
            nav_h * 0.5,
            rgba_hex(0x111E30, 0.62),
            rgba_hex(palette::GLASS_RIM, 0.42),
            1.15,
            0.80,
            0.985,
            0.42,
        );
        let slot_w = (nav_w - 12.0) / 7.0;
        for (i, &(dom, id, lbl, icon)) in nav_items.iter().enumerate() {
            let active =
                self.domain == dom || (dom == Domain::Ssh && self.domain == Domain::Grants);
            let sr = Rect::new(
                nav_r.x + 6.0 + slot_w * i as f32,
                nav_r.y + 5.0,
                slot_w,
                nav_h - 10.0,
            );
            let (hov, _, foc) = ui.hitbox(id, sr);
            if active {
                ui.shadow(
                    sr,
                    (nav_h - 10.0) * 0.5,
                    10.0,
                    rgba_hex(palette::CYAN, 0.25),
                );
                ui.glass_panel(
                    sr,
                    (nav_h - 10.0) * 0.5,
                    rgba_hex(0x2B5976, 0.80),
                    rgba_hex(palette::CYAN, 0.86),
                    1.1,
                    0.85,
                );
            } else if hov || foc {
                ui.glass_panel(
                    sr,
                    (nav_h - 10.0) * 0.5,
                    rgba_hex(0x21354E, 0.52),
                    rgba_hex(
                        if foc {
                            palette::FOCUS_RING
                        } else {
                            palette::GLACIER
                        },
                        0.45,
                    ),
                    1.0,
                    0.35,
                );
            }
            let ic_col = if active || hov {
                rgba_hex(palette::TEXT_PRIMARY, 1.0)
            } else {
                rgba_hex(palette::TEXT_SECONDARY, 0.88)
            };
            ui.icon(icon, sr.x + sr.w * 0.5, sr.y + 15.0, 15.5, ic_col);
            ui.text_centered(
                Rect::new(sr.x, sr.y + 24.0, sr.w, 18.0),
                lbl,
                if active {
                    FontStyle::Bold
                } else {
                    FontStyle::Regular
                },
                10.4,
                ic_col,
            );
            if ui.clicked_id == Some(id) {
                self.switch_domain(dom);
            }
        }

        // Spatial frosted confirmation modal overlay (defaults to Cancel / Escape!)
        if let Some((title, message, action)) = self.confirm.clone() {
            ui.glass_panel(
                Rect::new(0.0, 0.0, width, height),
                0.0,
                rgba_hex(0x050B14, 0.60),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            let mw = 468.0_f32.min(width - 48.0);
            let mh = 216.0_f32;
            let mr = Rect::new((width - mw) * 0.5, (height - mh) * 0.5, mw, mh);
            ui.shadow(mr, 26.0, 30.0, rgba_hex(palette::CORAL, 0.28));
            ui.frosted_panel(
                mr,
                26.0,
                rgba_hex(0x0E1828, 0.82),
                rgba_hex(palette::CORAL, 0.74),
                1.4,
                0.78,
                0.99,
                0.55,
            );
            ui.pill_badge(
                Rect::new(mr.x + (mw - 134.0) * 0.5, mr.y + 18.0, 134.0, 22.0),
                "CONFIRMATION",
                0xFFD5D0,
                palette::CORAL_BG,
                palette::CORAL,
            );
            ui.text_centered(
                Rect::new(mr.x + 22.0, mr.y + 48.0, mw - 44.0, 24.0),
                &title,
                FontStyle::Bold,
                17.0,
                rgba_hex(palette::TEXT_PRIMARY, 1.0),
            );
            ui.text_wrapped(
                mr.x + 28.0,
                mr.y + 82.0,
                mw - 56.0,
                &message,
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_SECONDARY, 1.0),
            );
            let bw = ((mw - 68.0) * 0.5).min(188.0);
            if ui.button_glass(
                "cfm_cancel",
                Rect::new(mr.x + 26.0, mr.y + mh - 54.0, bw, 38.0),
                "Annuler (Échap)",
                false,
                false,
            ) {
                self.confirm = None;
            }
            if ui.button_primary(
                "cfm_ok",
                Rect::new(mr.x + mw - bw - 26.0, mr.y + mh - 54.0, bw, 38.0),
                "Confirmer",
                false,
                true,
            ) {
                self.execute_confirm(action);
                self.confirm = None;
            }
        }

        // Toast floating capsule (top center)
        if let Some((msg, kind, _)) = &self.toast {
            let (bg, rim, fg) = match kind {
                ToastKind::Success => (palette::OK_BG, palette::OK, 0xD2FFF0),
                ToastKind::Warning => (palette::AMBER_BG, palette::AMBER, 0xFFE5BE),
                ToastKind::Error => (palette::CORAL_BG, palette::CORAL, 0xFFD6D2),
                ToastKind::Info => (0x14283D, palette::CYAN, palette::TEXT_PRIMARY),
            };
            let tw = (msg.len() as f32 * 6.8 + 70.0)
                .clamp(260.0, 500.0)
                .min(width - 260.0);
            let tr = Rect::new((width - tw) * 0.5, 18.0, tw, 34.0);
            ui.shadow(tr, 17.0, 16.0, rgba_hex(rim, 0.25));
            ui.frosted_panel(
                tr,
                17.0,
                rgba_hex(bg, 0.82),
                rgba_hex(rim, 0.76),
                1.2,
                0.55,
                0.98,
                0.35,
            );
            ui.text_elided(
                tr.x + 16.0,
                tr.y + 9.0,
                tr.w - 48.0,
                msg,
                FontStyle::Bold,
                11.8,
                rgba_hex(fg, 1.0),
            );
            if ui.button_glass(
                "toast_x",
                Rect::new(tr.x + tr.w - 28.0, tr.y + 5.0, 22.0, 22.0),
                "×",
                false,
                false,
            ) {
                self.toast = None;
            }
        }

        if let Some(cid) = ui.clicked_id {
            self.focused = Some(cid);
        }
        self.last_clicked_cursor = ui.clicked_text_cursor;
        self.tab_order = ui.tab_order;
        (ui.batches, ui.any_hovered || self.hover_domain.is_some())
    }

    fn execute_confirm(&mut self, action: ConfirmAction) {
        let msg = match action {
            ConfirmAction::RemoveRule { kind, index } => {
                self.backend.remove_guard_rule(kind, index)
            }
            ConfirmAction::RemoveHost { index } => {
                if self.editing_host_idx == Some(index) {
                    self.cancel_edit_host();
                }
                self.backend.remove_ssh_host(index)
            }
            ConfirmAction::RemoveSecret { name } => self.backend.remove_secret(&name),
            ConfirmAction::RevokeGrant { id } => self.backend.revoke_grant(&id),
            ConfirmAction::ApplyLevel { level } => {
                let m = self.backend.apply_level(level);
                self.preview_level = self.backend.config.security_level.as_u8();
                self.level_preview_text = self.backend.preview_level(self.preview_level);
                m
            }
        };
        self.refresh_snap();
        self.flash(msg);
    }

    fn hud_home(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32, vp: Mat4) {
        // Floating hero title cleanly above the Malo crystalline shield (like the concept!)
        if let Some((top_sp, _)) = project_to_screen(vp, Vec3::new(0.0, 1.56, 0.0), width, height) {
            ui.text_centered(
                Rect::new(top_sp.x - 100.0, top_sp.y - 14.0, 200.0, 30.0),
                "Malo",
                FontStyle::Bold,
                25.0,
                rgba_hex(palette::TEXT_PRIMARY, 0.96),
            );
        }

        // Crisp "60s" readout nestled directly inside the dev SSH gauge arc (like the concept!)
        if let Some(gsp) = self.dev_gauge_anchor {
            ui.text_centered(
                Rect::new(gsp.x - 36.0, gsp.y - 8.0, 72.0, 18.0),
                "60s",
                FontStyle::Bold,
                12.5,
                rgba_hex(palette::GLACIER, 0.96),
            );
        }

        // Pure floating spatial labels anchored directly to the real 3D sculptures
        let anchors: [(Domain, Vec3, &str, String); 4] = [
            (
                Domain::Files,
                Vec3::new(-2.82, 0.02, -0.92),
                "Fichiers",
                format!("{} règles", self.snap.rules_count),
            ),
            (
                Domain::Vault,
                Vec3::new(-2.55, -1.78, 0.48),
                "Coffre",
                format!("{} secrets", self.snap.vault_count),
            ),
            (
                Domain::Ssh,
                Vec3::new(2.58, -0.84, -0.68),
                "SSH · dev",
                format!(
                    "{} hôtes · {} accords",
                    self.snap.hosts_count,
                    self.backend.dev_grants.len()
                ),
            ),
            (
                Domain::Home,
                Vec3::new(0.0, -0.82, 0.25),
                "",
                format!(
                    "Niveau {} · Bouclier N3 {}",
                    self.snap.security_level,
                    self.snap.system_shield_badge.to_lowercase()
                ),
            ),
        ];
        for (dom, wp, title, sub) in &anchors {
            if let Some((sp, _)) = project_to_screen(vp, *wp, width, height) {
                let hov = self.hover_domain == Some(*dom);
                if !title.is_empty() {
                    ui.text_centered(
                        Rect::new(sp.x - 110.0, sp.y - 12.0, 220.0, 22.0),
                        title,
                        FontStyle::Bold,
                        if hov { 15.5 } else { 14.2 },
                        rgba_hex(
                            if hov {
                                palette::CYAN
                            } else {
                                palette::TEXT_PRIMARY
                            },
                            0.96,
                        ),
                    );
                }
                ui.text_centered(
                    Rect::new(
                        sp.x - 130.0,
                        if title.is_empty() {
                            sp.y - 8.0
                        } else {
                            sp.y + 8.0
                        },
                        260.0,
                        18.0,
                    ),
                    sub,
                    FontStyle::Regular,
                    if title.is_empty() { 12.2 } else { 11.0 },
                    rgba_hex(palette::TEXT_SECONDARY, 0.90),
                );
            }
        }

        // 3 clickable frosted decision capsules anchored directly ON the curved 3D glass ribbon!
        let pills = self
            .snap
            .recent_audit
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>();
        let rib_ids = ["rib_0", "rib_1", "rib_2"];
        let pw = (width * 0.168).clamp(162.0, 212.0);
        let ribbon_y_cap = height - 98.0;
        for (i, row) in pills.iter().enumerate() {
            let anchor = self.ribbon_anchors.get(i).copied().unwrap_or_else(|| {
                let spacing = pw + 18.0;
                Vec2::new(
                    width * 0.5 + (i as f32 - 1.0) * spacing,
                    height - 124.0 - (i as f32 - 1.0).abs() * 8.0,
                )
            });
            let px = (anchor.x - pw * 0.5).clamp(16.0, width - pw - 16.0);
            let py = (anchor.y - 14.0).min(ribbon_y_cap);
            let (bg, rim, fg) = if row.decision == "Refus" || row.decision == "Alerte" {
                (palette::CORAL_BG, palette::CORAL, 0xFFD6D2)
            } else if row.decision == "Autorisé" {
                (0x133240, palette::CYAN, 0xD2F8FF)
            } else {
                (0x172538, palette::GLASS_RIM, palette::TEXT_SECONDARY)
            };
            let id = rib_ids.get(i).copied().unwrap_or("rib_0");
            if ui.frosted_pill_button(
                id,
                Rect::new(px, py, pw, 28.0),
                &format!("#{} {} · {}", row.seq, row.category, row.decision),
                fg,
                bg,
                rim,
                false,
            ) {
                self.switch_domain(Domain::Audit);
            }
        }

        // Compact orbit hint only when there's generous horizontal room next to the bottom dock
        if width >= 1040.0 {
            ui.text_raw(
                width - 252.0,
                height - 26.0,
                "Glisser : orbite · E : éclater · R : recentrer",
                FontStyle::Regular,
                10.2,
                rgba_hex(palette::TEXT_MUTED, 0.72),
            );
        }
    }

    fn side_pane(&self, width: f32, height: f32, right_side: bool) -> Rect {
        let pw = (width * 0.485).clamp(436.0, 592.0).min(width - 48.0);
        let ph = (height - 168.0).max(340.0);
        let x = if right_side { width - pw - 24.0 } else { 24.0 };
        Rect::new(x, 82.0, pw, ph)
    }

    fn draw_frosted_deck(&self, ui: &mut UiFrame<'_>, p: Rect, rim_hex: u32) {
        ui.shadow(p, 26.0, 30.0, rgba_hex(0x02060E, 0.56));
        ui.frosted_panel(
            p,
            26.0,
            rgba_hex(0x0A1424, 0.66),
            rgba_hex(rim_hex, 0.52),
            1.35,
            0.80,
            0.985,
            0.55,
        );
    }

    fn hud_files(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.side_pane(width, height, true);
        self.draw_frosted_deck(ui, p, palette::CYAN);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let mut y = p.y + 18.0;

        ui.text_raw(
            x,
            y,
            "Protection des fichiers",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        ui.pill_badge(
            Rect::new(x + iw - 90.0, y - 1.0, 90.0, 22.0),
            &format!("{} règles", self.snap.rules_count),
            palette::GLACIER,
            0x142A3E,
            palette::CYAN,
        );
        y += 23.0;
        ui.text_raw(
            x,
            y,
            "Accès direct bloqué · Lecture unique via `malo guard request`",
            FontStyle::Regular,
            11.2,
            rgba_hex(palette::TEXT_SECONDARY, 0.90),
        );
        y += 24.0;

        // Stratum 1: Live Path Verdict Tester
        let test_extra = if self.rule_test_verdict.is_empty() {
            0.0
        } else {
            28.0
        };
        let s1 = Rect::new(x, y, iw, 48.0 + test_extra);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 10.0;
        let siw = s1.w - 20.0;
        ui.text_input(
            "rule_test",
            Rect::new(sx, s1.y + 8.0, siw - 110.0, 32.0),
            &self.rule_test_path,
            "Tester un chemin absolu (/etc/..., .env)",
            false,
            None,
        );
        if ui.button_glass(
            "btn_test_r",
            Rect::new(sx + siw - 104.0, s1.y + 8.0, 50.0, 32.0),
            "Lire",
            false,
            !self.rule_test_write,
        ) {
            self.rule_test_write = false;
            let (v, st) = self.backend.test_guard_rule(&self.rule_test_path, false);
            self.rule_test_verdict = v;
            self.rule_test_status = st;
        }
        if ui.button_glass(
            "btn_test_w",
            Rect::new(sx + siw - 50.0, s1.y + 8.0, 50.0, 32.0),
            "Écr.",
            false,
            self.rule_test_write,
        ) {
            self.rule_test_write = true;
            let (v, st) = self.backend.test_guard_rule(&self.rule_test_path, true);
            self.rule_test_verdict = v;
            self.rule_test_status = st;
        }
        if !self.rule_test_verdict.is_empty() {
            let col = match self.rule_test_status {
                2 => palette::CORAL,
                1 => palette::CYAN,
                _ => palette::OK,
            };
            ui.text_elided(
                sx + 2.0,
                s1.y + 46.0,
                siw - 4.0,
                &self.rule_test_verdict,
                FontStyle::Bold,
                11.0,
                rgba_hex(col, 1.0),
            );
        }
        y += s1.h + 10.0;

        // Stratum 2: Add Rule Deck
        let s2 = Rect::new(x, y, iw, 78.0);
        ui.section_deck(s2, palette::GLASS_RIM);
        let ax = s2.x + 10.0;
        let aiw = s2.w - 20.0;
        ui.text_input(
            "rule_val",
            Rect::new(ax, s2.y + 8.0, aiw * 0.58, 30.0),
            &self.new_rule_value,
            if self.new_rule_glob {
                "**/*.pem"
            } else {
                "/chemin/dossier"
            },
            false,
            None,
        );
        ui.text_input(
            "rule_lbl",
            Rect::new(ax + aiw * 0.58 + 8.0, s2.y + 8.0, aiw * 0.42 - 8.0, 30.0),
            &self.new_rule_label,
            "Libellé",
            false,
            None,
        );
        if ui.button_glass(
            "btn_glob",
            Rect::new(ax, s2.y + 44.0, 96.0, 26.0),
            if self.new_rule_glob {
                "Mode : Glob"
            } else {
                "Mode : Dossier"
            },
            false,
            self.new_rule_glob,
        ) {
            self.new_rule_glob = !self.new_rule_glob;
        }
        if ui.button_glass(
            "btn_strict",
            Rect::new(ax + 102.0, s2.y + 44.0, 88.0, 26.0),
            if self.new_rule_strict {
                "Strict : Oui"
            } else {
                "Strict : Non"
            },
            false,
            self.new_rule_strict,
        ) {
            self.new_rule_strict = !self.new_rule_strict;
        }
        if ui.button_primary(
            "btn_add_rule",
            Rect::new(ax + aiw - 118.0, s2.y + 44.0, 118.0, 26.0),
            "Ajouter règle",
            false,
            false,
        ) {
            let (msg, ok) = self.backend.add_guard_rule(
                &self.new_rule_value,
                &self.new_rule_label,
                self.new_rule_glob,
                self.new_rule_strict,
            );
            if ok {
                self.new_rule_value.clear();
                self.new_rule_label.clear();
            }
            self.refresh_snap();
            self.flash(msg);
        }
        y += s2.h + 10.0;

        // Filter & Scrollable Active Rules List
        ui.text_input(
            "guard_search",
            Rect::new(x, y, iw, 30.0),
            &self.guard_search,
            "Filtrer les règles actives…",
            false,
            None,
        );
        y += 38.0;

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(54.0));
        let rules = self.snap.rules.clone();
        let content_h = rules.len() as f32 * 48.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if rules.is_empty() {
            ui.text_centered(
                list_r,
                "Aucune règle ne correspond à ce filtre.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let row_w = if self.max_scroll > 2.0 {
            list_r.w - 10.0
        } else {
            list_r.w
        };
        let mut ry = list_r.y - self.scroll_y;
        for rule in &rules {
            let rr = Rect::new(list_r.x, ry, row_w, 42.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    12.0,
                    rgba_hex(0x111E31, 0.72),
                    rgba_hex(palette::GLASS_RIM, 0.22),
                    0.9,
                    0.22,
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 7.0,
                    rr.w - 86.0,
                    &rule.pattern,
                    FontStyle::Mono,
                    11.5,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 23.0,
                    rr.w - 86.0,
                    &format!(
                        "{} · {}{}",
                        rule.kind,
                        rule.label,
                        if rule.strict { " · strict" } else { "" }
                    ),
                    FontStyle::Regular,
                    10.4,
                    rgba_hex(palette::TEXT_MUTED, 0.95),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 66.0, rr.y + 9.0, 56.0, 24.0),
                    "Retirer",
                ) {
                    self.confirm = Some((
                        "Retirer cette règle ?".to_owned(),
                        format!(
                            "La règle {} « {} » ne protégera plus ce motif.",
                            rule.kind, rule.pattern
                        ),
                        ConfirmAction::RemoveRule {
                            kind: rule.kind,
                            index: rule.index,
                        },
                    ));
                }
            }
            ry += 48.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_ssh(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        // Interactive floating frosted badges directly below each 3D SSH server node!
        let node_ids = [
            "snode_0", "snode_1", "snode_2", "snode_3", "snode_4", "snode_5",
        ];
        let nodes = self.ssh_node_hits.clone();
        for (i, (alias, env, sp, _)) in nodes.iter().enumerate() {
            let fg = match env.as_str() {
                "prod" => palette::CORAL,
                "staging" => palette::AMBER,
                _ => palette::CYAN,
            };
            let bg = match env.as_str() {
                "prod" => palette::CORAL_BG,
                "staging" => palette::AMBER_BG,
                _ => 0x0E2235,
            };
            let is_sel = self.selected_ssh_alias.as_deref() == Some(alias.as_str());
            let pw = (alias.len() as f32 * 7.6 + 26.0).clamp(84.0, 140.0);
            let nid = node_ids.get(i).copied().unwrap_or("snode_0");
            if ui.frosted_pill_button(
                nid,
                Rect::new(sp.x - pw * 0.5, sp.y + 32.0, pw, 22.0),
                alias,
                fg,
                bg,
                fg,
                is_sel,
            ) {
                self.select_ssh_host_by_alias(alias);
            }
        }

        let p = self.side_pane(width, height, false);
        self.draw_frosted_deck(ui, p, palette::CYAN);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let mut y = p.y + 18.0;

        ui.text_raw(
            x,
            y,
            "Garde SSH",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        if ui.button_glass(
            "btn_to_grants",
            Rect::new(x + iw - 148.0, y - 3.0, 148.0, 26.0),
            &format!("Accords dev ({})", self.backend.dev_grants.len()),
            false,
            false,
        ) {
            self.switch_domain(Domain::Grants);
            return;
        }
        if ui.button_glass(
            "btn_ssh_demo",
            Rect::new(x + iw - 282.0, y - 3.0, 128.0, 26.0),
            "Pop-up hôte",
            false,
            false,
        ) {
            self.pending_demo = Some(DemoRequest::SshHost);
        }
        y += 32.0;

        // Stratum 1: Live SSH Policy Simulator
        let sim_extra = if self.sim_result.is_empty() {
            0.0
        } else {
            26.0
        };
        let s1 = Rect::new(x, y, iw, 46.0 + sim_extra);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 10.0;
        let siw = s1.w - 20.0;
        ui.text_input(
            "sim_alias",
            Rect::new(sx, s1.y + 7.0, 96.0, 30.0),
            &self.sim_alias,
            "alias",
            false,
            None,
        );
        ui.text_input(
            "sim_cmd",
            Rect::new(sx + 102.0, s1.y + 7.0, siw - 190.0, 30.0),
            &self.sim_cmd,
            "Commande SSH (ex. uptime)",
            false,
            None,
        );
        if ui.button_glass(
            "btn_sim",
            Rect::new(sx + siw - 82.0, s1.y + 7.0, 82.0, 30.0),
            "Simuler",
            false,
            false,
        ) {
            let (m, blk) = self.backend.simulate_ssh(&self.sim_alias, &self.sim_cmd);
            self.sim_result = m;
            self.sim_blocked = blk;
        }
        if !self.sim_result.is_empty() {
            ui.text_elided(
                sx + 2.0,
                s1.y + 44.0,
                siw - 4.0,
                &self.sim_result,
                FontStyle::Bold,
                11.0,
                rgba_hex(
                    if self.sim_blocked {
                        palette::CORAL
                    } else {
                        palette::OK
                    },
                    1.0,
                ),
            );
        }
        y += s1.h + 10.0;

        // Stratum 2: Add / Edit Host Deck
        let is_editing = self.editing_host_idx.is_some();
        let s2 = Rect::new(x, y, iw, 152.0);
        ui.section_deck(
            s2,
            if is_editing {
                palette::AMBER
            } else {
                palette::GLASS_RIM
            },
        );
        let fx = s2.x + 10.0;
        let fiw = s2.w - 20.0;
        let mut fy = s2.y + 8.0;

        let form_hdr = if let Some(idx) = self.editing_host_idx {
            let orig = self
                .backend
                .config
                .ssh
                .hosts
                .get(idx)
                .map_or("hôte", |h| h.alias.as_str());
            format!("Édition de « {orig} » · cliquer un nœud 3D ou un hôte")
        } else {
            "Ajouter un hôte (ou cliquer un hôte / nœud 3D pour éditer)".to_owned()
        };
        ui.text_elided(
            fx,
            fy,
            fiw,
            &form_hdr,
            FontStyle::Bold,
            10.8,
            rgba_hex(
                if is_editing {
                    palette::AMBER
                } else {
                    palette::TEXT_MUTED
                },
                0.96,
            ),
        );
        fy += 18.0;

        let env_w = 186.0_f32.min(fiw * 0.52);
        ui.text_input(
            "host_alias",
            Rect::new(fx, fy, fiw - env_w - 8.0, 28.0),
            &self.new_host_alias,
            "alias",
            false,
            None,
        );
        if let Some(s) = ui.segmented_3(
            ["henv_0", "henv_1", "henv_2"],
            Rect::new(fx + fiw - env_w, fy, env_w, 28.0),
            ["dev", "staging", "prod"],
            self.new_host_env,
        ) {
            self.new_host_env = s;
        }
        fy += 34.0;

        let u_w = (fiw * 0.24).clamp(76.0, 108.0);
        let p_w = 62.0_f32;
        ui.text_input(
            "host_user",
            Rect::new(fx, fy, u_w, 28.0),
            &self.new_host_user,
            "user",
            false,
            None,
        );
        ui.text_input(
            "host_addr",
            Rect::new(fx + u_w + 6.0, fy, fiw - u_w - p_w - 12.0, 28.0),
            &self.new_host_addr,
            "hôte / IP",
            false,
            None,
        );
        ui.text_input(
            "host_port",
            Rect::new(fx + fiw - p_w, fy, p_w, 28.0),
            &self.new_host_port,
            "22",
            false,
            None,
        );
        fy += 34.0;

        let half_w = (fiw - 8.0) * 0.5;
        ui.text_input(
            "host_id",
            Rect::new(fx, fy, half_w, 28.0),
            &self.new_host_id,
            "Clé -i (opt.)",
            false,
            None,
        );
        let pwd_ph = if is_editing && self.editing_host_has_pwd {
            "Vide = conserver mdp"
        } else {
            "Mdp coffre (opt.)"
        };
        ui.text_input(
            "host_pwd",
            Rect::new(fx + half_w + 8.0, fy, half_w, 28.0),
            &self.new_host_pwd,
            pwd_ph,
            true,
            None,
        );
        fy += 34.0;

        if is_editing {
            if ui.button_glass(
                "btn_cancel_edit",
                Rect::new(fx + fiw - 224.0, fy, 92.0, 26.0),
                "Annuler",
                false,
                false,
            ) {
                self.cancel_edit_host();
            }
            if ui.button_primary(
                "btn_save_host",
                Rect::new(fx + fiw - 124.0, fy, 124.0, 26.0),
                "Enregistrer",
                false,
                false,
            ) && let Some(idx) = self.editing_host_idx
            {
                let (msg, ok) = self.backend.update_ssh_host(
                    idx,
                    &self.new_host_alias,
                    self.new_host_env,
                    &self.new_host_user,
                    &self.new_host_addr,
                    &self.new_host_port,
                    &self.new_host_id,
                    &self.new_host_pwd,
                    false,
                );
                self.new_host_pwd = Zeroizing::new(String::new());
                if ok {
                    self.selected_ssh_alias = Some(self.new_host_alias.trim().to_owned());
                    self.cancel_edit_host();
                }
                self.refresh_snap();
                self.flash(msg);
            }
        } else if ui.button_primary(
            "btn_add_host",
            Rect::new(fx + fiw - 124.0, fy, 124.0, 26.0),
            "Ajouter hôte",
            false,
            false,
        ) {
            let (msg, ok) = self.backend.add_ssh_host(
                &self.new_host_alias,
                self.new_host_env,
                &self.new_host_user,
                &self.new_host_addr,
                &self.new_host_port,
                &self.new_host_id,
                &self.new_host_pwd,
            );
            self.new_host_pwd = Zeroizing::new(String::new());
            if ok {
                self.cancel_edit_host();
            }
            self.refresh_snap();
            self.flash(msg);
        }
        let search_w = if is_editing { fiw - 234.0 } else { fiw - 134.0 };
        ui.text_input(
            "ssh_search",
            Rect::new(fx, fy, search_w.max(110.0), 26.0),
            &self.ssh_search,
            "Filtrer…",
            false,
            None,
        );
        y += s2.h + 10.0;

        // Scrollable Host List (clicking row or "Éditer" edits the host!)
        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(52.0));
        let hosts = self.snap.hosts.clone();
        let content_h = hosts.len() as f32 * 52.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if hosts.is_empty() {
            ui.text_centered(
                list_r,
                "Aucun hôte SSH configuré.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let row_w = if self.max_scroll > 2.0 {
            list_r.w - 10.0
        } else {
            list_r.w
        };
        let mut ry = list_r.y - self.scroll_y;
        for h in &hosts {
            let rr = Rect::new(list_r.x, ry, row_w, 46.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                let is_ed = self.editing_host_idx == Some(h.index);
                let badge_c = match h.environment.as_str() {
                    "prod" => palette::CORAL,
                    "staging" => palette::AMBER,
                    _ => palette::CYAN,
                };
                let body_r = Rect::new(rr.x, rr.y, rr.w - 122.0, rr.h);
                let row_hov = body_r.contains(ui.input.mouse_x, ui.input.mouse_y);
                ui.glass_panel(
                    rr,
                    12.0,
                    rgba_hex(
                        if is_ed {
                            0x1C3149
                        } else if row_hov {
                            0x17283E
                        } else {
                            0x111E31
                        },
                        0.76,
                    ),
                    rgba_hex(
                        if is_ed { palette::AMBER } else { badge_c },
                        if is_ed { 0.85 } else { 0.42 },
                    ),
                    if is_ed { 1.4 } else { 1.0 },
                    0.28,
                );
                ui.text_raw(
                    rr.x + 12.0,
                    rr.y + 8.0,
                    &format!("{}  [{}]", h.alias, h.environment),
                    FontStyle::Bold,
                    12.2,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 25.0,
                    rr.w - 138.0,
                    &format!("{} · {}", h.target, h.auth_label),
                    FontStyle::Mono,
                    10.4,
                    rgba_hex(palette::TEXT_SECONDARY, 0.92),
                );
                if (row_hov && ui.input.mouse_clicked)
                    || ui.button_row(
                        Rect::new(rr.x + rr.w - 118.0, rr.y + 11.0, 52.0, 24.0),
                        "Éditer",
                    )
                {
                    self.begin_edit_host(h);
                }
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 62.0, rr.y + 11.0, 54.0, 24.0),
                    "Retirer",
                ) {
                    self.confirm = Some((
                        "Retirer cet hôte SSH ?".to_owned(),
                        format!("L’hôte « {} » sera retiré de la configuration.", h.alias),
                        ConfirmAction::RemoveHost { index: h.index },
                    ));
                }
            }
            ry += 52.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_grants(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.side_pane(width, height, false);
        self.draw_frosted_deck(ui, p, palette::CYAN);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let mut y = p.y + 20.0;

        ui.text_raw(
            x,
            y,
            "Accords SSH · Dev",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        if ui.button_glass(
            "btn_grants_back",
            Rect::new(x + iw - 122.0, y - 3.0, 122.0, 28.0),
            "← Hôtes SSH",
            false,
            false,
        ) {
            self.switch_domain(Domain::Ssh);
            return;
        }
        y += 30.0;

        let info_r = Rect::new(x, y, iw, 44.0);
        ui.section_deck(info_r, palette::CYAN);
        ui.text_wrapped(
            info_r.x + 12.0,
            info_r.y + 10.0,
            info_r.w - 24.0,
            "60 s min · Notification & audit obligatoires · Jamais en production.",
            FontStyle::Regular,
            11.8,
            rgba_hex(palette::CYAN, 0.95),
        );
        y += info_r.h + 12.0;

        if !self.backend.grant_error.is_empty() {
            y = ui.text_wrapped(
                x,
                y,
                iw,
                &self.backend.grant_error,
                FontStyle::Bold,
                11.8,
                rgba_hex(palette::CORAL, 1.0),
            ) + 10.0;
        }

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let grants = self.backend.dev_grants.clone();
        let content_h = grants.len() as f32 * 64.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if grants.is_empty() {
            ui.text_centered(
                list_r,
                "Aucun accord dev mémorisé pour le moment.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let mut gy = list_r.y - self.scroll_y;
        for g in &grants {
            let rr = Rect::new(list_r.x, gy, list_r.w, 56.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    14.0,
                    rgba_hex(0x132438, 0.76),
                    rgba_hex(palette::CYAN, 0.40),
                    1.0,
                    0.3,
                );
                ui.text_elided(
                    rr.x + 14.0,
                    rr.y + 10.0,
                    rr.w - 104.0,
                    &format!("{}  /  {}", g.alias, g.label),
                    FontStyle::Bold,
                    12.5,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 14.0,
                    rr.y + 30.0,
                    rr.w - 104.0,
                    &format!("ID {} · {}", g.short_id, g.time),
                    FontStyle::Mono,
                    10.5,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 86.0, rr.y + 14.0, 74.0, 28.0),
                    "Révoquer",
                ) {
                    self.confirm = Some((
                        "Révoquer cet accord ?".to_owned(),
                        format!(
                            "{} · {} ({}) — la prochaine commande exigera une validation.",
                            g.alias, g.label, g.short_id
                        ),
                        ConfirmAction::RevokeGrant { id: g.id.clone() },
                    ));
                }
            }
            gy += 64.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);

        // Clean security invariants card anchoring the bottom of the Grants deck when room permits
        let card_h = 84.0;
        if list_r.h > content_h + card_h + 24.0 {
            let inv_r = Rect::new(x, p.y + p.h - card_h - 16.0, iw, card_h);
            ui.section_deck(inv_r, palette::GLASS_RIM);
            ui.text_raw(
                inv_r.x + 14.0,
                inv_r.y + 12.0,
                "Garanties de sécurité · Accords dev",
                FontStyle::Bold,
                11.8,
                rgba_hex(palette::GLACIER, 0.96),
            );
            ui.text_wrapped(
                inv_r.x + 14.0,
                inv_r.y + 32.0,
                inv_r.w - 28.0,
                "• Portée stricte par hôte et catégorie (lecture / SQL dev uniquement).\n• Révocation immédiate · Journalisation SHA-256 à chaque exécution · Jamais en prod.",
                FontStyle::Regular,
                10.6,
                rgba_hex(palette::TEXT_SECONDARY, 0.90),
            );
        }
    }

    fn hud_vault(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.side_pane(width, height, true);
        self.draw_frosted_deck(ui, p, palette::GLACIER);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let mut y = p.y + 18.0;

        ui.text_raw(
            x,
            y,
            "Coffre chiffré",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        if ui.button_glass(
            "btn_sec_demo",
            Rect::new(x + iw - 148.0, y - 3.0, 148.0, 26.0),
            "Tester saisie secret",
            false,
            false,
        ) {
            self.pending_demo = Some(DemoRequest::Secret);
        }
        y += 24.0;
        ui.text_raw(
            x,
            y,
            "Injection aveugle ChaCha20-Poly1305 · Valeurs jamais réaffichées",
            FontStyle::Regular,
            11.0,
            rgba_hex(palette::CYAN, 0.92),
        );
        y += 22.0;

        // Stratum 1: Seal new secret deck
        let s1 = Rect::new(x, y, iw, 144.0);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 10.0;
        let siw = s1.w - 20.0;
        let mut sy = s1.y + 8.0;

        ui.text_input(
            "sec_name",
            Rect::new(sx, sy, siw * 0.54, 28.0),
            &self.new_sec_name,
            "nom-du-secret",
            false,
            None,
        );
        ui.text_input(
            "sec_env",
            Rect::new(sx + siw * 0.54 + 8.0, sy, siw * 0.46 - 8.0, 28.0),
            &self.new_sec_env,
            "VAR_ENV",
            false,
            None,
        );
        sy += 34.0;
        if let Some(k) = ui.segmented_3(
            ["sk_0", "sk_1", "sk_2"],
            Rect::new(sx, sy, siw, 26.0),
            ["Clé API", "Jeton", "Mot de passe"],
            self.new_sec_kind,
        ) {
            self.new_sec_kind = k;
        }
        sy += 32.0;
        ui.text_input(
            "sec_desc",
            Rect::new(sx, sy, siw, 28.0),
            &self.new_sec_desc,
            "Description (facultatif)",
            false,
            None,
        );
        sy += 34.0;
        ui.text_input(
            "sec_val",
            Rect::new(sx, sy, siw - 114.0, 30.0),
            &self.new_sec_val,
            "Valeur masquée",
            true,
            None,
        );
        if ui.button_primary(
            "btn_save_sec",
            Rect::new(sx + siw - 106.0, sy, 106.0, 30.0),
            "Sceller",
            false,
            false,
        ) {
            let (msg, ok) = self.backend.save_secret(
                &self.new_sec_name,
                self.new_sec_kind,
                &self.new_sec_env,
                &self.new_sec_desc,
                &self.new_sec_val,
            );
            self.new_sec_val = Zeroizing::new(String::new());
            if ok {
                self.new_sec_name.clear();
                self.new_sec_env.clear();
                self.new_sec_desc.clear();
            }
            self.refresh_snap();
            self.flash(msg);
        }
        y += s1.h + 10.0;

        ui.text_input(
            "vault_search",
            Rect::new(x, y, iw, 28.0),
            &self.vault_search,
            "Filtrer les secrets scellés…",
            false,
            None,
        );
        y += 36.0;

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(52.0));
        let secrets = self.snap.secrets.clone();
        let content_h = secrets.len() as f32 * 54.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if secrets.is_empty() {
            ui.text_centered(
                list_r,
                "Aucun secret scellé dans le coffre.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let row_w = if self.max_scroll > 2.0 {
            list_r.w - 10.0
        } else {
            list_r.w
        };
        let mut ry = list_r.y - self.scroll_y;
        for s in &secrets {
            let rr = Rect::new(list_r.x, ry, row_w, 48.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    12.0,
                    rgba_hex(0x111E31, 0.76),
                    rgba_hex(palette::CYAN, 0.30),
                    1.0,
                    0.26,
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 8.0,
                    rr.w - 86.0,
                    &format!("{}  ·  ${}", s.name, s.env_var),
                    FontStyle::Bold,
                    12.0,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 26.0,
                    rr.w - 86.0,
                    &format!("{} · {} · {}", s.kind, s.fingerprint, s.description),
                    FontStyle::Mono,
                    10.2,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 66.0, rr.y + 12.0, 56.0, 24.0),
                    "Suppr.",
                ) {
                    self.confirm = Some((
                        "Supprimer ce secret ?".to_owned(),
                        format!(
                            "« {} » sera supprimé définitivement du coffre chiffré.",
                            s.name
                        ),
                        ConfirmAction::RemoveSecret {
                            name: s.name.clone(),
                        },
                    ));
                }
            }
            ry += 54.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_gov(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let pw = 660.0_f32.min(width - 48.0);
        let ph = (height - 168.0).max(340.0);
        let p = Rect::new((width - pw) * 0.5, 82.0, pw, ph);
        self.draw_frosted_deck(ui, p, palette::GLASS_RIM);

        let x = p.x + 22.0;
        let iw = p.w - 44.0;
        let mut y = p.y + 20.0;

        ui.text_raw(
            x,
            y,
            "Gouvernance des dépôts",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        y += 23.0;
        ui.text_raw(
            x,
            y,
            "Règles déterministes multi-IA (.malo/rules.md, AGENTS.md, GEMINI.md, manifeste SHA-256)",
            FontStyle::Regular,
            11.0,
            rgba_hex(palette::TEXT_SECONDARY, 0.90),
        );
        y += 24.0;

        // Stratum 1: Repository controls (responsive button widths for 860×620!)
        let s1 = Rect::new(x, y, iw, 92.0);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 12.0;
        let siw = s1.w - 24.0;
        ui.text_input(
            "repo_path",
            Rect::new(sx, s1.y + 10.0, siw, 32.0),
            &self.repo_path,
            "Chemin du dépôt (ex. .)",
            false,
            None,
        );
        let gap = 8.0;
        let bw = (siw - gap * 3.0) / 4.0;
        let by = s1.y + 50.0;
        if ui.button_glass(
            "btn_gov_strict",
            Rect::new(sx, by, bw, 30.0),
            if self.init_strict {
                "Profil : Strict"
            } else {
                "Profil : Standard"
            },
            false,
            self.init_strict,
        ) {
            self.init_strict = !self.init_strict;
        }
        if ui.button_glass(
            "btn_gov_prev",
            Rect::new(sx + bw + gap, by, bw, 30.0),
            "Prévisualiser",
            false,
            false,
        ) {
            let (m, l) = self.backend.preview_init(&self.repo_path, self.init_strict);
            self.gov_summary = m;
            self.gov_level = l;
            self.findings.clear();
        }
        if ui.button_glass(
            "btn_gov_apply",
            Rect::new(sx + (bw + gap) * 2.0, by, bw, 30.0),
            "Synchroniser",
            false,
            false,
        ) {
            let (m, l) = self.backend.apply_init(&self.repo_path, self.init_strict);
            self.gov_summary = m;
            self.gov_level = l;
            self.findings.clear();
            self.refresh_snap();
        }
        if ui.button_primary(
            "btn_gov_check",
            Rect::new(sx + (bw + gap) * 3.0, by, bw, 30.0),
            "Contrôler",
            false,
            false,
        ) {
            let (m, l, f) = self.backend.run_check(&self.repo_path);
            self.gov_summary = m;
            self.gov_level = l;
            self.findings = f;
        }
        y += s1.h + 12.0;

        if !self.gov_summary.is_empty() {
            let col = match self.gov_level {
                2 => palette::CORAL,
                1 => palette::AMBER,
                _ => palette::OK,
            };
            y = ui.text_wrapped(
                x + 4.0,
                y,
                iw - 8.0,
                &self.gov_summary,
                FontStyle::Bold,
                12.0,
                rgba_hex(col, 1.0),
            ) + 10.0;
        }

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let content_h = self.findings.len() as f32 * 50.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if self.findings.is_empty() && self.gov_summary.is_empty() {
            let cards_h = 74.0;
            let cy0 = list_r.y + 18.0;
            let c_gap = 10.0;
            let cw = (list_r.w - c_gap * 2.0) / 3.0;
            let pillars: [(&str, &str, u32); 3] = [
                (".malo/rules.md", "Source canonique unique", palette::CYAN),
                (
                    "AGENTS · GEMINI",
                    "Synchronisation multi-IA",
                    palette::GLACIER,
                ),
                (
                    "Manifeste SHA-256",
                    "Contrôle d’intégrité local",
                    palette::OK,
                ),
            ];
            for (i, (t, sub, col)) in pillars.iter().enumerate() {
                let cr = Rect::new(list_r.x + (cw + c_gap) * i as f32, cy0, cw, cards_h);
                ui.section_deck(cr, *col);
                ui.text_centered(
                    Rect::new(cr.x + 8.0, cr.y + 16.0, cr.w - 16.0, 20.0),
                    t,
                    FontStyle::Bold,
                    12.2,
                    rgba_hex(*col, 0.96),
                );
                ui.text_centered(
                    Rect::new(cr.x + 8.0, cr.y + 39.0, cr.w - 16.0, 18.0),
                    sub,
                    FontStyle::Regular,
                    10.6,
                    rgba_hex(palette::TEXT_SECONDARY, 0.90),
                );
            }
            ui.text_centered(
                Rect::new(list_r.x, cy0 + cards_h + 26.0, list_r.w, 22.0),
                "Lancez « Prévisualiser » ou « Contrôler » pour auditer ce dépôt.",
                FontStyle::Regular,
                12.2,
                rgba_hex(palette::TEXT_MUTED, 0.92),
            );
        }
        let mut fy = list_r.y - self.scroll_y;
        for f in &self.findings {
            let rr = Rect::new(list_r.x, fy, list_r.w, 44.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    11.0,
                    rgba_hex(0x162437, 0.72),
                    rgba_hex(palette::AMBER, 0.38),
                    1.0,
                    0.22,
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 6.0,
                    rr.w - 24.0,
                    &format!("[{}] {} · {}", f.severity, f.rule_id, f.location),
                    FontStyle::Bold,
                    11.2,
                    rgba_hex(palette::AMBER, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 23.0,
                    rr.w - 24.0,
                    &f.message,
                    FontStyle::Regular,
                    10.5,
                    rgba_hex(palette::TEXT_SECONDARY, 0.95),
                );
            }
            fy += 50.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_audit(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let pw = 796.0_f32.min(width - 48.0);
        let ph = (height - 168.0).max(340.0);
        let p = Rect::new((width - pw) * 0.5, 82.0, pw, ph);
        self.draw_frosted_deck(
            ui,
            p,
            if self.snap.audit_ok {
                palette::OK
            } else {
                palette::CORAL
            },
        );

        let x = p.x + 22.0;
        let iw = p.w - 44.0;
        let mut y = p.y + 18.0;

        ui.text_raw(
            x,
            y,
            "Journal d’audit SHA-256",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        if ui.button_glass(
            "btn_aud_ver",
            Rect::new(x + iw - 246.0, y - 3.0, 86.0, 26.0),
            "Vérifier",
            false,
            false,
        ) {
            self.backend.reload_audit_cache();
            self.refresh_snap();
            self.flash(self.snap.audit_status_detail.clone());
        }
        if ui.button_glass(
            "btn_aud_csv",
            Rect::new(x + iw - 154.0, y - 3.0, 74.0, 26.0),
            "CSV",
            false,
            false,
        ) {
            let (m, _) = self.backend.export_audit("csv");
            self.refresh_snap();
            self.flash(m);
        }
        if ui.button_glass(
            "btn_aud_json",
            Rect::new(x + iw - 74.0, y - 3.0, 74.0, 26.0),
            "JSON",
            false,
            false,
        ) {
            let (m, _) = self.backend.export_audit("json");
            self.refresh_snap();
            self.flash(m);
        }
        y += 24.0;
        ui.text_elided(
            x,
            y,
            iw,
            &self.snap.audit_status_detail,
            FontStyle::Regular,
            11.2,
            rgba_hex(
                if self.snap.audit_ok {
                    palette::OK
                } else {
                    palette::CORAL
                },
                0.95,
            ),
        );
        y += 22.0;

        ui.text_input(
            "audit_search",
            Rect::new(x, y, iw, 30.0),
            &self.audit_search,
            "Filtrer les décisions (cible, catégorie, refus…)",
            false,
            None,
        );
        y += 38.0;

        // Crisp subtle column header bar for clean security-console hierarchy
        let hdr_r = Rect::new(x, y, iw, 22.0);
        ui.text_raw(
            hdr_r.x + 12.0,
            hdr_r.y + 4.0,
            "#",
            FontStyle::Bold,
            10.2,
            rgba_hex(palette::TEXT_MUTED, 0.85),
        );
        ui.text_raw(
            hdr_r.x + 64.0,
            hdr_r.y + 4.0,
            "DÉCISION",
            FontStyle::Bold,
            10.0,
            rgba_hex(palette::TEXT_MUTED, 0.85),
        );
        ui.text_raw(
            hdr_r.x + 158.0,
            hdr_r.y + 4.0,
            "MODULE",
            FontStyle::Bold,
            10.0,
            rgba_hex(palette::TEXT_MUTED, 0.85),
        );
        ui.text_raw(
            hdr_r.x + 228.0,
            hdr_r.y + 4.0,
            "CIBLE / COMMANDE",
            FontStyle::Bold,
            10.0,
            rgba_hex(palette::TEXT_MUTED, 0.85),
        );
        ui.text_raw(
            hdr_r.x + hdr_r.w - 76.0,
            hdr_r.y + 4.0,
            "HEURE",
            FontStyle::Bold,
            10.0,
            rgba_hex(palette::TEXT_MUTED, 0.85),
        );
        y += 24.0;

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let content_h = self.snap.audit_rows.len() as f32 * 44.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if self.snap.audit_rows.is_empty() {
            ui.text_centered(
                list_r,
                "Aucune entrée d’audit pour ce filtre.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let row_w = if self.max_scroll > 2.0 {
            list_r.w - 10.0
        } else {
            list_r.w
        };
        let mut ry = list_r.y - self.scroll_y;
        for row in &self.snap.audit_rows {
            let rr = Rect::new(list_r.x, ry, row_w, 38.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                let (col, bg_badge) = if row.decision == "Refus" || row.decision == "Alerte" {
                    (palette::CORAL, palette::CORAL_BG)
                } else if row.decision == "Autorisé" {
                    (palette::OK, palette::OK_BG)
                } else {
                    (palette::TEXT_SECONDARY, 0x162436)
                };
                ui.glass_panel(
                    rr,
                    11.0,
                    rgba_hex(0x0F1C2E, 0.72),
                    rgba_hex(col, 0.26),
                    0.95,
                    0.22,
                );
                ui.text_raw(
                    rr.x + 12.0,
                    rr.y + 12.0,
                    &format!("#{}", row.seq),
                    FontStyle::Mono,
                    11.0,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                ui.pill_badge(
                    Rect::new(rr.x + 60.0, rr.y + 8.0, 82.0, 22.0),
                    row.decision,
                    col,
                    bg_badge,
                    col,
                );
                ui.text_raw(
                    rr.x + 158.0,
                    rr.y + 12.0,
                    row.category,
                    FontStyle::Regular,
                    11.0,
                    rgba_hex(palette::TEXT_SECONDARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 228.0,
                    rr.y + 12.0,
                    (rr.w - 314.0).max(80.0),
                    &row.target,
                    FontStyle::Mono,
                    11.0,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_raw(
                    rr.x + rr.w - 76.0,
                    rr.y + 12.0,
                    &row.time,
                    FontStyle::Mono,
                    10.4,
                    rgba_hex(palette::TEXT_MUTED, 0.92),
                );
            }
            ry += 44.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_settings(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.side_pane(width, height, true);
        self.draw_frosted_deck(ui, p, palette::CYAN);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let header_y = p.y + 18.0;
        ui.text_raw(
            x,
            header_y,
            "Réglages & Niveaux",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );

        // Scrollable chamber so ALL controls fit cleanly even at 860×620!
        let scroll_r = Rect::new(
            x,
            header_y + 28.0,
            iw,
            (p.y + p.h - (header_y + 28.0) - 14.0).max(100.0),
        );
        let inner_w = if self.max_scroll > 2.0 {
            scroll_r.w - 10.0
        } else {
            scroll_r.w
        };
        ui.push_clip(scroll_r);
        let mut y = scroll_r.y - self.scroll_y;

        // Stratum 1: Security Level selector + transition preview
        let preview_lines = ui.text.wrap(
            &self.level_preview_text,
            FontStyle::Regular,
            11.0 * ui.scale,
            (inner_w - 24.0) * ui.scale,
        );
        let preview_h = (preview_lines.len() as f32 * 14.8).max(40.0);
        let s1 = Rect::new(scroll_r.x, y, inner_w, 86.0 + preview_h);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 10.0;
        let siw = s1.w - 20.0;

        if let Some(sel) = ui.segmented_3(
            ["lvl_0", "lvl_1", "lvl_2"],
            Rect::new(sx, s1.y + 10.0, siw, 30.0),
            ["Niv. 1 Portable", "Niv. 2 Renforcé", "Niv. 3 Système"],
            usize::from(self.preview_level.saturating_sub(1)),
        ) {
            self.preview_level = (sel + 1) as u8;
            self.level_preview_text = self.backend.preview_level(self.preview_level);
        }
        let mut py = s1.y + 46.0;
        for line in &preview_lines {
            ui.text_raw(
                sx + 2.0,
                py,
                line,
                FontStyle::Regular,
                11.0,
                rgba_hex(palette::TEXT_SECONDARY, 0.95),
            );
            py += 14.8;
        }
        if ui.button_primary(
            "btn_apply_lvl",
            Rect::new(sx, s1.y + s1.h - 36.0, 162.0, 28.0),
            &format!("Activer Niveau {}", self.preview_level),
            false,
            false,
        ) {
            self.confirm = Some((
                format!("Activer le Niveau {} ?", self.preview_level),
                "Le niveau utilisateur va être mis à jour (aucune élévation root automatique)."
                    .to_owned(),
                ConfirmAction::ApplyLevel {
                    level: self.preview_level,
                },
            ));
        }
        y += s1.h + 10.0;

        // Stratum 2: Timeout & Opt-ins
        let s2 = Rect::new(scroll_r.x, y, inner_w, 240.0);
        ui.section_deck(s2, palette::GLASS_RIM);
        let ox = s2.x + 10.0;
        let oiw = s2.w - 20.0;
        let mut oy = s2.y + 10.0;

        ui.text_raw(
            ox,
            oy + 6.0,
            "Timeout (s)",
            FontStyle::Bold,
            11.8,
            rgba_hex(palette::TEXT_SECONDARY, 1.0),
        );
        ui.text_input(
            "timeout_inp",
            Rect::new(ox + 86.0, oy, 84.0, 28.0),
            &self.timeout_input,
            "120",
            false,
            None,
        );
        if ui.button_glass(
            "btn_save_to",
            Rect::new(ox + 178.0, oy, 84.0, 28.0),
            "Sauver",
            false,
            false,
        ) {
            let m = self.backend.save_timeout(&self.timeout_input);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 36.0;

        if ui.tactile_switch(
            "sw_notif",
            Rect::new(ox, oy, oiw, 32.0),
            "Notification système avant fenêtre",
            self.snap.notify_before_popup,
            false,
        ) {
            let m = self.backend.toggle_notify(!self.snap.notify_before_popup);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 38.0;
        if ui.tactile_switch(
            "sw_raw",
            Rect::new(ox, oy, oiw, 32.0),
            "Opt-in SSH avancé (capsule critique)",
            self.snap.allow_raw_approved,
            true,
        ) {
            let m = self.backend.toggle_raw(!self.snap.allow_raw_approved);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 38.0;
        if ui.tactile_switch(
            "sw_prod",
            Rect::new(ox, oy, oiw, 32.0),
            "Opt-in SSH PROD (capsule critique, 0 TTL)",
            self.snap.allow_prod_approved,
            true,
        ) {
            let m = self.backend.toggle_prod(!self.snap.allow_prod_approved);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 38.0;
        if ui.tactile_switch(
            "sw_sudo",
            Rect::new(ox, oy, oiw, 32.0),
            "Opt-in sudo local (capsule critique, 0 TTL)",
            self.snap.allow_sudo_approved,
            true,
        ) {
            let m = self.backend.toggle_sudo(!self.snap.allow_sudo_approved);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 38.0;
        ui.text_input(
            "sudo_sec",
            Rect::new(ox, oy, oiw - 96.0, 28.0),
            &self.sudo_secret_input,
            "Nom du secret coffre sudo",
            false,
            None,
        );
        if ui.button_glass(
            "btn_sudo_sec",
            Rect::new(ox + oiw - 88.0, oy, 88.0, 28.0),
            "Associer",
            false,
            false,
        ) {
            let m = self.backend.save_sudo_secret(&self.sudo_secret_input);
            self.refresh_snap();
            self.flash(m);
        }
        y += s2.h + 8.0;

        let content_h = (y + self.scroll_y) - scroll_r.y;
        self.max_scroll = (content_h - scroll_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);
        ui.pop_clip();
        ui.scrollbar(scroll_r, self.scroll_y, content_h);
    }
}
