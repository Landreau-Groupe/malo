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
    RevokeBootGrant { id: String },
    ClearBootGrants,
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
    pub hover_ssh_alias: Option<String>,
    pub scroll_y: f32,
    pub max_scroll: f32,
    pub focused: Option<&'static str>,
    pub tab_order: Vec<&'static str>,
    pub last_clicked_cursor: Option<usize>,
    last_hud_blocks_world: bool,
    last_hud_interactive_hover: bool,
    last_active_panel_rect: Option<Rect>,
    last_dock_rect: Option<Rect>,
    last_toast_rect: Option<Rect>,
    last_interactive_rects: Vec<Rect>,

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
    // Cached SSH link bezier tubes keyed by (domain, host count, quantized positions)
    ssh_link_cache_key: Option<(Domain, usize, Vec<[u32; 3]>)>,
    ssh_link_cache: Vec<(MeshData, Vec3, Vec3)>,
}

/// Day and hour of a journal date (`2026-12-28T09:07:00Z` → `28/12 09:07`), short enough for its
/// column. Anything written differently stays as it is.
fn short_time(stamp: &str) -> String {
    let dated = stamp.as_bytes().get(4) == Some(&b'-');
    match (stamp.get(5..7), stamp.get(8..10), stamp.get(11..16)) {
        (Some(month), Some(day), Some(hour)) if dated => format!("{day}/{month} {hour}"),
        _ => stamp.to_owned(),
    }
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
            cam_eye: Vec3::new(0.0, 0.68, 8.45),
            cam_target: Vec3::new(0.0, 0.02, 0.0),
            orbit_yaw: 0.0,
            orbit_pitch: 0.0,
            exploded: false,
            explode_anim: 0.0,
            vault_open_anim: 0.34,
            files_slide_anim: 0.0,
            hover_domain: None,
            hover_ssh_alias: None,
            scroll_y: 0.0,
            max_scroll: 0.0,
            focused: None,
            tab_order: Vec::new(),
            last_clicked_cursor: None,
            last_hud_blocks_world: false,
            last_hud_interactive_hover: false,
            last_active_panel_rect: None,
            last_dock_rect: None,
            last_toast_rect: None,
            last_interactive_rects: Vec::new(),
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
            ssh_link_cache_key: None,
            ssh_link_cache: Vec::new(),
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
            ApprovalDecision::AllowUntilReboot => {
                "Accord jusqu'au redémarrage simulé (non enregistré)"
            }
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

    pub fn is_transitioning(&self) -> bool {
        let (target_eye, target_tgt) = self.desired_camera();
        let cam_moving = (self.cam_eye - target_eye).length() > 0.015
            || (self.cam_target - target_tgt).length() > 0.015;
        let vault_target = if self.domain == Domain::Vault {
            1.0
        } else if self.hover_domain == Some(Domain::Vault) {
            0.46
        } else {
            0.34
        };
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
        let exp_target = if self.exploded { 1.0 } else { 0.0 };
        cam_moving
            || (self.vault_open_anim - vault_target).abs() > 0.005
            || (self.files_slide_anim - files_target).abs() > 0.005
            || (self.explode_anim - exp_target).abs() > 0.005
            || self.toast.is_some()
    }

    pub fn is_animating(&self) -> bool {
        self.is_transitioning() || matches!(self.domain, Domain::Home | Domain::Vault | Domain::Ssh)
    }

    #[must_use]
    pub fn is_point_on_hud(&self, mx: f32, my: f32) -> bool {
        self.confirm.is_some()
            || self
                .last_active_panel_rect
                .is_some_and(|r| r.contains(mx, my))
            || self.last_dock_rect.is_some_and(|r| r.contains(mx, my))
            || self.last_toast_rect.is_some_and(|r| r.contains(mx, my))
            || self
                .last_interactive_rects
                .iter()
                .any(|r| r.contains(mx, my))
    }

    #[must_use]
    pub const fn last_hud_blocks_world(&self) -> bool {
        self.last_hud_blocks_world
    }

    #[must_use]
    pub const fn is_hud_interactive_hover(&self) -> bool {
        self.last_hud_interactive_hover
    }

    #[must_use]
    pub const fn is_hovering_3d(&self) -> bool {
        self.hover_domain.is_some() || self.hover_ssh_alias.is_some()
    }

    fn desired_camera(&self) -> (Vec3, Vec3) {
        let (base_eye, base_tgt) = match self.domain {
            Domain::Home => (Vec3::new(0.0, 0.68, 8.45), Vec3::new(0.0, 0.02, 0.0)),
            Domain::Files => (Vec3::new(-1.42, 0.78, 4.75), Vec3::new(-1.42, 0.74, -0.92)),
            Domain::Ssh | Domain::Grants => {
                (Vec3::new(0.62, 0.38, 7.25), Vec3::new(0.62, 0.34, -0.82))
            }
            Domain::Vault => (Vec3::new(-0.54, -0.22, 7.15), Vec3::new(-0.54, -0.25, 0.20)),
            Domain::Gov => (Vec3::new(0.38, 0.36, 7.15), Vec3::new(0.38, 0.32, -1.60)),
            Domain::Audit => (Vec3::new(0.0, 0.35, 6.80), Vec3::new(0.0, 0.0, -0.50)),
            Domain::Settings => (Vec3::new(0.40, 0.26, 8.05), Vec3::new(0.40, 0.22, -0.30)),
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
            0.46
        } else {
            0.34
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
            let hit = self
                .portal_hits
                .iter()
                .filter_map(|&(dom, pos, r)| {
                    let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                    (d <= r).then_some((dom, d))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(dom, _)| dom);
            if let Some(dom) = hit {
                if dom == Domain::Home {
                    self.switch_domain(Domain::Settings);
                } else {
                    self.switch_domain(dom);
                }
                return true;
            }
        } else if self.domain == Domain::Ssh || self.domain == Domain::Grants {
            let hit = self
                .ssh_node_hits
                .iter()
                .filter_map(|(alias, _, pos, r)| {
                    let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                    (d <= *r).then_some((alias.clone(), d))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(alias, _)| alias);
            if let Some(alias) = hit {
                if self.domain == Domain::Grants {
                    self.switch_domain(Domain::Ssh);
                }
                self.select_ssh_host_by_alias(&alias);
                return true;
            }
        }
        false
    }

    pub fn update_hover_3d(&mut self, mx: f32, my: f32) {
        if self.domain == Domain::Home {
            self.hover_ssh_alias = None;
            self.hover_domain = self
                .portal_hits
                .iter()
                .filter_map(|&(dom, pos, r)| {
                    let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                    (d <= r).then_some((dom, d))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(dom, _)| dom);
        } else if self.domain == Domain::Ssh || self.domain == Domain::Grants {
            self.hover_domain = None;
            self.hover_ssh_alias = self
                .ssh_node_hits
                .iter()
                .filter_map(|(alias, _, pos, r)| {
                    let d = ((mx - pos.x).powi(2) + (my - pos.y).powi(2)).sqrt();
                    (d <= *r).then_some((alias.clone(), d))
                })
                .min_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(alias, _)| alias);
        } else {
            self.hover_domain = None;
            self.hover_ssh_alias = None;
        }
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
        let satin_ceramic = hex_linear(0xBCCAD8);
        let spine_titanium = hex_linear(0x7F95AA);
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
        // Indirect light washing the balcony and the plinth: it sets the galleries apart in depth
        let cove_tint = if self.snap.alert_mode {
            hex_linear(0xD98A84)
        } else {
            hex_linear(0x8FC2E2)
        };
        for (y, radius, width, strength) in [
            (0.90_f32, 9.36_f32, 0.30_f32, 0.34_f32),
            (-1.00, 9.66, 0.16, 0.26),
        ] {
            let ring = Mat4::translate(Vec3::new(0.0, y, -1.55))
                .mul(Mat4::rotate_x(FRAC_PI_2))
                .mul(Mat4::scale(Vec3::new(radius, radius, 1.0)));
            draws.push(
                DrawCall::optical_ribbon(ring, width, cove_tint, strength, 0.34)
                    .with_sort_bias(20.0),
            );
        }
        // Layered 3D volumetric skylight god-rays streaming down from the visible oculus onto Malo
        let cone_tint = if self.snap.alert_mode {
            hex_linear(0xFF9088)
        } else {
            hex_linear(0xB8E4FF)
        };
        let is_home = self.domain == Domain::Home;
        draws.push(
            DrawCall::volumetric_cone(
                Mat4::translate(Vec3::new(0.0, floor_y, -1.05))
                    .mul(Mat4::rotate_y(time_secs * 0.02)),
                cone_tint,
                if is_home { 0.40 } else { 0.28 },
                if is_home { 0.36 } else { 0.24 },
            )
            .with_sort_bias(18.0),
        );
        draws.push(
            DrawCall::volumetric_cone(
                Mat4::translate(Vec3::new(0.0, floor_y, -0.22))
                    .mul(Mat4::rotate_y(-time_secs * 0.015 + 1.1))
                    .mul(Mat4::scale(Vec3::new(0.56, 1.0, 0.56))),
                glacier,
                if is_home { 0.34 } else { 0.20 },
                if is_home { 0.30 } else { 0.18 },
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

            // Contact shadow and soft pool of light on the floor beneath the shield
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

            // Titanium spine moulded inside the crystal, just behind its bevel: it is only seen
            // through the glass, never around it
            draws.push(DrawCall::pbr(
                MeshId::ShieldFrame,
                core_m
                    .mul(Mat4::translate(Vec3::new(0.0, 0.0, -exp * 0.45)))
                    .mul(Mat4::scale(Vec3::new(0.94, 0.94, 1.0))),
                spine_titanium,
                0.90,
                0.32,
            ));

            // Chevron cut into the front face: bevelled facets falling to a V-shaped groove
            draws.push(
                DrawCall::pbr(
                    MeshId::ShieldChevron,
                    core_m.mul(Mat4::translate(Vec3::new(0.0, 0.02, 0.222 + exp * 0.58))),
                    hex_linear(if self.snap.alert_mode {
                        0xD79A96
                    } else {
                        0x9FCBE6
                    }),
                    0.58,
                    0.20,
                )
                .with_emissive_tint(if self.snap.alert_mode { coral } else { glacier }, 0.10),
            );

            // Thick moulded crystal block. Its relief comes from its bevels and from the light of
            // the studio only: nothing is outlined.
            draws.push(
                DrawCall::thick_glass(
                    MeshId::ShieldGlass,
                    core_m,
                    if self.snap.alert_mode {
                        hex_linear(0x52202A)
                    } else {
                        hex_linear(0x21507A)
                    },
                    0.30,
                    if self.snap.alert_mode { coral } else { glacier },
                    0.52,
                )
                .with_sort_bias(-0.2),
            );

            // Thin ribbons of light circling the crystal, one per protection level
            let hub = Vec3::new(core_pos.x, core_pos.y - 0.26 * core_scale, core_pos.z);
            let level = self.snap.security_level.clamp(1, 3);
            let sealed = self.snap.system_shield_state == "active";
            // Radius, width, tilt around x, tilt around z, lit
            let ribbons: [(f32, f32, f32, f32, bool); 3] = [
                (1.28, 0.120, 1.38, 0.03, true),
                (1.45, 0.080, 1.25, -0.14, level >= 2),
                (1.62, 0.060, 1.43, 0.12, level >= 3 || sealed),
            ];
            for (i, (radius, width, tilt_x, tilt_z, lit)) in ribbons.into_iter().enumerate() {
                let fi = i as f32;
                let sway = (time_secs * 0.22 + fi * 1.9).sin() * 0.018;
                let r = radius * core_scale;
                let ring = Mat4::translate(hub)
                    .mul(Mat4::rotate_x(tilt_x + sway))
                    .mul(Mat4::rotate_z(tilt_z - sway))
                    .mul(Mat4::scale(Vec3::new(r, r, 1.0)));
                let (tint, veil, core) = if lit {
                    (alert_col, 0.36, 0.62)
                } else {
                    (hex_linear(0x3B5670), 0.18, 0.16)
                };
                draws.push(
                    DrawCall::optical_ribbon(ring, width, tint, 0.62, veil)
                        .with_sort_bias(0.20 + fi * 0.1),
                );
                draws.push(
                    DrawCall::optical_ribbon(ring, width * 0.24, glacier, 0.95, core)
                        .with_sort_bias(0.15 + fi * 0.1),
                );
            }

            // Out-of-focus dust drifting along the ribbons
            for k in 0..20_usize {
                let kf = k as f32;
                let a = time_secs * (0.16 + (k % 5) as f32 * 0.03) + kf * 0.62;
                let orbit_r = (1.20 + (k % 4) as f32 * 0.14) * core_scale;
                let y = ((a + kf * 0.9).sin() * 0.24 - 0.24) * core_scale;
                let at = core_pos + Vec3::new(a.cos() * orbit_r, y, a.sin() * orbit_r * 0.40);
                let size = (0.050 + (k % 4) as f32 * 0.024) * core_scale;
                let twinkle = 0.75 + 0.25 * (time_secs * 0.9 + kf * 1.7).sin();
                draws.push(DrawCall::soft_volumetric_aura(
                    Mat4::translate(at).mul(Mat4::scale(Vec3::new(size, size, size))),
                    if k.is_multiple_of(3) {
                        glacier
                    } else {
                        alert_col
                    },
                    1.30,
                    0.46 * twinkle,
                ));
            }
        }

        // ── 2. LEFT WING: Sculpted Curved Optical Folder Plates + Sweeping Left Glass Ribbon ──
        let files_y = if self.domain == Domain::Home {
            0.94
        } else {
            0.74
        };
        let files_pos = Vec3::new(-2.82, files_y + bob * 0.55, -0.92);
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
                        hex_linear(0x173A58),
                        0.12,
                        glacier,
                        0.30,
                    )
                    .as_ribbon()
                    .with_sort_bias(1.4),
                );
                draws.push(
                    DrawCall::filament(
                        MeshId::LeftSweepRailTop,
                        Mat4::IDENTITY,
                        glacier,
                        0.55,
                        0.42,
                    )
                    .with_sort_bias(1.2),
                );
                draws.push(
                    DrawCall::filament(MeshId::LeftSweepRailBot, Mat4::IDENTITY, cyan, 0.40, 0.32)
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
                .mul(Mat4::rotate_x(0.06))
                .mul(Mat4::scale(Vec3::new(0.96, 0.94, 1.0)));

                let mut plate_dc = DrawCall::etched_glass(
                    MeshId::GlassMembrane,
                    pm,
                    if is_front {
                        hex_linear(0x11314F)
                    } else {
                        hex_linear(0x091A2E)
                    },
                    0.20 + fi * 0.07,
                    if is_front {
                        hex_linear(0x7FDDF6)
                    } else {
                        hex_linear(0x3D9BC2)
                    },
                    0.18 + fi * 0.06 + if is_front { slide * 0.14 } else { 0.0 },
                )
                .with_sort_bias((2 - i) as f32 * 0.38);
                plate_dc.roughness = if is_front { 0.16 } else { 0.20 };
                draws.push(plate_dc);
            }
            // Sleek curved satin-anodized titanium cradle rail resting beneath the folder stack
            let rail_m = Mat4::translate(files_pos + Vec3::new(-0.06, -0.50, -0.18))
                .mul(Mat4::rotate_y(0.44))
                .mul(Mat4::rotate_x(0.06))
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
            Vec3::new(-2.35, -0.25 + bob * 0.38, 0.20)
        } else {
            Vec3::new(-2.95, -0.58 + bob * 0.38, -0.10)
        };
        let open = self.vault_open_anim;
        if self.domain == Domain::Home || self.domain == Domain::Vault {
            let orb_sc = if self.domain == Domain::Vault {
                0.84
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

            // Brilliant-cut stone, seen from the home page through the gaps between the petals
            let gem_sc = (0.86 + open * 0.38) * orb_sc;
            let hover_y = (time_secs * 1.4).sin() * 0.035;
            let gem_m = Mat4::translate(vault_pos + Vec3::new(0.0, hover_y, 0.0))
                .mul(Mat4::rotate_y(time_secs * 0.42))
                .mul(Mat4::rotate_z(0.10))
                .mul(Mat4::scale(Vec3::new(gem_sc, gem_sc * 1.12, gem_sc)));
            draws.push(
                DrawCall::diamond_crystal(
                    MeshId::SecretShard,
                    gem_m,
                    hex_linear(0xA6EEFF),
                    cyan,
                    0.62 + open * 0.20,
                )
                .with_point_light(cyan, 1.7 + open * 4.4, 3.6)
                .with_sort_bias(0.15),
            );
            // Its glow: a small bright heart inside a wide faint mist, both without any silhouette
            for (size, strength, veil, bias) in [
                (0.30 + open * 0.08, 1.50, 0.50, 0.25_f32),
                (0.92 + open * 0.22, 0.50, 0.46, 0.30),
            ] {
                let d = size * orb_sc;
                let mist = Mat4::translate(vault_pos).mul(Mat4::scale(Vec3::new(d, d, d)));
                draws.push(
                    DrawCall::soft_volumetric_aura(mist, cyan, strength, veil).with_sort_bias(bias),
                );
            }
            // Ribbon of light around the waist of the stone
            let waist = (0.60 + open * 0.16) * orb_sc;
            let waist_m = Mat4::translate(vault_pos)
                .mul(Mat4::rotate_x(FRAC_PI_2))
                .mul(Mat4::scale(Vec3::new(waist, waist, 1.0)));
            draws.push(DrawCall::optical_ribbon(
                waist_m,
                0.050 * orb_sc,
                glacier,
                0.95,
                0.56,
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

            // Six petals, each with its ribbed inner side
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
                // Satin titanium-ceramic shell: broad soft reflections, no black and white stripes
                draws.push(DrawCall::pbr(
                    MeshId::VaultPetal,
                    pm,
                    satin_ceramic,
                    0.56,
                    0.44,
                ));
                // Dark anodized ribs on the inside, lit by the stone
                draws.push(DrawCall::pbr(
                    MeshId::VaultPetalLiner,
                    pm,
                    dark_titan,
                    0.72,
                    0.40,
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
                        satin_ceramic,
                        0.56,
                        0.44,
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
                // Status light glowing at the bottom of the bore
                let d = 0.24 * orb_sc;
                let led_m = Mat4::translate(hr_pos + Vec3::new(side * 0.02, 0.0, 0.0))
                    .mul(Mat4::scale(Vec3::new(d, d, d)));
                draws.push(DrawCall::soft_volumetric_aura(led_m, cyan, 1.35, 0.80));
            }
        }

        // ── 4. RIGHT WING: Blown-Glass 3D SSH Constellation (« Garde SSH ») ───────
        let r_scale = (height / 800.0).clamp(0.75, 1.35);
        let ssh_base_origin = Vec3::new(2.75, 0.36, -0.82);
        let ssh_bob = Vec3::new(0.0, bob * 0.42, 0.0);
        let ssh_origin = ssh_base_origin + ssh_bob;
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
                if let Some(&s0) = default_slots.first() {
                    node_positions.push((ssh_base_origin + s0, "dev", "dev"));
                }
                if let Some(&s1) = default_slots.get(1) {
                    node_positions.push((ssh_base_origin + s1, "staging", "staging"));
                }
                if let Some(&s2) = default_slots.get(2) {
                    node_positions.push((ssh_base_origin + s2, "prod", "prod"));
                }
            } else {
                for (i, h) in self.snap.hosts.iter().take(6).enumerate() {
                    let off = default_slots.get(i).copied().unwrap_or(Vec3::ZERO);
                    node_positions.push((
                        ssh_base_origin + off,
                        h.environment.as_str(),
                        h.alias.as_str(),
                    ));
                }
            }
            let hub_base = node_positions
                .first()
                .map_or(ssh_base_origin, |&(p, _, _)| p);

            // Rebuild cached bezier_tube meshes ONLY when domain or host layout changes
            let cache_key = (
                self.domain,
                node_positions.len(),
                node_positions
                    .iter()
                    .map(|&(p, _, _)| [p.x.to_bits(), p.y.to_bits(), p.z.to_bits()])
                    .collect::<Vec<_>>(),
            );
            let rise = Vec3::new(0.0, 0.46, 0.14);
            if self.ssh_link_cache_key.as_ref() != Some(&cache_key) {
                self.ssh_link_cache.clear();
                for &(base_np, _, _) in &node_positions {
                    if (base_np - hub_base).length_sq() > 1.0e-5 {
                        let from = hub_base + Vec3::new(0.0, 0.10, 0.0);
                        let to = base_np + Vec3::new(0.0, 0.10, 0.0);
                        let (c1, c2) = (from + rise, to + rise * 0.85);
                        for radius in [0.085_f32, 0.030_f32, 0.011_f32] {
                            self.ssh_link_cache.push((
                                bezier_tube(from, c1, c2, to, radius, 40, 12),
                                from,
                                to,
                            ));
                        }
                    }
                }
                self.ssh_link_cache_key = Some(cache_key);
            }

            let link_bob_m = Mat4::translate(ssh_bob);
            let mut link_idx = 0_usize;

            for (idx, &(base_np, env, alias)) in node_positions.iter().enumerate() {
                let np = base_np + ssh_bob;
                if (self.domain == Domain::Ssh || self.domain == Domain::Grants)
                    && let Some((sp, _)) = project_to_screen(vp, np, width, height)
                {
                    self.ssh_node_hits
                        .push((alias.to_owned(), env.to_owned(), sp, 46.0 * r_scale));
                }
                let is_selected = self
                    .selected_ssh_alias
                    .as_deref()
                    .is_some_and(|a| a == alias);
                let is_hovered = self.hover_ssh_alias.as_deref().is_some_and(|a| a == alias);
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
                            hex_linear(0xA8969C)
                        } else {
                            porcelain_silver
                        },
                        0.88,
                        0.27,
                    )
                    .with_emissive_tint(n_col, 0.02)
                    .with_hover(2.0),
                );
                // Status lens set in the recessed deck, lit from below in the colour of the host
                let deck = nm.mul(Mat4::translate(Vec3::new(0.0, 0.082, 0.0)));
                draws.push(DrawCall::glass(
                    MeshId::SshLid,
                    deck,
                    n_col,
                    0.46,
                    n_col,
                    if is_selected { 1.18 } else { 1.05 },
                ));
                draws.push(
                    DrawCall::soft_volumetric_aura(
                        deck.mul(Mat4::scale(Vec3::new(0.40, 0.10, 0.40))),
                        n_col,
                        1.10,
                        0.55,
                    )
                    .with_sort_bias(-0.05),
                );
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
                        if is_selected || is_hovered {
                            glacier
                        } else {
                            n_col
                        },
                        if is_selected {
                            0.78
                        } else if is_hovered {
                            0.64
                        } else {
                            0.42
                        },
                    )
                    .with_sort_bias(-0.2),
                );

                // Subtle soft under-glow when selected in Garde SSH (no harsh flat horizontal ring!)
                if is_selected {
                    draws.push(
                        DrawCall::soft_volumetric_aura(
                            Mat4::translate(np + Vec3::new(0.0, -0.16 * sc, 0.0))
                                .mul(Mat4::scale(Vec3::new(0.50 * sc, 0.14 * sc, 0.50 * sc))),
                            n_col,
                            0.62,
                            0.32,
                        )
                        .with_sort_bias(0.05),
                    );
                }

                // Sleek upright luminous 60s gauge arc framing `dev` cleanly (open gap centered at 6 o'clock!)
                if env == "dev" && !self.backend.dev_grants.is_empty() {
                    let prog = (1.0 - ((time_secs * 0.05) % 0.25)).clamp(0.64, 0.70);
                    draws.push(
                        DrawCall::gauge_arc(
                            Mat4::translate(np + Vec3::new(0.0, 0.03, 0.04))
                                .mul(Mat4::rotate_y(-0.14))
                                .mul(Mat4::rotate_x(0.06))
                                .mul(Mat4::rotate_z(2.136))
                                .mul(Mat4::scale(Vec3::new(0.56 * sc, 0.56 * sc, 0.56 * sc))),
                            hex_linear(0x1E3348),
                            hex_linear(0xBCEEFF),
                            prog,
                            0.86,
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
                            hex_linear(0x6A1D24),
                            0.26,
                            coral,
                            0.74,
                        )
                        .with_sort_bias(-0.35),
                    );
                }

                // Reuse cached bezier_tube geometry with live emissive pulse + gliding photons
                if (base_np - hub_base).length_sq() > 1.0e-5 {
                    let pulse = 0.92 + 0.14 * (time_secs * 1.4 + idx as f32 * 1.1).sin();
                    let layer_specs: [([f32; 3], f32, f32); 3] = [
                        (n_col, 0.62 * pulse, 0.42),
                        (n_col, 1.05 * pulse, 0.62),
                        (glacier, 1.70 * pulse, 0.80),
                    ];
                    let base_slot = link_idx * 3;
                    for (layer_i, (colour, strength, alpha)) in layer_specs.into_iter().enumerate()
                    {
                        if let Some((cached_mesh, _, _)) =
                            self.ssh_link_cache.get(base_slot + layer_i)
                        {
                            extras.push((
                                cached_mesh.clone(),
                                DrawCall::light_stream(link_bob_m, colour, strength, alpha),
                            ));
                        }
                    }
                    if let Some((_, from_base, to_base)) = self.ssh_link_cache.get(base_slot) {
                        let from_w = *from_base + ssh_bob;
                        let to_w = *to_base + ssh_bob;
                        let (c1_w, c2_w) = (from_w + rise, to_w + rise * 0.85);
                        for k in 0..2_usize {
                            let run = time_secs * 0.22 + idx as f32 * 0.37 + k as f32 * 0.5;
                            let t = (run % 1.0).clamp(0.08, 0.92);
                            let at = crate::engine::math::cubic_bezier(from_w, c1_w, c2_w, to_w, t);
                            let d = 0.12 * (t * PI).sin();
                            draws.push(DrawCall::soft_volumetric_aura(
                                Mat4::translate(at).mul(Mat4::scale(Vec3::new(d, d, d))),
                                glacier,
                                1.60,
                                0.75,
                            ));
                        }
                    }
                    link_idx += 1;
                }
            }
        }

        // ── 5. GOVERNANCE CRYSTAL (Dépôts view) ──────────────────────────────────
        if self.domain == Domain::Gov {
            let gov_pos = Vec3::new(-1.90, 0.32 + bob * 0.3, -1.60);
            let gm = Mat4::translate(gov_pos).mul(Mat4::rotate_y(time_secs * 0.14));
            draws.push(DrawCall::thick_glass(
                MeshId::HexPrism,
                gm,
                hex_linear(0x13324E),
                0.34,
                glacier,
                1.15,
            ));
            let orbit = gm
                .mul(Mat4::rotate_x(1.22))
                .mul(Mat4::scale(Vec3::new(1.42, 1.42, 1.0)));
            draws.push(DrawCall::optical_ribbon(orbit, 0.110, cyan, 0.70, 0.50));
        }

        // ── 6. LOWER FOREGROUND: Curved Optical Decision Ribbon (Accueil ONLY!) ──
        self.ribbon_anchors.clear();
        if self.domain == Domain::Home {
            let rib_origin = Vec3::new(0.0, -1.62, 0.18);
            let rib_m = Mat4::translate(rib_origin).mul(Mat4::rotate_x(0.06));
            draws.push(
                DrawCall::glass(
                    MeshId::DecisionRibbon,
                    rib_m,
                    hex_linear(0x15304A),
                    0.16,
                    glacier,
                    0.30,
                )
                .as_ribbon()
                .with_sort_bias(0.5),
            );
            // Polished edges of the glass and the fine fibre of the timeline
            for (y_off, col_r, strength, alpha) in [
                (0.17, glacier, 0.60, 0.44),
                (-0.17, cyan, 0.42, 0.34),
                (0.0, glacier, 0.80, 0.46),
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
            for &ang in &[-0.43_f32, 0.0_f32, 0.43_f32] {
                let (sa, ca) = ang.sin_cos();
                let local_p =
                    Vec3::new(sa * rib_radius, 0.0, (1.0 - ca) * rib_radius * 0.65 + 0.03);
                let wp = rib_m.transform_point(local_p);
                for (d, strength) in [(0.20_f32, 0.80_f32), (0.08, 1.90)] {
                    draws.push(DrawCall::soft_volumetric_aura(
                        Mat4::translate(wp).mul(Mat4::scale(Vec3::new(d, d, d))),
                        glacier,
                        strength,
                        0.80,
                    ));
                }
                if let Some((sp, _)) = project_to_screen(vp, wp, width, height) {
                    self.ribbon_anchors.push(sp);
                }
            }
        }

        // Update clickable 3D portal anchors for Home view (scaled smoothly with viewport height)
        self.portal_hits.clear();
        for (dom, world_p, radius_px) in [
            (Domain::Home, core_pos, 108.0 * r_scale),
            (Domain::Files, files_pos, 86.0 * r_scale),
            (Domain::Vault, vault_pos, 80.0 * r_scale),
            (
                Domain::Ssh,
                ssh_origin + Vec3::new(0.25, 0.04, 0.0),
                112.0 * r_scale,
            ),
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
        fn compute_toast_rect(ui: &mut UiFrame<'_>, msg: &str, width: f32) -> Rect {
            let tw = (ui.text_width(msg, FontStyle::Bold, 12.2) + 68.0)
                .clamp(220.0, 560.0)
                .min(width - 260.0);
            Rect::new((width - tw) * 0.5, 18.0, tw, 34.0)
        }

        let modal_open_at_start = self.confirm.is_some();
        let neutralized_input = UiInput {
            mouse_x: -10_000.0,
            mouse_y: -10_000.0,
            mouse_down: false,
            mouse_clicked: false,
            scroll_y: 0.0,
            scale: input.scale,
            focused_id: None,
            cursor_char: 0,
            select_all: false,
            time_secs: input.time_secs,
        };
        let pointer_over_toast = !modal_open_at_start
            && self.toast.as_ref().is_some_and(|(msg, _, _)| {
                let mut measure_ui = UiFrame::new(text, input);
                compute_toast_rect(&mut measure_ui, msg, width)
                    .contains(input.mouse_x, input.mouse_y)
            });
        let pointer_neutralized_input = UiInput {
            mouse_x: -10_000.0,
            mouse_y: -10_000.0,
            mouse_down: false,
            mouse_clicked: false,
            scroll_y: 0.0,
            scale: input.scale,
            focused_id: input.focused_id,
            cursor_char: input.cursor_char,
            select_all: input.select_all,
            time_secs: input.time_secs,
        };
        let bg_input = if modal_open_at_start {
            &neutralized_input
        } else if pointer_over_toast {
            &pointer_neutralized_input
        } else {
            input
        };

        let active_panel_rect = match self.domain {
            Domain::Home => None,
            Domain::Files | Domain::Vault | Domain::Gov | Domain::Settings => {
                Some(self.side_pane(width, height, true))
            }
            Domain::Ssh | Domain::Grants => Some(self.side_pane(width, height, false)),
            Domain::Audit => Some(self.audit_pane(width, height)),
        };

        let nav_w = 656.0_f32.min(width - 28.0);
        let nav_h = 64.0_f32;
        let nav_r = Rect::new((width - nav_w) * 0.5, height - 76.0, nav_w, nav_h);

        let (
            mut batches,
            mut interactive_rects,
            mut tab_order,
            mut clicked_id,
            mut clicked_cursor,
            mut interactive_hover,
        ) = {
            let mut ui = UiFrame::new(text, bg_input);

            // Minimal floating brand & security status (top-left)
            ui.text_raw(
                26.0,
                20.0,
                "Malo",
                FontStyle::Bold,
                21.0,
                rgba_hex(palette::TEXT_PRIMARY, 0.98),
            );
            let brand_line = 20.0 + ui.ascent(FontStyle::Bold, 21.0);
            ui.text_raw(
                86.0,
                brand_line - ui.ascent(FontStyle::Regular, 12.4),
                &format!(
                    "Niveau {} · {}",
                    self.snap.security_level, self.snap.level_label
                ),
                FontStyle::Regular,
                12.4,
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
                Rect::new(26.0, 48.0, 178.0, 22.0),
                &format!("Bouclier N3 : {}", self.snap.system_shield_badge),
                shield_col,
                0x122234,
                shield_col,
            );
            if self.snap.alert_mode {
                ui.pill_badge(
                    Rect::new(212.0, 48.0, 134.0, 22.0),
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
                Rect::new(rx - 162.0, 18.0, 162.0, 32.0),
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

            // Floating high-contrast frosted-glass navigation dock at bottom center
            let nav_items: [(Domain, &'static str, &str, IconKind); 7] = [
                (Domain::Home, "nav_0", "Accueil", IconKind::Home),
                (Domain::Files, "nav_1", "Fichiers", IconKind::Files),
                (Domain::Ssh, "nav_2", "SSH", IconKind::Ssh),
                (Domain::Vault, "nav_3", "Coffre", IconKind::Vault),
                (Domain::Gov, "nav_4", "Dépôts", IconKind::Git),
                (Domain::Audit, "nav_5", "Journal", IconKind::Audit),
                (Domain::Settings, "nav_6", "Réglages", IconKind::Settings),
            ];
            let slot_h = 54.0_f32;
            ui.shadow(nav_r, nav_h * 0.5, 24.0, rgba_hex(0x030812, 0.62));
            ui.frosted_panel(
                nav_r,
                nav_h * 0.5,
                rgba_hex(0x0B1524, 0.82),
                rgba_hex(palette::GLASS_RIM, 0.56),
                1.0,
                0.42,
                0.985,
                0.42,
            );
            let slot_w = (nav_w - 12.0) / 7.0;
            for (i, &(dom, id, lbl, icon)) in nav_items.iter().enumerate() {
                let active =
                    self.domain == dom || (dom == Domain::Ssh && self.domain == Domain::Grants);
                let sr = Rect::new(
                    nav_r.x + 6.0 + slot_w * i as f32,
                    nav_r.y + (nav_h - slot_h) * 0.5,
                    slot_w,
                    slot_h,
                );
                let (hov, _, foc) = ui.hitbox(id, sr);
                if active {
                    ui.shadow(sr, slot_h * 0.5, 10.0, rgba_hex(palette::CYAN, 0.28));
                    ui.glass_panel(
                        sr,
                        slot_h * 0.5,
                        rgba_hex(0x2B5976, 0.84),
                        rgba_hex(palette::CYAN, 0.90),
                        1.1,
                        0.85,
                    );
                } else if hov || foc {
                    ui.glass_panel(
                        sr,
                        slot_h * 0.5,
                        rgba_hex(0x21354E, 0.58),
                        rgba_hex(
                            if foc {
                                palette::FOCUS_RING
                            } else {
                                palette::GLACIER
                            },
                            0.52,
                        ),
                        1.0,
                        0.35,
                    );
                }
                let ic_col = if active || hov {
                    rgba_hex(palette::TEXT_PRIMARY, 1.0)
                } else {
                    rgba_hex(palette::TEXT_SECONDARY, 0.96)
                };
                ui.icon(icon, sr.x + sr.w * 0.5, sr.y + 17.5, 20.5, ic_col);
                ui.text_centered(
                    Rect::new(sr.x, sr.y + 32.0, sr.w, 20.0),
                    lbl,
                    if active {
                        FontStyle::Bold
                    } else {
                        FontStyle::Regular
                    },
                    12.4,
                    ic_col,
                );
                if ui.clicked_id == Some(id) {
                    self.switch_domain(dom);
                }
            }

            let rects: Vec<Rect> = ui.hits.iter().map(|h| h.rect).collect();
            (
                ui.batches,
                rects,
                ui.tab_order,
                ui.clicked_id,
                ui.clicked_text_cursor,
                ui.any_hovered,
            )
        };

        // Spatial frosted confirmation modal overlay (defaults to Cancel / Escape!) + toast capsule
        let mut toast_rect: Option<Rect> = None;
        if self.confirm.is_some() || self.toast.is_some() {
            // If confirm was just opened on this frame by a background click, neutralize the modal
            // input for this frame so that same click cannot immediately fire Confirmer/Annuler.
            let fg_input = if self.confirm.is_some() && !modal_open_at_start {
                &neutralized_input
            } else {
                input
            };
            let mut fg_ui = UiFrame::new(text, fg_input);

            if let Some((title, message, action)) = self.confirm.clone() {
                fg_ui.glass_panel(
                    Rect::new(0.0, 0.0, width, height),
                    0.0,
                    rgba_hex(0x050B14, 0.64),
                    rgba_hex(0, 0.0),
                    0.0,
                    0.0,
                );
                let mw = 468.0_f32.min(width - 48.0);
                let mh = 216.0_f32;
                let mr = Rect::new((width - mw) * 0.5, (height - mh) * 0.5, mw, mh);
                fg_ui.shadow(mr, 26.0, 30.0, rgba_hex(palette::CORAL, 0.28));
                fg_ui.frosted_panel(
                    mr,
                    26.0,
                    rgba_hex(0x0E1828, 0.86),
                    rgba_hex(palette::CORAL, 0.78),
                    1.4,
                    0.78,
                    0.99,
                    0.55,
                );
                fg_ui.pill_badge(
                    Rect::new(mr.x + (mw - 134.0) * 0.5, mr.y + 18.0, 134.0, 22.0),
                    "CONFIRMATION",
                    0xFFD5D0,
                    palette::CORAL_BG,
                    palette::CORAL,
                );
                fg_ui.text_centered(
                    Rect::new(mr.x + 22.0, mr.y + 48.0, mw - 44.0, 24.0),
                    &title,
                    FontStyle::Bold,
                    17.0,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                fg_ui.text_wrapped(
                    mr.x + 28.0,
                    mr.y + 82.0,
                    mw - 56.0,
                    &message,
                    FontStyle::Regular,
                    12.5,
                    rgba_hex(palette::TEXT_SECONDARY, 1.0),
                );
                let bw = ((mw - 68.0) * 0.5).min(188.0);
                if fg_ui.button_glass(
                    "cfm_cancel",
                    Rect::new(mr.x + 26.0, mr.y + mh - 54.0, bw, 38.0),
                    "Annuler (Échap)",
                    false,
                    false,
                ) {
                    self.confirm = None;
                }
                if fg_ui.button_primary(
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
                let tr = compute_toast_rect(&mut fg_ui, msg, width);
                toast_rect = Some(tr);
                fg_ui.shadow(tr, 17.0, 16.0, rgba_hex(rim, 0.25));
                fg_ui.frosted_panel(
                    tr,
                    17.0,
                    rgba_hex(bg, 0.84),
                    rgba_hex(rim, 0.78),
                    1.2,
                    0.55,
                    0.98,
                    0.35,
                );
                fg_ui.text_left(
                    Rect::new(tr.x + 18.0, tr.y, tr.w - 54.0, tr.h),
                    msg,
                    FontStyle::Bold,
                    12.2,
                    rgba_hex(fg, 1.0),
                );
                if fg_ui.button_glass(
                    "toast_x",
                    Rect::new(tr.x + tr.w - 28.0, tr.y + 6.0, 22.0, 22.0),
                    "×",
                    false,
                    false,
                ) {
                    self.toast = None;
                }
            }

            batches.extend(fg_ui.batches);
            if modal_open_at_start {
                interactive_rects = fg_ui.hits.iter().map(|h| h.rect).collect();
                tab_order = fg_ui.tab_order;
                clicked_id = fg_ui.clicked_id;
                clicked_cursor = fg_ui.clicked_text_cursor;
                interactive_hover = fg_ui.any_hovered;
            } else {
                interactive_rects.extend(fg_ui.hits.iter().map(|h| h.rect));
                tab_order.extend(fg_ui.tab_order);
                if fg_ui.clicked_id.is_some() {
                    clicked_id = fg_ui.clicked_id;
                }
                if fg_ui.clicked_text_cursor.is_some() {
                    clicked_cursor = fg_ui.clicked_text_cursor;
                }
                interactive_hover |= fg_ui.any_hovered;
            }
        }

        if let Some(cid) = clicked_id {
            self.focused = Some(cid);
        } else if input.mouse_clicked {
            self.focused = None;
        }
        self.last_clicked_cursor = clicked_cursor;
        self.tab_order = tab_order;

        let mx = input.mouse_x;
        let my = input.mouse_y;
        let hud_blocks_world = interactive_hover
            || active_panel_rect.is_some_and(|r| r.contains(mx, my))
            || nav_r.contains(mx, my)
            || toast_rect.is_some_and(|r| r.contains(mx, my))
            || self.confirm.is_some()
            || modal_open_at_start;

        self.last_active_panel_rect = active_panel_rect;
        self.last_dock_rect = Some(nav_r);
        self.last_toast_rect = toast_rect;
        self.last_interactive_rects = interactive_rects;
        self.last_hud_interactive_hover = interactive_hover;
        self.last_hud_blocks_world = hud_blocks_world;

        (batches, hud_blocks_world)
    }

    fn execute_confirm(&mut self, action: ConfirmAction) {
        let msg = match action {
            ConfirmAction::RemoveRule { kind, index } => {
                self.backend.remove_guard_rule(kind, index)
            }
            ConfirmAction::RemoveHost { index } => {
                let prev_len = self.backend.config.ssh.hosts.len();
                if self.editing_host_idx == Some(index) {
                    self.cancel_edit_host();
                }
                let msg = self.backend.remove_ssh_host(index);
                if self.backend.config.ssh.hosts.len() < prev_len
                    && let Some(editing) = self.editing_host_idx
                    && editing > index
                {
                    self.editing_host_idx = editing.checked_sub(1);
                }
                msg
            }
            ConfirmAction::RemoveSecret { name } => self.backend.remove_secret(&name),
            ConfirmAction::RevokeGrant { id } => self.backend.revoke_grant(&id),
            ConfirmAction::RevokeBootGrant { id } => self.backend.revoke_boot_grant(&id),
            ConfirmAction::ClearBootGrants => self.backend.clear_boot_grants(),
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
                &format!("{}s", self.snap.dev_grant_cooldown_seconds),
                FontStyle::Bold,
                12.5,
                rgba_hex(palette::GLACIER, 0.96),
            );
        }

        // Pure floating spatial labels anchored directly to the real 3D sculptures (clickable!)
        let anchors: [(Domain, Domain, &'static str, Vec3, &str, String); 4] = [
            (
                Domain::Files,
                Domain::Files,
                "home_lbl_files",
                Vec3::new(-2.82, 0.24, -0.92),
                "Fichiers",
                format!("{} règles", self.snap.rules_count),
            ),
            (
                Domain::Vault,
                Domain::Vault,
                "home_lbl_vault",
                Vec3::new(-2.95, -1.48, -0.10),
                "Coffre",
                format!("{} secrets", self.snap.vault_count),
            ),
            (
                Domain::Ssh,
                Domain::Ssh,
                "home_lbl_ssh",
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
                Domain::Settings,
                "home_lbl_settings",
                Vec3::new(0.0, -0.82, 0.25),
                "",
                format!(
                    "Niveau {} · Bouclier N3 {}",
                    self.snap.security_level,
                    self.snap.system_shield_badge.to_lowercase()
                ),
            ),
        ];
        for (dom, target_dom, lbl_id, wp, title, sub) in &anchors {
            if let Some((sp, _)) = project_to_screen(vp, *wp, width, height) {
                let half_w = ui
                    .text_width(sub, FontStyle::Regular, 12.4)
                    .max(ui.text_width(title, FontStyle::Bold, 14.4))
                    * 0.5;
                let (top, tall) = if title.is_empty() {
                    (-11.0, 24.0)
                } else {
                    (-14.0, 44.0)
                };
                let hit_r = Rect::new(
                    sp.x - (half_w + 14.0),
                    sp.y + top,
                    (half_w + 14.0) * 2.0,
                    tall,
                );
                let (lbl_hov, _, lbl_foc) = ui.hitbox(lbl_id, hit_r);
                if lbl_hov {
                    self.hover_domain = Some(*dom);
                }
                let hov = self.hover_domain == Some(*dom) || lbl_hov || lbl_foc;
                ui.shadow(
                    Rect::new(
                        sp.x - (half_w + 10.0),
                        sp.y + top + 2.0,
                        (half_w + 10.0) * 2.0,
                        tall - 2.0,
                    ),
                    tall * 0.5,
                    22.0,
                    rgba_hex(0x050B15, 0.68),
                );
                if !title.is_empty() {
                    ui.text_centered(
                        Rect::new(sp.x - 116.0, sp.y - 13.0, 232.0, 22.0),
                        title,
                        FontStyle::Bold,
                        if hov { 15.5 } else { 14.4 },
                        rgba_hex(
                            if hov {
                                palette::CYAN
                            } else {
                                palette::TEXT_PRIMARY
                            },
                            0.98,
                        ),
                    );
                }
                ui.text_centered(
                    Rect::new(
                        sp.x - 140.0,
                        if title.is_empty() {
                            sp.y - 10.0
                        } else {
                            sp.y + 9.0
                        },
                        280.0,
                        20.0,
                    ),
                    sub,
                    FontStyle::Regular,
                    12.4,
                    rgba_hex(
                        if hov && title.is_empty() {
                            palette::CYAN
                        } else {
                            palette::TEXT_SECONDARY
                        },
                        0.96,
                    ),
                );
                if ui.clicked_id == Some(*lbl_id) {
                    self.switch_domain(*target_dom);
                }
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
        let pw = (width * 0.168).clamp(142.0, 206.0);
        let ribbon_y_cap = height - 110.0;
        for (i, row) in pills.iter().enumerate() {
            let anchor = self.ribbon_anchors.get(i).copied().unwrap_or_else(|| {
                let spacing = pw + 18.0;
                Vec2::new(
                    width * 0.5 + (i as f32 - 1.0) * spacing,
                    height - 132.0 - (i as f32 - 1.0).abs() * 8.0,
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

        // Readable orbit hint inside a subtle smoked pill when horizontal room permits next to dock
        let hint_txt = "Glisser : orbite · E : éclater · R : recentrer";
        let hint_w = ui.text_width(hint_txt, FontStyle::Regular, 12.0) + 22.0;
        let dock_w = 656.0_f32.min(width - 28.0);
        let dock_right = f32::midpoint(width, dock_w);
        if dock_right + hint_w + 26.0 <= width {
            let hr = Rect::new(width - hint_w - 16.0, height - 56.0, hint_w, 26.0);
            ui.glass_panel(
                hr,
                13.0,
                rgba_hex(0x091322, 0.70),
                rgba_hex(palette::GLASS_RIM, 0.28),
                0.9,
                0.24,
            );
            ui.text_centered(
                hr,
                hint_txt,
                FontStyle::Regular,
                12.0,
                rgba_hex(0xC6DAEC, 0.92),
            );
        }
    }

    fn side_pane(&self, width: f32, height: f32, right_side: bool) -> Rect {
        let pw = (width * 0.485).clamp(436.0, 592.0).min(width - 48.0);
        let ph = (height - 178.0).max(330.0);
        let x = if right_side { width - pw - 24.0 } else { 24.0 };
        Rect::new(x, 82.0, pw, ph)
    }

    fn audit_pane(&self, width: f32, height: f32) -> Rect {
        let pw = 796.0_f32.min(width - 48.0);
        let ph = (height - 178.0).max(330.0);
        Rect::new((width - pw) * 0.5, 82.0, pw, ph)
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
        ui.text_elided(
            x,
            y,
            iw,
            "Accès direct bloqué · Lecture unique via « malo guard request »",
            FontStyle::Regular,
            12.0,
            rgba_hex(palette::TEXT_SECONDARY, 0.92),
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
            "Écrire",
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
                12.0,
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
        let content_h = rules.len() as f32 * 52.0;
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
            let rr = Rect::new(list_r.x, ry, row_w, 46.0);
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
                    12.2,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 25.0,
                    rr.w - 86.0,
                    &format!(
                        "{} · {}{}",
                        rule.kind,
                        rule.label,
                        if rule.strict { " · strict" } else { "" }
                    ),
                    FontStyle::Regular,
                    12.0,
                    rgba_hex(palette::TEXT_MUTED, 0.96),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 66.0, rr.y + 11.0, 56.0, 24.0),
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
            ry += 52.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_ssh(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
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
            &format!(
                "Accords ({})",
                self.backend.dev_grants.len() + self.backend.boot_grants.len()
            ),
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
            Rect::new(sx, s1.y + 8.0, 96.0, 30.0),
            &self.sim_alias,
            "alias",
            false,
            None,
        );
        ui.text_input(
            "sim_cmd",
            Rect::new(sx + 102.0, s1.y + 8.0, siw - 190.0, 30.0),
            &self.sim_cmd,
            "Commande SSH (ex. uptime)",
            false,
            None,
        );
        if ui.button_glass(
            "btn_sim",
            Rect::new(sx + siw - 82.0, s1.y + 8.0, 82.0, 30.0),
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
                12.0,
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
        let s2 = Rect::new(x, y, iw, 168.0);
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
        let mut fy = s2.y + 10.0;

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
            12.0,
            rgba_hex(
                if is_editing {
                    palette::AMBER
                } else {
                    palette::TEXT_MUTED
                },
                0.96,
            ),
        );
        fy += 20.0;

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
            "utilisateur",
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
            "Clé privée (facultatif)",
            false,
            None,
        );
        let pwd_ph = if is_editing && self.editing_host_has_pwd {
            "Vide : mot de passe conservé"
        } else {
            "Mot de passe (facultatif)"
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
        let content_h = hosts.len() as f32 * 56.0;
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
            let rr = Rect::new(list_r.x, ry, row_w, 50.0);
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
                let name_w = ui
                    .text_width(&h.alias, FontStyle::Bold, 12.4)
                    .min(rr.w - 210.0);
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 8.0,
                    name_w + 1.0,
                    &h.alias,
                    FontStyle::Bold,
                    12.4,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.tag(rr.x + name_w + 22.0, rr.y + 15.0, &h.environment, badge_c);
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 27.0,
                    rr.w - 138.0,
                    &format!("{} · {}", h.target, h.auth_label),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_SECONDARY, 0.94),
                );
                let edit = ui.button_row(
                    Rect::new(rr.x + rr.w - 118.0, rr.y + 13.0, 52.0, 24.0),
                    "Éditer",
                );
                if edit || (row_hov && ui.input.mouse_clicked) {
                    self.begin_edit_host(h);
                }
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 62.0, rr.y + 13.0, 54.0, 24.0),
                    "Retirer",
                ) {
                    self.confirm = Some((
                        "Retirer cet hôte SSH ?".to_owned(),
                        format!("L’hôte « {} » sera retiré de la configuration.", h.alias),
                        ConfirmAction::RemoveHost { index: h.index },
                    ));
                }
            }
            ry += 56.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);

        // Interactive floating frosted badges drawn AFTER frosted deck so never hidden behind it!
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
            let pw = (ui.text_width(alias, FontStyle::Bold, 12.0) + 28.0).clamp(78.0, 156.0);
            let px = (sp.x - pw * 0.5).clamp(12.0, width - pw - 12.0);
            let nid = node_ids.get(i).copied().unwrap_or("snode_0");
            if ui.frosted_pill_button(
                nid,
                Rect::new(px, sp.y + 32.0, pw, 24.0),
                alias,
                fg,
                bg,
                fg,
                is_sel,
            ) {
                self.select_ssh_host_by_alias(alias);
            }
        }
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
            "Accords actifs",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        let has_boot = !self.backend.boot_grants.is_empty();
        if has_boot
            && ui.button_glass(
                "btn_clear_boot",
                Rect::new(x + iw - 284.0, y - 3.0, 154.0, 28.0),
                "Effacer session",
                false,
                true,
            )
        {
            self.confirm = Some((
                "Effacer tous les accords de session ?".to_owned(),
                format!(
                    "{} accord(s) « jusqu'au redémarrage » seront révoqués immédiatement.",
                    self.backend.boot_grants.len()
                ),
                ConfirmAction::ClearBootGrants,
            ));
        }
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

        let notice = format!(
            "Session : valables jusqu'au redémarrage du PC (audit SHA-256). Dev permanents : {} s min.",
            self.snap.dev_grant_cooldown_seconds
        );
        let notice_h = ui.wrapped_height(iw - 28.0, &notice, FontStyle::Regular, 12.0);
        let info_r = Rect::new(x, y, iw, notice_h + 18.0);
        ui.section_deck(info_r, palette::CYAN);
        ui.text_wrapped(
            info_r.x + 14.0,
            info_r.y + 10.0,
            info_r.w - 28.0,
            &notice,
            FontStyle::Regular,
            12.0,
            rgba_hex(palette::CYAN, 0.96),
        );
        y += info_r.h + 12.0;

        if !self.backend.grant_error.is_empty() {
            y = ui.text_wrapped(
                x,
                y,
                iw,
                &self.backend.grant_error,
                FontStyle::Bold,
                12.0,
                rgba_hex(palette::CORAL, 1.0),
            ) + 10.0;
        }

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let boot_grants = self.backend.boot_grants.clone();
        let grants = self.backend.dev_grants.clone();
        let total_rows = boot_grants.len() + grants.len();
        let content_h = total_rows as f32 * 64.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if total_rows == 0 {
            ui.text_centered(
                list_r,
                "Aucun accord actif. Cochez « Jusqu'au redémarrage » dans une pop-up.",
                FontStyle::Regular,
                12.5,
                rgba_hex(palette::TEXT_MUTED, 0.9),
            );
        }
        let mut gy = list_r.y - self.scroll_y;
        for bg in &boot_grants {
            let rr = Rect::new(list_r.x, gy, list_r.w, 56.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    14.0,
                    rgba_hex(0x1E2233, 0.80),
                    rgba_hex(palette::AMBER, 0.45),
                    1.0,
                    0.3,
                );
                ui.text_elided(
                    rr.x + 14.0,
                    rr.y + 9.0,
                    rr.w - 104.0,
                    &format!("[REBOOT · {}]  {}", bg.category, bg.label),
                    FontStyle::Bold,
                    12.5,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + 14.0,
                    rr.y + 30.0,
                    rr.w - 104.0,
                    &format!(
                        "ID {} · {} usage(s) · depuis {} UTC",
                        bg.short_id,
                        bg.uses,
                        short_time(&bg.time)
                    ),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 86.0, rr.y + 14.0, 74.0, 28.0),
                    "Révoquer",
                ) {
                    self.confirm = Some((
                        "Révoquer cet accord de session ?".to_owned(),
                        format!("{} ({}) — repassera par validation.", bg.label, bg.short_id),
                        ConfirmAction::RevokeBootGrant { id: bg.id.clone() },
                    ));
                }
            }
            gy += 64.0;
        }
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
                    rr.y + 9.0,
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
                    &format!(
                        "ID {} · dernier usage {} UTC",
                        g.short_id,
                        short_time(&g.time)
                    ),
                    FontStyle::Mono,
                    12.0,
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
        let inv_body = "• Session [REBOOT] : lié au démarrage noyau courant (disparaît au redémarrage du PC).\n• Dev permanents : hôtes dev uniquement · Révocation en 1 clic · Journalisation SHA-256.";
        let inv_body_h = ui.wrapped_height(iw - 28.0, inv_body, FontStyle::Regular, 12.0);
        let card_h = (inv_body_h + 44.0).max(88.0);
        if list_r.h > content_h + card_h + 24.0 {
            let inv_r = Rect::new(x, p.y + p.h - card_h - 16.0, iw, card_h);
            ui.section_deck(inv_r, palette::GLASS_RIM);
            ui.text_raw(
                inv_r.x + 14.0,
                inv_r.y + 12.0,
                "Garanties de sécurité · Accords",
                FontStyle::Bold,
                12.4,
                rgba_hex(palette::GLACIER, 0.96),
            );
            ui.text_wrapped(
                inv_r.x + 14.0,
                inv_r.y + 33.0,
                inv_r.w - 28.0,
                inv_body,
                FontStyle::Regular,
                12.0,
                rgba_hex(palette::TEXT_SECONDARY, 0.92),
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
        ui.text_elided(
            x,
            y,
            iw,
            "Injection aveugle ChaCha20-Poly1305 · Valeurs jamais réaffichées",
            FontStyle::Regular,
            12.0,
            rgba_hex(palette::CYAN, 0.94),
        );
        y += 22.0;

        // Stratum 1: Seal new secret deck
        let s1 = Rect::new(x, y, iw, 150.0);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 10.0;
        let siw = s1.w - 20.0;
        let mut sy = s1.y + 10.0;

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
        let content_h = secrets.len() as f32 * 56.0;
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
            let rr = Rect::new(list_r.x, ry, row_w, 50.0);
            if rr.y + rr.h >= list_r.y && rr.y <= list_r.y + list_r.h {
                ui.glass_panel(
                    rr,
                    12.0,
                    rgba_hex(0x111E31, 0.76),
                    rgba_hex(palette::CYAN, 0.30),
                    1.0,
                    0.26,
                );
                // Name first, then the variable it feeds, lighter and on the same baseline
                let name_w = ui
                    .text_width(&s.name, FontStyle::Bold, 12.4)
                    .min(rr.w * 0.44);
                let line = rr.y + 8.0 + ui.ascent(FontStyle::Bold, 12.4);
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 8.0,
                    name_w + 1.0,
                    &s.name,
                    FontStyle::Bold,
                    12.4,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_elided(
                    rr.x + name_w + 24.0,
                    line - ui.ascent(FontStyle::Mono, 12.0),
                    rr.w - name_w - 124.0,
                    &format!("${}", s.env_var),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::GLACIER, 0.86),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 28.0,
                    rr.w - 106.0,
                    &format!("{} · {} · {}", s.kind, s.fingerprint, s.description),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                if ui.button_row(
                    Rect::new(rr.x + rr.w - 84.0, rr.y + 13.0, 74.0, 24.0),
                    "Supprimer",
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
            ry += 56.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_gov(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.side_pane(width, height, true);
        self.draw_frosted_deck(ui, p, palette::GLASS_RIM);

        let x = p.x + 20.0;
        let iw = p.w - 40.0;
        let mut y = p.y + 18.0;

        ui.text_raw(
            x,
            y,
            "Gouvernance des dépôts",
            FontStyle::Bold,
            17.5,
            rgba_hex(palette::TEXT_PRIMARY, 1.0),
        );
        y += 23.0;
        ui.text_elided(
            x,
            y,
            iw,
            "Règles déterministes multi-IA (.malo/rules.md, AGENTS.md, manifeste SHA-256)",
            FontStyle::Regular,
            12.0,
            rgba_hex(palette::TEXT_SECONDARY, 0.92),
        );
        y += 24.0;

        // Stratum 1: Repository controls (responsive 4-wide or 2×2 grid for 860×620!)
        let siw = iw - 24.0;
        let two_rows = siw < 430.0;
        let s1_h = if two_rows { 128.0 } else { 92.0 };
        let s1 = Rect::new(x, y, iw, s1_h);
        ui.section_deck(s1, palette::CYAN);
        let sx = s1.x + 12.0;
        ui.text_input(
            "repo_path",
            Rect::new(sx, s1.y + 10.0, siw, 32.0),
            &self.repo_path,
            "Chemin du dépôt (ex. .)",
            false,
            None,
        );
        let gap = 8.0;
        let (r0, r1, r2, r3) = if two_rows {
            let bw = (siw - gap) * 0.5;
            let by1 = s1.y + 50.0;
            let by2 = s1.y + 88.0;
            (
                Rect::new(sx, by1, bw, 30.0),
                Rect::new(sx + bw + gap, by1, bw, 30.0),
                Rect::new(sx, by2, bw, 30.0),
                Rect::new(sx + bw + gap, by2, bw, 30.0),
            )
        } else {
            let bw = (siw - gap * 3.0) / 4.0;
            let by = s1.y + 50.0;
            (
                Rect::new(sx, by, bw, 30.0),
                Rect::new(sx + bw + gap, by, bw, 30.0),
                Rect::new(sx + (bw + gap) * 2.0, by, bw, 30.0),
                Rect::new(sx + (bw + gap) * 3.0, by, bw, 30.0),
            )
        };
        if ui.button_glass(
            "btn_gov_strict",
            r0,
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
        if ui.button_glass("btn_gov_prev", r1, "Prévisualiser", false, false) {
            let (m, l) = self.backend.preview_init(&self.repo_path, self.init_strict);
            self.gov_summary = m;
            self.gov_level = l;
            self.findings.clear();
        }
        if ui.button_glass("btn_gov_apply", r2, "Synchroniser", false, false) {
            let (m, l) = self.backend.apply_init(&self.repo_path, self.init_strict);
            self.gov_summary = m;
            self.gov_level = l;
            self.findings.clear();
            self.refresh_snap();
        }
        if ui.button_primary("btn_gov_check", r3, "Contrôler", false, false) {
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
                12.2,
                rgba_hex(col, 1.0),
            ) + 10.0;
        }

        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let content_h = self.findings.len() as f32 * 54.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);

        ui.push_clip(list_r);
        if self.findings.is_empty() && self.gov_summary.is_empty() {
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
            let next_y = if list_r.w < 460.0 {
                let mut py = list_r.y + 8.0;
                for (t, sub, col) in &pillars {
                    let cr = Rect::new(list_r.x, py, list_r.w, 50.0);
                    ui.section_deck(cr, *col);
                    ui.text_elided(
                        cr.x + 14.0,
                        cr.y + 8.0,
                        cr.w - 28.0,
                        t,
                        FontStyle::Bold,
                        12.4,
                        rgba_hex(*col, 0.96),
                    );
                    ui.text_elided(
                        cr.x + 14.0,
                        cr.y + 27.0,
                        cr.w - 28.0,
                        sub,
                        FontStyle::Regular,
                        12.0,
                        rgba_hex(palette::TEXT_SECONDARY, 0.92),
                    );
                    py += 58.0;
                }
                py + 8.0
            } else {
                let cards_h = 78.0;
                let cy0 = list_r.y + 16.0;
                let c_gap = 10.0;
                let cw = (list_r.w - c_gap * 2.0) / 3.0;
                for (i, (t, sub, col)) in pillars.iter().enumerate() {
                    let cr = Rect::new(list_r.x + (cw + c_gap) * i as f32, cy0, cw, cards_h);
                    ui.section_deck(cr, *col);
                    ui.text_centered(
                        Rect::new(cr.x + 8.0, cr.y + 15.0, cr.w - 16.0, 22.0),
                        t,
                        FontStyle::Bold,
                        12.4,
                        rgba_hex(*col, 0.96),
                    );
                    ui.text_centered(
                        Rect::new(cr.x + 8.0, cr.y + 40.0, cr.w - 16.0, 20.0),
                        sub,
                        FontStyle::Regular,
                        12.0,
                        rgba_hex(palette::TEXT_SECONDARY, 0.92),
                    );
                }
                cy0 + cards_h + 24.0
            };
            ui.text_centered(
                Rect::new(list_r.x, next_y, list_r.w, 22.0),
                "Lancez « Prévisualiser » ou « Contrôler » pour auditer ce dépôt.",
                FontStyle::Regular,
                12.2,
                rgba_hex(palette::TEXT_MUTED, 0.92),
            );
        }
        let mut fy = list_r.y - self.scroll_y;
        for f in &self.findings {
            let rr = Rect::new(list_r.x, fy, list_r.w, 48.0);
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
                    rr.y + 7.0,
                    rr.w - 24.0,
                    &format!("[{}] {} · {}", f.severity, f.rule_id, f.location),
                    FontStyle::Bold,
                    12.0,
                    rgba_hex(palette::AMBER, 1.0),
                );
                ui.text_elided(
                    rr.x + 12.0,
                    rr.y + 26.0,
                    rr.w - 24.0,
                    &f.message,
                    FontStyle::Regular,
                    12.0,
                    rgba_hex(palette::TEXT_SECONDARY, 0.95),
                );
            }
            fy += 54.0;
        }
        ui.pop_clip();
        ui.scrollbar(list_r, self.scroll_y, content_h);
    }

    fn hud_audit(&mut self, ui: &mut UiFrame<'_>, width: f32, height: f32) {
        let p = self.audit_pane(width, height);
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
            12.0,
            rgba_hex(
                if self.snap.audit_ok {
                    palette::OK
                } else {
                    palette::CORAL
                },
                0.96,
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

        // Column heads stand exactly over the rows, with or without a scrollbar
        let head_y = y;
        y += 26.0;
        let list_r = Rect::new(x, y, iw, (p.y + p.h - y - 14.0).max(60.0));
        let content_h = self.snap.audit_rows.len() as f32 * 44.0;
        self.max_scroll = (content_h - list_r.h).max(0.0);
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll);
        let row_w = if self.max_scroll > 2.0 {
            list_r.w - 10.0
        } else {
            list_r.w
        };
        for (dx, label) in [
            (12.0, "N°"),
            (60.0, "DÉCISION"),
            (158.0, "MODULE"),
            (228.0, "CIBLE / COMMANDE"),
            (row_w - 94.0, "HEURE UTC"),
        ] {
            ui.overline(
                Rect::new(x + dx, head_y, 140.0, 20.0),
                label,
                rgba_hex(palette::TEXT_MUTED, 0.90),
            );
        }
        ui.glass_panel(
            Rect::new(x + 4.0, head_y + 20.0, row_w - 8.0, 1.0),
            0.5,
            rgba_hex(palette::GLASS_RIM, 0.20),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );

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
                ui.text_left(
                    Rect::new(rr.x + 12.0, rr.y, 46.0, rr.h),
                    &format!("#{}", row.seq),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_MUTED, 1.0),
                );
                ui.pill_badge(
                    Rect::new(rr.x + 60.0, rr.y + 8.0, 82.0, 22.0),
                    row.decision,
                    col,
                    bg_badge,
                    col,
                );
                ui.text_left(
                    Rect::new(rr.x + 158.0, rr.y, 64.0, rr.h),
                    row.category,
                    FontStyle::Regular,
                    12.0,
                    rgba_hex(palette::TEXT_SECONDARY, 1.0),
                );
                ui.text_left(
                    Rect::new(rr.x + 228.0, rr.y, (rr.w - 332.0).max(80.0), rr.h),
                    &row.target,
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_PRIMARY, 1.0),
                );
                ui.text_left(
                    Rect::new(rr.x + rr.w - 94.0, rr.y, 90.0, rr.h),
                    &short_time(&row.time),
                    FontStyle::Mono,
                    12.0,
                    rgba_hex(palette::TEXT_MUTED, 0.96),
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
            12.0 * ui.scale,
            (inner_w - 24.0) * ui.scale,
        );
        let preview_lh = ui.whole(16.5);
        let preview_h = (preview_lines.len() as f32 * preview_lh).max(40.0);
        let s1 = Rect::new(scroll_r.x, y, inner_w, 94.0 + preview_h);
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
        let mut py = s1.y + 50.0;
        for line in &preview_lines {
            ui.text_raw(
                sx + 2.0,
                py,
                line,
                FontStyle::Regular,
                12.0,
                rgba_hex(palette::TEXT_SECONDARY, 0.96),
            );
            py += preview_lh;
        }
        if ui.button_primary(
            "btn_apply_lvl",
            Rect::new(sx, s1.y + s1.h - 38.0, 162.0, 28.0),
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

        // Stratum 2: Timeout, dev grant cooldown & Opt-ins
        let s2 = Rect::new(scroll_r.x, y, inner_w, 274.0);
        ui.section_deck(s2, palette::GLASS_RIM);
        let ox = s2.x + 10.0;
        let oiw = s2.w - 20.0;
        let mut oy = s2.y + 10.0;

        ui.text_left(
            Rect::new(ox + 2.0, oy, 90.0, 28.0),
            "Timeout (s)",
            FontStyle::Bold,
            12.2,
            rgba_hex(palette::TEXT_SECONDARY, 1.0),
        );
        ui.text_input(
            "timeout_inp",
            Rect::new(ox + 96.0, oy, 84.0, 28.0),
            &self.timeout_input,
            "120",
            false,
            None,
        );
        if ui.button_glass(
            "btn_save_to",
            Rect::new(ox + 188.0, oy, 84.0, 28.0),
            "Sauver",
            false,
            false,
        ) {
            let m = self.backend.save_timeout(&self.timeout_input);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 36.0;

        ui.text_left(
            Rect::new(ox + 2.0, oy, 132.0, 28.0),
            "Accords SSH dev",
            FontStyle::Bold,
            12.2,
            rgba_hex(palette::TEXT_SECONDARY, 1.0),
        );
        let cd_opts = [15_u64, 30, 60];
        let cd_idx = match self.snap.dev_grant_cooldown_seconds {
            0..=22 => 0,
            23..=45 => 1,
            _ => 2,
        };
        if let Some(sel) = ui.segmented_3(
            ["cd_15", "cd_30", "cd_60"],
            Rect::new(ox + 138.0, oy, (oiw - 138.0).max(168.0), 28.0),
            ["15 s", "30 s", "60 s"],
            cd_idx,
        ) && let Some(&secs) = cd_opts.get(sel)
        {
            let m = self.backend.set_dev_grant_cooldown(secs);
            self.refresh_snap();
            self.flash(m);
        }
        oy += 38.0;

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

#[cfg(test)]
mod tests {
    use super::{Domain, MainScene, short_time};
    use crate::backend::MaloBackend;
    use crate::engine::math::{Vec3, project_to_screen};
    use crate::engine::text::TextEngine;
    use crate::ui_canvas::UiInput;

    #[test]
    fn journal_dates_fit_their_column() {
        assert_eq!(short_time("2026-12-28T09:07:00Z"), "28/12 09:07");
        assert_eq!(short_time("2026-12-28 09:07:00"), "28/12 09:07");
        assert_eq!(short_time("09:07:00"), "09:07:00");
        assert_eq!(short_time("2026-é"), "2026-é");
        assert_eq!(short_time(""), "");
    }

    #[test]
    fn home_3d_portals_navigate_and_are_not_vetoed_by_hud() {
        let mut text = TextEngine::new();
        let cases: [(Domain, Domain); 4] = [
            (Domain::Files, Domain::Files),
            (Domain::Vault, Domain::Vault),
            (Domain::Ssh, Domain::Ssh),
            (Domain::Home, Domain::Settings),
        ];

        for (portal_dom, expected_dom) in cases {
            let mut scene = MainScene::new(MaloBackend::synthetic_demo());
            for _ in 0..40 {
                scene.tick(0.05);
            }
            let (_draws, _extras, vp) = scene.build_3d(1.0, 1280.0, 800.0);
            let pos_opt = scene
                .portal_hits
                .iter()
                .find_map(|&(d, p, _)| (d == portal_dom).then_some(p));
            assert!(
                pos_opt.is_some(),
                "missing 3D portal anchor for {portal_dom:?}"
            );
            if let Some(pos) = pos_opt {
                scene.update_hover_3d(pos.x, pos.y);
                assert_eq!(scene.hover_domain, Some(portal_dom));
                assert!(scene.is_hovering_3d());

                let input = UiInput {
                    mouse_x: pos.x,
                    mouse_y: pos.y,
                    mouse_down: false,
                    mouse_clicked: true,
                    scroll_y: 0.0,
                    scale: 1.0,
                    focused_id: None,
                    cursor_char: 0,
                    select_all: false,
                    time_secs: 1.0,
                };
                let (_batches, hud_blocks_world) =
                    scene.build_hud(&mut text, 1280.0, 800.0, &input, vp, false);
                assert!(
                    !hud_blocks_world,
                    "HUD wrongly vetoed 3D portal click for {portal_dom:?}"
                );
                assert!(!scene.last_hud_blocks_world());
                assert!(scene.handle_world_click(pos.x, pos.y));
                assert_eq!(scene.domain, expected_dom);
            }
        }
    }

    #[test]
    fn hero_3d_bounds_do_not_overlap_side_panels() {
        let domains: [(Domain, bool, Vec3, Vec3); 5] = [
            (
                Domain::Files,
                true,
                Vec3::new(-2.82, 0.74, -0.92),
                Vec3::new(0.75, 0.55, 0.45),
            ),
            (
                Domain::Vault,
                true,
                Vec3::new(-2.35, -0.25, 0.20),
                Vec3::new(1.05, 1.05, 1.05),
            ),
            (
                Domain::Ssh,
                false,
                Vec3::new(3.10, 0.36, -0.82),
                Vec3::new(1.40, 1.05, 0.90),
            ),
            (
                Domain::Gov,
                true,
                Vec3::new(-1.90, 0.32, -1.60),
                Vec3::new(1.25, 1.25, 1.25),
            ),
            (
                Domain::Settings,
                true,
                Vec3::new(-1.82, 0.22, -0.30),
                Vec3::new(1.45, 1.35, 0.60),
            ),
        ];

        for (w, h) in [(1280.0_f32, 800.0_f32), (860.0_f32, 620.0_f32)] {
            for (domain, right_side, center, ext) in domains {
                let mut scene = MainScene::new(MaloBackend::synthetic_demo());
                scene.switch_domain(domain);
                for _ in 0..160 {
                    scene.tick(0.05);
                }
                let (_draws, _extras, vp) = scene.build_3d(0.0, w, h);
                let panel = scene.side_pane(w, h, right_side);

                let center_proj = project_to_screen(vp, center, w, h);
                assert!(
                    center_proj.is_some(),
                    "{domain:?} hero center behind camera at {w}x{h}"
                );
                if let Some((cp, _)) = center_proj {
                    assert!(
                        cp.x > 0.0 && cp.x < w && cp.y > 0.0 && cp.y < h,
                        "{domain:?} hero center ({}, {}) out of viewport {w}x{h}",
                        cp.x,
                        cp.y
                    );
                }

                let mut min_x = f32::MAX;
                let mut max_x = f32::MIN;
                for sx in [-1.0_f32, 1.0_f32] {
                    for sy in [-1.0_f32, 1.0_f32] {
                        for sz in [-1.0_f32, 1.0_f32] {
                            let pt = Vec3::new(
                                center.x + sx * ext.x,
                                center.y + sy * ext.y,
                                center.z + sz * ext.z,
                            );
                            if let Some((sp, _)) = project_to_screen(vp, pt, w, h) {
                                min_x = min_x.min(sp.x);
                                max_x = max_x.max(sp.x);
                            }
                        }
                    }
                }

                if right_side {
                    assert!(
                        max_x < panel.x,
                        "{domain:?} hero max_x={max_x:.1} overlaps right panel.x={:.1} at {w}x{h}",
                        panel.x
                    );
                } else {
                    assert!(
                        min_x > panel.x + panel.w,
                        "{domain:?} hero min_x={min_x:.1} overlaps left panel right={:.1} at {w}x{h}",
                        panel.x + panel.w
                    );
                }
            }
        }
    }
}
