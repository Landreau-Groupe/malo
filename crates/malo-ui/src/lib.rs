#![deny(unsafe_code)]
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::struct_excessive_bools,
    clippy::similar_names,
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    clippy::unreadable_literal,
    clippy::doc_markdown,
    clippy::should_implement_trait,
    clippy::unused_self,
    clippy::semicolon_if_nothing_returned,
    clippy::unnested_or_patterns,
    reason = "code de rendu 3D PBR/WGSL et layout HUD immédiat en pixels f32/u32"
)]
//! Interface graphique spatiale 3D native `wgpu` (« Chambre Holographique »).
//! Compilée dans l'unique binaire `malo`, mais initialisée **paresseusement** uniquement par
//! `malo gui` et `malo popup` (les sous-commandes CLI n'ouvrent jamais de connexion display ni GPU).
//!
//! Tout le code applicatif porte `#![forbid(unsafe_code)]`. Seul `engine/mod.rs` contient un
//! `RawWaker` noop standard documenté pour sonder les futures synchrones de `wgpu` sans runtime async.

#[forbid(unsafe_code)]
pub mod app_loop;
#[forbid(unsafe_code)]
pub mod backend;
pub mod engine;
#[forbid(unsafe_code)]
pub mod popup;
#[forbid(unsafe_code)]
pub mod scene_main;
#[forbid(unsafe_code)]
pub mod scene_prompt;
#[forbid(unsafe_code)]
pub mod secret_popup;
#[forbid(unsafe_code)]
pub mod ssh_host_popup;
#[forbid(unsafe_code)]
pub mod ui_canvas;

use malo_core::error::{MaloError, Result};
use malo_os::AppPaths;

/// Launches the full 3D spatial `malo gui` workspace (lazy `wgpu`/`winit` initialization).
///
/// # Errors
/// Returns an error if no interactive display session is available or GPU/window init fails.
#[forbid(unsafe_code)]
pub fn run_gui(paths: &AppPaths) -> Result<()> {
    let platform = malo_os::current_platform_info();
    if !platform.has_gui_session {
        return Err(MaloError::LevelUnavailable(format!(
            "aucune session graphique interactive détectée sur {} (affichage requis pour `malo gui`)",
            platform.os_name
        )));
    }
    let backend = backend::MaloBackend::load(paths, &platform);
    app_loop::run_main_gui(backend).map_err(MaloError::LevelUnavailable)
}

/// Real offscreen `wgpu` capture test suite (writes real rendered PNGs when `MALO_WGP_CAPTURES` is set).
#[cfg(test)]
mod capture_tests {
    use std::path::Path;

    use malo_core::ipc_proto::{ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION};
    use malo_core::ssh::RiskLevel;

    use crate::backend::MaloBackend;
    use crate::engine::math::{Mat4, Vec3, srgb_to_linear};
    use crate::engine::renderer::{DrawCall, HudBatch, SceneFrame, SpatialRenderer};
    use crate::engine::{GpuContext, composite_over_rgba8, save_rgba_png, unpremultiply_rgba8};
    use crate::scene_main::{Domain, MainScene};
    use crate::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
    use crate::ui_canvas::{UiInput, palette, rgba_hex};

    #[test]
    fn renders_real_wgpu_chambre_holographique_scenes() -> Result<(), Box<dyn std::error::Error>> {
        let Some(out_dir) = std::env::var_os("MALO_WGP_CAPTURES") else {
            return Ok(());
        };
        let out_dir = std::path::PathBuf::from(out_dir);
        let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
        let mut renderer = gpu.into_renderer(wgpu::TextureFormat::Rgba8UnormSrgb);
        assert!(renderer.msaa_samples() == 1 || renderer.msaa_samples() == 4);

        let base_input = UiInput {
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

        // 1. Main workspace across all 8 views + small 860×620 + confirmation modal
        let mut main = MainScene::new(MaloBackend::synthetic_demo());
        let workspace_shots: [(&str, Domain, u32, u32, bool); 11] = [
            ("malo-c-home.png", Domain::Home, 1280, 800, false),
            ("malo-c-home-small.png", Domain::Home, 860, 620, false),
            ("malo-c-files.png", Domain::Files, 1280, 800, false),
            ("malo-c-ssh.png", Domain::Ssh, 1280, 800, false),
            ("malo-c-grants.png", Domain::Grants, 1280, 800, false),
            ("malo-c-vault.png", Domain::Vault, 1280, 800, false),
            ("malo-c-gov.png", Domain::Gov, 1280, 800, false),
            ("malo-c-audit.png", Domain::Audit, 1280, 800, false),
            ("malo-c-settings.png", Domain::Settings, 1280, 800, false),
            (
                "malo-c-settings-small.png",
                Domain::Settings,
                860,
                620,
                false,
            ),
            ("malo-c-confirm.png", Domain::Ssh, 1280, 800, true),
        ];
        for (name, dom, w, h, with_confirm) in workspace_shots {
            main.switch_domain(dom);
            if dom == Domain::Ssh && !with_confirm {
                main.select_ssh_host_by_alias("dev");
            }
            if with_confirm {
                main.open_demo_confirm();
            }
            for _ in 0..80 {
                main.tick(0.05);
            }
            let (draws, extras, vp) = main.build_3d(1.4, w as f32, h as f32);
            let (hud, _) = main.build_hud(
                &mut renderer.text,
                w as f32,
                h as f32,
                &base_input,
                vp,
                false,
            );
            let frame = SceneFrame {
                width: w,
                height: h,
                time_secs: 1.4,
                bg_mode: 0.0,
                floating: false,
                bg_yaw: 0.0,
                bg_pitch: 0.0,
                alert_mix: 0.0,
                cam_pos: main.cam_eye,
                view_proj: vp,
                draws: &draws,
                extra_meshes: &extras,
                hud_batches: &hud,
            };
            let rgba = renderer
                .render_offscreen_rgba(&frame)
                .map_err(std::io::Error::other)?;
            save_rgba_png(&out_dir.join(name), w, h, &rgba).map_err(std::io::Error::other)?;
            if with_confirm {
                main.handle_escape();
            }
        }

        // 2. The capsule as `malo gui` stacks it, then on a desktop without window transparency
        let crit_req = crate::popup::demo_popup_request()?;
        for (name, bg_mode) in [
            ("malo-c-critical-gui.png", 2.0),
            ("malo-c-critical-opaque.png", 3.0),
        ] {
            let mut crit = ApprovalScene::new(crit_req.clone());
            let (w, h) = (760_u32, 720_u32);
            let (draws, cam_pos, vp, _) = crit.build_3d(1.4, 0.75, w as f32, h as f32);
            let (hud, _) = crit.build_hud(
                &mut renderer.text,
                w as f32,
                h as f32,
                &base_input,
                0.75,
                180,
            );
            let rgba = renderer
                .render_offscreen_rgba(&SceneFrame {
                    width: w,
                    height: h,
                    time_secs: 1.4,
                    bg_mode,
                    floating: false,
                    bg_yaw: 0.0,
                    bg_pitch: 0.0,
                    alert_mix: 1.0,
                    cam_pos,
                    view_proj: vp,
                    draws: &draws,
                    extra_meshes: &[],
                    hud_batches: &hud,
                })
                .map_err(std::io::Error::other)?;
            save_rgba_png(&out_dir.join(name), w, h, &rgba).map_err(std::io::Error::other)?;
        }

        shoot_floating_prompts(&out_dir, &base_input)
    }

    /// 3. Standalone prompts, floating over the desktop.
    fn shoot_floating_prompts(
        out_dir: &Path,
        base_input: &UiInput,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let gpu = GpuContext::create_headless().map_err(std::io::Error::other)?;
        // Same kind of target as a transparent window: 8 bits, no automatic sRGB conversion.
        let mut renderer = gpu.into_renderer(wgpu::TextureFormat::Rgba8Unorm);

        let crit_req = crate::popup::demo_popup_request()?;
        for (stem, w, h) in [
            ("malo-c-critical-sql", 760_u32, 720_u32),
            ("malo-c-critical-small", 560_u32, 500_u32),
        ] {
            let mut crit = ApprovalScene::new(crit_req.clone());
            crit.floating = true;
            let (draws, cam_pos, view_proj, _) = crit.build_3d(1.4, 0.75, w as f32, h as f32);
            let text = &mut renderer.text;
            let (hud, _) = crit.build_hud(text, w as f32, h as f32, base_input, 0.75, 180);
            let shot = PromptShot {
                stem,
                size: (w, h),
                alert_mix: 1.0,
                draws,
                cam_pos,
                view_proj,
                hud,
            };
            shot.save(&mut renderer, out_dir)?;
        }

        let norm_req = ApprovalRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "demo-file".to_owned(),
            nonce: malo_os::generate_nonce_hex()?,
            kind: ApprovalKind::FileAccess,
            target: "/srv/atelier/archives/rapport-q4.pdf".to_owned(),
            action: "read".to_owned(),
            risk: RiskLevel::Lecture,
            caller_pid: 2050,
            caller_ppid: 1024,
            caller_cmd_untrusted: "malo guard request".to_owned(),
            reason_unverified: "Lire le résumé exécutif du rapport Q4.".to_owned(),
            timeout_seconds: 120,
            allow_ttl_seconds: 0,
            dev_grant_cooldown_seconds: 0,
            allow_until_reboot: true,
            commands: Vec::new(),
        };
        let mut norm = ApprovalScene::new(norm_req);
        norm.floating = true;
        let (w, h) = (720_u32, 580_u32);
        let (draws, cam_pos, view_proj, _) = norm.build_3d(1.4, 0.85, w as f32, h as f32);
        let text = &mut renderer.text;
        let (hud, _) = norm.build_hud(text, w as f32, h as f32, base_input, 0.85, 102);
        let shot = PromptShot {
            stem: "malo-c-normal-file",
            size: (w, h),
            alert_mix: 0.0,
            draws,
            cam_pos,
            view_proj,
            hud,
        };
        shot.save(&mut renderer, out_dir)?;

        let mut sec = SecretPromptScene::new(crate::secret_popup::demo_secret_prompt_request()?);
        sec.floating = true;
        let typing = UiInput {
            focused_id: Some("input_secret"),
            ..*base_input
        };
        let (w, h) = (680_u32, 620_u32);
        let (draws, cam_pos, view_proj, _) = sec.build_3d(1.4, 0.88, w as f32, h as f32);
        let text = &mut renderer.text;
        let (hud, _) = sec.build_hud(text, w as f32, h as f32, &typing, 0.88, 158);
        let shot = PromptShot {
            stem: "malo-c-secret-prompt",
            size: (w, h),
            alert_mix: 0.0,
            draws,
            cam_pos,
            view_proj,
            hud,
        };
        shot.save(&mut renderer, out_dir)?;

        let mut host =
            SshHostPromptScene::new(crate::ssh_host_popup::demo_ssh_host_prompt_request()?);
        host.floating = true;
        let (w, h) = (700_u32, 660_u32);
        let (draws, cam_pos, view_proj, _) = host.build_3d(1.4, 0.90, w as f32, h as f32);
        let text = &mut renderer.text;
        let (hud, _) = host.build_hud(text, w as f32, h as f32, base_input, 0.90, 162);
        let shot = PromptShot {
            stem: "malo-c-ssh-host-prompt",
            size: (w, h),
            alert_mix: 0.0,
            draws,
            cam_pos,
            view_proj,
            hud,
        };
        shot.save(&mut renderer, out_dir)?;
        Ok(())
    }

    /// One frame of a standalone prompt.
    struct PromptShot {
        stem: &'static str,
        size: (u32, u32),
        alert_mix: f32,
        draws: Vec<DrawCall>,
        cam_pos: Vec3,
        view_proj: Mat4,
        hud: Vec<HudBatch>,
    }

    impl PromptShot {
        /// Renders the pixels a window compositor would receive, checks that the prompt really
        /// floats, then writes the transparent PNG and two control pictures over a fake desktop.
        fn save(&self, renderer: &mut SpatialRenderer, out_dir: &Path) -> std::io::Result<()> {
            let (w, h) = self.size;
            let mut rgba = renderer
                .render_offscreen_rgba(&SceneFrame {
                    width: w,
                    height: h,
                    time_secs: 1.4,
                    bg_mode: 1.0,
                    floating: true,
                    bg_yaw: 0.0,
                    bg_pitch: 0.0,
                    alert_mix: self.alert_mix,
                    cam_pos: self.cam_pos,
                    view_proj: self.view_proj,
                    draws: &self.draws,
                    extra_meshes: &[],
                    hud_batches: &self.hud,
                })
                .map_err(std::io::Error::other)?;
            for (suffix, light) in [("bureau-sombre", false), ("bureau-clair", true)] {
                let shown = composite_over_rgba8(&rgba, &fake_desktop(w, h, light));
                let path = out_dir.join(format!("{}-{suffix}.png", self.stem));
                save_rgba_png(&path, w, h, &shown).map_err(std::io::Error::other)?;
            }
            self.assert_floats(&rgba);
            unpremultiply_rgba8(&mut rgba);
            let path = out_dir.join(format!("{}.png", self.stem));
            save_rgba_png(&path, w, h, &rgba).map_err(std::io::Error::other)
        }

        fn assert_floats(&self, premultiplied: &[u8]) {
            let (w, h) = (self.size.0 as usize, self.size.1 as usize);
            let (pixels, _) = premultiplied.as_chunks::<4>();
            let alpha = |x: usize, y: usize| pixels.get(y * w + x).map_or(0, |px| px[3]);
            let name = self.stem;
            for &[r, g, b, a] in pixels {
                let peak = r.max(g).max(b);
                assert!(
                    peak <= a.saturating_add(2),
                    "{name}: colour above its alpha"
                );
            }
            for x in 0..w {
                let edge = alpha(x, 0).max(alpha(x, h - 1));
                assert!(edge <= 2, "{name}: visible cut at the top or bottom");
            }
            for y in 0..h {
                let edge = alpha(0, y).max(alpha(w - 1, y));
                assert!(edge <= 2, "{name}: visible cut on a side");
            }
            let core = alpha(w / 2, h / 2);
            assert!(core >= 214, "{name}: text core too thin ({core}/255)");
        }
    }

    /// Stand-in for what lies behind a prompt: a dark code editor, or a white web page.
    fn fake_desktop(w: u32, h: u32, light: bool) -> Vec<u8> {
        let (paper, bar, ink) = if light {
            (
                [255, 255, 255],
                [230, 234, 240],
                [[52, 56, 64], [118, 124, 134], [24, 100, 204]],
            )
        } else {
            (
                [30, 33, 40],
                [42, 46, 56],
                [[198, 160, 246], [138, 173, 244], [166, 218, 149]],
            )
        };
        let mut out = Vec::with_capacity(w as usize * h as usize * 4);
        for y in 0..h {
            // Lengths come from the row number, so every run draws the same desktop.
            let row = y / 20;
            let start = 64 + (row * 37 % 5) * 22;
            let end = start + 140 + (row * 53 % 11) * 44;
            let on_line = y > 56 && (6..14).contains(&(y % 20)) && !row.is_multiple_of(7);
            let line_ink = match row % 3 {
                0 => ink[0],
                1 => ink[1],
                _ => ink[2],
            };
            for x in 0..w {
                let between_words = (x / 8 + row * 3).is_multiple_of(9);
                let rgb: [u8; 3] = if y < 36 || x < 44 {
                    bar
                } else if on_line && (start..end).contains(&x) && !between_words {
                    line_ink
                } else {
                    paper
                };
                out.extend_from_slice(&rgb);
                out.push(u8::MAX);
            }
        }
        out
    }

    fn contrast(a: [f32; 3], b: [f32; 3]) -> f32 {
        let luminance = |rgb: [f32; 3]| {
            let [r, g, b] = rgb.map(srgb_to_linear);
            0.2126 * r + 0.7152 * g + 0.0722 * b
        };
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    #[test]
    fn prompt_text_stays_readable_over_any_desktop() {
        // Thinnest smoked glass found behind the text of a floating prompt (see `hud.wgsl`).
        const DENSITY: f32 = 0.90;
        let rgb = |hex: u32| {
            let [r, g, b, _] = rgba_hex(hex, 1.0);
            [r, g, b]
        };
        for desktop in [0.0_f32, 1.0] {
            let behind = rgb(0x0B1524).map(|c| c * DENSITY + desktop * (1.0 - DENSITY));
            assert!(contrast(rgb(palette::TEXT_PRIMARY), behind) >= 7.0);
            assert!(contrast(rgb(palette::TEXT_SECONDARY), behind) >= 7.0);
            assert!(contrast(rgb(palette::TEXT_MUTED), behind) >= 4.5);
        }
    }
}
