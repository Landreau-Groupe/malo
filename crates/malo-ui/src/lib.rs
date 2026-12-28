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
    use malo_core::ipc_proto::{ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION};
    use malo_core::ssh::RiskLevel;

    use crate::backend::MaloBackend;
    use crate::engine::renderer::SceneFrame;
    use crate::engine::{GpuContext, save_rgba_png};
    use crate::scene_main::{Domain, MainScene};
    use crate::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
    use crate::ui_canvas::UiInput;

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

        // 2. Critical SQL quarantine capsule (760×720 standard + 560×500 compact)
        let crit_req = crate::popup::demo_popup_request()?;
        for (name, w, h) in [
            ("malo-c-critical-sql.png", 760_u32, 720_u32),
            ("malo-c-critical-small.png", 560_u32, 500_u32),
        ] {
            let mut crit = ApprovalScene::new(crit_req.clone());
            let (draws, cam_pos, vp, bm) = crit.build_3d(1.4, 0.75, w as f32, h as f32);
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
                    bg_mode: bm,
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

        // 3. Normal single-file read lens (contrast silhouette!)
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
            commands: Vec::new(),
        };
        let mut norm = ApprovalScene::new(norm_req);
        let (w, h) = (720_u32, 580_u32);
        let (draws, cam_pos, vp, bm) = norm.build_3d(1.4, 0.85, w as f32, h as f32);
        let (hud, _) = norm.build_hud(
            &mut renderer.text,
            w as f32,
            h as f32,
            &base_input,
            0.85,
            102,
        );
        let rgba = renderer
            .render_offscreen_rgba(&SceneFrame {
                width: w,
                height: h,
                time_secs: 1.4,
                bg_mode: bm,
                bg_yaw: 0.0,
                bg_pitch: 0.0,
                alert_mix: 0.0,
                cam_pos,
                view_proj: vp,
                draws: &draws,
                extra_meshes: &[],
                hud_batches: &hud,
            })
            .map_err(std::io::Error::other)?;
        save_rgba_png(&out_dir.join("malo-c-normal-file.png"), w, h, &rgba)
            .map_err(std::io::Error::other)?;

        // 4. Secret prompt & SSH host prompt
        let mut sec = SecretPromptScene::new(crate::secret_popup::demo_secret_prompt_request()?);
        let (w, h) = (680_u32, 620_u32);
        let (draws, cam_pos, vp, bm) = sec.build_3d(1.4, 0.88, w as f32, h as f32);
        let (hud, _) = sec.build_hud(
            &mut renderer.text,
            w as f32,
            h as f32,
            &UiInput {
                focused_id: Some("input_secret"),
                ..base_input
            },
            0.88,
            158,
        );
        let rgba = renderer
            .render_offscreen_rgba(&SceneFrame {
                width: w,
                height: h,
                time_secs: 1.4,
                bg_mode: bm,
                bg_yaw: 0.0,
                bg_pitch: 0.0,
                alert_mix: 0.0,
                cam_pos,
                view_proj: vp,
                draws: &draws,
                extra_meshes: &[],
                hud_batches: &hud,
            })
            .map_err(std::io::Error::other)?;
        save_rgba_png(&out_dir.join("malo-c-secret-prompt.png"), w, h, &rgba)
            .map_err(std::io::Error::other)?;

        let mut host =
            SshHostPromptScene::new(crate::ssh_host_popup::demo_ssh_host_prompt_request()?);
        let (w, h) = (700_u32, 660_u32);
        let (draws, cam_pos, vp, bm) = host.build_3d(1.4, 0.90, w as f32, h as f32);
        let (hud, _) = host.build_hud(
            &mut renderer.text,
            w as f32,
            h as f32,
            &base_input,
            0.90,
            162,
        );
        let rgba = renderer
            .render_offscreen_rgba(&SceneFrame {
                width: w,
                height: h,
                time_secs: 1.4,
                bg_mode: bm,
                bg_yaw: 0.0,
                bg_pitch: 0.0,
                alert_mix: 0.0,
                cam_pos,
                view_proj: vp,
                draws: &draws,
                extra_meshes: &[],
                hud_batches: &hud,
            })
            .map_err(std::io::Error::other)?;
        save_rgba_png(&out_dir.join("malo-c-ssh-host-prompt.png"), w, h, &rgba)
            .map_err(std::io::Error::other)?;

        Ok(())
    }
}
