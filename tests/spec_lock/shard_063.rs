use crate::common::{TestResult, repo_root};
use malo_core::config::Environment;
use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_ui::app_loop::ActiveApp;
use malo_ui::backend::{MaloBackend, index_to_env};
use malo_ui::popup::demo_popup_request;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
use malo_ui::secret_popup::demo_secret_prompt_request;
use malo_ui::ssh_host_popup::demo_ssh_host_prompt_request;
use malo_ui::ui_canvas::Rect;

#[test]
fn active_app_variants_preserve_initial_prompt_and_focus_defaults() -> TestResult {
    let main_app = ActiveApp::Main(Box::new(MainScene::new(MaloBackend::synthetic_demo())));
    match main_app {
        ActiveApp::Main(mut scene) => {
            assert_eq!(scene.domain, Domain::Home);
            assert_eq!(scene.focused, None);
            assert!(scene.is_animating());
            assert!(scene.active_text_mut().is_none());
        }
        _ => return Err("expected ActiveApp::Main".into()),
    }

    let approval_app = ActiveApp::Approval(Box::new(ApprovalScene::new(demo_popup_request()?)));
    match approval_app {
        ActiveApp::Approval(mut scene) => {
            assert!(scene.is_critical);
            assert_eq!(scene.focused, Some("btn_deny"));
            assert!(scene.decision.is_none());
            assert!(!scene.floating);
            assert!(scene.active_text_mut().is_none());
            scene.focused = Some("input_refusal");
            assert!(scene.active_text_mut().is_some());
            let (ratio, secs) = scene.tick(0.016);
            assert!(ratio > 0.0 && ratio <= 1.0);
            assert!(secs > 0 && secs <= 180);
        }
        _ => return Err("expected ActiveApp::Approval".into()),
    }

    let secret_app =
        ActiveApp::Secret(Box::new(SecretPromptScene::new(demo_secret_prompt_request()?)));
    match secret_app {
        ActiveApp::Secret(mut scene) => {
            assert_eq!(scene.focused, Some("input_secret"));
            assert!(scene.decision.is_none());
            assert!(!scene.floating);
            assert!(scene.active_text_mut().is_some());
            scene.focused = Some("input_refusal");
            assert!(scene.active_text_mut().is_some());
            scene.focused = Some("btn_deny");
            assert!(scene.active_text_mut().is_none());
            let (ratio, secs) = scene.tick();
            assert!(ratio > 0.0 && ratio <= 1.0);
            assert!(secs > 0 && secs <= 180);
        }
        _ => return Err("expected ActiveApp::Secret".into()),
    }

    let ssh_app = ActiveApp::SshHost(Box::new(SshHostPromptScene::new(
        demo_ssh_host_prompt_request()?,
    )));
    match ssh_app {
        ActiveApp::SshHost(mut scene) => {
            assert_eq!(scene.env_idx, 0);
            assert_eq!(scene.focused, Some("btn_deny"));
            assert!(scene.decision.is_none());
            assert!(!scene.floating);
            assert!(scene.active_text_mut().is_none());
            for field in [
                "ssh_user",
                "ssh_host",
                "ssh_port",
                "ssh_key",
                "ssh_pwd",
                "input_refusal",
            ] {
                scene.focused = Some(field);
                assert!(
                    scene.active_text_mut().is_some(),
                    "expected editable slot for {field}"
                );
            }
            let (ratio, secs) = scene.tick();
            assert!(ratio > 0.0 && ratio <= 1.0);
            assert!(secs > 0 && secs <= 180);
        }
        _ => return Err("expected ActiveApp::SshHost".into()),
    }
    Ok(())
}

#[test]
fn overlay_demo_notifications_preserve_non_persistent_messages() -> TestResult {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());

    scene.notify_approval_demo(ApprovalDecision::RememberDev, "accord test");
    let msg = &scene.toast.as_ref().ok_or("missing approval toast")?.0;
    assert!(msg.contains("Accord dev simulé (non enregistré)"));
    assert!(msg.contains("accord test"));
    assert!(msg.contains("aucune exécution réelle"));

    scene.notify_approval_demo(ApprovalDecision::AllowUntilReboot, "");
    let msg = &scene.toast.as_ref().ok_or("missing boot grant toast")?.0;
    assert!(msg.contains("Accord jusqu'au redémarrage simulé (non enregistré)"));

    scene.notify_secret_demo(SecretPromptDecision::UseOnce, "test");
    let msg = &scene.toast.as_ref().ok_or("missing secret toast")?.0;
    assert!(msg.contains("Simulation secret : Utilisé une fois (non enregistré) (test)."));

    scene.notify_ssh_demo(SshHostPromptDecision::SaveHost, "dev-backend");
    let msg = &scene.toast.as_ref().ok_or("missing ssh host toast")?.0;
    assert_eq!(
        msg,
        "Simulation hôte 'dev-backend' : Enregistrement simulé (non persisté)."
    );
    Ok(())
}

#[test]
fn ssh_host_alert_mix_index_matches_environment_mapping() {
    assert_eq!(index_to_env(0), Environment::Dev);
    assert_eq!(index_to_env(1), Environment::Staging);
    assert_eq!(index_to_env(2), Environment::Prod);
    assert_eq!(index_to_env(99), Environment::Dev);
}

#[test]
fn rect_contains_contract_handles_edges_and_nan() {
    let rect = Rect::new(40.0, 600.0, 200.0, 48.0);
    assert!(rect.contains(40.0, 600.0));
    assert!(rect.contains(240.0, 648.0));
    assert!(!rect.contains(39.9, 620.0));
    assert!(!rect.contains(100.0, 648.1));
    assert!(!rect.contains(f32::NAN, 620.0));
    assert!(!rect.contains(100.0, f32::NAN));
    assert!(!Rect::new(10.0, 10.0, -5.0, 20.0).contains(8.0, 15.0));
}

#[test]
fn malo_window_icon_asset_is_exact_32x32_rgba() -> TestResult {
    let icon_path = repo_root().join("crates/malo-ui/assets/malo-icon-32.rgba");
    let bytes = std::fs::read(icon_path)?;
    assert_eq!(bytes.len(), 32 * 32 * 4);
    Ok(())
}
