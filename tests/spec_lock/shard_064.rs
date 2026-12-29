use crate::common::{TestResult, repo_root};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalRequest, ApprovalResponse, SecretPromptDecision,
    SecretPromptRequest, SecretPromptResponse, SshHostPromptDecision, SshHostPromptRequest,
    SshHostPromptResponse,
};
use malo_ui::app_loop::{
    ActiveApp, run_approval_window, run_main_gui, run_secret_window, run_ssh_host_window,
};
use malo_ui::backend::MaloBackend;
use malo_ui::popup::demo_popup_request;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::scene_prompt::{ApprovalScene, SecretPromptScene, SshHostPromptScene};
use malo_ui::secret_popup::demo_secret_prompt_request;
use malo_ui::ssh_host_popup::demo_ssh_host_prompt_request;
use zeroize::Zeroizing;

#[test]
fn app_loop_public_entrypoint_signatures_and_variants_match_contract() {
    let _main_fn: fn(MaloBackend) -> Result<(), String> = run_main_gui;
    let _approval_fn: fn(ApprovalRequest) -> Result<Option<ApprovalResponse>, String> =
        run_approval_window;
    let _secret_fn: fn(SecretPromptRequest) -> Result<Option<SecretPromptResponse>, String> =
        run_secret_window;
    let _ssh_fn: fn(SshHostPromptRequest) -> Result<Option<SshHostPromptResponse>, String> =
        run_ssh_host_window;

    let app = ActiveApp::Main(Box::new(MainScene::new(MaloBackend::synthetic_demo())));
    let variant = match app {
        ActiveApp::Main(_) => "main",
        ActiveApp::Approval(_) => "approval",
        ActiveApp::Secret(_) => "secret",
        ActiveApp::SshHost(_) => "ssh_host",
    };
    assert_eq!(variant, "main");
}

#[test]
fn close_requested_and_escape_fail_closed_contracts() -> TestResult {
    let approval_req = demo_popup_request()?;
    let mut ov_approval = ApprovalScene::new(approval_req.clone());
    ov_approval.finish_deny("simulation fermée");
    let ov_resp = ov_approval
        .decision
        .as_ref()
        .ok_or("missing overlay approval deny decision")?;
    assert_eq!(ov_resp.decision, ApprovalDecision::Deny);
    assert_eq!(ov_resp.human_reason, "simulation fermée");
    assert!(ov_resp.matches_request(&approval_req));

    let mut approval = ApprovalScene::new(approval_req.clone());
    approval.finish_deny("fenêtre fermée sans autorisation (fail-closed)");
    let resp = approval
        .decision
        .as_ref()
        .ok_or("missing approval deny decision")?;
    assert_eq!(resp.decision, ApprovalDecision::Deny);
    assert_eq!(
        resp.human_reason,
        "fenêtre fermée sans autorisation (fail-closed)"
    );
    assert!(resp.matches_request(&approval_req));

    let mut approval_esc = ApprovalScene::new(approval_req.clone());
    approval_esc.refusal_reason = "refus utilisateur".to_owned();
    approval_esc.finish_deny("");
    let esc_resp = approval_esc
        .decision
        .as_ref()
        .ok_or("missing escape approval deny decision")?;
    assert_eq!(esc_resp.decision, ApprovalDecision::Deny);
    assert_eq!(esc_resp.human_reason, "refus utilisateur");
    assert!(esc_resp.matches_request(&approval_req));

    let secret_req = demo_secret_prompt_request()?;
    let mut secret_scene = SecretPromptScene::new(secret_req.clone());
    let dummy_input = format!("dummy-{}-{}", "value", 42);
    secret_scene.secret_input = Zeroizing::new(dummy_input);
    secret_scene.finish_deny("fenêtre fermée sans saisie (fail-closed)");
    assert!(secret_scene.secret_input.is_empty());
    let sec_resp = secret_scene
        .decision
        .as_ref()
        .ok_or("missing secret deny decision")?;
    assert_eq!(sec_resp.decision, SecretPromptDecision::Deny);
    assert!(sec_resp.secret_value.is_empty());
    assert_eq!(
        sec_resp.human_reason,
        "fenêtre fermée sans saisie (fail-closed)"
    );
    assert!(sec_resp.matches_request(&secret_req));

    let ssh_req = demo_ssh_host_prompt_request()?;
    let mut ssh_scene = SshHostPromptScene::new(ssh_req.clone());
    let dummy_pass = format!("dummy-{}-{}", "pass", 99);
    ssh_scene.password = Zeroizing::new(dummy_pass);
    ssh_scene.finish_deny("fenêtre fermée sans validation (fail-closed)");
    assert!(ssh_scene.password.is_empty());
    let ssh_resp = ssh_scene
        .decision
        .as_ref()
        .ok_or("missing ssh host deny decision")?;
    assert_eq!(ssh_resp.decision, SshHostPromptDecision::Deny);
    assert!(ssh_resp.ssh_password.is_empty());
    assert!(ssh_resp.target.is_empty());
    assert_eq!(ssh_resp.identity_file, None);
    assert_eq!(
        ssh_resp.human_reason,
        "fenêtre fermée sans validation (fail-closed)"
    );
    assert!(ssh_resp.matches_request(&ssh_req));

    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    main.new_sec_val = Zeroizing::new(format!("demo-{}-{}", "sec", 1));
    main.new_host_pwd = Zeroizing::new(format!("demo-{}-{}", "pwd", 2));
    main.wipe_secrets();
    assert!(main.new_sec_val.is_empty());
    assert!(main.new_host_pwd.is_empty());
    Ok(())
}

#[test]
fn prompt_focus_text_slots_and_activation_contracts() -> TestResult {
    let mut approval = ApprovalScene::new(demo_popup_request()?);
    assert_eq!(approval.focused, Some("btn_deny"));
    assert!(approval.active_text_mut().is_none());

    approval.focused = Some("input_refusal");
    if let Some(buf) = approval.active_text_mut() {
        buf.push_str("non souhaité");
    } else {
        return Err("expected input_refusal text slot".into());
    }
    assert_eq!(approval.refusal_reason, "non souhaité");

    approval.focused = Some("sw_ack");
    assert!(approval.active_text_mut().is_none());
    approval.activate_focused();
    assert!(approval.critical_ack);
    approval.activate_focused();
    assert!(!approval.critical_ack);

    approval.focused = Some("sw_rem");
    approval.activate_focused();
    assert!(approval.remember_dev);

    approval.focused = Some("btn_deny");
    approval.activate_focused();
    let dec = approval.decision.as_ref().ok_or("expected deny decision")?;
    assert_eq!(dec.decision, ApprovalDecision::Deny);
    assert_eq!(dec.human_reason, "non souhaité");

    let mut secret = SecretPromptScene::new(demo_secret_prompt_request()?);
    assert_eq!(secret.focused, Some("input_secret"));
    assert!(secret.active_text_mut().is_some());
    secret.secret_input = Zeroizing::new(format!("abc\0{}", "def"));
    secret.validate_live();
    assert!(!secret.error_text.is_empty());
    secret.secret_input.clear();
    secret.validate_live();
    assert!(secret.error_text.is_empty());

    secret.focused = Some("input_refusal");
    assert!(secret.active_text_mut().is_some());
    secret.focused = Some("btn_deny");
    assert!(secret.active_text_mut().is_none());

    let mut ssh = SshHostPromptScene::new(demo_ssh_host_prompt_request()?);
    assert_eq!(ssh.focused, Some("btn_deny"));
    assert!(ssh.active_text_mut().is_none());
    for slot in [
        "ssh_user",
        "ssh_host",
        "ssh_port",
        "ssh_key",
        "ssh_pwd",
        "input_refusal",
    ] {
        ssh.focused = Some(slot);
        assert!(ssh.active_text_mut().is_some(), "missing slot {slot}");
    }
    Ok(())
}

#[test]
fn main_scene_escape_and_shortcut_domains_contract() {
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    assert_eq!(main.domain, Domain::Home);
    assert!(main.active_text_mut().is_none());

    for dom in [
        Domain::Home,
        Domain::Files,
        Domain::Ssh,
        Domain::Vault,
        Domain::Gov,
        Domain::Audit,
        Domain::Settings,
    ] {
        main.switch_domain(dom);
        assert_eq!(main.domain, dom);
    }

    main.switch_domain(Domain::Grants);
    assert_eq!(main.domain, Domain::Grants);
    main.handle_escape();
    assert_eq!(main.domain, Domain::Ssh);
    main.handle_escape();
    assert_eq!(main.domain, Domain::Home);
    main.handle_escape();
    assert_eq!(main.domain, Domain::Home);
}

#[test]
fn approval_demo_request_matches_critical_optional_switch_sizing_branch() -> TestResult {
    let req = demo_popup_request()?;
    assert!(req.kind.is_critical());
    assert!(req.can_remember_dev());
    assert!(req.allow_until_reboot);
    Ok(())
}

#[test]
fn app_loop_window_configuration_and_fail_closed_source_contract() -> TestResult {
    let src = std::fs::read_to_string(repo_root().join("crates/malo-ui/src/app_loop.rs"))?;
    for expected in [
        ".with_decorations(!is_prompt)",
        "attrs.with_window_level(WindowLevel::AlwaysOnTop)",
        "ov.finish_deny(\"simulation fermée\")",
        "s.finish_deny(\"fenêtre fermée sans autorisation (fail-closed)\")",
        "s.finish_deny(\"fenêtre fermée sans saisie (fail-closed)\")",
        "s.finish_deny(\"fenêtre fermée sans validation (fail-closed)\")",
        "is_prompt_click(",
        "crate::engine::prefer_wsl_hardware_gl();",
        "\"Malo — Chambre Holographique\"",
        "(1240.0, 820.0)",
        "(860.0, 620.0)",
        "\"Malo — ACTION CRITIQUE REQUISE\"",
        "\"Malo — Approbation requise\"",
        "let has_opt_switch = req.can_remember_dev() || req.allow_until_reboot;",
        "if has_opt_switch { 720.0 } else { 660.0 }",
        "640.0",
        "580.0",
        "(760.0, h)",
        "(560.0, 500.0)",
        "\"Malo — Saisie sécurisée d'un secret\"",
        "(680.0, 620.0)",
        "(520.0, 520.0)",
        "\"Malo — Enregistrement d'un hôte SSH\"",
        "(700.0, 660.0)",
        "(540.0, 540.0)",
    ] {
        assert!(
            src.contains(expected),
            "app_loop.rs contract string missing: {expected}"
        );
    }
    Ok(())
}
