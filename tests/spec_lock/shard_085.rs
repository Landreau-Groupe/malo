use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_ui::backend::{MaloBackend, ToastKind};
use malo_ui::engine::math::Vec3;
use malo_ui::scene_main::{Domain, MainScene};

fn approx_eq(a: f32, b: f32, eps: f32) -> bool {
    (a - b).abs() <= eps
}

fn vec3_approx_eq(a: Vec3, b: Vec3, eps: f32) -> bool {
    approx_eq(a.x, b.x, eps) && approx_eq(a.y, b.y, eps) && approx_eq(a.z, b.z, eps)
}

#[test]
fn main_scene_new_initializes_defaults_and_alert_toast() {
    let scene = MainScene::new(MaloBackend::synthetic_demo());
    assert_eq!(scene.domain, Domain::Home);
    assert!(vec3_approx_eq(
        scene.cam_eye,
        Vec3::new(0.0, 0.68, 8.45),
        1e-5
    ));
    assert!(vec3_approx_eq(
        scene.cam_target,
        Vec3::new(0.0, 0.02, 0.0),
        1e-5
    ));
    assert!(approx_eq(scene.orbit_yaw, 0.0, 1e-6));
    assert!(approx_eq(scene.orbit_pitch, 0.0, 1e-6));
    assert!(!scene.exploded);
    assert!(scene.hover_domain.is_none());
    assert!(scene.hover_ssh_alias.is_none());
    assert!(approx_eq(scene.scroll_y, 0.0, 1e-6));
    assert!(approx_eq(scene.max_scroll, 0.0, 1e-6));
    assert!(scene.focused.is_none());
    assert!(scene.tab_order.is_empty());
    assert!(scene.last_clicked_cursor.is_none());
    assert!(scene.toast.is_none());
    assert!(scene.pending_demo.is_none());
    assert_eq!(scene.repo_path, ".");
    assert!(!scene.init_strict);
    assert!(scene.new_rule_strict);
    assert!(!scene.new_rule_glob);
    assert!(!scene.rule_test_write);
    assert!(scene.new_host_pwd.is_empty());
    assert!(scene.new_sec_val.is_empty());
    assert_eq!(scene.preview_level, scene.snap.security_level);
    assert_eq!(
        scene.level_preview_text,
        scene.backend.preview_level(scene.preview_level)
    );
    assert_eq!(scene.timeout_input, scene.snap.timeout_str);
    assert_eq!(scene.sudo_secret_input, scene.snap.sudo_secret_name);
    assert!(!scene.is_point_on_hud(0.0, 0.0));
    assert!(!scene.last_hud_blocks_world());
    assert!(!scene.is_hud_interactive_hover());
    assert!(!scene.is_hovering_3d());

    let mut alert_backend = MaloBackend::synthetic_demo();
    alert_backend.initial_alert = Some("ALERTE : config invalide".to_owned());
    let alert_scene = MainScene::new(alert_backend);
    let Some((msg, kind, _)) = &alert_scene.toast else {
        assert!(alert_scene.toast.is_some());
        return;
    };
    assert_eq!(msg, "ALERTE : config invalide");
    assert_eq!(*kind, ToastKind::Error);
}

#[test]
fn switch_domain_wipes_secrets_and_resets_scroll_only_on_change() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.new_sec_val.push_str("placeholder-sec");
    scene.new_host_pwd.push_str("placeholder-pwd");
    scene.scroll_y = 42.0;
    scene.max_scroll = 100.0;
    scene.focused = Some("sec_val");

    // Same domain is a no-op.
    scene.switch_domain(Domain::Home);
    assert_eq!(scene.domain, Domain::Home);
    assert_eq!(scene.new_sec_val.as_str(), "placeholder-sec");
    assert_eq!(scene.new_host_pwd.as_str(), "placeholder-pwd");
    assert!(approx_eq(scene.scroll_y, 42.0, 1e-6));
    assert!(approx_eq(scene.max_scroll, 100.0, 1e-6));
    assert_eq!(scene.focused, Some("sec_val"));

    // Switching domain wipes both secret buffers and resets scroll/focus.
    scene.switch_domain(Domain::Vault);
    assert_eq!(scene.domain, Domain::Vault);
    assert!(scene.new_sec_val.is_empty());
    assert!(scene.new_host_pwd.is_empty());
    assert!(approx_eq(scene.scroll_y, 0.0, 1e-6));
    assert!(approx_eq(scene.max_scroll, 0.0, 1e-6));
    assert!(scene.focused.is_none());

    // wipe_secrets clears buffers without changing domain or scroll.
    scene.new_sec_val.push_str("placeholder-sec-2");
    scene.new_host_pwd.push_str("placeholder-pwd-2");
    scene.scroll_y = 12.5;
    scene.wipe_secrets();
    assert!(scene.new_sec_val.is_empty());
    assert!(scene.new_host_pwd.is_empty());
    assert_eq!(scene.domain, Domain::Vault);
    assert!(approx_eq(scene.scroll_y, 12.5, 1e-6));
}

#[test]
fn select_ssh_host_by_alias_populates_edit_fields_and_wipes_password() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.new_host_pwd.push_str("draft-pwd");

    scene.select_ssh_host_by_alias("dev");
    assert_eq!(scene.selected_ssh_alias.as_deref(), Some("dev"));
    assert_eq!(scene.sim_alias, "dev");
    assert_eq!(scene.editing_host_idx, Some(0));
    assert!(!scene.editing_host_has_pwd);
    assert_eq!(scene.new_host_alias, "dev");
    assert_eq!(scene.new_host_env, 0);
    assert_eq!(scene.new_host_user, "demo");
    assert_eq!(scene.new_host_addr, "dev.example.test");
    assert_eq!(scene.new_host_port, "22");
    assert!(scene.new_host_id.is_empty());
    assert!(scene.new_host_pwd.is_empty());

    scene.new_host_pwd.push_str("draft-pwd-2");
    scene.select_ssh_host_by_alias("recette");
    assert_eq!(scene.editing_host_idx, Some(1));
    assert_eq!(scene.new_host_env, 1);
    assert_eq!(scene.new_host_addr, "staging.example.test");
    assert!(scene.new_host_pwd.is_empty());

    scene.select_ssh_host_by_alias("prod-api");
    assert_eq!(scene.editing_host_idx, Some(2));
    assert_eq!(scene.new_host_env, 2);
    assert_eq!(scene.new_host_user, "ops");
    assert_eq!(scene.new_host_addr, "prod.example.test");
    assert_eq!(scene.new_host_port, "22");
}

#[test]
fn flash_and_demo_notifications_preserve_exact_messages_and_kinds() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());

    let flash_cases = [
        ("Hôte enregistré.", ToastKind::Success),
        ("Erreur réseau", ToastKind::Error),
        ("Notice ALERTE", ToastKind::Warning),
        ("Prêt", ToastKind::Info),
    ];
    for (msg, expected_kind) in flash_cases {
        scene.flash(msg.to_owned());
        let Some((actual_msg, actual_kind, _)) = &scene.toast else {
            assert!(scene.toast.is_some());
            return;
        };
        assert_eq!(actual_msg, msg);
        assert_eq!(*actual_kind, expected_kind);
    }

    let approval_cases = [
        (
            ApprovalDecision::Deny,
            "",
            "Simulation : Refusé · aucune exécution réelle.",
            ToastKind::Info,
        ),
        (
            ApprovalDecision::AllowOnce,
            "",
            "Simulation : Autorisé une fois · aucune exécution réelle.",
            ToastKind::Info,
        ),
        (
            ApprovalDecision::AllowTtl,
            "motif",
            "Simulation : Autorisé temporairement (motif) · aucune exécution réelle.",
            ToastKind::Info,
        ),
        (
            ApprovalDecision::RememberDev,
            "",
            "Simulation : Accord dev simulé (non enregistré) · aucune exécution réelle.",
            ToastKind::Success,
        ),
        (
            ApprovalDecision::AllowUntilReboot,
            "",
            "Simulation : Accord jusqu'au redémarrage simulé (non enregistré) · aucune exécution réelle.",
            ToastKind::Success,
        ),
    ];
    for (dec, reason, expected_msg, expected_kind) in approval_cases {
        scene.notify_approval_demo(dec, reason);
        let Some((actual_msg, actual_kind, _)) = &scene.toast else {
            assert!(scene.toast.is_some());
            return;
        };
        assert_eq!(actual_msg, expected_msg);
        assert_eq!(*actual_kind, expected_kind);
    }

    let secret_cases = [
        (
            SecretPromptDecision::Deny,
            "",
            "Simulation secret : Refusé.",
            ToastKind::Info,
        ),
        (
            SecretPromptDecision::UseOnce,
            "",
            "Simulation secret : Utilisé une fois (non enregistré).",
            ToastKind::Success,
        ),
        (
            SecretPromptDecision::SaveAndUse,
            "env",
            "Simulation secret : Enregistré & prêt à l'injection aveugle (env).",
            ToastKind::Info,
        ),
    ];
    for (dec, reason, expected_msg, expected_kind) in secret_cases {
        scene.notify_secret_demo(dec, reason);
        let Some((actual_msg, actual_kind, _)) = &scene.toast else {
            assert!(scene.toast.is_some());
            return;
        };
        assert_eq!(actual_msg, expected_msg);
        assert_eq!(*actual_kind, expected_kind);
    }

    scene.notify_ssh_demo(SshHostPromptDecision::Deny, "dev");
    assert_eq!(
        scene.toast.as_ref().map(|(m, k, _)| (m.as_str(), *k)),
        Some(("Simulation hôte 'dev' : Refusé.", ToastKind::Info))
    );
    scene.notify_ssh_demo(SshHostPromptDecision::SaveHost, "dev");
    assert_eq!(
        scene.toast.as_ref().map(|(m, k, _)| (m.as_str(), *k)),
        Some((
            "Simulation hôte 'dev' : Enregistrement simulé (non persisté).",
            ToastKind::Info
        ))
    );
}

#[test]
fn active_text_mut_maps_all_fields_and_on_text_changed_syncs_searches() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.focused = None;
    assert!(scene.active_text_mut().is_none());
    scene.focused = Some("unknown_id");
    assert!(scene.active_text_mut().is_none());

    let ids = [
        "guard_search",
        "rule_val",
        "rule_lbl",
        "rule_test",
        "ssh_search",
        "host_alias",
        "host_user",
        "host_addr",
        "host_port",
        "host_id",
        "host_pwd",
        "sim_alias",
        "sim_cmd",
        "vault_search",
        "sec_name",
        "sec_env",
        "sec_desc",
        "sec_val",
        "repo_path",
        "audit_search",
        "timeout_inp",
        "sudo_sec",
    ];
    for id in ids {
        scene.focused = Some(id);
        let Some(field) = scene.active_text_mut() else {
            assert!(scene.active_text_mut().is_some(), "missing field for {id}");
            return;
        };
        *field = format!("v-{id}");
    }
    assert_eq!(scene.guard_search, "v-guard_search");
    assert_eq!(scene.new_rule_value, "v-rule_val");
    assert_eq!(scene.new_rule_label, "v-rule_lbl");
    assert_eq!(scene.rule_test_path, "v-rule_test");
    assert_eq!(scene.ssh_search, "v-ssh_search");
    assert_eq!(scene.new_host_alias, "v-host_alias");
    assert_eq!(scene.new_host_user, "v-host_user");
    assert_eq!(scene.new_host_addr, "v-host_addr");
    assert_eq!(scene.new_host_port, "v-host_port");
    assert_eq!(scene.new_host_id, "v-host_id");
    assert_eq!(scene.new_host_pwd.as_str(), "v-host_pwd");
    assert_eq!(scene.sim_alias, "v-sim_alias");
    assert_eq!(scene.sim_cmd, "v-sim_cmd");
    assert_eq!(scene.vault_search, "v-vault_search");
    assert_eq!(scene.new_sec_name, "v-sec_name");
    assert_eq!(scene.new_sec_env, "v-sec_env");
    assert_eq!(scene.new_sec_desc, "v-sec_desc");
    assert_eq!(scene.new_sec_val.as_str(), "v-sec_val");
    assert_eq!(scene.repo_path, "v-repo_path");
    assert_eq!(scene.audit_search, "v-audit_search");
    assert_eq!(scene.timeout_input, "v-timeout_inp");
    assert_eq!(scene.sudo_secret_input, "v-sudo_sec");

    // Non-search field does not alter backend filters.
    scene.focused = Some("host_alias");
    scene.on_text_changed();
    assert!(scene.backend.guard_search.is_empty());

    // Search fields propagate into backend and refresh snapshot.
    scene.guard_search = "inexistant".to_owned();
    scene.focused = Some("guard_search");
    scene.on_text_changed();
    assert_eq!(scene.backend.guard_search, "inexistant");
    assert!(scene.snap.rules.is_empty());

    scene.ssh_search = "recette".to_owned();
    scene.focused = Some("ssh_search");
    scene.on_text_changed();
    assert_eq!(scene.snap.hosts.len(), 1);
    assert_eq!(scene.snap.hosts[0].alias, "recette");

    scene.vault_search = "github".to_owned();
    scene.focused = Some("vault_search");
    scene.on_text_changed();
    assert_eq!(scene.snap.secrets.len(), 1);
    assert_eq!(scene.snap.secrets[0].name, "github-token");

    scene.audit_search = "mariadb".to_owned();
    scene.focused = Some("audit_search");
    scene.on_text_changed();
    assert_eq!(scene.snap.audit_rows.len(), 1);
    assert_eq!(scene.snap.audit_rows[0].seq, "174");
}

#[test]
fn handle_escape_follows_documented_priority_order() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("dev");
    scene.new_host_pwd.push_str("draft-pwd");

    // First Escape on SSH cancels editing while staying on SSH and preserving selection.
    scene.handle_escape();
    assert_eq!(scene.domain, Domain::Ssh);
    assert!(scene.editing_host_idx.is_none());
    assert!(!scene.editing_host_has_pwd);
    assert!(scene.new_host_alias.is_empty());
    assert_eq!(scene.new_host_env, 0);
    assert!(scene.new_host_user.is_empty());
    assert!(scene.new_host_addr.is_empty());
    assert!(scene.new_host_port.is_empty());
    assert!(scene.new_host_id.is_empty());
    assert!(scene.new_host_pwd.is_empty());
    assert_eq!(scene.selected_ssh_alias.as_deref(), Some("dev"));
    assert_eq!(scene.sim_alias, "dev");

    // Second Escape on SSH returns to Home.
    scene.handle_escape();
    assert_eq!(scene.domain, Domain::Home);

    // Escape on Home stays on Home.
    scene.handle_escape();
    assert_eq!(scene.domain, Domain::Home);

    // Escape on Grants returns to SSH and wipes secret fields.
    scene.switch_domain(Domain::Grants);
    scene.new_sec_val.push_str("tmp-sec");
    scene.handle_escape();
    assert_eq!(scene.domain, Domain::Ssh);
    assert!(scene.new_sec_val.is_empty());

    // Escape on other domains returns to Home.
    for dom in [
        Domain::Files,
        Domain::Vault,
        Domain::Gov,
        Domain::Audit,
        Domain::Settings,
    ] {
        scene.switch_domain(dom);
        scene.handle_escape();
        assert_eq!(scene.domain, Domain::Home);
    }
}

#[test]
fn animation_state_tick_and_non_finite_dt_are_bounded() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    assert!(!scene.is_transitioning());
    assert!(scene.is_animating());

    // Settled non-ambient domains stop transitioning and animating.
    scene.switch_domain(Domain::Files);
    assert!(scene.is_transitioning());
    for _ in 0..120 {
        scene.tick(0.05);
    }
    assert!(vec3_approx_eq(
        scene.cam_eye,
        Vec3::new(-1.42, 0.78, 4.75),
        1e-3
    ));
    assert!(vec3_approx_eq(
        scene.cam_target,
        Vec3::new(-1.42, 0.74, -0.92),
        1e-3
    ));
    assert!(!scene.is_transitioning());
    assert!(!scene.is_animating());

    // Negative, NaN, and infinite dt remain finite and jump cleanly for +inf.
    scene.tick(-1.0);
    scene.tick(f32::NAN);
    assert!(scene.cam_eye.x.is_finite() && scene.cam_eye.y.is_finite() && scene.cam_eye.z.is_finite());
    scene.switch_domain(Domain::Vault);
    scene.tick(f32::INFINITY);
    assert!(vec3_approx_eq(
        scene.cam_eye,
        Vec3::new(-0.54, -0.22, 7.15),
        1e-4
    ));
    assert!(vec3_approx_eq(
        scene.cam_target,
        Vec3::new(-0.54, -0.25, 0.20),
        1e-4
    ));
    assert!(scene.is_animating());

    scene.switch_domain(Domain::Ssh);
    scene.tick(f32::INFINITY);
    assert!(scene.is_animating());

    for dom in [Domain::Grants, Domain::Gov, Domain::Audit, Domain::Settings] {
        scene.switch_domain(dom);
        scene.tick(f32::INFINITY);
        assert!(!scene.is_transitioning());
        assert!(!scene.is_animating());
    }

    // Active toast keeps is_transitioning true on an otherwise settled domain.
    scene.flash("Prêt".to_owned());
    assert!(scene.is_transitioning());
}

#[test]
fn hover_and_world_click_handle_empty_targets_and_non_finite_coords() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    assert!(!scene.handle_world_click(100.0, 100.0));
    assert!(!scene.handle_world_click(f32::NAN, f32::INFINITY));

    scene.hover_domain = Some(Domain::Files);
    scene.hover_ssh_alias = Some("dev".to_owned());
    assert!(scene.is_hovering_3d());

    scene.update_hover_3d(f32::NAN, f32::NAN);
    assert!(scene.hover_domain.is_none());
    assert!(scene.hover_ssh_alias.is_none());
    assert!(!scene.is_hovering_3d());

    scene.hover_domain = Some(Domain::Vault);
    scene.hover_ssh_alias = Some("dev".to_owned());
    scene.switch_domain(Domain::Ssh);
    scene.update_hover_3d(0.0, 0.0);
    assert!(scene.hover_domain.is_none());
    assert!(scene.hover_ssh_alias.is_none());

    scene.hover_domain = Some(Domain::Vault);
    scene.hover_ssh_alias = Some("dev".to_owned());
    scene.switch_domain(Domain::Settings);
    scene.update_hover_3d(0.0, 0.0);
    assert!(scene.hover_domain.is_none());
    assert!(scene.hover_ssh_alias.is_none());
}

#[test]
fn build_3d_produces_finite_projection_and_draw_calls() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let (draws, _extras, vp) = scene.build_3d(1.4, 1280.0, 800.0);
    assert!(!draws.is_empty());
    for col in vp.cols {
        for v in col {
            assert!(v.is_finite());
        }
    }
}
