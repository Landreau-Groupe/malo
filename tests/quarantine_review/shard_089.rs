use malo_ui::backend::MaloBackend;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

fn idle_input() -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:2663 | hud_ssh hardcodes clear_password = false when calling update_ssh_host, so the GUI edit form can keep or replace an SSH host password secret but provides no control to clear it | Should the SSH host edit form expose an explicit control to clear password_secret?
#[test]
#[ignore = "QUARANTINE_PREPROD: UI/UX decision on clearing an existing SSH host password_secret from edit form"]
fn ssh_host_edit_form_clear_password_policy() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("dev");
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);
    let _ = scene.build_hud(&mut text, 1280.0, 800.0, &idle_input(), vp, false);
    assert!(scene.tab_order.contains(&"btn_clear_host_pwd"));
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:3113 | hud_vault offers only 3 secret kinds (API key, token, password) in segmented_3 and omits SecretKind::Generic (kind_index 3, "Identifiant") | Should the vault creation form expose SecretKind::Generic alongside the existing 3 kinds?
#[test]
#[ignore = "QUARANTINE_PREPROD: UI/UX decision on exposing SecretKind::Generic in vault creation segmented control"]
fn vault_creation_form_generic_secret_kind_policy() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Vault);
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);
    let _ = scene.build_hud(&mut text, 1280.0, 800.0, &idle_input(), vp, false);
    assert!(scene.tab_order.contains(&"sk_3"));
}
