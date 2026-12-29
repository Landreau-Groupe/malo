use std::fs;
use std::path::Path;

use malo_core::paths::OsPathFlavor;
use malo_os::{AppPaths, PlatformInfo};
use malo_ui::backend::{BootGrantView, MaloBackend};
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{DemoRequest, Domain, MainScene};
use malo_ui::ui_canvas::UiInput;
use zeroize::Zeroizing;

use crate::common::TestResult;

fn ui_input(mouse_x: f32, mouse_y: f32, mouse_clicked: bool) -> UiInput {
    UiInput {
        mouse_x,
        mouse_y,
        mouse_down: false,
        mouse_clicked,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.0,
    }
}

fn render_hud(
    scene: &mut MainScene,
    text: &mut TextEngine,
    width: f32,
    height: f32,
    mx: f32,
    my: f32,
    clicked: bool,
) -> bool {
    let (_, _, vp) = scene.build_3d(1.0, width, height);
    let input = ui_input(mx, my, clicked);
    let (_, blocks_world) = scene.build_hud(text, width, height, &input, vp, false);
    blocks_world
}

#[cfg(unix)]
fn set_dir_0700(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_0700(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

fn temp_backend(root: &Path) -> Result<MaloBackend, Box<dyn std::error::Error>> {
    let config_dir = root.join("config");
    let state_dir = root.join("state");
    let runtime_dir = root.join("run");
    for d in [&config_dir, &state_dir, &runtime_dir] {
        fs::create_dir_all(d)?;
        set_dir_0700(d)?;
    }
    let paths = AppPaths {
        portable: true,
        config_file: config_dir.join("malo.toml"),
        vault_file: config_dir.join("vault.enc.json"),
        vault_key_file: config_dir.join("vault.key"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        socket_file: runtime_dir.join("malo.sock"),
        config_dir,
        state_dir,
        runtime_dir,
    };
    let os_name = if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    };
    let platform = PlatformInfo {
        os_name,
        is_wsl2: false,
        flavor: OsPathFlavor::current(),
        is_elevated: Some(false),
        has_gui_session: false,
    };
    Ok(MaloBackend::load(&paths, &platform))
}

#[test]
fn ssh_host_edit_row_populates_form_and_cancel_wipes_password() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    scene.new_host_pwd = Zeroizing::new(format!("{}-{}", "draft", "val"));

    // 1280x800 left side_pane: (24, 82, 592, 622), list_r.y = 366, host 0 body = (44, 366, 430, 50).
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 120.0, 390.0, true);
    assert_eq!(scene.editing_host_idx, Some(0));
    assert_eq!(scene.selected_ssh_alias.as_deref(), Some("dev"));
    assert_eq!(scene.new_host_alias, "dev");
    assert_eq!(scene.new_host_env, 0);
    assert_eq!(scene.new_host_user, "demo");
    assert_eq!(scene.new_host_addr, "dev.example.test");
    assert_eq!(scene.new_host_port, "22");
    assert!(scene.new_host_pwd.is_empty());

    // Render edit controls and verify tab order.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, -10.0, -10.0, false);
    for id in [
        "host_id",
        "host_pwd",
        "btn_cancel_edit",
        "btn_save_host",
        "ssh_search",
    ] {
        assert!(
            scene.tab_order.contains(&id),
            "missing edit control {id} in tab_order"
        );
    }

    // Cancel edit clears form fields and wipes password draft without opening a confirm modal.
    scene.new_host_pwd = Zeroizing::new(format!("{}-{}", "temp", "entry"));
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 400.0, 333.0, true);
    assert_eq!(scene.editing_host_idx, None);
    assert!(!scene.editing_host_has_pwd);
    assert!(scene.new_host_alias.is_empty());
    assert!(scene.new_host_user.is_empty());
    assert!(scene.new_host_addr.is_empty());
    assert!(scene.new_host_port.is_empty());
    assert!(scene.new_host_id.is_empty());
    assert!(scene.new_host_pwd.is_empty());
    assert!(!scene.is_point_on_hud(-1000.0, -1000.0));
}

#[test]
fn ssh_host_add_mode_wipes_password_on_error_and_remove_opens_confirm() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);

    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, -10.0, -10.0, false);
    for id in [
        "host_id",
        "host_pwd",
        "btn_add_host",
        "ssh_search",
        "snode_0",
        "snode_1",
        "snode_2",
    ] {
        assert!(
            scene.tab_order.contains(&id),
            "missing SSH control {id} in tab_order"
        );
    }

    // Empty add-host click rejects before any disk I/O and wipes new_host_pwd unconditionally.
    scene.new_host_pwd = Zeroizing::new(format!("{}-{}", "draft", "entry"));
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 520.0, 333.0, true);
    assert!(scene.new_host_pwd.is_empty());
    assert!(
        scene
            .toast
            .as_ref()
            .is_some_and(|(m, _, _)| m.starts_with("Refus :"))
    );

    // Clicking "Retirer" on host 0 opens the confirmation modal; Escape cancels cleanly.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 560.0, 391.0, true);
    assert!(scene.is_point_on_hud(-1000.0, -1000.0));
    scene.handle_escape();
    assert!(!scene.is_point_on_hud(-1000.0, -1000.0));
    assert_eq!(scene.snap.hosts_count, 3);
}

#[test]
fn ssh_host_edit_save_wipes_password_and_preserves_existing_password_when_blank() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut backend = temp_backend(dir.path())?;
    let (msg, ok) = backend.add_ssh_host(
        "devbox",
        0,
        "alice",
        "devbox.example.test",
        "2222",
        "",
        &Zeroizing::new(String::new()),
    );
    assert!(ok, "add_ssh_host failed: {msg}");

    let mut text = TextEngine::new();
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Ssh);
    scene.select_ssh_host_by_alias("devbox");
    assert_eq!(scene.editing_host_idx, Some(0));

    // Save with a renamed alias and a vault-backed password; pwd buffer is wiped immediately.
    scene.new_host_alias = "devbox-2".to_owned();
    scene.new_host_pwd = Zeroizing::new(format!("{}-{}", "sample", "value-1"));
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 520.0, 333.0, true);
    assert!(scene.new_host_pwd.is_empty());
    assert_eq!(scene.selected_ssh_alias.as_deref(), Some("devbox-2"));
    assert_eq!(scene.editing_host_idx, None);
    assert_eq!(scene.snap.hosts.len(), 1);
    assert_eq!(scene.snap.hosts[0].alias, "devbox-2");
    assert!(scene.snap.hosts[0].has_password);
    assert!(
        scene
            .toast
            .as_ref()
            .is_some_and(|(m, _, _)| m.contains("mis à jour"))
    );

    // Re-open edit and save with a blank password field: clear_password is false so it stays set.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 120.0, 390.0, true);
    assert!(scene.editing_host_has_pwd);
    assert!(scene.new_host_pwd.is_empty());
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 520.0, 333.0, true);
    assert_eq!(scene.editing_host_idx, None);
    assert!(scene.snap.hosts[0].has_password);
    Ok(())
}

#[test]
fn grants_hud_shows_clear_boot_only_when_present_and_navigates_back_to_ssh() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Grants);

    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, -10.0, -10.0, false);
    assert!(scene.tab_order.contains(&"btn_grants_back"));
    assert!(!scene.tab_order.contains(&"btn_clear_boot"));

    scene.backend.boot_grants.push(BootGrantView {
        id: "b".repeat(64),
        short_id: "b1c2d3e4f506".to_owned(),
        category: "SSH".to_owned(),
        scope: "dev".to_owned(),
        label: "uptime".to_owned(),
        uses: 1,
        time: "2026-12-28T09:07:00Z".to_owned(),
    });
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, -10.0, -10.0, false);
    assert!(scene.tab_order.contains(&"btn_clear_boot"));
    assert!(scene.tab_order.contains(&"btn_grants_back"));

    // Clicking "Effacer session" opens confirmation modal; Escape cancels cleanly.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 380.0, 113.0, true);
    assert!(scene.is_point_on_hud(-1000.0, -1000.0));
    scene.handle_escape();
    assert!(!scene.is_point_on_hud(-1000.0, -1000.0));
    assert_eq!(scene.backend.boot_grants.len(), 1);

    // Clicking "← Hôtes SSH" returns to Domain::Ssh.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 530.0, 113.0, true);
    assert_eq!(scene.domain, Domain::Ssh);
}

#[test]
fn vault_hud_seals_secret_wipes_input_and_remove_opens_confirm() -> TestResult {
    let dir = tempfile::tempdir()?;
    let backend = temp_backend(dir.path())?;
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Vault);

    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, -10.0, -10.0, false);
    for id in [
        "btn_sec_demo",
        "sec_name",
        "sec_env",
        "sk_0",
        "sk_1",
        "sk_2",
        "sec_desc",
        "sec_val",
        "btn_save_sec",
        "vault_search",
    ] {
        assert!(
            scene.tab_order.contains(&id),
            "missing vault control {id} in tab_order"
        );
    }

    // Demo button sets pending_demo = Some(DemoRequest::Secret).
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 1160.0, 110.0, true);
    assert!(matches!(scene.pending_demo, Some(DemoRequest::Secret)));
    scene.pending_demo = None;

    // Saving a valid secret clears all form fields including new_sec_val and persists to temp vault.
    scene.new_sec_name = "api-test".to_owned();
    scene.new_sec_kind = 1;
    scene.new_sec_env = "API_TEST".to_owned();
    scene.new_sec_desc = "Jeton de test".to_owned();
    scene.new_sec_val = Zeroizing::new(format!("{}-{}", "sample", "value-123"));
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 1173.0, 271.0, true);
    assert!(scene.new_sec_val.is_empty());
    assert!(scene.new_sec_name.is_empty());
    assert!(scene.new_sec_env.is_empty());
    assert!(scene.new_sec_desc.is_empty());
    assert_eq!(scene.snap.vault_count, 1);
    assert!(dir.path().join("config").join("vault.enc.json").is_file());

    // Failed save (empty name) still wipes new_sec_val unconditionally.
    scene.new_sec_val = Zeroizing::new(format!("{}-{}", "draft", "val-9"));
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 1173.0, 271.0, true);
    assert!(scene.new_sec_val.is_empty());
    assert_eq!(scene.snap.vault_count, 1);

    // Clicking "Supprimer" on row 0 opens the confirmation modal; Escape cancels cleanly.
    let _ = render_hud(&mut scene, &mut text, 1280.0, 800.0, 1189.0, 367.0, true);
    assert!(scene.is_point_on_hud(-1000.0, -1000.0));
    scene.handle_escape();
    assert!(!scene.is_point_on_hud(-1000.0, -1000.0));
    assert_eq!(scene.snap.vault_count, 1);
    Ok(())
}
