use malo_ui::backend::{BootGrantView, MaloBackend};
use malo_ui::engine::math::Mat4;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

fn idle_input() -> UiInput {
    UiInput {
        mouse_x: -100.0,
        mouse_y: -100.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: None,
        cursor_char: 0,
        select_all: false,
        time_secs: 1.4,
    }
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1980 | Home SSH anchor displays only dev_grants.len() while hud_ssh Accords button displays dev_grants.len() + boot_grants.len() | Should the Home SSH anchor also surface active AllowUntilReboot session grants?
#[test]
#[ignore = "QUARANTINE_PREPROD: clarify whether Home SSH label should include boot_grants count alongside dev_grants"]
fn home_ssh_label_counts_only_dev_grants_not_boot_grants() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    main.backend.boot_grants.push(BootGrantView {
        id: "b".repeat(64),
        short_id: "bbbbbbbbbbbb".to_owned(),
        category: "ssh".to_owned(),
        scope: "dev".to_owned(),
        label: "session".to_owned(),
        uses: 1,
        time: "2026-12-29T09:00:00Z".to_owned(),
    });
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    assert_eq!(main.backend.dev_grants.len(), 1);
    assert_eq!(main.backend.boot_grants.len(), 1);
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:2394 | Per-row "Retirer" buttons use ID-less UiFrame::button_row and are omitted from tab_order | Should dynamic rule-removal row buttons support keyboard Tab/Enter navigation?
#[test]
#[ignore = "QUARANTINE_PREPROD: clarify whether dynamic guard rule Retirer buttons should be keyboard focusable"]
fn hud_files_row_remove_buttons_excluded_from_tab_order() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    main.switch_domain(Domain::Files);
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    assert!(!main.tab_order.is_empty());
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:2536 | hud_ssh edit header formats backend.config.ssh.hosts[idx].alias directly instead of sanitized HostView.alias (currently constrained by validate_ssh_alias) | Should hud_ssh read the sanitized snapshot alias for defense-in-depth?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether hud_ssh edit header should sanitize alias via snapshot for defense-in-depth"]
fn hud_ssh_edit_header_reads_raw_config_alias() {
    let mut text = TextEngine::new();
    let mut main = MainScene::new(MaloBackend::synthetic_demo());
    main.switch_domain(Domain::Ssh);
    main.select_ssh_host_by_alias("dev");
    let _ = main.build_hud(
        &mut text,
        1280.0,
        800.0,
        &idle_input(),
        Mat4::IDENTITY,
        false,
    );
    assert!(main.editing_host_idx.is_some());
}
