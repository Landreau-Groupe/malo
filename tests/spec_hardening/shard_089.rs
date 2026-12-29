use std::panic::{AssertUnwindSafe, catch_unwind};

use malo_core::config::{Environment, SshHost};
use malo_core::vault::SecretKind;
use malo_ui::backend::{GrantView, MaloBackend};
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_main::{Domain, MainScene};
use malo_ui::ui_canvas::UiInput;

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

fn scene_with_many_ssh_hosts(count: usize) -> MainScene {
    let mut backend = MaloBackend::synthetic_demo();
    backend.config.ssh.hosts.clear();
    for i in 0..count {
        backend.config.ssh.hosts.push(SshHost::simple(
            format!("host-{i:02}"),
            Environment::Dev,
            format!("demo@host-{i:02}.example.test:22"),
        ));
    }
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Ssh);
    scene
}

fn scene_with_many_secrets(count: usize) -> MainScene {
    let mut backend = MaloBackend::synthetic_demo();
    backend.vault.entries.clear();
    for i in 0..count {
        let mut nonce = [0_u8; 12];
        nonce[0] = u8::try_from(i).unwrap_or(0);
        let _ = backend.vault.upsert_secret(
            &[0x42_u8; 32],
            &nonce,
            &format!("secret-{i:02}"),
            SecretKind::ApiKey,
            Some(&format!("VAR_{i:02}")),
            "desc",
            &format!("placeholder-entry-{i:02}"),
        );
    }
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Vault);
    scene
}

/// HARDENING-ID: shard_089-H01 | RISK: Panic | TARGET: crates/malo-ui/src/scene_main.rs:2810 hud_ssh
#[test]
fn ssh_node_pill_clamp_does_not_panic_on_narrow_viewport() {
    let mut text = TextEngine::new();
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);

    // pw is clamped to [78.0, 156.0], so at width = 100.0, width - pw - 12.0 <= 10.0 < 12.0,
    // making f32::clamp(12.0, width - pw - 12.0) panic with min > max.
    let res = catch_unwind(AssertUnwindSafe(|| {
        let (_, _, vp) = scene.build_3d(1.0, 100.0, 620.0);
        let input = ui_input(-10.0, -10.0, false);
        let _ = scene.build_hud(&mut text, 100.0, 620.0, &input, vp, false);
    }));
    assert!(
        res.is_ok(),
        "hud_ssh panicked when clamping floating 3D node pill x-position on narrow width=100.0"
    );
}

/// HARDENING-ID: shard_089-H02 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:2738 hud_ssh
#[test]
fn scrolled_ssh_row_body_must_not_intercept_clicks_on_search_input_above_clip() {
    let mut text = TextEngine::new();
    let mut scene = scene_with_many_ssh_hosts(8);
    // At 1280x800: list_r.y = 366, ssh_search is y in [320, 346].
    // At scroll_y = 40.0, host 0 body_r spans y in [326, 376] and is NOT clipped for hit-testing.
    scene.scroll_y = 40.0;
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);
    let input = ui_input(200.0, 335.0, true);
    let _ = scene.build_hud(&mut text, 1280.0, 800.0, &input, vp, false);

    assert_eq!(
        scene.editing_host_idx, None,
        "clicking ssh_search above list_r.y leaked through scissor clip and triggered begin_edit_host(0)"
    );
}

/// HARDENING-ID: shard_089-H03 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:2781 hud_ssh
#[test]
fn scrolled_ssh_row_remove_button_must_not_fire_when_clicking_add_host_button() {
    let mut text = TextEngine::new();
    let mut scene = scene_with_many_ssh_hosts(8);
    // At 1280x800: list_r.y = 366, btn_add_host is [462..586, 320..346].
    // At scroll_y = 40.0, host 0 "Retirer" spans [524..578, 339..363], overlapping btn_add_host.
    scene.scroll_y = 40.0;
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);
    let input = ui_input(550.0, 342.0, true);
    let _ = scene.build_hud(&mut text, 1280.0, 800.0, &input, vp, false);

    assert!(
        !scene.is_point_on_hud(-1000.0, -1000.0),
        "clicking btn_add_host above list_r.y leaked into clipped host 0 'Retirer' button and opened confirm modal"
    );
}

/// HARDENING-ID: shard_089-H04 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:3001 hud_grants
#[test]
fn scrolled_grant_revoke_button_must_not_fire_under_bottom_dock() {
    let mut text = TextEngine::new();
    let mut backend = MaloBackend::synthetic_demo();
    backend.dev_grants.clear();
    for i in 0..15 {
        backend.dev_grants.push(GrantView {
            id: format!("{i:064x}"),
            short_id: format!("{i:012x}"),
            alias: "dev".to_owned(),
            label: format!("cmd-{i:02}"),
            time: "2026-12-28T09:07:00Z".to_owned(),
        });
    }
    let mut scene = MainScene::new(backend);
    scene.switch_domain(Domain::Grants);
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);

    // At 1280x800: list_r bottom is always 690.0; nav_r top is 724.0; "Révoquer" spans [510..584, rr.y+14..rr.y+42].
    // Sweeping scroll_y in 2 px steps across > one row height (64 px) guarantees hitting a row with
    // rr.y in [684, 690] regardless of font-dependent notice height above list_r.
    let mut leaked = false;
    for step in 0..36_u16 {
        scene.switch_domain(Domain::Grants);
        scene.scroll_y = f32::from(step) * 2.0;
        let input = ui_input(550.0, 726.0, true);
        let _ = scene.build_hud(&mut text, 1280.0, 800.0, &input, vp, false);
        if scene.is_point_on_hud(-1000.0, -1000.0) {
            leaked = true;
            break;
        }
    }
    assert!(
        !leaked,
        "clicking bottom navigation dock leaked into clipped-out grant 'Révoquer' button below list_r"
    );
}

/// HARDENING-ID: shard_089-H05 | RISK: Injection | TARGET: crates/malo-ui/src/scene_main.rs:3258 hud_vault
#[test]
fn scrolled_vault_row_remove_button_must_not_fire_when_clicking_vault_search() {
    let mut text = TextEngine::new();
    let mut scene = scene_with_many_secrets(8);
    // At 1280x800: vault_search is [684..1236, 306..334], list_r.y = 342.
    // At scroll_y = 40.0, secret 0 "Supprimer" spans [1142..1216, 315..339], overlapping vault_search.
    scene.scroll_y = 40.0;
    let (_, _, vp) = scene.build_3d(1.0, 1280.0, 800.0);
    let input = ui_input(1180.0, 325.0, true);
    let _ = scene.build_hud(&mut text, 1280.0, 800.0, &input, vp, false);

    assert!(
        !scene.is_point_on_hud(-1000.0, -1000.0),
        "clicking vault_search above list_r.y leaked into clipped secret 0 'Supprimer' button and opened confirm modal"
    );
}
