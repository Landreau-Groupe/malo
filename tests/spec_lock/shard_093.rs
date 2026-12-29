use std::time::{Duration, Instant};

use malo_core::config::Environment;
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, IpcMessage, SecretPromptDecision, SecretPromptRequest,
    SshHostPromptDecision, SshHostPromptRequest, encode_frame,
};
use malo_core::vault::SecretKind;
use malo_ipc::validate_anonymous_ssh_host_prompt_reply;
use malo_ui::engine::renderer::HudBatch;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{SecretPromptScene, SshHostPromptScene};
use malo_ui::ui_canvas::{Rect, UiInput};
use zeroize::Zeroizing;

use crate::common::TestResult;

const TEST_NONCE: &str = "0123456789abcdef0123456789abcdef";

fn base_input() -> UiInput {
    UiInput {
        mouse_x: -10.0,
        mouse_y: -10.0,
        mouse_down: false,
        mouse_clicked: false,
        scroll_y: 0.0,
        scale: 1.0,
        focused_id: Some("btn_deny"),
        cursor_char: 0,
        select_all: false,
        time_secs: 1.2,
    }
}

fn secret_req(allow_save: bool, allow_use_once: bool) -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "spec-lock-sec-093".to_owned(),
        nonce: TEST_NONCE.to_owned(),
        secret_name: "stripe-api-key".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "STRIPE_API_KEY".to_owned(),
        allow_save,
        allow_use_once,
        command_preview: "curl -sS https://api.example.invalid/v1/balance".to_owned(),
        caller_pid: 4242,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "Check API balance".to_owned(),
        timeout_seconds: 120,
    }
}

fn ssh_req(env: Environment, target: &str) -> SshHostPromptRequest {
    SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "spec-lock-ssh-093".to_owned(),
        nonce: TEST_NONCE.to_owned(),
        alias: "dev-backend".to_owned(),
        suggested_env: env,
        suggested_target: target.to_owned(),
        command_preview: "uptime && df -h".to_owned(),
        caller_pid: 4242,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "Register host".to_owned(),
        timeout_seconds: 120,
    }
}

fn control_rect(controls: &[(&'static str, Rect)], id: &str) -> Result<Rect, String> {
    controls
        .iter()
        .find(|(cid, _)| *cid == id)
        .map(|(_, r)| *r)
        .ok_or_else(|| format!("missing control `{id}`"))
}

fn total_instances(batches: &[HudBatch]) -> usize {
    batches.iter().map(|b| b.instances.len()).sum()
}

fn center(r: Rect) -> (f32, f32) {
    (r.x + r.w * 0.5, r.y + r.h * 0.5)
}

#[test]
fn secret_prompt_hud_controls_focus_and_activation_contract() -> TestResult {
    let mut text = TextEngine::new();
    let input = base_input();

    // Locked initially (anti-reflex): btn_once and btn_save are disabled (absent from tab_order),
    // while input_secret, btn_deny, and input_refusal remain interactive.
    let mut scene = SecretPromptScene::new(secret_req(true, true));
    let (batches_opaque, _) = scene.build_hud(&mut text, 680.0, 620.0, &input, 0.75, 90);
    assert!(!batches_opaque.is_empty());
    for id in [
        "input_secret",
        "btn_once",
        "btn_save",
        "btn_deny",
        "input_refusal",
    ] {
        assert!(control_rect(&scene.controls, id).is_ok());
    }
    assert!(!scene.tab_order.contains(&"btn_once"));
    assert!(!scene.tab_order.contains(&"btn_save"));
    assert!(scene.tab_order.contains(&"input_secret"));
    assert!(scene.tab_order.contains(&"btn_deny"));
    assert!(scene.tab_order.contains(&"input_refusal"));

    // Floating mode renders additional backing instances (drop_shadow + opaque refusal backing).
    let opaque_count = total_instances(&batches_opaque);
    scene.floating = true;
    let (batches_floating, _) = scene.build_hud(&mut text, 680.0, 620.0, &input, 0.75, 90);
    assert!(total_instances(&batches_floating) > opaque_count);

    // Unlocked with valid secret enables both action buttons according to request flags.
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("synthetic-test-value".to_owned());
    let _ = scene.build_hud(&mut text, 520.0, 520.0, &input, 0.5, 60);
    assert!(scene.tab_order.contains(&"btn_once"));
    assert!(scene.tab_order.contains(&"btn_save"));

    let input_r = control_rect(&scene.controls, "input_secret")?;
    let once_r = control_rect(&scene.controls, "btn_once")?;
    let save_r = control_rect(&scene.controls, "btn_save")?;
    let deny_r = control_rect(&scene.controls, "btn_deny")?;
    let ref_r = control_rect(&scene.controls, "input_refusal")?;
    assert!(input_r.y + input_r.h < once_r.y);
    assert!(once_r.y == save_r.y && save_r.y == deny_r.y);
    assert!(deny_r.y + deny_r.h < ref_r.y);

    // Disallowing flags removes the corresponding buttons from tab_order.
    let mut no_once = SecretPromptScene::new(secret_req(true, false));
    no_once.allow_unlocked = true;
    no_once.secret_input = Zeroizing::new("synthetic-test-value".to_owned());
    let _ = no_once.build_hud(&mut text, 680.0, 620.0, &input, 0.8, 96);
    assert!(!no_once.tab_order.contains(&"btn_once"));
    assert!(no_once.tab_order.contains(&"btn_save"));

    let mut no_save = SecretPromptScene::new(secret_req(false, true));
    no_save.allow_unlocked = true;
    no_save.secret_input = Zeroizing::new("synthetic-test-value".to_owned());
    let _ = no_save.build_hud(&mut text, 680.0, 620.0, &input, 0.8, 96);
    assert!(no_save.tab_order.contains(&"btn_once"));
    assert!(!no_save.tab_order.contains(&"btn_save"));

    // active_text_mut maps only editable fields.
    scene.focused = Some("input_secret");
    assert!(scene.active_text_mut().is_some());
    scene.focused = Some("input_refusal");
    assert!(scene.active_text_mut().is_some());
    for non_text in [Some("btn_once"), Some("btn_save"), Some("btn_deny"), None] {
        scene.focused = non_text;
        assert!(scene.active_text_mut().is_none());
    }

    // Clicking input_secret sets focus and cursor position.
    let (ix, iy) = center(input_r);
    let click_input = UiInput {
        mouse_x: ix,
        mouse_y: iy,
        mouse_clicked: true,
        ..base_input()
    };
    let _ = scene.build_hud(&mut text, 520.0, 520.0, &click_input, 0.5, 60);
    assert_eq!(scene.focused, Some("input_secret"));
    assert!(scene.last_clicked_cursor.is_some());

    // Clicking btn_deny works even while locked and wipes secret_input.
    let mut locked_deny = SecretPromptScene::new(secret_req(true, true));
    locked_deny.secret_input = Zeroizing::new("synthetic-to-wipe".to_owned());
    let _ = locked_deny.build_hud(&mut text, 680.0, 620.0, &input, 0.9, 108);
    let (dx, dy) = center(control_rect(&locked_deny.controls, "btn_deny")?);
    let click_deny = UiInput {
        mouse_x: dx,
        mouse_y: dy,
        mouse_clicked: true,
        ..base_input()
    };
    let _ = locked_deny.build_hud(&mut text, 680.0, 620.0, &click_deny, 0.9, 108);
    let resp = locked_deny.decision.ok_or("expected Deny decision")?;
    assert_eq!(resp.decision, SecretPromptDecision::Deny);
    assert!(resp.secret_value.is_empty());
    assert!(locked_deny.secret_input.is_empty());
    Ok(())
}

#[test]
fn secret_prompt_activate_focused_and_long_preview_contract() -> TestResult {
    // btn_once -> UseOnce
    let mut s_once = SecretPromptScene::new(secret_req(true, true));
    s_once.allow_unlocked = true;
    s_once.secret_input = Zeroizing::new("synthetic-once".to_owned());
    s_once.focused = Some("btn_once");
    s_once.activate_focused();
    assert_eq!(
        s_once.decision.as_ref().map(|d| d.decision),
        Some(SecretPromptDecision::UseOnce)
    );
    assert!(s_once.secret_input.is_empty());

    // btn_save / input_secret with allow_save=true -> SaveAndUse
    for focus in [Some("btn_save"), Some("input_secret")] {
        let mut s_save = SecretPromptScene::new(secret_req(true, true));
        s_save.allow_unlocked = true;
        s_save.secret_input = Zeroizing::new("synthetic-save".to_owned());
        s_save.focused = focus;
        s_save.activate_focused();
        assert_eq!(
            s_save.decision.as_ref().map(|d| d.decision),
            Some(SecretPromptDecision::SaveAndUse)
        );
    }

    // btn_deny / input_refusal / None -> Deny
    for focus in [Some("btn_deny"), Some("input_refusal"), None] {
        let mut s_deny = SecretPromptScene::new(secret_req(true, true));
        s_deny.secret_input = Zeroizing::new("synthetic-deny".to_owned());
        s_deny.focused = focus;
        s_deny.activate_focused();
        assert_eq!(
            s_deny.decision.as_ref().map(|d| d.decision),
            Some(SecretPromptDecision::Deny)
        );
        assert!(s_deny.secret_input.is_empty());
    }

    // Very long command_preview wraps and elides without panic, preserving layout separation.
    let mut long_req = secret_req(true, true);
    long_req.command_preview = "curl -sS https://api.example.invalid/".to_owned()
        + &"segment/".repeat(40)
        + "endpoint --flag";
    let mut s_long = SecretPromptScene::new(long_req);
    s_long.secret_input = Zeroizing::new("clé-éèà-test".to_owned());
    let mut text = TextEngine::new();
    let (batches, _) = s_long.build_hud(&mut text, 520.0, 520.0, &base_input(), 0.4, 48);
    assert!(!batches.is_empty());
    assert!(
        control_rect(&s_long.controls, "input_secret")?.y
            + control_rect(&s_long.controls, "input_secret")?.h
            < control_rect(&s_long.controls, "btn_deny")?.y
    );
    Ok(())
}

#[test]
fn ssh_host_prompt_new_parses_targets_and_defaults_fail_closed() {
    let s_dev = SshHostPromptScene::new(ssh_req(
        Environment::Dev,
        "deploy@dev-backend.example.invalid:2222",
    ));
    assert_eq!(s_dev.env_idx, 0);
    assert_eq!(s_dev.user, "deploy");
    assert_eq!(s_dev.host, "dev-backend.example.invalid");
    assert_eq!(s_dev.port, "2222");
    assert!(!s_dev.allow_unlocked);
    assert_eq!(s_dev.focused, Some("btn_deny"));
    assert!(s_dev.decision.is_none());

    let s_v6 = SshHostPromptScene::new(ssh_req(Environment::Staging, "ops@[2001:db8::1]:2200"));
    assert_eq!(s_v6.env_idx, 1);
    assert_eq!(s_v6.user, "ops");
    assert_eq!(s_v6.host, "2001:db8::1");
    assert_eq!(s_v6.port, "2200");

    let s_prod = SshHostPromptScene::new(ssh_req(Environment::Prod, ""));
    assert_eq!(s_prod.env_idx, 2);
    assert!(s_prod.user.is_empty());
    assert!(s_prod.host.is_empty());
    assert!(s_prod.port.is_empty());
}

#[test]
fn ssh_host_prompt_tick_validate_save_deny_and_sticky_contract() -> TestResult {
    // tick() handles timeout_seconds == 0 safely without panic/NaN.
    let mut r0 = ssh_req(Environment::Dev, "10.0.0.9");
    r0.timeout_seconds = 0;
    let mut s0 = SshHostPromptScene::new(r0);
    let (ratio, secs) = s0.tick();
    assert!(ratio.is_finite() && (0.0..=1.0).contains(&ratio));
    assert!(secs <= 1);

    // Expired timeout auto-denies fail-closed and unlocks allow_unlocked.
    let mut r_exp = ssh_req(Environment::Dev, "10.0.0.9");
    r_exp.timeout_seconds = 1;
    let mut s_exp = SshHostPromptScene::new(r_exp);
    s_exp.started_at = Instant::now() - Duration::from_secs(2);
    let (ratio_exp, secs_exp) = s_exp.tick();
    assert_eq!(ratio_exp, 0.0);
    assert_eq!(secs_exp, 0);
    assert!(s_exp.allow_unlocked);
    let d_exp = s_exp.decision.as_ref().ok_or("expected expiry Deny")?;
    assert_eq!(d_exp.decision, SshHostPromptDecision::Deny);
    assert_eq!(d_exp.human_reason, "délai expiré (fail-closed)");

    // finish_save is ignored while anti-reflex lock is active.
    let mut s = SshHostPromptScene::new(ssh_req(Environment::Dev, "deploy@10.0.0.9:22"));
    s.finish_save();
    assert!(s.decision.is_none());

    // Validation rejects invalid host, port, identity_file, and password.
    s.allow_unlocked = true;
    s.host = "   ".to_owned();
    assert!(s.validate().is_none() && !s.error_text.is_empty());

    s.host = "bad@host".to_owned();
    assert!(s.validate().is_none() && !s.error_text.is_empty());

    s.host = "10.0.0.9".to_owned();
    for bad_port in ["0", "022", "70000", "abc"] {
        s.port = bad_port.to_owned();
        assert!(s.validate().is_none() && !s.error_text.is_empty());
    }
    s.port = "22".to_owned();
    for bad_id in ["-oProxyCommand=id", "/tmp/id;id"] {
        s.identity = bad_id.to_owned();
        assert!(s.validate().is_none() && !s.error_text.is_empty());
    }
    s.identity = "  ~/.ssh/id_ed25519  ".to_owned();
    s.password = Zeroizing::new("   ".to_owned());
    assert!(s.validate().is_none() && !s.error_text.is_empty());
    s.password = Zeroizing::new("bad\0pw".to_owned());
    assert!(s.validate().is_none() && !s.error_text.is_empty());

    // Canonical valid save omits :22, trims identity, clears password, and passes IPC validator.
    s.password = Zeroizing::new("synth-host-pw-value".to_owned());
    let (target, id_file) = s.validate().ok_or("expected valid parts")?;
    assert_eq!(target, "deploy@10.0.0.9");
    assert_eq!(id_file.as_deref(), Some("~/.ssh/id_ed25519"));
    assert!(s.error_text.is_empty());

    // Prod registration (env_idx == 2) is intentionally allowed (records host without granting exec).
    let req_clone = s.req.clone();
    s.env_idx = 2;
    s.finish_save();
    assert!(s.password.is_empty());
    let saved = s.decision.clone().ok_or("expected SaveHost")?;
    assert_eq!(saved.decision, SshHostPromptDecision::SaveHost);
    assert_eq!(saved.environment, Environment::Prod);
    assert_eq!(saved.target, "deploy@10.0.0.9");
    assert_eq!(saved.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
    assert!(saved.matches_request(&req_clone));
    let frame = encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(saved)))?;
    let verified = validate_anonymous_ssh_host_prompt_reply(&req_clone, &frame);
    assert_eq!(verified.decision, SshHostPromptDecision::SaveHost);

    // Sticky decision: finish_deny after finish_save does not overwrite SaveHost.
    s.finish_deny("late deny");
    assert_eq!(
        s.decision.as_ref().map(|d| d.decision),
        Some(SshHostPromptDecision::SaveHost)
    );

    // IPv6 with custom port is bracketed cleanly.
    let mut s_v6 = SshHostPromptScene::new(ssh_req(Environment::Staging, "ops@[2001:db8::1]:2222"));
    s_v6.allow_unlocked = true;
    let (t_v6, id_v6) = s_v6.validate().ok_or("expected valid IPv6")?;
    assert_eq!(t_v6, "ops@[2001:db8::1]:2222");
    assert_eq!(id_v6, None);

    // finish_deny wipes password, keeps req.suggested_env, strips unsafe chars, truncates UTF-8 <= 512 bytes.
    let mut s_deny = SshHostPromptScene::new(ssh_req(Environment::Dev, "deploy@10.0.0.9"));
    s_deny.env_idx = 2;
    s_deny.password = Zeroizing::new("synth-wipe-on-deny".to_owned());
    s_deny.refusal_reason = "\u{001B}]0;evil\u{0007}\u{202E}bad\nreason".to_owned();
    s_deny.finish_deny("");
    assert!(s_deny.password.is_empty());
    let d = s_deny.decision.as_ref().ok_or("expected Deny")?;
    assert_eq!(d.decision, SshHostPromptDecision::Deny);
    assert_eq!(d.environment, Environment::Dev);
    assert!(d.target.is_empty());
    assert!(d.identity_file.is_none());
    assert!(d.ssh_password.is_empty());
    assert_eq!(d.human_reason, "bad reason");

    let mut s_trunc = SshHostPromptScene::new(ssh_req(Environment::Dev, "10.0.0.9"));
    let long_utf8 = format!("a{}", "é".repeat(300));
    s_trunc.finish_deny(&long_utf8);
    let dt = s_trunc.decision.as_ref().ok_or("expected Deny")?;
    assert_eq!(dt.human_reason.len(), 511);
    assert_eq!(dt.human_reason.chars().count(), 256);

    // Sticky decision: finish_save after finish_deny does nothing.
    s_trunc.allow_unlocked = true;
    s_trunc.finish_save();
    assert_eq!(
        s_trunc.decision.as_ref().map(|x| x.decision),
        Some(SshHostPromptDecision::Deny)
    );
    Ok(())
}

#[test]
fn ssh_host_prompt_build_3d_hud_and_focus_contract() -> TestResult {
    let mut s = SshHostPromptScene::new(ssh_req(Environment::Dev, "deploy@10.0.0.9"));

    // build_3d draw counts, background mode, and zero-size safety.
    let (d_dev, cam, vp, bm_dev) = s.build_3d(1.0, 0.75, 700.0, 660.0);
    assert_eq!(d_dev.len(), 5);
    assert_eq!(bm_dev, 1.0);
    assert!(cam.x.is_finite() && cam.y.is_finite() && cam.z.is_finite());
    assert!(
        vp.cols
            .iter()
            .flatten()
            .all(|v| v.is_finite())
    );

    s.floating = true;
    let (d_dev_float, _, _, _) = s.build_3d(1.0, 0.75, 700.0, 660.0);
    assert_eq!(d_dev_float.len(), 6);

    s.env_idx = 2;
    let (d_prod_float, _, _, bm_prod) = s.build_3d(1.0, 0.75, 0.0, 0.0);
    assert_eq!(d_prod_float.len(), 7);
    assert_eq!(bm_prod, 2.0);

    // HUD layout & controls at min size (540x540) with prod banner and error text visible.
    let mut text = TextEngine::new();
    s.floating = false;
    s.env_idx = 0;
    s.error_text = "port SSH invalide".to_owned();
    let (batches_opaque, _) = s.build_hud(&mut text, 540.0, 540.0, &base_input(), 0.75, 90);
    let opaque_count = total_instances(&batches_opaque);
    for id in [
        "env_0",
        "env_1",
        "env_2",
        "ssh_user",
        "ssh_host",
        "ssh_port",
        "ssh_key",
        "ssh_pwd",
        "btn_save",
        "btn_deny",
        "input_refusal",
    ] {
        assert!(control_rect(&s.controls, id).is_ok());
    }
    assert!(!s.tab_order.contains(&"btn_save"));

    // Clicking env_2 switches env_idx to 2 (prod) without saving or denying.
    let (ex, ey) = center(control_rect(&s.controls, "env_2")?);
    s.floating = true;
    let (batches_floating, _) = s.build_hud(
        &mut text,
        540.0,
        540.0,
        &UiInput {
            mouse_x: ex,
            mouse_y: ey,
            mouse_clicked: true,
            ..base_input()
        },
        0.75,
        90,
    );
    assert_eq!(s.env_idx, 2);
    assert_eq!(s.focused, Some("env_2"));
    assert!(s.decision.is_none());
    assert!(total_instances(&batches_floating) > opaque_count);

    let key_r = control_rect(&s.controls, "ssh_key")?;
    let pwd_r = control_rect(&s.controls, "ssh_pwd")?;
    let save_r = control_rect(&s.controls, "btn_save")?;
    let deny_r = control_rect(&s.controls, "btn_deny")?;
    let ref_r = control_rect(&s.controls, "input_refusal")?;
    assert!(key_r.y + key_r.h < save_r.y && pwd_r.y + pwd_r.h < deny_r.y);
    assert!(save_r.y + save_r.h < ref_r.y && deny_r.y + deny_r.h < ref_r.y);

    // active_text_mut maps exactly the 6 text fields.
    for text_id in [
        "ssh_user",
        "ssh_host",
        "ssh_port",
        "ssh_key",
        "ssh_pwd",
        "input_refusal",
    ] {
        s.focused = Some(text_id);
        assert!(s.active_text_mut().is_some());
    }
    for non_text in [
        Some("env_0"),
        Some("env_1"),
        Some("env_2"),
        Some("btn_save"),
        Some("btn_deny"),
        None,
    ] {
        s.focused = non_text;
        assert!(s.active_text_mut().is_none());
    }

    // Enter inside SSH text fields or env segments does NOT submit or deny.
    for passive in [
        Some("env_0"),
        Some("env_1"),
        Some("env_2"),
        Some("ssh_user"),
        Some("ssh_host"),
        Some("ssh_port"),
        Some("ssh_key"),
        Some("ssh_pwd"),
    ] {
        s.focused = passive;
        s.activate_focused();
        assert!(s.decision.is_none());
    }

    // Unlocked + valid host enables btn_save and clicking it commits SaveHost.
    s.allow_unlocked = true;
    s.error_text.clear();
    let _ = s.build_hud(&mut text, 700.0, 660.0, &base_input(), 0.75, 90);
    assert!(s.tab_order.contains(&"btn_save"));
    let (sx, sy) = center(control_rect(&s.controls, "btn_save")?);
    let _ = s.build_hud(
        &mut text,
        700.0,
        660.0,
        &UiInput {
            mouse_x: sx,
            mouse_y: sy,
            mouse_clicked: true,
            ..base_input()
        },
        0.75,
        90,
    );
    assert_eq!(
        s.decision.as_ref().map(|d| d.decision),
        Some(SshHostPromptDecision::SaveHost)
    );
    Ok(())
}
