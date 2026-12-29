use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, SecretPromptRequest};
use malo_core::vault::SecretKind;
use malo_ui::scene_prompt::SecretPromptScene;
use zeroize::Zeroizing;

use crate::common::TestResult;

const TEST_NONCE: &str = "0123456789abcdef0123456789abcdef";

/// HARDENING-ID: shard_093-H01 | RISK: StateGuard | TARGET: crates/malo-ui/src/scene_prompt.rs:1622 SecretPromptScene::activate_focused
#[test]
fn secret_prompt_disabled_btn_once_must_not_emit_use_once() -> TestResult {
    let req = SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "hardening-sec-093-h01".to_owned(),
        nonce: TEST_NONCE.to_owned(),
        secret_name: "prod-token".to_owned(),
        kind: SecretKind::Token,
        env_var: "PROD_TOKEN".to_owned(),
        allow_save: true,
        allow_use_once: false,
        command_preview: "curl -sS https://api.example.invalid/v1/status".to_owned(),
        caller_pid: 1001,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault request".to_owned(),
        reason_unverified: "Store token only".to_owned(),
        timeout_seconds: 120,
    };
    let mut scene = SecretPromptScene::new(req);
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("synthetic-hardening-secret".to_owned());
    scene.focused = Some("btn_once");

    // `btn_once` is disabled in build_hud when `!req.allow_use_once`, and
    // `malo_ipc::validate_anonymous_secret_prompt_reply` rejects `UseOnce` when `!allow_use_once`.
    // On BASE_SHA, `activate_focused()` calls `finish_submit(false)`, which lacks an
    // `allow_use_once` guard, emitting a disallowed `UseOnce` decision and wiping `secret_input`.
    scene.activate_focused();

    assert!(
        scene.decision.is_none(),
        "activate_focused on disabled btn_once must not emit UseOnce when allow_use_once is false"
    );
    assert!(
        !scene.secret_input.is_empty(),
        "ignored activation on disabled btn_once must preserve secret_input"
    );
    Ok(())
}
