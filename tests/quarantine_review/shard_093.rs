use malo_core::config::Environment;
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, SecretPromptDecision, SecretPromptRequest, SshHostPromptRequest,
};
use malo_core::vault::SecretKind;
use malo_ui::engine::text::TextEngine;
use malo_ui::scene_prompt::{SecretPromptScene, SshHostPromptScene};
use malo_ui::ui_canvas::UiInput;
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
        time_secs: 1.0,
    }
}

fn secret_req(allow_save: bool, allow_use_once: bool) -> SecretPromptRequest {
    SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "quarantine-sec-093".to_owned(),
        nonce: TEST_NONCE.to_owned(),
        secret_name: "api-key".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "API_KEY".to_owned(),
        allow_save,
        allow_use_once,
        command_preview: "curl https://api.example.invalid".to_owned(),
        caller_pid: 100,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo vault".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 120,
    }
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1623 | Pressing Enter while focused on input_secret submits SaveAndUse whenever req.allow_save is true | Should Enter in input_secret persist the secret to the vault (SaveAndUse) instead of defaulting to UseOnce or requiring an explicit click on btn_save?
#[test]
#[ignore = "QUARANTINE_PREPROD: Enter in input_secret defaults to SaveAndUse when allow_save is true"]
fn quarantine_secret_prompt_enter_in_input_secret_saves_to_vault() -> TestResult {
    let mut scene = SecretPromptScene::new(secret_req(true, true));
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("synthetic-enter-secret".to_owned());
    scene.focused = Some("input_secret");
    scene.activate_focused();
    assert_eq!(
        scene.decision.as_ref().map(|d| d.decision),
        Some(SecretPromptDecision::UseOnce)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1623 | Activating btn_save when req.allow_save is false and req.allow_use_once is true silently falls back to UseOnce | Should activate_focused on a disabled btn_save be a no-op instead of submitting UseOnce?
#[test]
#[ignore = "QUARANTINE_PREPROD: activate_focused on disabled btn_save silently submits UseOnce"]
fn quarantine_secret_prompt_btn_save_downgrades_to_use_once() -> TestResult {
    let mut scene = SecretPromptScene::new(secret_req(false, true));
    scene.allow_unlocked = true;
    scene.secret_input = Zeroizing::new("synthetic-downgrade-secret".to_owned());
    scene.focused = Some("btn_save");
    scene.activate_focused();
    assert!(scene.decision.is_none());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/scene_prompt.rs:1946 | SshHostPromptScene::build_hud truncates command_preview to 1 line (and SecretPromptScene truncates command_preview to 2 lines and reason_unverified to 1 line) with an ellipsis | Should long command previews remain compactly elided or expand/scroll so the human sees the full command before approving?
#[test]
#[ignore = "QUARANTINE_PREPROD: long command_preview is elided to 1 line in SSH host prompt"]
fn quarantine_ssh_host_prompt_command_preview_truncation() -> TestResult {
    let long_cmd = format!("uptime && {}", "echo part && ".repeat(40));
    let req = SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "quarantine-ssh-093".to_owned(),
        nonce: TEST_NONCE.to_owned(),
        alias: "dev-host".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@10.0.0.9".to_owned(),
        command_preview: long_cmd,
        caller_pid: 100,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo ssh exec".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 120,
    };
    let mut scene = SshHostPromptScene::new(req);
    let mut text = TextEngine::new();
    let (batches, _) = scene.build_hud(&mut text, 700.0, 660.0, &base_input(), 0.9, 108);
    assert!(!batches.is_empty());
    Ok(())
}
