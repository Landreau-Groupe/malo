/// QUARANTINE: crates/malo-ui/src/app_loop.rs:928 | KeyboardInput dispatches auto-repeat events (event.repeat == true) identically to initial presses | Should auto-repeat Enter and Space events be ignored on authorization prompts?
#[test]
#[ignore = "QUARANTINE_PREPROD: event.repeat policy on Enter/Space for authorization prompts"]
fn quarantine_prompt_keyboard_auto_repeat_policy() {}

/// QUARANTINE: crates/malo-ui/src/app_loop.rs:811 | WindowEvent::Focused(false) leaves mouse_down, dragging, and pressed_control unchanged | Should losing window focus cancel any in-progress mouse press on prompt controls?
#[test]
#[ignore = "QUARANTINE_PREPROD: focus-loss handling for in-progress prompt pointer press"]
fn quarantine_focus_loss_clears_pressed_control() {}

/// QUARANTINE: crates/malo-ui/src/app_loop.rs:973 | super_key() is treated identically to control_key() on all platforms and blocks Ctrl+Alt printable characters (Windows AltGr) | Should super_key() shortcut aliasing be scoped to macOS and AltGr printable input be allowed?
#[test]
#[ignore = "QUARANTINE_PREPROD: Super-as-Ctrl aliasing and Windows AltGr character entry policy"]
fn quarantine_super_as_ctrl_and_altgr_character_policy() {}

/// QUARANTINE: crates/malo-ui/src/app_loop.rs:1193 | NamedKey::Space activates focused controls on ApprovalScene but not on SecretPromptScene or SshHostPromptScene | Should Space activate focused buttons on SecretPromptScene and SshHostPromptScene as well?
#[test]
#[ignore = "QUARANTINE_PREPROD: Space key activation parity across prompt types"]
fn quarantine_space_key_activation_on_secret_and_ssh_prompts() {}

/// QUARANTINE: crates/malo-ui/src/app_loop.rs:884 | Clicking outside controls of an in-app simulation overlay calls ws.window.drag_window(), dragging the entire main GUI window | Should clicks outside simulation overlay controls be ignored instead of dragging the main window?
#[test]
#[ignore = "QUARANTINE_PREPROD: click-outside drag behavior for in-app simulation overlays"]
fn quarantine_overlay_outside_click_drag_behavior() {}

/// QUARANTINE: crates/malo-ui/src/app_loop.rs:1219 | Domain keyboard shortcuts 1..=7 map Home/Files/Ssh/Vault/Gov/Audit/Settings and omit Domain::Grants | Should Domain::Grants have a dedicated numeric keyboard shortcut?
#[test]
#[ignore = "QUARANTINE_PREPROD: keyboard shortcut coverage for Domain::Grants"]
fn quarantine_domain_grants_keyboard_shortcut() {}
