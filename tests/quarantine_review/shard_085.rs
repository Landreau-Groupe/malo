use std::time::{Duration, Instant};

use malo_core::ipc_proto::{ApprovalDecision, SecretPromptDecision, SshHostPromptDecision};
use malo_ui::backend::MaloBackend;
use malo_ui::scene_main::MainScene;

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:273 | select_ssh_host_by_alias with an unknown alias updates selected_ssh_alias and sim_alias while keeping previous editing_host_idx, new_host_*, and new_host_pwd intact | Should selecting an unknown SSH alias cancel any active host edit session and wipe new_host_pwd?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous stale edit-session state when selecting an unknown SSH alias"]
fn select_unknown_ssh_alias_retains_previous_edit_state() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.select_ssh_host_by_alias("dev");
    scene.new_host_pwd.push_str("draft-pwd");

    scene.select_ssh_host_by_alias("missing-alias");
    assert_eq!(scene.selected_ssh_alias.as_deref(), Some("missing-alias"));
    assert!(scene.editing_host_idx.is_none());
    assert!(scene.new_host_pwd.is_empty());
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:312 | notify_approval_demo, notify_secret_demo, and notify_ssh_demo interpolate caller-supplied reason/alias into flash() without strip_unsafe_display_chars | Should demo toast messages sanitize control/ANSI/bidi characters before storing them in scene.toast?
#[test]
#[ignore = "QUARANTINE_PREPROD: verify whether toast messages should strip ANSI/control/bidi chars at flash time"]
fn demo_notifications_store_unsanitized_control_and_bidi_chars() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let unsafe_input = "motif \u{202E}txt\u{001B}[31m";

    scene.notify_approval_demo(ApprovalDecision::AllowOnce, unsafe_input);
    let msg = scene.toast.as_ref().map(|(m, _, _)| m.as_str()).unwrap_or("");
    assert!(!msg.contains('\u{202E}') && !msg.contains('\u{001B}'));

    scene.notify_secret_demo(SecretPromptDecision::UseOnce, unsafe_input);
    let sec_msg = scene.toast.as_ref().map(|(m, _, _)| m.as_str()).unwrap_or("");
    assert!(!sec_msg.contains('\u{202E}') && !sec_msg.contains('\u{001B}'));

    scene.notify_ssh_demo(SshHostPromptDecision::Deny, unsafe_input);
    let ssh_msg = scene.toast.as_ref().map(|(m, _, _)| m.as_str()).unwrap_or("");
    assert!(!ssh_msg.contains('\u{202E}') && !ssh_msg.contains('\u{001B}'));
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:473 | tick() clears self.toast after 6.0 s even for ToastKind::Error alerts initialized from backend.initial_alert | Should initial config/vault corruption alerts persist in the toast until explicitly dismissed?
#[test]
#[ignore = "QUARANTINE_PREPROD: UX/security tradeoff on auto-dismissing initial_alert error toasts after 6 s"]
fn initial_alert_toast_auto_dismisses_after_six_seconds() {
    let mut backend = MaloBackend::synthetic_demo();
    backend.initial_alert = Some("ALERTE : malo.toml invalide (lecture seule)".to_owned());
    let mut scene = MainScene::new(backend);

    if let Some((_, _, t0)) = scene.toast.as_mut() {
        if let Some(past) = Instant::now().checked_sub(Duration::from_secs(7)) {
            *t0 = past;
        }
    }
    scene.tick(0.016);
    assert!(scene.toast.is_some());
}
