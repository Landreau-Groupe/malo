use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;
use std::time::{Duration, Instant};

use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, IpcMessage, SecretPromptDecision, SecretPromptRequest,
    SecretPromptResponse, encode_frame, validate_secret_prompt_request,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use malo_core::vault::{SecretKind, validate_secret_value};
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use zeroize::Zeroizing;

use crate::SecretPromptWindow;

const ANTI_REFLEX_DELAY_MS: u64 = 500;
const COUNTDOWN_TICK_MS: u64 = 100;
const MAX_UI_REASON_BYTES: usize = 512;
const MAX_UI_CALLER_CMD_BYTES: usize = 256;

/// Keeps a non-blocking `SecretPromptWindow` alive inside a running GUI loop.
/// Automatically stops timers and hides/clears the window on `Drop`.
pub struct ActiveSecretPopup {
    window: SecretPromptWindow,
    grace_timer: Timer,
    countdown_timer: Rc<Timer>,
}

impl Drop for ActiveSecretPopup {
    fn drop(&mut self) {
        self.grace_timer.stop();
        self.countdown_timer.stop();
        self.window.set_secret_input("".into());
        let _ = self.window.hide();
    }
}

fn make_deny_response(req: &SecretPromptRequest, reason: &str) -> SecretPromptResponse {
    SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: truncate_utf8(&strip_unsafe_display_chars(reason), MAX_UI_REASON_BYTES),
    }
}

struct BuiltSecretPopup {
    win: SecretPromptWindow,
    grace_timer: Timer,
    countdown_timer: Rc<Timer>,
}

fn build_secret_popup_window<F>(
    req: &SecretPromptRequest,
    on_complete: F,
) -> std::result::Result<BuiltSecretPopup, String>
where
    F: Fn(SecretPromptResponse) + 'static,
{
    let win = SecretPromptWindow::new().map_err(|err| format!("échec init Slint : {err}"))?;
    #[cfg(target_os = "linux")]
    if malo_os::linux::detect_wsl2() {
        const TITLE: &str = "Malo — Saisie sécurisée d'un secret";
        win.set_show_wsl_titlebar(true);
        win.on_wsl_drag_window(|| crate::wayland_fallback::drag_window_by_title(TITLE));
        win.on_wsl_minimize_window(|| crate::wayland_fallback::minimize_window_by_title(TITLE));
        win.on_wsl_close_window(|| crate::wayland_fallback::close_window_by_title(TITLE));
    }
    populate_window(&win, req);

    let timeout_secs = req.timeout_seconds;
    let total_dur = Duration::from_secs(timeout_secs);
    let started_at = Instant::now();
    win.set_remaining_ratio(1.0);
    win.set_remaining_seconds(i32::try_from(timeout_secs).unwrap_or(60));
    win.set_allow_enabled(false);
    win.set_allow_save(req.allow_save);
    win.set_allow_use_once(req.allow_use_once);

    let completed = Rc::new(Cell::new(false));
    let allow_unlocked = Rc::new(Cell::new(false));
    let cb = Rc::new(on_complete);

    let grace_timer = start_anti_reflex_timer(&win, &allow_unlocked);
    let countdown_timer = start_countdown_timer(
        &win,
        &completed,
        &cb,
        &req.id,
        &req.nonce,
        started_at,
        total_dur,
        timeout_secs,
    );
    wire_callbacks(&win, &completed, &cb, &allow_unlocked, started_at, req);
    Ok(BuiltSecretPopup {
        win,
        grace_timer,
        countdown_timer,
    })
}

fn populate_window(win: &SecretPromptWindow, req: &SecretPromptRequest) {
    win.set_secret_name(req.secret_name.as_str().into());
    win.set_kind_label(req.kind.label_fr().into());
    win.set_env_var(req.env_var.as_str().into());
    win.set_command_preview(req.command_preview.as_str().into());
    win.set_caller_meta(format!("PID {} · PPID {}", req.caller_pid, req.caller_ppid).into());

    let cmd_clean = strip_unsafe_display_chars(&req.caller_cmd_untrusted);
    let cmd_display = if cmd_clean.len() > MAX_UI_CALLER_CMD_BYTES {
        format!(
            "{}… [tronqué]",
            truncate_utf8(&cmd_clean, MAX_UI_CALLER_CMD_BYTES)
        )
    } else {
        cmd_clean
    };
    win.set_caller_cmd(cmd_display.into());
    win.set_reason_unverified(
        truncate_utf8(
            &strip_unsafe_display_chars(&req.reason_unverified),
            MAX_UI_REASON_BYTES,
        )
        .into(),
    );
}

fn start_anti_reflex_timer(win: &SecretPromptWindow, allow_unlocked: &Rc<Cell<bool>>) -> Timer {
    let timer = Timer::default();
    let weak = win.as_weak();
    let unlocked = Rc::clone(allow_unlocked);
    timer.start(
        TimerMode::SingleShot,
        Duration::from_millis(ANTI_REFLEX_DELAY_MS),
        move || {
            unlocked.set(true);
            if let Some(w) = weak.upgrade() {
                w.set_allow_enabled(true);
            }
        },
    );
    timer
}

#[allow(
    clippy::too_many_arguments,
    reason = "paramètres de minuteur de compte à rebours fail-closed"
)]
fn start_countdown_timer<F>(
    win: &SecretPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    req_id: &str,
    req_nonce: &str,
    started_at: Instant,
    total_dur: Duration,
    timeout_secs: u64,
) -> Rc<Timer>
where
    F: Fn(SecretPromptResponse) + 'static,
{
    let timer = Rc::new(Timer::default());
    let timer_weak = Rc::downgrade(&timer);
    let weak = win.as_weak();
    let done = Rc::clone(completed);
    let cb = Rc::clone(on_complete);
    let id = req_id.to_owned();
    let nonce = req_nonce.to_owned();

    timer.start(
        TimerMode::Repeated,
        Duration::from_millis(COUNTDOWN_TICK_MS),
        move || {
            if done.get() {
                if let Some(t) = timer_weak.upgrade() {
                    t.stop();
                }
                return;
            }
            let elapsed = started_at.elapsed();
            if elapsed >= total_dur {
                if let Some(t) = timer_weak.upgrade() {
                    t.stop();
                }
                let resp = SecretPromptResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: id.clone(),
                    nonce: nonce.clone(),
                    decision: SecretPromptDecision::Deny,
                    secret_value: String::new(),
                    human_reason: format!(
                        "délai expiré ({timeout_secs} s) : refus automatique (fail-closed)"
                    ),
                };
                done.set(true);
                if let Some(w) = weak.upgrade() {
                    w.set_secret_input("".into());
                    let _ = w.hide();
                }
                cb(resp);
                return;
            }
            let remaining = total_dur.saturating_sub(elapsed);
            let ratio = (remaining.as_secs_f32() / total_dur.as_secs_f32()).clamp(0.0, 1.0);
            let secs_left = i32::try_from(remaining.as_secs().saturating_add(1))
                .unwrap_or(1)
                .min(i32::try_from(timeout_secs).unwrap_or(60));
            if let Some(w) = weak.upgrade() {
                w.set_remaining_ratio(ratio);
                w.set_remaining_seconds(secs_left);
            }
        },
    );
    timer
}

fn wire_callbacks<F>(
    win: &SecretPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    allow_unlocked: &Rc<Cell<bool>>,
    started_at: Instant,
    req: &SecretPromptRequest,
) where
    F: Fn(SecretPromptResponse) + 'static,
{
    let grace_dur = Duration::from_millis(ANTI_REFLEX_DELAY_MS);
    let can_once = req.allow_use_once;

    // Live validation callback on edited secret
    let weak_v = win.as_weak();
    win.on_validate_live(move |val| {
        if let Some(w) = weak_v.upgrade() {
            if val.is_empty() {
                w.set_error_text("".into());
            } else if let Err(err) = validate_secret_value(val.as_str()) {
                w.set_error_text(strip_unsafe_display_chars(&err.to_string()).into());
            } else {
                w.set_error_text("".into());
            }
        }
    });

    // Deny
    let weak_d = win.as_weak();
    let done_d = Rc::clone(completed);
    let cb_d = Rc::clone(on_complete);
    let id_d = req.id.clone();
    let nonce_d = req.nonce.clone();
    win.on_decide_deny(move |reason| {
        if done_d.get() {
            return;
        }
        let clean = truncate_utf8(&strip_unsafe_display_chars(&reason), MAX_UI_REASON_BYTES);
        let resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_d.clone(),
            nonce: nonce_d.clone(),
            decision: SecretPromptDecision::Deny,
            secret_value: String::new(),
            human_reason: if clean.is_empty() {
                "refusé par l'opérateur".to_owned()
            } else {
                clean
            },
        };
        done_d.set(true);
        if let Some(w) = weak_d.upgrade() {
            w.set_secret_input("".into());
            let _ = w.hide();
        }
        cb_d(resp);
    });

    // UseOnce
    let weak_o = win.as_weak();
    let done_o = Rc::clone(completed);
    let cb_o = Rc::clone(on_complete);
    let unl_o = Rc::clone(allow_unlocked);
    let id_o = req.id.clone();
    let nonce_o = req.nonce.clone();
    win.on_decide_use_once(move |pasted| {
        if done_o.get() || !unl_o.get() || !can_once || started_at.elapsed() < grace_dur {
            return;
        }
        let mut secret = Zeroizing::new(pasted.to_string());
        if let Err(err) = validate_secret_value(&secret) {
            if let Some(w) = weak_o.upgrade() {
                w.set_error_text(strip_unsafe_display_chars(&err.to_string()).into());
            }
            return;
        }
        let resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_o.clone(),
            nonce: nonce_o.clone(),
            decision: SecretPromptDecision::UseOnce,
            secret_value: std::mem::take(&mut *secret),
            human_reason: String::new(),
        };
        done_o.set(true);
        if let Some(w) = weak_o.upgrade() {
            w.set_secret_input("".into());
            let _ = w.hide();
        }
        cb_o(resp);
    });

    wire_secret_save_and_close(win, completed, on_complete, allow_unlocked, started_at, req);
}

fn wire_secret_save_and_close<F>(
    win: &SecretPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    allow_unlocked: &Rc<Cell<bool>>,
    started_at: Instant,
    req: &SecretPromptRequest,
) where
    F: Fn(SecretPromptResponse) + 'static,
{
    let grace_dur = Duration::from_millis(ANTI_REFLEX_DELAY_MS);
    let can_save = req.allow_save;

    // SaveAndUse
    let weak_s = win.as_weak();
    let done_s = Rc::clone(completed);
    let cb_s = Rc::clone(on_complete);
    let unl_s = Rc::clone(allow_unlocked);
    let id_s = req.id.clone();
    let nonce_s = req.nonce.clone();
    win.on_decide_save_and_use(move |pasted| {
        if done_s.get() || !unl_s.get() || !can_save || started_at.elapsed() < grace_dur {
            return;
        }
        let mut secret = Zeroizing::new(pasted.to_string());
        if let Err(err) = validate_secret_value(&secret) {
            if let Some(w) = weak_s.upgrade() {
                w.set_error_text(strip_unsafe_display_chars(&err.to_string()).into());
            }
            return;
        }
        let resp = SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_s.clone(),
            nonce: nonce_s.clone(),
            decision: SecretPromptDecision::SaveAndUse,
            secret_value: std::mem::take(&mut *secret),
            human_reason: String::new(),
        };
        done_s.set(true);
        if let Some(w) = weak_s.upgrade() {
            w.set_secret_input("".into());
            let _ = w.hide();
        }
        cb_s(resp);
    });

    // Wire OS window [X] close button so secret input is wiped immediately and Deny emitted.
    let weak_c = win.as_weak();
    let done_c = Rc::clone(completed);
    let cb_c = Rc::clone(on_complete);
    let id_c = req.id.clone();
    let nonce_c = req.nonce.clone();
    win.window().on_close_requested(move || {
        if let Some(w) = weak_c.upgrade() {
            w.set_secret_input("".into());
        }
        if !done_c.get() {
            let resp = SecretPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: id_c.clone(),
                nonce: nonce_c.clone(),
                decision: SecretPromptDecision::Deny,
                secret_value: String::new(),
                human_reason: "fenêtre fermée sans saisie (fail-closed)".to_owned(),
            };
            done_c.set(true);
            cb_c(resp);
        }
        CloseRequestResponse::HideWindow
    });
}

/// Shows a non-blocking demo secret prompt inside a running GUI loop (no nested `win.run()`).
///
/// # Errors
/// Returns an error if GUI is unavailable, request is invalid, or window creation fails.
pub fn show_secret_prompt_nonblocking<F>(
    req: &SecretPromptRequest,
    has_gui_session: bool,
    dark_mode: Option<bool>,
    on_complete: F,
) -> Result<ActiveSecretPopup>
where
    F: Fn(SecretPromptResponse) + 'static,
{
    if !has_gui_session {
        return Err(MaloError::LevelUnavailable(
            "session graphique indisponible".to_owned(),
        ));
    }
    validate_secret_prompt_request(req)?;
    let built = build_secret_popup_window(req, on_complete).map_err(MaloError::LevelUnavailable)?;
    if let Some(dm) = dark_mode {
        built.win.set_dark_mode(dm);
    }
    built
        .win
        .show()
        .map_err(|err| MaloError::LevelUnavailable(format!("échec affichage pop-up : {err}")))?;
    Ok(ActiveSecretPopup {
        window: built.win,
        grace_timer: built.grace_timer,
        countdown_timer: built.countdown_timer,
    })
}

/// Runs the standalone masked secret-entry window (`malo popup --stdio-secret-prompt`).
#[must_use]
pub fn run_secret_prompt_request(
    req: &SecretPromptRequest,
    has_gui_session: bool,
) -> SecretPromptResponse {
    if let Err(err) = validate_secret_prompt_request(req) {
        return make_deny_response(req, &err.to_string());
    }
    if !has_gui_session {
        return make_deny_response(
            req,
            "session graphique indisponible : refus automatique (fail-closed)",
        );
    }
    if let Err(err) = crate::ensure_gui_platform() {
        return make_deny_response(req, &format!("{err} (fail-closed)"));
    }

    let result_cell: Rc<RefCell<Option<SecretPromptResponse>>> = Rc::new(RefCell::new(None));
    let result_cb = Rc::clone(&result_cell);
    let built = match build_secret_popup_window(req, move |resp| {
        *result_cb.borrow_mut() = Some(resp);
    }) {
        Ok(b) => b,
        Err(err) => return make_deny_response(req, &err),
    };
    #[cfg(target_os = "linux")]
    {
        let weak_theme = built.win.as_weak();
        crate::wayland_fallback::set_theme_change_handler(move |is_dark| {
            if let Some(w) = weak_theme.upgrade() {
                w.set_dark_mode(is_dark);
            }
        });
    }
    if let Err(err) = built.win.run() {
        built.grace_timer.stop();
        built.countdown_timer.stop();
        built.win.set_secret_input("".into());
        return make_deny_response(
            req,
            &format!("erreur boucle graphique : {err} (fail-closed)"),
        );
    }
    built.grace_timer.stop();
    built.countdown_timer.stop();
    built.win.set_secret_input("".into());
    result_cell
        .borrow_mut()
        .take()
        .unwrap_or_else(|| make_deny_response(req, "fenêtre fermée sans saisie (fail-closed)"))
}

/// Reads a single `SecretPromptRequest` frame from `stdin`, opens the masked window,
/// and writes the bound `SecretPromptResponse` frame to `stdout` (zero trailing bytes).
///
/// # Errors
/// Returns an error if framing, trailing-byte validation, or stdout writing fails.
pub fn run_secret_prompt_stdio(has_gui_session: bool) -> Result<()> {
    let IpcMessage::SecretPromptRequest(req) =
        crate::popup::read_single_stdio_frame("pop-up secret")?
    else {
        return Err(MaloError::Ipc(
            "message SecretPromptRequest attendu sur stdin".to_owned(),
        ));
    };
    let resp = run_secret_prompt_request(&req, has_gui_session);
    let frame = Zeroizing::new(encode_frame(&IpcMessage::SecretPromptResponse(Box::new(
        resp,
    )))?);
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture réponse pop-up secret stdout", err))?;
    stdout
        .flush()
        .map_err(|err| MaloError::io("flush réponse pop-up secret stdout", err))?;
    Ok(())
}

/// Builds a synthetic demo secret prompt using a real CSPRNG nonce.
///
/// # Errors
/// Returns an error if OS CSPRNG fails.
pub fn demo_secret_prompt_request() -> Result<SecretPromptRequest> {
    let nonce = malo_os::generate_nonce_hex()?;
    Ok(SecretPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "demo-secret-prompt".to_owned(),
        nonce,
        secret_name: "stripe-api-key".to_owned(),
        kind: SecretKind::ApiKey,
        env_var: "STRIPE_API_KEY".to_owned(),
        allow_save: true,
        allow_use_once: true,
        command_preview: "curl -sS https://api.stripe.com/v1/balance".to_owned(),
        caller_pid: std::process::id(),
        caller_ppid: 0,
        caller_cmd_untrusted: "malo gui (simulation demande de secret)".to_owned(),
        reason_unverified:
            "L'agent a besoin de `stripe-api-key` pour vérifier le solde API (simulation)."
                .to_owned(),
        timeout_seconds: 180,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn secret_prompt_fails_closed_without_gui_or_on_invalid_fields() -> TestResult {
        let req = demo_secret_prompt_request()?;
        let resp = run_secret_prompt_request(&req, false);
        assert_eq!(resp.decision, SecretPromptDecision::Deny);
        assert_eq!(resp.secret_value, "");
        assert!(resp.matches_request(&req));

        let mut bad_env = req.clone();
        bad_env.env_var = "LD_PRELOAD".to_owned();
        let bad_resp = run_secret_prompt_request(&bad_env, true);
        assert_eq!(bad_resp.decision, SecretPromptDecision::Deny);

        let mut bad_cmd = req;
        bad_cmd.command_preview = "curl \u{001B}]0;evil".to_owned();
        assert!(validate_secret_prompt_request(&bad_cmd).is_err());
        Ok(())
    }
}
