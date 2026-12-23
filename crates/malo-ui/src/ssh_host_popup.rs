use std::cell::{Cell, RefCell};
use std::io::Write;
use std::rc::Rc;
use std::time::{Duration, Instant};

use malo_core::config::{Environment, build_ssh_target_from_parts, validate_ssh_identity_file};
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, IpcMessage, SshHostPromptDecision, SshHostPromptRequest,
    SshHostPromptResponse, encode_frame, validate_ssh_host_prompt_request,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use malo_core::ssh_ops::split_ssh_target;
use malo_core::vault::validate_secret_value;
use slint::{CloseRequestResponse, ComponentHandle, Timer, TimerMode};
use zeroize::Zeroizing;

use crate::SshHostPromptWindow;

const ANTI_REFLEX_DELAY_MS: u64 = 500;
const COUNTDOWN_TICK_MS: u64 = 100;
const MAX_UI_REASON_BYTES: usize = 512;
const MAX_UI_CALLER_CMD_BYTES: usize = 256;

/// Keeps a non-blocking `SshHostPromptWindow` alive inside a running GUI loop.
/// Automatically stops timers and hides the window on `Drop`.
pub struct ActiveSshHostPopup {
    window: SshHostPromptWindow,
    grace_timer: Timer,
    countdown_timer: Rc<Timer>,
}

impl Drop for ActiveSshHostPopup {
    fn drop(&mut self) {
        self.grace_timer.stop();
        self.countdown_timer.stop();
        let _ = self.window.hide();
    }
}

const fn env_to_index(env: Environment) -> i32 {
    match env {
        Environment::Dev => 0,
        Environment::Staging => 1,
        Environment::Prod => 2,
    }
}

const fn index_to_env(idx: i32) -> Environment {
    match idx {
        1 => Environment::Staging,
        2 => Environment::Prod,
        _ => Environment::Dev,
    }
}

fn make_deny_response(req: &SshHostPromptRequest, reason: &str) -> SshHostPromptResponse {
    SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: SshHostPromptDecision::Deny,
        alias: req.alias.clone(),
        environment: req.suggested_env,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: truncate_utf8(&strip_unsafe_display_chars(reason), MAX_UI_REASON_BYTES),
    }
}

fn validate_structured_host_fields(
    user: &str,
    host: &str,
    port: &str,
    identity: &str,
    password: &str,
) -> std::result::Result<(String, Option<String>), String> {
    let target = build_ssh_target_from_parts(user, host, port)
        .map_err(|err| strip_unsafe_display_chars(&err.to_string()))?;
    let id_trimmed = identity.trim();
    let identity_file = if id_trimmed.is_empty() {
        None
    } else {
        validate_ssh_identity_file(id_trimmed)
            .map_err(|err| strip_unsafe_display_chars(&err.to_string()))?;
        Some(id_trimmed.to_owned())
    };
    if !password.is_empty() {
        validate_secret_value(password)
            .map_err(|err| strip_unsafe_display_chars(&err.to_string()))?;
    }
    Ok((target, identity_file))
}

struct BuiltSshHostPopup {
    win: SshHostPromptWindow,
    grace_timer: Timer,
    countdown_timer: Rc<Timer>,
}

fn build_ssh_host_popup_window<F>(
    req: &SshHostPromptRequest,
    on_complete: F,
) -> std::result::Result<BuiltSshHostPopup, String>
where
    F: Fn(SshHostPromptResponse) + 'static,
{
    let win = SshHostPromptWindow::new().map_err(|err| format!("échec init Slint : {err}"))?;
    #[cfg(target_os = "linux")]
    if malo_os::linux::detect_wsl2() {
        const TITLE: &str = "Malo — Enregistrement d'un hôte SSH";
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

    let completed = Rc::new(Cell::new(false));
    let allow_unlocked = Rc::new(Cell::new(false));
    let cb = Rc::new(on_complete);

    let grace_timer = start_anti_reflex_timer(&win, &allow_unlocked);
    let countdown_timer = start_countdown_timer(
        &win,
        &completed,
        &cb,
        req,
        started_at,
        total_dur,
        timeout_secs,
    );
    wire_callbacks(&win, &completed, &cb, &allow_unlocked, started_at, req);
    Ok(BuiltSshHostPopup {
        win,
        grace_timer,
        countdown_timer,
    })
}

fn populate_window(win: &SshHostPromptWindow, req: &SshHostPromptRequest) {
    win.set_host_alias(req.alias.as_str().into());
    win.set_env_index(env_to_index(req.suggested_env));
    if req.suggested_target.is_empty() {
        win.set_user_input("".into());
        win.set_host_input("".into());
        win.set_port_input("".into());
        win.set_has_caller_suggested_target(false);
    } else {
        let (user_opt, host_part, port_opt) = split_ssh_target(&req.suggested_target);
        win.set_user_input(user_opt.unwrap_or("").into());
        win.set_host_input(host_part.into());
        win.set_port_input(port_opt.unwrap_or("").into());
        win.set_has_caller_suggested_target(true);
    }
    win.set_identity_input("".into());
    win.set_password_input("".into());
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

fn start_anti_reflex_timer(win: &SshHostPromptWindow, allow_unlocked: &Rc<Cell<bool>>) -> Timer {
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

fn start_countdown_timer<F>(
    win: &SshHostPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    req: &SshHostPromptRequest,
    started_at: Instant,
    total_dur: Duration,
    timeout_secs: u64,
) -> Rc<Timer>
where
    F: Fn(SshHostPromptResponse) + 'static,
{
    let timer = Rc::new(Timer::default());
    let timer_weak = Rc::downgrade(&timer);
    let weak = win.as_weak();
    let done = Rc::clone(completed);
    let cb = Rc::clone(on_complete);
    let id = req.id.clone();
    let nonce = req.nonce.clone();
    let alias = req.alias.clone();
    let suggested_env = req.suggested_env;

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
                let resp = SshHostPromptResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: id.clone(),
                    nonce: nonce.clone(),
                    decision: SshHostPromptDecision::Deny,
                    alias: alias.clone(),
                    environment: suggested_env,
                    target: String::new(),
                    identity_file: None,
                    ssh_password: String::new(),
                    human_reason: format!(
                        "délai expiré ({timeout_secs} s) : refus automatique (fail-closed)"
                    ),
                };
                done.set(true);
                if let Some(w) = weak.upgrade() {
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

fn wire_validate_and_deny<F>(
    win: &SshHostPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    req: &SshHostPromptRequest,
) where
    F: Fn(SshHostPromptResponse) + 'static,
{
    let weak_v = win.as_weak();
    win.on_validate_fields(move |user, host, port, identity, password| {
        if let Some(w) = weak_v.upgrade() {
            if host.trim().is_empty()
                && user.trim().is_empty()
                && port.trim().is_empty()
                && identity.trim().is_empty()
                && password.is_empty()
            {
                w.set_error_text("".into());
            } else if let Err(msg) =
                validate_structured_host_fields(&user, &host, &port, &identity, &password)
            {
                w.set_error_text(msg.into());
            } else {
                w.set_error_text("".into());
            }
        }
    });

    let weak_d = win.as_weak();
    let done_d = Rc::clone(completed);
    let cb_d = Rc::clone(on_complete);
    let id_d = req.id.clone();
    let nonce_d = req.nonce.clone();
    let alias_d = req.alias.clone();
    let env_d = req.suggested_env;
    win.on_decide_deny(move |reason| {
        if done_d.get() {
            return;
        }
        let clean = truncate_utf8(&strip_unsafe_display_chars(&reason), MAX_UI_REASON_BYTES);
        let resp = SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_d.clone(),
            nonce: nonce_d.clone(),
            decision: SshHostPromptDecision::Deny,
            alias: alias_d.clone(),
            environment: env_d,
            target: String::new(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: if clean.is_empty() {
                "refusé par l'opérateur".to_owned()
            } else {
                clean
            },
        };
        done_d.set(true);
        if let Some(w) = weak_d.upgrade() {
            w.set_password_input("".into());
            let _ = w.hide();
        }
        cb_d(resp);
    });
}

fn wire_callbacks<F>(
    win: &SshHostPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    allow_unlocked: &Rc<Cell<bool>>,
    started_at: Instant,
    req: &SshHostPromptRequest,
) where
    F: Fn(SshHostPromptResponse) + 'static,
{
    let grace_dur = Duration::from_millis(ANTI_REFLEX_DELAY_MS);
    wire_validate_and_deny(win, completed, on_complete, req);

    let weak_s = win.as_weak();
    let done_s = Rc::clone(completed);
    let cb_s = Rc::clone(on_complete);
    let unl_s = Rc::clone(allow_unlocked);
    let id_s = req.id.clone();
    let nonce_s = req.nonce.clone();
    let alias_s = req.alias.clone();
    win.on_decide_save_host(
        move |env_idx, raw_user, raw_host, raw_port, raw_identity, raw_password| {
            if done_s.get() || !unl_s.get() || started_at.elapsed() < grace_dur {
                return;
            }
            let pwd = Zeroizing::new(raw_password.to_string());
            let (target, identity_file) = match validate_structured_host_fields(
                &raw_user,
                &raw_host,
                &raw_port,
                &raw_identity,
                &pwd,
            ) {
                Ok(v) => v,
                Err(msg) => {
                    if let Some(w) = weak_s.upgrade() {
                        w.set_error_text(msg.into());
                    }
                    return;
                }
            };
            let resp = SshHostPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: id_s.clone(),
                nonce: nonce_s.clone(),
                decision: SshHostPromptDecision::SaveHost,
                alias: alias_s.clone(),
                environment: index_to_env(env_idx),
                target,
                identity_file,
                ssh_password: pwd.as_str().to_owned(),
                human_reason: String::new(),
            };
            done_s.set(true);
            if let Some(w) = weak_s.upgrade() {
                w.set_password_input("".into());
                let _ = w.hide();
            }
            cb_s(resp);
        },
    );

    wire_close_requested(win, completed, on_complete, req);
}

fn wire_close_requested<F>(
    win: &SshHostPromptWindow,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    req: &SshHostPromptRequest,
) where
    F: Fn(SshHostPromptResponse) + 'static,
{
    let done_c = Rc::clone(completed);
    let cb_c = Rc::clone(on_complete);
    let id_c = req.id.clone();
    let nonce_c = req.nonce.clone();
    let alias_c = req.alias.clone();
    let env_c = req.suggested_env;
    win.window().on_close_requested(move || {
        if !done_c.get() {
            let resp = SshHostPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: id_c.clone(),
                nonce: nonce_c.clone(),
                decision: SshHostPromptDecision::Deny,
                alias: alias_c.clone(),
                environment: env_c,
                target: String::new(),
                identity_file: None,
                ssh_password: String::new(),
                human_reason: "fenêtre fermée sans validation (fail-closed)".to_owned(),
            };
            done_c.set(true);
            cb_c(resp);
        }
        CloseRequestResponse::HideWindow
    });
}

/// Shows a non-blocking demo SSH host registration prompt inside a running GUI loop.
///
/// # Errors
/// Returns an error if GUI is unavailable, request is invalid, or window creation fails.
pub fn show_ssh_host_prompt_nonblocking<F>(
    req: &SshHostPromptRequest,
    has_gui_session: bool,
    dark_mode: Option<bool>,
    on_complete: F,
) -> Result<ActiveSshHostPopup>
where
    F: Fn(SshHostPromptResponse) + 'static,
{
    if !has_gui_session {
        return Err(MaloError::LevelUnavailable(
            "session graphique indisponible".to_owned(),
        ));
    }
    validate_ssh_host_prompt_request(req)?;
    let built =
        build_ssh_host_popup_window(req, on_complete).map_err(MaloError::LevelUnavailable)?;
    if let Some(dm) = dark_mode {
        built.win.set_dark_mode(dm);
    }
    built
        .win
        .show()
        .map_err(|err| MaloError::LevelUnavailable(format!("échec affichage pop-up : {err}")))?;
    Ok(ActiveSshHostPopup {
        window: built.win,
        grace_timer: built.grace_timer,
        countdown_timer: built.countdown_timer,
    })
}

/// Runs the standalone SSH host registration prompt window (`malo popup --stdio-ssh-host-prompt`).
#[must_use]
pub fn run_ssh_host_prompt_request(
    req: &SshHostPromptRequest,
    has_gui_session: bool,
) -> SshHostPromptResponse {
    if let Err(err) = validate_ssh_host_prompt_request(req) {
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

    let result_cell: Rc<RefCell<Option<SshHostPromptResponse>>> = Rc::new(RefCell::new(None));
    let result_cb = Rc::clone(&result_cell);
    let built = match build_ssh_host_popup_window(req, move |resp| {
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
        return make_deny_response(
            req,
            &format!("erreur boucle graphique : {err} (fail-closed)"),
        );
    }
    built.grace_timer.stop();
    built.countdown_timer.stop();
    result_cell
        .borrow_mut()
        .take()
        .unwrap_or_else(|| make_deny_response(req, "fenêtre fermée sans validation (fail-closed)"))
}

/// Reads a single `SshHostPromptRequest` frame from `stdin`, opens the host registration window,
/// and writes the bound `SshHostPromptResponse` frame to `stdout` (zero trailing bytes).
///
/// # Errors
/// Returns an error if framing, trailing-byte validation, or stdout writing fails.
pub fn run_ssh_host_prompt_stdio(has_gui_session: bool) -> Result<()> {
    let IpcMessage::SshHostPromptRequest(req) =
        crate::popup::read_single_stdio_frame("pop-up hôte SSH")?
    else {
        return Err(MaloError::Ipc(
            "message SshHostPromptRequest attendu sur stdin".to_owned(),
        ));
    };
    let resp = run_ssh_host_prompt_request(&req, has_gui_session);
    let frame = Zeroizing::new(encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(
        resp,
    )))?);
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture réponse pop-up hôte SSH stdout", err))?;
    stdout
        .flush()
        .map_err(|err| MaloError::io("flush réponse pop-up hôte SSH stdout", err))?;
    Ok(())
}

/// Builds a synthetic demo SSH host registration prompt using a real CSPRNG nonce.
///
/// # Errors
/// Returns an error if OS CSPRNG fails.
pub fn demo_ssh_host_prompt_request() -> Result<SshHostPromptRequest> {
    let nonce = malo_os::generate_nonce_hex()?;
    Ok(SshHostPromptRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "demo-ssh-host-prompt".to_owned(),
        nonce,
        alias: "dev-backend".to_owned(),
        suggested_env: Environment::Dev,
        suggested_target: "deploy@dev-backend.example.invalid:2222".to_owned(),
        command_preview: "uptime && df -h".to_owned(),
        caller_pid: std::process::id(),
        caller_ppid: 0,
        caller_cmd_untrusted: "malo gui (simulation demande d'hôte SSH)".to_owned(),
        reason_unverified:
            "L'agent souhaite enregistrer l'hôte `dev-backend` pour vérifier son état (simulation)."
                .to_owned(),
        timeout_seconds: 180,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn ssh_host_prompt_fails_closed_without_gui_or_on_invalid_fields() -> TestResult {
        let req = demo_ssh_host_prompt_request()?;
        let resp = run_ssh_host_prompt_request(&req, false);
        assert_eq!(resp.decision, SshHostPromptDecision::Deny);
        assert_eq!(resp.target, "");
        assert!(resp.matches_request(&req));

        let mut bad_alias = req.clone();
        bad_alias.alias = "-bad".to_owned();
        let bad_resp = run_ssh_host_prompt_request(&bad_alias, true);
        assert_eq!(bad_resp.decision, SshHostPromptDecision::Deny);

        let mut bad_target = req;
        bad_target.suggested_target = "-oProxyCommand=id".to_owned();
        assert!(validate_ssh_host_prompt_request(&bad_target).is_err());
        Ok(())
    }
}
