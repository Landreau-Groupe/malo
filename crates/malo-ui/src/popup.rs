use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

use malo_core::config::{
    HARD_MAX_SSH_COMMANDS, MAX_ALLOW_TTL_SECONDS, MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS,
};
use malo_core::error::{MaloError, Result};
use malo_core::hex::is_valid_nonce_hex;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, MAX_IPC_FRAME_BYTES, encode_frame,
};
use malo_core::sanitize::{
    is_dangerous_unicode, is_strict_printable_ascii, strip_unsafe_display_chars, truncate_utf8,
};
use malo_core::ssh::RiskLevel;
use malo_ipc::read_frame;
use slint::{ComponentHandle, Timer, TimerMode};

use crate::ApprovalPopupWindow;

const ANTI_REFLEX_DELAY_MS: u64 = 500;
const COUNTDOWN_TICK_MS: u64 = 100;
const MAX_UI_REASON_BYTES: usize = 512;
const MAX_UI_CALLER_CMD_BYTES: usize = 256;

/// Keeps a non-blocking `ApprovalPopupWindow` and its timers alive inside a running GUI loop
/// (avoids nested `win.run()` calls forbidden by `winit`).
pub struct ActivePopup {
    _window: ApprovalPopupWindow,
    _grace_timer: Timer,
    _countdown_timer: Timer,
}

fn make_deny_response(req: &ApprovalRequest, reason: &str) -> ApprovalResponse {
    ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::Deny,
        human_reason: truncate_utf8(&strip_unsafe_display_chars(reason), MAX_UI_REASON_BYTES),
    }
}

/// Formats the exact temporary allow duration in French (never hardcodes "5 min").
#[must_use]
pub fn format_ttl_label(ttl_seconds: u64) -> String {
    if ttl_seconds == 0 {
        return String::new();
    }
    let mins = ttl_seconds / 60;
    let secs = ttl_seconds % 60;
    if mins == 0 {
        format!("Autoriser {secs} s")
    } else if secs == 0 {
        format!("Autoriser {mins} min")
    } else {
        format!("Autoriser {mins} min {secs} s")
    }
}

fn contains_hidden_display_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c == '\u{001B}' || is_dangerous_unicode(c))
}

/// Strictly validates every protocol and anti-spoofing invariant before rendering the pop-up.
/// Rejects unterminated ANSI/OSC/DCS/bidi characters in authoritative fields (`target`, `action`,
/// `commands`) so display sanitization can never silently hide content being approved.
fn validate_popup_request(req: &ApprovalRequest) -> std::result::Result<(), &'static str> {
    if req.version != IPC_PROTOCOL_VERSION {
        return Err("version IPC invalide (fail-closed)");
    }
    if req.id.is_empty() || req.id.len() > 128 {
        return Err("identifiant de demande invalide (fail-closed)");
    }
    if !is_valid_nonce_hex(&req.nonce) {
        return Err("nonce CSPRNG invalide (fail-closed)");
    }
    if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&req.timeout_seconds) {
        return Err("timeout hors bornes autorisées (fail-closed)");
    }
    if req.allow_ttl_seconds > MAX_ALLOW_TTL_SECONDS {
        return Err("durée allow_ttl_seconds excessive (fail-closed)");
    }
    if req.target.is_empty()
        || req.target.len() > 4_096
        || req.action.is_empty()
        || req.action.len() > 128
    {
        return Err("cible ou action hors bornes (fail-closed)");
    }
    if contains_hidden_display_chars(&req.target) || contains_hidden_display_chars(&req.action) {
        return Err(
            "caractère ANSI/contrôle/invisible interdit dans la cible ou l'action (fail-closed)",
        );
    }
    if req.commands.len() > HARD_MAX_SSH_COMMANDS {
        return Err("nombre de commandes excessif (fail-closed)");
    }
    for cmd in &req.commands {
        if cmd.is_empty() || cmd.len() > 1_000 || contains_hidden_display_chars(cmd) {
            return Err("commande invalide ou contenant des séquences cachées (fail-closed)");
        }
        if req.kind == ApprovalKind::SshExec && !is_strict_printable_ascii(cmd) {
            return Err("commande SSH non ASCII imprimable refusée (fail-closed)");
        }
    }
    Ok(())
}

struct BuiltPopup {
    win: ApprovalPopupWindow,
    grace_timer: Timer,
    countdown_timer: Timer,
    result_cell: Rc<RefCell<ApprovalResponse>>,
}

/// Builds and configures a non-blocking `ApprovalPopupWindow` wired to `on_complete`.
/// Used both by standalone `run_popup_request` (`win.run()`) and by `MaloMainWindow` (`win.show()`,
/// zero nested event loop!).
fn build_popup_window<F>(
    req: &ApprovalRequest,
    on_complete: F,
) -> std::result::Result<BuiltPopup, String>
where
    F: Fn(ApprovalResponse) + 'static,
{
    let win = ApprovalPopupWindow::new().map_err(|err| format!("échec init Slint : {err}"))?;
    populate_popup_window(&win, req);

    let timeout_secs = req.timeout_seconds;
    let total_dur = Duration::from_secs(timeout_secs);
    let started_at = Instant::now();
    win.set_remaining_ratio(1.0);
    win.set_remaining_seconds(i32::try_from(timeout_secs).unwrap_or(30));
    win.set_allow_enabled(false);
    win.set_can_allow_ttl(req.allow_ttl_seconds > 0);
    win.set_allow_ttl_label(format_ttl_label(req.allow_ttl_seconds).into());

    let result_cell = Rc::new(RefCell::new(make_deny_response(
        req,
        "fenêtre fermée sans autorisation (fail-closed)",
    )));
    let completed = Rc::new(Cell::new(false));
    let allow_unlocked = Rc::new(Cell::new(false));
    let cb = Rc::new(on_complete);

    let grace_timer = start_anti_reflex_timer(&win, &allow_unlocked);
    let countdown_timer = start_countdown_timer(
        &win,
        &result_cell,
        &completed,
        &cb,
        &req.id,
        &req.nonce,
        started_at,
        total_dur,
        timeout_secs,
    );
    wire_popup_callbacks(
        &win,
        &result_cell,
        &completed,
        &cb,
        &allow_unlocked,
        started_at,
        req,
    );
    Ok(BuiltPopup {
        win,
        grace_timer,
        countdown_timer,
        result_cell,
    })
}

/// Shows a non-blocking demo pop-up inside an existing GUI event loop (never calls `win.run()`).
///
/// # Errors
/// Returns an error if validation or window creation fails.
pub fn show_popup_nonblocking<F>(
    req: &ApprovalRequest,
    has_gui_session: bool,
    on_complete: F,
) -> Result<ActivePopup>
where
    F: Fn(ApprovalResponse) + 'static,
{
    if !has_gui_session {
        return Err(MaloError::LevelUnavailable(
            "session graphique indisponible".to_owned(),
        ));
    }
    if let Err(reason) = validate_popup_request(req) {
        return Err(MaloError::Policy(reason.to_owned()));
    }
    let built = build_popup_window(req, on_complete).map_err(MaloError::LevelUnavailable)?;
    built
        .win
        .show()
        .map_err(|err| MaloError::LevelUnavailable(format!("échec affichage pop-up : {err}")))?;
    Ok(ActivePopup {
        _window: built.win,
        _grace_timer: built.grace_timer,
        _countdown_timer: built.countdown_timer,
    })
}

/// Runs the standalone compact centered fail-closed approval pop-up (`malo popup --stdio-approval`).
#[must_use]
pub fn run_popup_request(req: &ApprovalRequest, has_gui_session: bool) -> ApprovalResponse {
    if let Err(reason) = validate_popup_request(req) {
        return make_deny_response(req, reason);
    }
    if !has_gui_session {
        return make_deny_response(
            req,
            "session graphique indisponible : refus automatique (fail-closed)",
        );
    }

    let built = match build_popup_window(req, |_| {}) {
        Ok(b) => b,
        Err(err) => return make_deny_response(req, &err),
    };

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
    built.result_cell.borrow().clone()
}

fn populate_popup_window(win: &ApprovalPopupWindow, req: &ApprovalRequest) {
    let title = match req.kind {
        ApprovalKind::FileAccess => "Accès fichier protégé",
        ApprovalKind::SshExec => "Exécution SSH distante",
    };
    win.set_title_text(title.into());
    // Authoritative fields were already validated free of ANSI/control/bidi chars.
    win.set_target_text(req.target.as_str().into());
    win.set_action_text(req.action.as_str().into());
    win.set_risk_label(req.risk.label_fr().into());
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

    let commands_formatted = req
        .commands
        .iter()
        .enumerate()
        .map(|(i, cmd)| format!("{}. {cmd}", i.saturating_add(1)))
        .collect::<Vec<_>>()
        .join("\n");
    win.set_commands_text(commands_formatted.into());
    win.set_reason_unverified(
        truncate_utf8(
            &strip_unsafe_display_chars(&req.reason_unverified),
            MAX_UI_REASON_BYTES,
        )
        .into(),
    );
}

fn start_anti_reflex_timer(win: &ApprovalPopupWindow, allow_unlocked: &Rc<Cell<bool>>) -> Timer {
    let timer = Timer::default();
    let win_weak = win.as_weak();
    let unlocked = Rc::clone(allow_unlocked);
    timer.start(
        TimerMode::SingleShot,
        Duration::from_millis(ANTI_REFLEX_DELAY_MS),
        move || {
            unlocked.set(true);
            if let Some(w) = win_weak.upgrade() {
                w.set_allow_enabled(true);
            }
        },
    );
    timer
}

#[allow(
    clippy::too_many_arguments,
    reason = "coordinateur de compte à rebours pop-up sans struct intermédiaire inutile"
)]
fn start_countdown_timer<F>(
    win: &ApprovalPopupWindow,
    result_cell: &Rc<RefCell<ApprovalResponse>>,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    req_id: &str,
    req_nonce: &str,
    started_at: Instant,
    total_dur: Duration,
    timeout_secs: u64,
) -> Timer
where
    F: Fn(ApprovalResponse) + 'static,
{
    let timer = Timer::default();
    let win_weak = win.as_weak();
    let result = Rc::clone(result_cell);
    let done = Rc::clone(completed);
    let cb = Rc::clone(on_complete);
    let id = req_id.to_owned();
    let nonce = req_nonce.to_owned();
    timer.start(
        TimerMode::Repeated,
        Duration::from_millis(COUNTDOWN_TICK_MS),
        move || {
            if done.get() {
                return;
            }
            let elapsed = started_at.elapsed();
            if elapsed >= total_dur {
                let resp = ApprovalResponse {
                    version: IPC_PROTOCOL_VERSION,
                    id: id.clone(),
                    nonce: nonce.clone(),
                    decision: ApprovalDecision::Deny,
                    human_reason: "timeout dépassé : refus automatique (fail-closed)".to_owned(),
                };
                *result.borrow_mut() = resp.clone();
                done.set(true);
                if let Some(w) = win_weak.upgrade() {
                    let _ = w.hide();
                }
                cb(resp);
                return;
            }
            let remaining = total_dur.saturating_sub(elapsed);
            let ratio = remaining.as_secs_f32() / total_dur.as_secs_f32();
            let secs_left = remaining.as_secs().saturating_add(1).min(timeout_secs);
            if let Some(w) = win_weak.upgrade() {
                w.set_remaining_ratio(ratio);
                w.set_remaining_seconds(i32::try_from(secs_left).unwrap_or(0));
            }
        },
    );
    timer
}

fn wire_popup_callbacks<F>(
    win: &ApprovalPopupWindow,
    result_cell: &Rc<RefCell<ApprovalResponse>>,
    completed: &Rc<Cell<bool>>,
    on_complete: &Rc<F>,
    allow_unlocked: &Rc<Cell<bool>>,
    started_at: Instant,
    req: &ApprovalRequest,
) where
    F: Fn(ApprovalResponse) + 'static,
{
    let can_ttl = req.allow_ttl_seconds > 0;
    let grace_dur = Duration::from_millis(ANTI_REFLEX_DELAY_MS);

    let win_weak_deny = win.as_weak();
    let result_deny = Rc::clone(result_cell);
    let done_deny = Rc::clone(completed);
    let cb_deny = Rc::clone(on_complete);
    let id_deny = req.id.clone();
    let nonce_deny = req.nonce.clone();
    win.on_decide_deny(move |reason| {
        if done_deny.get() {
            return;
        }
        let cleaned = truncate_utf8(
            &strip_unsafe_display_chars(reason.as_str()),
            MAX_UI_REASON_BYTES,
        );
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_deny.clone(),
            nonce: nonce_deny.clone(),
            decision: ApprovalDecision::Deny,
            human_reason: if cleaned.is_empty() {
                "refusé par l'opérateur".to_owned()
            } else {
                cleaned
            },
        };
        *result_deny.borrow_mut() = resp.clone();
        done_deny.set(true);
        if let Some(w) = win_weak_deny.upgrade() {
            let _ = w.hide();
        }
        cb_deny(resp);
    });

    let win_weak_once = win.as_weak();
    let result_once = Rc::clone(result_cell);
    let done_once = Rc::clone(completed);
    let cb_once = Rc::clone(on_complete);
    let unlocked_once = Rc::clone(allow_unlocked);
    let id_once = req.id.clone();
    let nonce_once = req.nonce.clone();
    win.on_decide_allow_once(move || {
        if done_once.get() || !unlocked_once.get() || started_at.elapsed() < grace_dur {
            return;
        }
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_once.clone(),
            nonce: nonce_once.clone(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        };
        *result_once.borrow_mut() = resp.clone();
        done_once.set(true);
        if let Some(w) = win_weak_once.upgrade() {
            let _ = w.hide();
        }
        cb_once(resp);
    });

    let win_weak_ttl = win.as_weak();
    let result_ttl = Rc::clone(result_cell);
    let done_ttl = Rc::clone(completed);
    let cb_ttl = Rc::clone(on_complete);
    let unlocked_ttl = Rc::clone(allow_unlocked);
    let id_ttl = req.id.clone();
    let nonce_ttl = req.nonce.clone();
    win.on_decide_allow_ttl(move || {
        if done_ttl.get() || !unlocked_ttl.get() || !can_ttl || started_at.elapsed() < grace_dur {
            return;
        }
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: id_ttl.clone(),
            nonce: nonce_ttl.clone(),
            decision: ApprovalDecision::AllowTtl,
            human_reason: String::new(),
        };
        *result_ttl.borrow_mut() = resp.clone();
        done_ttl.set(true);
        if let Some(w) = win_weak_ttl.upgrade() {
            let _ = w.hide();
        }
        cb_ttl(resp);
    });
}

/// Reads a single `ApprovalRequest` frame from `stdin` (anonymous pipe), rejects trailing bytes,
/// opens the fail-closed pop-up, and writes the bound `ApprovalResponse` frame to `stdout`.
///
/// # Errors
/// Returns an error if framing, trailing-byte check, or stdout writing fails.
pub fn run_popup_stdio(has_gui_session: bool) -> Result<()> {
    let mut stdin = std::io::stdin().lock();
    let max_frame = 4_u64.saturating_add(u64::try_from(MAX_IPC_FRAME_BYTES).unwrap_or(65_536));
    let mut raw = Vec::new();
    (&mut stdin)
        .take(max_frame.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| MaloError::io("lecture stdin pop-up", err))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_frame {
        return Err(MaloError::Ipc(
            "trame stdin pop-up trop volumineuse".to_owned(),
        ));
    }
    let mut cursor = std::io::Cursor::new(&raw);
    let msg = read_frame(&mut cursor)?;
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw.len() {
        return Err(MaloError::Ipc(
            "octets résiduels après la trame ApprovalRequest".to_owned(),
        ));
    }
    let IpcMessage::ApprovalRequest(req) = msg else {
        return Err(MaloError::Ipc(
            "message ApprovalRequest attendu sur stdin".to_owned(),
        ));
    };
    let resp = run_popup_request(&req, has_gui_session);
    let frame = encode_frame(&IpcMessage::ApprovalResponse(resp))?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture réponse pop-up stdout", err))?;
    stdout
        .flush()
        .map_err(|err| MaloError::io("flush réponse pop-up stdout", err))?;
    Ok(())
}

/// Builds a synthetic demo request using a real CSPRNG nonce (never falls back to a static nonce).
///
/// # Errors
/// Returns an error if the OS CSPRNG fails.
pub fn demo_popup_request() -> Result<ApprovalRequest> {
    let nonce = malo_os::generate_nonce_hex()?;
    Ok(ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "demo-preview".to_owned(),
        nonce,
        kind: ApprovalKind::SshExec,
        target: "dev-demo (dev.example.invalid)".to_owned(),
        action: "ssh_exec".to_owned(),
        risk: RiskLevel::Ecriture,
        caller_pid: std::process::id(),
        caller_ppid: 0,
        caller_cmd_untrusted: "malo gui (simulation locale)".to_owned(),
        reason_unverified:
            "Aperçu visuel du pop-up d'approbation — aucune commande réelle exécutée.".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 300,
        commands: vec!["uptime".to_owned(), "df -h | head -n 5".to_owned()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn formats_ttl_labels_accurately() {
        assert_eq!(format_ttl_label(0), "");
        assert_eq!(format_ttl_label(30), "Autoriser 30 s");
        assert_eq!(format_ttl_label(300), "Autoriser 5 min");
        assert_eq!(format_ttl_label(900), "Autoriser 15 min");
        assert_eq!(format_ttl_label(150), "Autoriser 2 min 30 s");
    }

    #[test]
    fn popup_fails_closed_without_gui_or_on_malicious_fields() -> TestResult {
        let req = demo_popup_request()?;
        let resp = run_popup_request(&req, false);
        assert_eq!(resp.decision, ApprovalDecision::Deny);
        assert!(resp.matches_request(&req));
        assert!(resp.human_reason.contains("fail-closed"));

        // Unterminated OSC sequence in target MUST be rejected before display!
        let mut osc_target = req.clone();
        osc_target.target = "safe.txt\u{001B}]0;hidden-evil".to_owned();
        assert!(validate_popup_request(&osc_target).is_err());

        // Bidi or newline in SSH command MUST be rejected!
        let mut bidi_cmd = req.clone();
        bidi_cmd.commands = vec!["uptime\u{202E}bad".to_owned()];
        assert!(validate_popup_request(&bidi_cmd).is_err());

        // TTL > 900 s and timeout < 5 s MUST be rejected!
        let mut bad_ttl = req.clone();
        bad_ttl.allow_ttl_seconds = 901;
        assert!(validate_popup_request(&bad_ttl).is_err());

        let mut bad_timeout = req;
        bad_timeout.timeout_seconds = 2;
        assert!(validate_popup_request(&bad_timeout).is_err());
        Ok(())
    }
}
