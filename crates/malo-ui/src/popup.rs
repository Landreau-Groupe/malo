//! Fail-closed approval pop-up facade powered by Malo's native `wgpu` 3D engine.

use std::io::{Read, Write};

use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, MAX_IPC_FRAME_BYTES, encode_frame, validate_approval_request,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use malo_core::ssh::RiskLevel;
use malo_ipc::read_frame;
use zeroize::Zeroizing;

pub use crate::scene_prompt::format_ttl_label;

const MAX_UI_REASON_BYTES: usize = 512;

fn make_deny_response(req: &ApprovalRequest, reason: &str) -> ApprovalResponse {
    ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: req.id.clone(),
        nonce: req.nonce.clone(),
        decision: ApprovalDecision::Deny,
        human_reason: truncate_utf8(&strip_unsafe_display_chars(reason), MAX_UI_REASON_BYTES),
    }
}

fn validate_popup_request(req: &ApprovalRequest) -> Result<()> {
    if req.version != IPC_PROTOCOL_VERSION {
        return Err(MaloError::Ipc(
            "version IPC invalide (fail-closed)".to_owned(),
        ));
    }
    validate_approval_request(req)
}

/// Runs the standalone 3D fail-closed approval capsule (`malo popup --stdio-approval`).
#[must_use]
pub fn run_popup_request(req: &ApprovalRequest, has_gui_session: bool) -> ApprovalResponse {
    if let Err(err) = validate_popup_request(req) {
        return make_deny_response(req, &err.to_string());
    }
    if !has_gui_session {
        return make_deny_response(
            req,
            "session graphique indisponible : refus automatique (fail-closed)",
        );
    }
    match crate::app_loop::run_approval_window(req.clone()) {
        Ok(Some(resp)) => resp,
        Ok(None) => make_deny_response(req, "fenêtre fermée sans autorisation (fail-closed)"),
        Err(err) => make_deny_response(
            req,
            &format!("erreur boucle graphique : {err} (fail-closed)"),
        ),
    }
}

/// Shared bounded stdin reader for approval/secret/ssh-host stdio frames.
pub(crate) fn read_single_stdio_frame(label: &str) -> Result<IpcMessage> {
    let mut stdin = std::io::stdin().lock();
    let max_frame = 4_u64.saturating_add(u64::try_from(MAX_IPC_FRAME_BYTES).unwrap_or(65_536));
    let mut raw = Zeroizing::new(Vec::new());
    (&mut stdin)
        .take(max_frame.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| MaloError::io(format!("lecture stdin {label}"), err))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_frame {
        return Err(MaloError::Ipc(format!(
            "trame stdin {label} trop volumineuse"
        )));
    }
    let mut cursor = std::io::Cursor::new(raw.as_slice());
    let msg = read_frame(&mut cursor)?;
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw.len() {
        return Err(MaloError::Ipc(format!(
            "octets résiduels après la trame {label}"
        )));
    }
    Ok(msg)
}

/// Reads a single `ApprovalRequest` frame from `stdin`, optionally runs a notification `gate`,
/// opens the 3D capsule, and writes the bound `ApprovalResponse` frame to `stdout`.
///
/// # Errors
/// Returns an error if framing, trailing-byte check, or stdout writing fails.
pub fn run_popup_stdio_with_gate<F>(has_gui_session: bool, gate: F) -> Result<()>
where
    F: FnOnce(&ApprovalRequest) -> Option<String>,
{
    let IpcMessage::ApprovalRequest(req) = read_single_stdio_frame("pop-up")? else {
        return Err(MaloError::Ipc(
            "message ApprovalRequest attendu sur stdin".to_owned(),
        ));
    };
    let resp = if let Some(deny_reason) = gate(&req) {
        make_deny_response(&req, &deny_reason)
    } else {
        run_popup_request(&req, has_gui_session)
    };
    let frame = Zeroizing::new(encode_frame(&IpcMessage::ApprovalResponse(resp))?);
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture réponse pop-up stdout", err))?;
    stdout
        .flush()
        .map_err(|err| MaloError::io("flush réponse pop-up stdout", err))?;
    Ok(())
}

/// # Errors
/// Returns an error if framing, trailing-byte check, or stdout writing fails.
pub fn run_popup_stdio(has_gui_session: bool) -> Result<()> {
    run_popup_stdio_with_gate(has_gui_session, |_| None)
}

/// Builds a synthetic demo request using a real CSPRNG nonce.
///
/// # Errors
/// Returns an error if the OS CSPRNG fails.
pub fn demo_popup_request() -> Result<ApprovalRequest> {
    let nonce = malo_os::generate_nonce_hex()?;
    Ok(ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "demo-preview".to_owned(),
        nonce,
        kind: ApprovalKind::DevSqlRead,
        target: "dev · demo@dev.example.test:22".to_owned(),
        action: "ssh [dev]".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: std::process::id(),
        caller_ppid: 0,
        caller_cmd_untrusted: "malo gui (simulation locale)".to_owned(),
        reason_unverified: "Vérifier que MariaDB répond sur le serveur de développement."
            .to_owned(),
        timeout_seconds: 180,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 60,
        allow_until_reboot: true,
        commands: vec!["mariadb -e 'SELECT 1'".to_owned()],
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
        validate_popup_request(&req)?;
        assert!(req.can_remember_dev());
        let resp = run_popup_request(&req, false);
        assert_eq!(resp.decision, ApprovalDecision::Deny);
        assert!(resp.matches_request(&req));
        assert!(resp.human_reason.contains("fail-closed"));

        let mut osc_target = req.clone();
        osc_target.target = "safe.txt\u{001B}]0;hidden-evil".to_owned();
        assert!(validate_popup_request(&osc_target).is_err());

        let mut bidi_cmd = req.clone();
        bidi_cmd.kind = ApprovalKind::SshExec;
        bidi_cmd.commands = vec!["uptime\u{202E}bad".to_owned()];
        assert!(validate_popup_request(&bidi_cmd).is_err());

        let mut bad_ttl = req.clone();
        bad_ttl.kind = ApprovalKind::SshExec;
        bad_ttl.allow_ttl_seconds = 901;
        assert!(validate_popup_request(&bad_ttl).is_err());

        let mut bad_timeout = req;
        bad_timeout.timeout_seconds = 2;
        assert!(validate_popup_request(&bad_timeout).is_err());
        Ok(())
    }
}
