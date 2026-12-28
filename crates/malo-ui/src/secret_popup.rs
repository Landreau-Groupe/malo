//! Masked secret-entry 3D orb prompt facade (`malo popup --stdio-secret-prompt`).

use std::io::Write;

use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, IpcMessage, SecretPromptDecision, SecretPromptRequest,
    SecretPromptResponse, encode_frame, validate_secret_prompt_request,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use malo_core::vault::SecretKind;
use zeroize::Zeroizing;

const MAX_UI_REASON_BYTES: usize = 512;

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
    match crate::app_loop::run_secret_window(req.clone()) {
        Ok(Some(resp)) => resp,
        Ok(None) => make_deny_response(req, "fenêtre fermée sans saisie (fail-closed)"),
        Err(err) => make_deny_response(
            req,
            &format!("erreur boucle graphique : {err} (fail-closed)"),
        ),
    }
}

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
        reason_unverified: "Vérifier le solde API (simulation).".to_owned(),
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
