//! SSH host registration 3D prompt facade (`malo popup --stdio-ssh-host-prompt`).

use std::io::Write;

use malo_core::config::Environment;
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    IPC_PROTOCOL_VERSION, IpcMessage, SshHostPromptDecision, SshHostPromptRequest,
    SshHostPromptResponse, encode_frame, validate_ssh_host_prompt_request,
};
use malo_core::sanitize::{strip_unsafe_display_chars, truncate_utf8};
use zeroize::Zeroizing;

const MAX_UI_REASON_BYTES: usize = 512;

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
    match crate::app_loop::run_ssh_host_window(req.clone()) {
        Ok(Some(resp)) => resp,
        Ok(None) => make_deny_response(req, "fenêtre fermée sans validation (fail-closed)"),
        Err(err) => make_deny_response(
            req,
            &format!("erreur boucle graphique : {err} (fail-closed)"),
        ),
    }
}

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
        reason_unverified: "Enregistrer l'hôte dev-backend (simulation).".to_owned(),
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
