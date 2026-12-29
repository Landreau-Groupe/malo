use malo_core::ipc_proto::ApprovalDecision;
use malo_ui::popup::{demo_popup_request, run_popup_request};
use malo_ui::ssh_host_popup::{demo_ssh_host_prompt_request, run_ssh_host_prompt_request};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-ui/src/popup.rs:19 | make_deny_response (and secret_popup.rs:16, ssh_host_popup.rs:16) copies req.id, req.nonce, and req.alias verbatim even when request validation fails (only human_reason is sanitized/truncated), while stdio validates those fields via decode_payload and matches_request returns false on invalid id/nonce | Should make_deny_response sanitize or clear invalid id/nonce/alias on direct Rust API calls, or keep echoing raw correlation fields verbatim?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether make_deny_response should sanitize/clear unvalidated id/nonce/alias on direct API validation failure"]
fn make_deny_response_echoes_unvalidated_correlation_fields_verbatim() -> TestResult {
    let mut bad_req = demo_popup_request()?;
    bad_req.id = "bad\u{001B}]0;evil".to_owned();
    let resp = run_popup_request(&bad_req, true);
    assert_eq!(resp.decision, ApprovalDecision::Deny);
    assert!(!resp.id.contains('\u{001B}'));

    let mut bad_host = demo_ssh_host_prompt_request()?;
    bad_host.alias = "-bad\u{001B}[31m".to_owned();
    let host_resp = run_ssh_host_prompt_request(&bad_host, true);
    assert!(!host_resp.alias.contains('\u{001B}'));
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/popup.rs:61 | read_single_stdio_frame calls read_to_end on stdin without an internal timeout in order to detect trailing bytes, relying on spawn_popup_mode_stdio to close stdin and enforce the process-group deadline | Should read_single_stdio_frame enforce its own standalone stdin read timeout when invoked directly without the parent supervisor, or continue relying on the caller to close stdin?
#[cfg(target_os = "linux")]
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether read_single_stdio_frame should enforce an internal stdin EOF timeout for direct standalone invocations"]
fn read_single_stdio_frame_blocks_without_standalone_stdin_timeout() -> TestResult {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use malo_core::ipc_proto::{IpcMessage, encode_frame};

    let req = demo_popup_request()?;
    let frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req)))?;
    let mut child = Command::new(crate::common::malo_bin())
        .args(["popup", "--stdio-approval"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    stdin.write_all(&frame)?;
    stdin.flush()?;

    // Keep stdin open to verify whether the child times out on its own.
    let deadline = Instant::now() + Duration::from_secs(2);
    let exited = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    drop(stdin);
    if exited.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        exited.is_some(),
        "popup --stdio-approval blocked waiting for stdin EOF without standalone timeout"
    );
    Ok(())
}
