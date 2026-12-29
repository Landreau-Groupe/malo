use std::process::{Command, Stdio};

use crate::common::{TestResult, malo_bin, repo_root, stderr_str};

/// QUARANTINE: crates/malo-cli/src/commands/ssh_askpass.rs:218 | is_account_password_prompt matches any substring containing "password" or "mot de passe" (including "New password:", "One-time password (OTP):", or "oui/non ... mot de passe") | Should askpass restrict matching to strict authentication password prompts rather than substring matching?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether password prompt matching should exclude OTP, password-change, or French oui/non host-key prompts"]
fn quarantine_prompt_filter_accepts_non_auth_password_variants() -> TestResult {
    let cases = [
        "One-time password (OTP):",
        "New password:",
        "Continuer la connexion (oui/non) ? mot de passe",
    ];
    for prompt in cases {
        let out = Command::new(malo_bin())
            .env_remove("MALO_ASKPASS_SOCK")
            .env_remove("MALO_ASKPASS_TOKEN")
            .args(["__internal-ssh-askpass", prompt])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr_str(&out).contains("invite OpenSSH non reconnue refusée"),
            "prompt={prompt:?}, stderr={}",
            stderr_str(&out)
        );
    }
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_askpass.rs:265 | run_internal_ssh_askpass validates MALO_ASKPASS_TOKEN with is_valid_nonce_hex (32..=128 even hex) although AskpassGuard issues 32-hex tokens and servers read only 32 bytes | Should MALO_ASKPASS_TOKEN require exact length 32 hex characters?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether MALO_ASKPASS_TOKEN should require exact 32-hex length matching the server buffer"]
fn quarantine_token_validation_accepts_lengths_above_32_hex() -> TestResult {
    let token_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let out = Command::new(malo_bin())
        .env_remove("MALO_ASKPASS_SOCK")
        .env_remove("MALO_ASKPASS_TOKEN")
        .env("MALO_ASKPASS_SOCK", "/nonexistent/ap.sock")
        .env("MALO_ASKPASS_TOKEN", token_64)
        .args([
            "__internal-ssh-askpass",
            "deploy@dev.example.invalid's password:",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_str(&out).contains("jeton de session invalide (fail-closed)"),
        "stderr={}",
        stderr_str(&out)
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/ssh_askpass.rs:28 | Module doc describes a "one-time session token" (line 6), while MAX_ASKPASS_SERVES is 3 to allow OpenSSH retries and ProxyJump | Should the token remain reusable up to 3 times per AskpassGuard or become strictly single-use?
#[test]
#[ignore = "QUARANTINE_PREPROD: reconcile 'one-time session token' module doc with MAX_ASKPASS_SERVES = 3 reuse policy"]
fn quarantine_doc_vs_max_askpass_serves_reuse_count() -> TestResult {
    let path = repo_root()
        .join("crates")
        .join("malo-cli")
        .join("src")
        .join("commands")
        .join("ssh_askpass.rs");
    let src = std::fs::read_to_string(path)?;
    assert!(
        !(src.contains("one-time session token") && src.contains("MAX_ASKPASS_SERVES: usize = 3")),
        "doc describes one-time token while MAX_ASKPASS_SERVES = 3 permits reuse"
    );
    Ok(())
}
