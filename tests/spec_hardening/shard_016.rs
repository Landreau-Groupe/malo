use std::path::{Path, PathBuf};

use malo_core::config::HARD_MAX_SSH_TOTAL_CHARS;
use malo_core::ipc_proto::{
    ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, validate_approval_request,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;

use crate::common::{TestResult, run_malo_env, stdout_str};

const HEADLESS_ENV: &[(&str, &str)] = &[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")];

fn chmod_0600(path: &Path) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = path;
    Ok(())
}

fn write_enabled_config(
    dir: &Path,
) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let cfg_path = dir.join("malo.toml");
    std::fs::write(
        &cfg_path,
        "schema_version = 1\nsecurity_level = 1\n\n[guard]\nnotify_before_popup = false\ntimeout_seconds = 120\n\n[sudo]\nallow_sudo_approved = true\npassword_secret = \"sudo-local\"\n",
    )?;
    chmod_0600(&cfg_path)?;
    Ok(cfg_path)
}

/// HARDENING-ID: shard_016-H01 | RISK: Overflow | TARGET: crates/malo-cli/src/commands/sudo.rs:246 request_sudo_critical_approval
#[test]
fn sudo_exec_preview_overflow_exceeds_approval_request_limit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_enabled_config(&root)?;

    let key = malo_os::vault_fs::load_or_create_vault_key(&root.join("vault.key"))?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let pw = ["synth_sudo_", "Pw_2026!"].concat();
    malo_os::vault_fs::mutate_vault_locked(&root.join("vault.enc.json"), |vault| {
        vault.upsert_secret(
            &key,
            &nonce,
            "sudo-local",
            SecretKind::Password,
            None,
            "Mot de passe sudo test",
            &pw,
        )?;
        Ok(((), true))
    })?;

    // Raw argv bytes = 4 + 501 = 505 <= HARD_MAX_SSH_TOTAL_CHARS (1000),
    // but format_command_preview quotes and escapes each '"' -> 1009 bytes (> 1000).
    let escaped_quotes = "\"".repeat(501);
    let out = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "echo", &escaped_quotes],
        HEADLESS_ENV,
    )?;

    if out.status.success() {
        let out_text = stdout_str(&out);
        let preview = out_text
            .lines()
            .find_map(|line| line.strip_prefix("  Commande : sudo -A -k -- "))
            .ok_or("missing preview line in --dry-run output")?;
        let req = ApprovalRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "sudo-01234567-1700000000".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            kind: ApprovalKind::SudoExec,
            target: "Système local (root / sudo)".to_owned(),
            action: "sudo_exec".to_owned(),
            risk: RiskLevel::Dangereux,
            caller_pid: 100,
            caller_ppid: 1,
            caller_cmd_untrusted: "malo sudo exec".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 240,
            allow_ttl_seconds: 0,
            dev_grant_cooldown_seconds: 0,
            allow_until_reboot: true,
            commands: vec![preview.to_owned()],
        };
        assert!(
            preview.len() <= HARD_MAX_SSH_TOTAL_CHARS && validate_approval_request(&req).is_ok(),
            "sudo --dry-run accepted preview of {} bytes exceeding ApprovalRequest limit ({HARD_MAX_SSH_TOTAL_CHARS})",
            preview.len()
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_016-H02 | RISK: IO | TARGET: crates/malo-cli/src/commands/sudo.rs:307 execute_sudo_blind
#[cfg(unix)]
#[test]
fn sudo_exec_missing_vault_key_must_not_create_stray_key_file() -> TestResult {
    use malo_core::vault::VaultFile;

    use crate::common::stderr_str;

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_enabled_config(&root)?;

    // Persist an encrypted vault entry WITHOUT creating vault.key on disk.
    let mut vault = VaultFile::default();
    let ephemeral_key = [0x42_u8; 32];
    let nonce = [0x11_u8; 12];
    let pw = ["synth_sudo_", "Pw_2026!"].concat();
    vault.upsert_secret(
        &ephemeral_key,
        &nonce,
        "sudo-local",
        SecretKind::Password,
        None,
        "Mot de passe sudo sans cle",
        &pw,
    )?;
    let vault_path = root.join("vault.enc.json");
    let key_path = root.join("vault.key");
    malo_os::vault_fs::save_vault_atomic(&vault_path, &vault)?;
    assert!(!key_path.exists());

    // Pre-record a boot grant so execute_sudo_blind runs without any GUI popup.
    // Decryption fails before resolve_trusted_system_binary("sudo") is ever reached.
    let paths = malo_os::AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir: root.join("runtime"),
        config_file: cfg.clone(),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: vault_path,
        vault_key_file: key_path.clone(),
        socket_file: root.join("runtime").join("malo.sock"),
    };
    let boot_id =
        malo_os::boot_grants::compute_id("sudo_exec", "sudo", "sudo-local\0systemctl status");
    malo_os::boot_grants::record_batch(
        &paths,
        &[(boot_id, "sudo_exec", "sudo", "sudo systemctl status")],
    )?;

    let out = run_malo_env(
        &cfg,
        &[
            "sudo",
            "exec",
            "-m",
            "Verification cle absente",
            "--",
            "systemctl",
            "status",
        ],
        HEADLESS_ENV,
    )?;
    assert!(
        !out.status.success(),
        "must fail when vault.key is absent; stderr={}",
        stderr_str(&out)
    );
    assert!(
        !key_path.exists(),
        "read-only sudo decryption fabricated a stray vault.key on disk; stderr={}",
        stderr_str(&out)
    );
    Ok(())
}
