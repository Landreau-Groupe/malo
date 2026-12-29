use std::path::{Path, PathBuf};

use malo_core::config::critical_approval_timeout;
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    IpcMessage, encode_frame, validate_approval_request,
};
use malo_core::ssh::RiskLevel;
use malo_core::vault::SecretKind;
use malo_ipc::validate_anonymous_approval_reply;

use crate::common::{TestResult, run_malo_env, stderr_str, stdout_str};

const HEADLESS_ENV: &[(&str, &str)] = &[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")];

fn synthetic_sudo_pw() -> String {
    ["synth_sudo_", "Pw_2026!"].concat()
}

fn chmod_0600(path: &Path) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = path;
    Ok(())
}

fn write_config(dir: &Path, body: &str) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
    let cfg_path = dir.join("malo.toml");
    std::fs::write(&cfg_path, body)?;
    chmod_0600(&cfg_path)?;
    Ok(cfg_path)
}

fn seed_vault(dir: &Path, secret_name: &str) -> TestResult {
    let key_path = dir.join("vault.key");
    let vault_path = dir.join("vault.enc.json");
    let key = malo_os::vault_fs::load_or_create_vault_key(&key_path)?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let synthetic = synthetic_sudo_pw();
    malo_os::vault_fs::mutate_vault_locked(&vault_path, |vault| {
        vault.upsert_secret(
            &key,
            &nonce,
            secret_name,
            SecretKind::Password,
            None,
            "Mot de passe sudo test",
            &synthetic,
        )?;
        Ok(((), true))
    })?;
    Ok(())
}

fn read_audit_entries(
    dir: &Path,
) -> std::result::Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(dir.join("audit.jsonl"))?;
    let mut entries = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        entries.push(serde_json::from_str(line)?);
    }
    Ok(entries)
}

fn enabled_config(timeout_seconds: u64) -> String {
    format!(
        "schema_version = 1\nsecurity_level = 1\n\n[guard]\nnotify_before_popup = false\ntimeout_seconds = {timeout_seconds}\n\n[sudo]\nallow_sudo_approved = true\npassword_secret = \"sudo-local\"\n"
    )
}

#[test]
fn sudo_exec_disabled_by_default_returns_alert_and_audits_deny() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(
        &root,
        "schema_version = 1\nsecurity_level = 1\n\n[guard]\nnotify_before_popup = false\n",
    )?;

    let out = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(err.contains("malo sudo exec BLOQUÉ"), "stderr={err}");
    assert!(err.contains("désactivé par défaut"), "stderr={err}");

    let entries = read_audit_entries(&root)?;
    let last = entries.last().ok_or("expected audit entry")?;
    assert_eq!(last["category"], "system");
    assert_eq!(last["action"], "sudo_exec_blocked");
    assert_eq!(last["decision"], "deny");
    assert_eq!(last["target"], "sudo");
    assert_eq!(last["actor"], "cli");
    assert_eq!(last["risk"], "high");
    Ok(())
}

#[test]
fn sudo_exec_blocks_forbidden_command_and_audits_deny() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;

    let out = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "bash", "-c", "id"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(err.contains("malo sudo exec BLOQUÉ"), "stderr={err}");
    assert!(err.contains("interdite"), "stderr={err}");

    let entries = read_audit_entries(&root)?;
    let last = entries.last().ok_or("expected audit entry")?;
    assert_eq!(last["category"], "system");
    assert_eq!(last["action"], "sudo_exec_blocked");
    assert_eq!(last["decision"], "deny");
    assert_eq!(last["risk"], "high");
    Ok(())
}

#[test]
fn sudo_exec_blocks_when_password_secret_missing_in_config() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(
        &root,
        "schema_version = 1\nsecurity_level = 1\n\n[guard]\nnotify_before_popup = false\n\n[sudo]\nallow_sudo_approved = true\n",
    )?;

    let out = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(
        err.contains("aucun secret coffre configuré dans `[sudo] password_secret`"),
        "stderr={err}"
    );
    assert!(err.contains("[ALTERNATIVES SÛRES]"), "stderr={err}");
    Ok(())
}

#[test]
fn sudo_exec_blocks_when_secret_not_in_vault() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;

    let out = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(
        err.contains("secret 'sudo-local' introuvable dans le coffre"),
        "stderr={err}"
    );
    Ok(())
}

#[test]
fn sudo_exec_requires_visible_reason_when_noninteractive() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;
    seed_vault(&root, "sudo-local")?;

    for bad_reason in ["", "\u{200b}", "\u{001b}[31m\u{001b}[0m"] {
        let out = run_malo_env(
            &cfg,
            &[
                "sudo",
                "exec",
                "-m",
                bad_reason,
                "--",
                "systemctl",
                "status",
            ],
            HEADLESS_ENV,
        )?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "reason={bad_reason:?} stderr={}",
            stderr_str(&out)
        );
        let err = stderr_str(&out);
        assert!(
            err.contains("motif obligatoire en mode non interactif"),
            "stderr={err}"
        );
    }
    Ok(())
}

#[test]
fn sudo_exec_dry_run_prints_doubled_timeout_and_never_leaks_secret() -> TestResult {
    let pw = synthetic_sudo_pw();
    for (base, expected) in [(5_u64, 120_u64), (120_u64, 240_u64), (300_u64, 600_u64)] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let cfg = write_config(&root, &enabled_config(base))?;
        seed_vault(&root, "sudo-local")?;

        let out = run_malo_env(
            &cfg,
            &[
                "sudo",
                "exec",
                "--dry-run",
                "--",
                "systemctl",
                "restart",
                "malo-guard.service",
            ],
            HEADLESS_ENV,
        )?;
        assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
        let text = stdout_str(&out);
        assert!(
            text.contains(&format!(
                "ACTION CRITIQUE · timer doublé {expected} s · zéro TTL"
            )),
            "stdout={text}"
        );
        assert!(
            text.contains("Commande : sudo -A -k -- systemctl restart malo-guard.service"),
            "stdout={text}"
        );
        assert!(
            text.contains("Secret coffre : sudo-local (injecté aveuglément via SUDO_ASKPASS)"),
            "stdout={text}"
        );
        assert!(
            text.contains("Mode --dry-run : aucune notification, aucune exécution sudo."),
            "stdout={text}"
        );
        assert!(!text.contains(&pw), "stdout leaked secret");
        assert!(!stderr_str(&out).contains(&pw), "stderr leaked secret");
    }
    Ok(())
}

#[test]
fn sudo_exec_mock_allow_and_deny_exit_codes_and_audit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;
    seed_vault(&root, "sudo-local")?;
    let pw = synthetic_sudo_pw();

    let allow = run_malo_env(
        &cfg,
        &[
            "sudo",
            "exec",
            "--mock-decision",
            "allow",
            "--",
            "apt-get",
            "update",
        ],
        HEADLESS_ENV,
    )?;
    assert_eq!(allow.status.code(), Some(0), "stderr={}", stderr_str(&allow));
    let allow_out = stdout_str(&allow);
    assert!(
        allow_out.contains(
            "Simulation (--mock-decision allow) : 'sudo -A -k -- apt-get update' validé (aucune exécution réelle)."
        ),
        "stdout={allow_out}"
    );
    assert!(!allow_out.contains(&pw), "stdout leaked secret");

    let deny = run_malo_env(
        &cfg,
        &[
            "sudo",
            "exec",
            "--mock-decision",
            "deny",
            "--",
            "apt-get",
            "update",
        ],
        HEADLESS_ENV,
    )?;
    assert_eq!(deny.status.code(), Some(3), "stderr={}", stderr_str(&deny));
    let deny_err = stderr_str(&deny);
    assert!(
        deny_err.contains("Refus humain : refus simulé (--mock-decision deny)"),
        "stderr={deny_err}"
    );
    assert!(
        deny_err.contains("[DIRECTIVE AGENT IA] Action refusée par l'humain pour exécuter sudo local ('apt-get update')."),
        "stderr={deny_err}"
    );
    assert!(deny_err.contains("[ALTERNATIVES]"), "stderr={deny_err}");

    let entries = read_audit_entries(&root)?;
    assert_eq!(entries.len(), 2, "entries={entries:?}");
    assert_eq!(entries[0]["category"], "system");
    assert_eq!(entries[0]["action"], "sudo_exec_mock");
    assert_eq!(entries[0]["decision"], "allow");
    assert_eq!(entries[0]["actor"], "mock");
    assert_eq!(entries[0]["risk"], "high");
    assert_eq!(entries[1]["category"], "system");
    assert_eq!(entries[1]["action"], "sudo_exec_mock");
    assert_eq!(entries[1]["decision"], "deny");
    assert_eq!(entries[1]["actor"], "mock");
    assert_eq!(entries[1]["risk"], "high");
    Ok(())
}

#[test]
fn sudo_exec_rejects_corrupt_wide_perm_or_symlink_vault() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;
    let vault_path = root.join("vault.enc.json");

    std::fs::write(&vault_path, "{invalid-json")?;
    chmod_0600(&vault_path)?;
    let corrupt = run_malo_env(
        &cfg,
        &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
        HEADLESS_ENV,
    )?;
    assert_eq!(
        corrupt.status.code(),
        Some(2),
        "stderr={}",
        stderr_str(&corrupt)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::remove_file(&vault_path)?;
        seed_vault(&root, "sudo-local")?;
        std::fs::set_permissions(&vault_path, std::fs::Permissions::from_mode(0o644))?;
        let wide = run_malo_env(
            &cfg,
            &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
            HEADLESS_ENV,
        )?;
        assert_eq!(wide.status.code(), Some(2), "stderr={}", stderr_str(&wide));

        let real_vault = root.join("real_vault.enc.json");
        std::fs::set_permissions(&vault_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&vault_path, &real_vault)?;
        std::os::unix::fs::symlink(&real_vault, &vault_path)?;
        let link = run_malo_env(
            &cfg,
            &["sudo", "exec", "--dry-run", "--", "systemctl", "status"],
            HEADLESS_ENV,
        )?;
        assert_eq!(link.status.code(), Some(2), "stderr={}", stderr_str(&link));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sudo_exec_fails_closed_when_headless_linux() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;
    seed_vault(&root, "sudo-local")?;

    let out = run_malo_env(
        &cfg,
        &[
            "sudo",
            "exec",
            "-m",
            "Test headless fail-closed",
            "--",
            "systemctl",
            "status",
        ],
        HEADLESS_ENV,
    )?;
    assert_eq!(out.status.code(), Some(3), "stderr={}", stderr_str(&out));
    let err = stderr_str(&out);
    assert!(
        err.contains("pop-up critique indisponible ou en erreur (fail-closed)"),
        "stderr={err}"
    );
    assert!(
        err.contains(
            "[DIRECTIVE AGENT IA] Interface graphique indisponible ou en erreur pour exécuter sudo local ('systemctl status')."
        ),
        "stderr={err}"
    );

    let entries = read_audit_entries(&root)?;
    let last = entries.last().ok_or("expected audit entry")?;
    assert_eq!(last["category"], "system");
    assert_eq!(last["action"], "sudo_exec");
    assert_eq!(last["decision"], "deny");
    assert_eq!(last["actor"], "human");
    assert_eq!(last["risk"], "high");
    Ok(())
}

#[test]
fn sudo_exec_requires_command_after_double_dash() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg = write_config(&root, &enabled_config(120))?;

    let out = run_malo_env(&cfg, &["sudo", "exec", "--dry-run"], HEADLESS_ENV)?;
    assert_eq!(out.status.code(), Some(2), "stderr={}", stderr_str(&out));
    Ok(())
}

#[test]
fn sudo_exec_approval_contract_and_boot_grant_roundtrip() -> TestResult {
    assert!(ApprovalKind::SudoExec.is_critical());
    assert!(!ApprovalKind::SudoExec.offers_dev_grant());
    assert_eq!(critical_approval_timeout(5), 120);
    assert_eq!(critical_approval_timeout(120), 240);
    assert_eq!(critical_approval_timeout(300), 600);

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
        commands: vec!["systemctl status".to_owned()],
    };
    validate_approval_request(&req)?;

    let check_decision = |decision: ApprovalDecision| -> std::result::Result<ApprovalDecision, Box<dyn std::error::Error>> {
        let resp = ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: req.id.clone(),
            nonce: req.nonce.clone(),
            decision,
            human_reason: String::new(),
        };
        let frame = encode_frame(&IpcMessage::ApprovalResponse(resp))?;
        Ok(validate_anonymous_approval_reply(&req, &frame).decision)
    };
    assert_eq!(
        check_decision(ApprovalDecision::AllowOnce)?,
        ApprovalDecision::AllowOnce
    );
    assert_eq!(
        check_decision(ApprovalDecision::AllowUntilReboot)?,
        ApprovalDecision::AllowUntilReboot
    );
    assert_eq!(
        check_decision(ApprovalDecision::AllowTtl)?,
        ApprovalDecision::Deny
    );
    assert_eq!(
        check_decision(ApprovalDecision::RememberDev)?,
        ApprovalDecision::Deny
    );

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let paths = malo_os::AppPaths {
            portable: false,
            config_dir: root.clone(),
            state_dir: root.clone(),
            runtime_dir: root.join("runtime"),
            config_file: root.join("malo.toml"),
            audit_file: root.join("audit.jsonl"),
            audit_state_file: root.join("audit.state"),
            audit_anchor_file: root.join("audit.head"),
            vault_file: root.join("vault.enc.json"),
            vault_key_file: root.join("vault.key"),
            socket_file: root.join("runtime").join("malo.sock"),
        };
        let boot_id = malo_os::boot_grants::compute_id(
            "sudo_exec",
            "sudo",
            "sudo-local\0systemctl status",
        );
        assert!(!malo_os::boot_grants::has_all(&paths, std::slice::from_ref(&boot_id))?);
        malo_os::boot_grants::record_batch(
            &paths,
            &[(
                boot_id.clone(),
                "sudo_exec",
                "sudo",
                "sudo systemctl status",
            )],
        )?;
        assert!(malo_os::boot_grants::has_all(&paths, &[boot_id])?);
    }
    Ok(())
}
