use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common::{TestResult, malo_bin};
use malo_core::hex::encode_lower;
use malo_core::{MaloConfig, SecretKind, SecurityLevel, VaultFile};
use malo_os::fs_safe::{ensure_private_dir, write_atomic_nofollow};
use malo_os::vault_fs::save_vault_atomic;

fn run_doctor_cmd(
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &Path)],
) -> Result<(i32, String, String), Box<dyn std::error::Error>> {
    use std::io::Read;

    let mut cmd = Command::new(malo_bin());
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("malo doctor timed out after 10s".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let stdout = String::from_utf8_lossy(&out_handle.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_handle.join().unwrap_or_default()).into_owned();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

fn parse_warning_count(stdout: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("Diagnostic terminé : "))
        .ok_or("missing summary line 'Diagnostic terminé : '")?;
    let num = line
        .strip_prefix("Diagnostic terminé : ")
        .and_then(|s| s.strip_suffix(" alerte(s)."))
        .ok_or("unexpected summary line format")?;
    Ok(num.parse::<usize>()?)
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:92 | SystemShieldStatusKind::Invalid prints `[ALERTE]` without incrementing the warning count or forcing exit code 1 | Should an invalid Level 3 system shield increment `warnings` so `malo doctor` exits with code 1?
#[test]
#[ignore = "QUARANTINE_PREPROD: Invalid Level 3 system shield prints [ALERTE] without incrementing exit-code warning count"]
fn quarantine_invalid_system_shield_warning_count() -> TestResult {
    let src_path = crate::common::repo_root()
        .join("crates")
        .join("malo-cli")
        .join("src")
        .join("commands")
        .join("doctor.rs");
    let src = std::fs::read_to_string(&src_path)?;
    assert!(
        src.contains("SystemShieldStatusKind::Invalid")
            && src.contains("warnings = warnings.saturating_add(1);\n        (\"ALERTE\""),
        "currently doctor.rs prints [ALERTE] for Invalid Level 3 shield without incrementing warnings"
    );
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:310 | At Level 2 (Hardened), `doctor` warns when `audit.jsonl` is absent, but accepts an existing 0-byte `audit.jsonl` with no `audit.state`/`audit.head` as `[OK]` (0 entries) | Should an empty 0-byte `audit.jsonl` at Level 2+ trigger an alert?
#[test]
#[ignore = "QUARANTINE_PREPROD: Empty 0-byte audit.jsonl without state/head passes Level 2 doctor check as [OK]"]
fn quarantine_level2_empty_zero_byte_audit_file_passes_ok() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    let cwd_dir = tmp.path().join("cwd");
    ensure_private_dir(&cfg_dir)?;
    ensure_private_dir(&cwd_dir)?;
    let cfg_file = cfg_dir.join("malo.toml");
    let cfg_str = path_str_ok(&cfg_file)?;

    let (_, base_out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    let baseline = parse_warning_count(&base_out)?;

    let cfg = MaloConfig {
        security_level: SecurityLevel::Hardened,
        ..MaloConfig::default()
    };
    write_atomic_nofollow(&cfg_file, &cfg.to_toml_string()?, false)?;
    write_atomic_nofollow(&cfg_dir.join("audit.jsonl"), "", false)?;

    let (_, out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    assert_eq!(parse_warning_count(&out)?, baseline + 1);
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:363 | `check_config_and_cwd_permissions` checks `0700` on `config_dir`/`state_dir` and `0600` on audit files, but does not alert on a world-readable `0644` `malo.toml` (which holds SSH aliases, targets, and protected paths) | Should `malo doctor` alert when `malo.toml` is readable by group/others (`mode & 0o077 != 0`)?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: doctor does not warn on 0644 world-readable malo.toml"]
fn quarantine_world_readable_malo_toml_not_flagged() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    let cwd_dir = tmp.path().join("cwd");
    ensure_private_dir(&cfg_dir)?;
    ensure_private_dir(&cwd_dir)?;
    let cfg_file = cfg_dir.join("malo.toml");
    let cfg_str = path_str_ok(&cfg_file)?;

    write_atomic_nofollow(&cfg_file, &MaloConfig::default().to_toml_string()?, false)?;
    let (_, base_out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    let baseline = parse_warning_count(&base_out)?;

    std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o644))?;
    let (_, out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    assert_eq!(parse_warning_count(&out)?, baseline + 1);
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:506 | `check_vault_health` treats any `PermissionDenied` on `vault.key` or `vault.enc.json` as `[INFO] accès réservé à root (Niveau 3 actif)` and returns 0 warnings even when `security_level` is Level 1 or 2 (unlike `check_killswitch_and_audit`, which checks `security_level == SystemShield`) | Should `PermissionDenied` on user-space vault files in Level 1/2 produce `[ALERTE]` instead of `[INFO]`?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: PermissionDenied on vault files returns 0 warnings even in Level 1/2"]
fn quarantine_vault_permission_denied_masked_as_level3_info_in_level1() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirMode {
        path: std::path::PathBuf,
    }
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700));
        }
    }

    if malo_os::current_effective_uid() == Some(0) {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("xdg_cfg");
    let xdg_state = tmp.path().join("xdg_state");
    let xdg_rt = tmp.path().join("xdg_rt");
    let cwd_dir = tmp.path().join("cwd");
    let malo_cfg_dir = xdg_cfg.join("malo");
    let malo_state_dir = xdg_state.join("malo");
    for d in [
        &home,
        &xdg_cfg,
        &xdg_state,
        &xdg_rt,
        &cwd_dir,
        &malo_cfg_dir,
        &malo_state_dir,
    ] {
        ensure_private_dir(d)?;
    }

    write_atomic_nofollow(
        &malo_cfg_dir.join("malo.toml"),
        &MaloConfig::default().to_toml_string()?,
        false,
    )?;
    let key_text = format!("{}\n", encode_lower(&[0x42_u8; 32]));
    write_atomic_nofollow(&malo_state_dir.join("vault.key"), &key_text, false)?;

    // Remove search (+x) bit on state_dir so symlink_metadata(vault.key) yields PermissionDenied.
    let _restore = RestoreDirMode {
        path: malo_state_dir.clone(),
    };
    std::fs::set_permissions(&malo_state_dir, std::fs::Permissions::from_mode(0o600))?;

    let (_, out, _) = run_doctor_cmd(
        &["doctor"],
        &cwd_dir,
        &[
            ("HOME", &home),
            ("XDG_CONFIG_HOME", &xdg_cfg),
            ("XDG_STATE_HOME", &xdg_state),
            ("XDG_RUNTIME_DIR", &xdg_rt),
        ],
    )?;
    assert!(!out.contains("accès réservé à root (Niveau 3 actif)"));
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:540 | `check_vault_health` validates `vault.key` format/mode and `vault.enc.json` JSON schema/mode independently without testing AEAD decryption with `vault.key`, so a swapped valid 256-bit key still reports `[OK]` for both | Should `malo doctor` verify that `vault.key` matches the vault entries without printing secrets?
#[test]
#[ignore = "QUARANTINE_PREPROD: doctor checks vault.key and vault.enc.json independently without verifying key matches entries"]
fn quarantine_swapped_valid_vault_key_not_detected_by_doctor() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    let cwd_dir = tmp.path().join("cwd");
    ensure_private_dir(&cfg_dir)?;
    ensure_private_dir(&cwd_dir)?;
    let cfg_file = cfg_dir.join("malo.toml");
    let cfg_str = path_str_ok(&cfg_file)?;

    let (_, base_out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    let baseline = parse_warning_count(&base_out)?;

    let key_a = [0x41_u8; 32];
    let key_b = [0x42_u8; 32];
    let nonce = [0x11_u8; 12];
    let mut vault = VaultFile::default();
    let sample_val = format!("demo_{}_{}", "entry", "value_002");
    let _ = vault.upsert_secret(
        &key_a,
        &nonce,
        "demo-entry",
        SecretKind::Generic,
        Some("DEMO_ENTRY"),
        "synthetic entry",
        &sample_val,
    )?;
    save_vault_atomic(&cfg_dir.join("vault.enc.json"), &vault)?;
    write_atomic_nofollow(
        &cfg_dir.join("vault.key"),
        &format!("{}\n", encode_lower(&key_b)),
        false,
    )?;

    let (_, out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    assert_eq!(parse_warning_count(&out)?, baseline + 1);
    Ok(())
}

/// QUARANTINE: crates/malo-cli/src/commands/doctor.rs:424 | Audit files are checked against `mode & 0o077 != 0` (matching `fs_safe::check_audit_file_security`) rather than `0o7177` (used by `vault_fs.rs`), so executable/setuid/setgid/sticky bits like `0700` on `audit.jsonl` are not flagged | Should `doctor` check `0o7177` (rejecting special and owner-exec bits) on audit files?
#[cfg(unix)]
#[test]
#[ignore = "QUARANTINE_PREPROD: doctor checks 0o077 instead of 0o7177 on audit files"]
fn quarantine_audit_file_special_mode_bits_0700_not_flagged() -> TestResult {
    use malo_core::audit::{AuditCategory, AuditDecision, AuditEventInput, AuditRisk};
    use malo_os::fs_safe::append_audit_entry;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("cfg");
    let cwd_dir = tmp.path().join("cwd");
    ensure_private_dir(&cfg_dir)?;
    ensure_private_dir(&cwd_dir)?;
    let cfg_file = cfg_dir.join("malo.toml");
    let cfg_str = path_str_ok(&cfg_file)?;

    let (_, base_out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    let baseline = parse_warning_count(&base_out)?;

    let audit_file = cfg_dir.join("audit.jsonl");
    let anchor_file = cfg_dir.join("audit.head");
    let ev = AuditEventInput {
        category: AuditCategory::System,
        action: "init",
        decision: AuditDecision::Info,
        target: "cfg",
        actor: "cli",
        risk: AuditRisk::Low,
        detail: "mode 0700 test",
    };
    let _ = append_audit_entry(&audit_file, &anchor_file, &ev)?;
    std::fs::set_permissions(&audit_file, std::fs::Permissions::from_mode(0o700))?;

    let (_, out, _) = run_doctor_cmd(&["--config", cfg_str, "doctor"], &cwd_dir, &[])?;
    assert_eq!(parse_warning_count(&out)?, baseline + 1);
    Ok(())
}

fn path_str_ok(p: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    Ok(crate::common::path_str(p)?)
}
