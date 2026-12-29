use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common::{TestResult, malo_bin};
use malo_core::audit::{AuditCategory, AuditDecision, AuditEventInput, AuditRisk};
use malo_core::hex::encode_lower;
use malo_core::{MaloConfig, SecretKind, SecurityLevel, VaultFile};
use malo_os::fs_safe::{append_audit_entry, ensure_private_dir, write_atomic_nofollow};
use malo_os::vault_fs::save_vault_atomic;

fn run_doctor_in(cfg_file: &Path, cwd: &Path) -> Result<(i32, String, String), Box<dyn std::error::Error>> {
    use std::io::Read;

    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_file)
        .arg("doctor")
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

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

fn count_counted_alert_lines(stdout: &str) -> usize {
    stdout
        .lines()
        .filter(|l| {
            l.trim_start().starts_with("[ALERTE]")
                && !l.contains("Bouclier système (Niveau 3, au-dessus de 1/2)")
        })
        .count()
}

fn setup_clean_dirs(base: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf), Box<dyn std::error::Error>> {
    let cfg_dir = base.join("cfg");
    let cwd_dir = base.join("cwd");
    ensure_private_dir(&cfg_dir)?;
    ensure_private_dir(&cwd_dir)?;
    Ok((cfg_dir, cwd_dir))
}

fn write_config_with_level(cfg_file: &Path, level: SecurityLevel) -> TestResult {
    let cfg = MaloConfig {
        security_level: level,
        ..MaloConfig::default()
    };
    let toml_text = cfg.to_toml_string()?;
    write_atomic_nofollow(cfg_file, &toml_text, false)?;
    Ok(())
}

#[cfg(unix)]
const fn expected_socket_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "m.sock"
    } else {
        "malo.sock"
    }
}

#[test]
fn doctor_explicit_missing_config_defaults_to_level1_portable_and_reports_baseline_sections()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");

    let (code, stdout, stderr) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(stderr, "", "doctor should not write to stderr on valid invocation");
    assert!(stdout.contains("malo doctor — diagnostic déterministe"));
    assert!(stdout.contains("Stockage : config explicite (--config) · niveau 1 (Portable)"));
    assert!(stdout.contains("[INFO] Démon IPC local : arrêté"));
    assert!(stdout.contains("Bouclier système (Niveau 3, au-dessus de 1/2) :"));
    assert!(stdout.contains("[OK] Journal d'audit (segment actif) : chaîne vérifiée (0 entrée(s))"));
    assert!(stdout.contains("[INFO] Coffre à secrets : non initialisé (0 secret)"));

    let warnings = parse_warning_count(&stdout)?;
    assert_eq!(warnings, count_counted_alert_lines(&stdout));
    assert_eq!(code, if warnings == 0 { 0 } else { 1 });

    // Strictly read-only: no files created in cfg_dir or cwd_dir.
    assert_eq!(std::fs::read_dir(&cfg_dir)?.count(), 0);
    assert_eq!(std::fs::read_dir(&cwd_dir)?.count(), 0);
    Ok(())
}

#[test]
fn doctor_level2_config_without_audit_warns_and_exits_1() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");

    let (_, base_out, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    let baseline = parse_warning_count(&base_out)?;

    write_config_with_level(&cfg_file, SecurityLevel::Hardened)?;
    let (code, stdout, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code, 1);
    assert!(stdout.contains("Stockage : config explicite (--config) · niveau 2 (Renforcé)"));
    assert!(stdout.contains("[ALERTE] Journal d'audit absent alors que le niveau 2 est actif"));
    assert_eq!(parse_warning_count(&stdout)?, baseline + 1);
    Ok(())
}

#[test]
fn doctor_valid_audit_chain_and_tampered_or_missing_head_are_detected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");
    let audit_file = cfg_dir.join("audit.jsonl");
    let anchor_file = cfg_dir.join("audit.head");

    let (_, base_out, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    let baseline = parse_warning_count(&base_out)?;

    let ev1 = AuditEventInput {
        category: AuditCategory::System,
        action: "init",
        decision: AuditDecision::Info,
        target: "cfg",
        actor: "cli",
        risk: AuditRisk::Low,
        detail: "first",
    };
    let ev2 = AuditEventInput {
        category: AuditCategory::System,
        action: "check",
        decision: AuditDecision::Info,
        target: "cfg",
        actor: "cli",
        risk: AuditRisk::Low,
        detail: "second",
    };
    let _ = append_audit_entry(&audit_file, &anchor_file, &ev1)?;
    let _ = append_audit_entry(&audit_file, &anchor_file, &ev2)?;

    let (_, ok_out, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(ok_out.contains("[OK] Journal d'audit (segment actif) : chaîne vérifiée (2 entrée(s))"));
    assert_eq!(parse_warning_count(&ok_out)?, baseline);

    // Deleting audit.head while audit.jsonl/audit.state exist must raise an alert.
    std::fs::remove_file(&anchor_file)?;
    let (code_head, out_head, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code_head, 1);
    assert!(out_head.contains("[ALERTE] Journal d'audit ALTÉRÉ"));
    assert_eq!(parse_warning_count(&out_head)?, baseline + 1);

    // Corrupt JSONL line reports line 1.
    write_atomic_nofollow(&audit_file, "{not-valid-jsonl\n", false)?;
    let (code_bad, out_bad, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code_bad, 1);
    assert!(out_bad.contains("[ALERTE] Journal d'audit ALTÉRÉ (ligne 1)"));
    assert_eq!(parse_warning_count(&out_bad)?, baseline + 1);

    // Symlink audit.jsonl triggers both audit read failure and Unix symlink permission alert.
    #[cfg(unix)]
    {
        let decoy = tmp.path().join("decoy.jsonl");
        write_atomic_nofollow(&decoy, "", false)?;
        std::fs::remove_file(&audit_file)?;
        std::os::unix::fs::symlink(&decoy, &audit_file)?;
        let (code_sym, out_sym, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
        assert_eq!(code_sym, 1);
        assert!(out_sym.contains("[ALERTE] Journal d'audit illisible ou invalide"));
        assert!(out_sym.contains("[ALERTE] Fichier d'audit est un lien symbolique"));
        assert_eq!(parse_warning_count(&out_sym)?, baseline + 2);
    }
    Ok(())
}

#[test]
fn doctor_vault_health_states_key_only_valid_missing_key_corrupt_and_unix_checks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");
    let key_file = cfg_dir.join("vault.key");
    let vault_file = cfg_dir.join("vault.enc.json");

    let (_, base_out, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    let baseline = parse_warning_count(&base_out)?;

    let key = [0x42_u8; 32];
    let nonce = [0x11_u8; 12];
    let key_text = format!("{}\n", encode_lower(&key));
    write_atomic_nofollow(&key_file, &key_text, false)?;

    // Valid vault.key without vault.enc.json.
    let (_, out_key_only, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_key_only.contains("[OK] Clé du coffre (vault.key) : 0600, nlink=1, format 256 bits valide"));
    assert_eq!(parse_warning_count(&out_key_only)?, baseline);

    // Valid vault.key + valid vault.enc.json with 1 encrypted entry.
    let mut vault = VaultFile::default();
    let sample_val = format!("demo_{}_{}", "entry", "value_001");
    let _ = vault.upsert_secret(
        &key,
        &nonce,
        "demo-entry",
        SecretKind::Generic,
        Some("DEMO_ENTRY"),
        "synthetic entry",
        &sample_val,
    )?;
    save_vault_atomic(&vault_file, &vault)?;
    let (_, out_ok, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_ok.contains("[OK] Clé du coffre (vault.key) : 0600, nlink=1, format 256 bits valide"));
    assert!(out_ok.contains("[OK] Coffre à secrets : intègre (1 identifiant(s) chiffré(s) ChaCha20-Poly1305)"));
    assert_eq!(parse_warning_count(&out_ok)?, baseline);

    // Missing vault.key while vault.enc.json is valid alerts once and still reports intact JSON.
    std::fs::remove_file(&key_file)?;
    let (code_nokey, out_nokey, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code_nokey, 1);
    assert!(out_nokey.contains("[ALERTE] Coffre à secrets présent sans fichier vault.key"));
    assert!(out_nokey.contains("[OK] Coffre à secrets : intègre (1 identifiant(s) chiffré(s) ChaCha20-Poly1305)"));
    assert_eq!(parse_warning_count(&out_nokey)?, baseline + 1);

    // Missing vault.key + corrupt vault.enc.json alerts twice.
    write_atomic_nofollow(&vault_file, "{corrupt", false)?;
    let (code_corrupt, out_corrupt, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code_corrupt, 1);
    assert!(out_corrupt.contains("[ALERTE] Coffre à secrets présent sans fichier vault.key"));
    assert!(out_corrupt.contains("[ALERTE] Coffre à secrets corrompu ou invalide"));
    assert_eq!(parse_warning_count(&out_corrupt)?, baseline + 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // Restore valid key and check 0644 permission rejection.
        write_atomic_nofollow(&key_file, &key_text, false)?;
        std::fs::remove_file(&vault_file)?;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644))?;
        let (code_perm, out_perm, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
        assert_eq!(code_perm, 1);
        assert!(out_perm.contains("[ALERTE] Clé du coffre invalide"));
        assert_eq!(parse_warning_count(&out_perm)?, baseline + 1);

        // Hard-linked vault.key (nlink == 2, mode 0600) must be rejected.
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))?;
        let hardlink = cfg_dir.join("vault.key.hl");
        std::fs::hard_link(&key_file, &hardlink)?;
        let (code_hl, out_hl, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
        assert_eq!(code_hl, 1);
        assert!(out_hl.contains("[ALERTE] Clé du coffre invalide"));
        assert_eq!(parse_warning_count(&out_hl)?, baseline + 1);
        std::fs::remove_file(&hardlink)?;

        // Symlink vault.key must be rejected.
        let decoy = tmp.path().join("real.key");
        write_atomic_nofollow(&decoy, &key_text, false)?;
        std::fs::remove_file(&key_file)?;
        std::os::unix::fs::symlink(&decoy, &key_file)?;
        let (code_sym, out_sym, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
        assert_eq!(code_sym, 1);
        assert!(out_sym.contains("[ALERTE] Clé du coffre invalide"));
        assert_eq!(parse_warning_count(&out_sym)?, baseline + 1);
        std::fs::remove_file(&key_file)?;

        // Non-regular directory at vault.enc.json path must be rejected cleanly.
        write_atomic_nofollow(&key_file, &key_text, false)?;
        std::fs::create_dir(&vault_file)?;
        let (code_dir, out_dir, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
        assert_eq!(code_dir, 1);
        assert!(out_dir.contains("[ALERTE] Coffre à secrets corrompu ou invalide"));
        assert_eq!(parse_warning_count(&out_dir)?, baseline + 1);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_unix_permissions_and_cwd_sensitive_file_metadata_checks() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");

    let (_, base_out, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    let baseline = parse_warning_count(&base_out)?;

    // config_dir mode 0755 passes AppContext::load (no group/other write) but alerts in doctor.
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o755))?;
    let (code_cfg, out_cfg, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code_cfg, 1);
    assert!(out_cfg.contains("[ALERTE] Permissions trop larges sur"));
    assert!(out_cfg.contains("(mode 755)"));
    assert_eq!(parse_warning_count(&out_cfg)?, baseline + 1);
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700))?;

    // audit.jsonl mode 0644 and nlink == 2 are each flagged by doctor.
    let audit_file = cfg_dir.join("audit.jsonl");
    let anchor_file = cfg_dir.join("audit.head");
    let ev = AuditEventInput {
        category: AuditCategory::System,
        action: "init",
        decision: AuditDecision::Info,
        target: "cfg",
        actor: "cli",
        risk: AuditRisk::Low,
        detail: "perm test",
    };
    let _ = append_audit_entry(&audit_file, &anchor_file, &ev)?;
    std::fs::set_permissions(&audit_file, std::fs::Permissions::from_mode(0o644))?;
    let (_, out_amode, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_amode.contains("[ALERTE] Permissions/liens trop larges sur"));
    assert!(out_amode.contains("mode 644, nlink=1"));
    assert_eq!(parse_warning_count(&out_amode)?, baseline + 1);

    std::fs::set_permissions(&audit_file, std::fs::Permissions::from_mode(0o600))?;
    let audit_hl = cfg_dir.join("audit.jsonl.hl");
    std::fs::hard_link(&audit_file, &audit_hl)?;
    let (_, out_ahl, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_ahl.contains("[ALERTE] Permissions/liens trop larges sur"));
    assert!(out_ahl.contains("mode 600, nlink=2"));
    assert_eq!(parse_warning_count(&out_ahl)?, baseline + 1);
    std::fs::remove_file(&audit_hl)?;

    // CWD sensitive file metadata checks: 0644 alerts, 0600 is clean, symlink alerts.
    let env_file = cwd_dir.join(".env");
    write_atomic_nofollow(&env_file, "PLACEHOLDER=1\n", false)?;
    let (_, out_env_ok, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(parse_warning_count(&out_env_ok)?, baseline);

    std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o644))?;
    let (_, out_env_bad, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_env_bad.contains("[ALERTE] Fichier sensible '.env' lisible/modifiable hors propriétaire (mode 644)"));
    assert_eq!(parse_warning_count(&out_env_bad)?, baseline + 1);
    std::fs::remove_file(&env_file)?;

    let target = tmp.path().join("dummy_key");
    write_atomic_nofollow(&target, "placeholder\n", false)?;
    let id_rsa = cwd_dir.join("id_rsa");
    std::os::unix::fs::symlink(&target, &id_rsa)?;
    let (_, out_id_sym, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert!(out_id_sym.contains("[ALERTE] Fichier sensible 'id_rsa' est un lien symbolique"));
    assert_eq!(parse_warning_count(&out_id_sym)?, baseline + 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_sanitizes_ansi_escape_sequences_and_bidi_in_config_dir_display_path() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let evil_dir = tmp.path().join("dir-\u{001B}[31mred\u{001B}[0m-\u{202E}bidi");
    let cwd_dir = tmp.path().join("cwd");
    ensure_private_dir(&evil_dir)?;
    ensure_private_dir(&cwd_dir)?;
    let cfg_file = evil_dir.join("malo.toml");
    write_config_with_level(&cfg_file, SecurityLevel::Hardened)?;

    let (code, stdout, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code, 1);
    assert!(!stdout.contains('\u{001B}'), "raw ESC leaked into doctor stdout");
    assert!(!stdout.contains('\u{202E}'), "raw bidi override leaked into doctor stdout");
    assert!(stdout.contains("dir-red-bidi"));
    Ok(())
}

#[test]
fn doctor_rejects_level3_user_config_with_exit_code_2() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");
    write_config_with_level(&cfg_file, SecurityLevel::SystemShield)?;

    let (code, _, stderr) = run_doctor_in(&cfg_file, &cwd_dir)?;
    assert_eq!(code, 2);
    assert!(stderr.contains("Niveau 3") || stderr.contains("Bouclier Système"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_reports_live_local_ipc_daemon_as_running() -> TestResult {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");
    let sock_path = cfg_dir.join("runtime").join(expected_socket_name());

    let server = malo_ipc::LocalIpcServer::bind(&sock_path)?;
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let handle = std::thread::spawn(move || {
        let res = server.serve_one(|msg| match msg {
            malo_core::ipc_proto::IpcMessage::Ping { version } => {
                malo_core::ipc_proto::IpcMessage::Pong {
                    version,
                    security_level: SecurityLevel::Hardened,
                    pid: std::process::id(),
                }
            }
            _ => malo_core::ipc_proto::IpcMessage::Ack {
                version: malo_core::ipc_proto::IPC_PROTOCOL_VERSION,
                ok: false,
                message: "unexpected".to_owned(),
            },
        });
        done_srv.store(true, Ordering::Release);
        res
    });

    let (_, stdout, _) = run_doctor_in(&cfg_file, &cwd_dir)?;

    let wait_until = Instant::now() + Duration::from_millis(500);
    while !done.load(Ordering::Acquire) && Instant::now() < wait_until {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !done.load(Ordering::Acquire) {
        let _ = malo_ipc::send_control_request(
            &sock_path,
            &malo_core::ipc_proto::IpcMessage::Ping {
                version: malo_core::ipc_proto::IPC_PROTOCOL_VERSION,
            },
        );
    }
    let _ = handle.join();

    assert!(stdout.contains("[OK] Démon IPC local : actif (0 port TCP)"));
    Ok(())
}

#[test]
fn doctor_platform_binary_and_level3_overlay_lines_match_current_os() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (cfg_dir, cwd_dir) = setup_clean_dirs(tmp.path())?;
    let cfg_file = cfg_dir.join("malo.toml");

    let (_, stdout, _) = run_doctor_in(&cfg_file, &cwd_dir)?;
    let platform = malo_os::current_platform_info();
    assert!(stdout.contains(&format!("Plateforme : {}", platform.os_name)));
    for bin in ["ssh", "scp", "ssh-copy-id"] {
        assert!(stdout.contains(&format!("OpenSSH `{bin}`")));
    }
    #[cfg(unix)]
    assert!(stdout.contains("`sudo`"));
    #[cfg(not(unix))]
    assert!(stdout.contains("`sudo exec` : réservé aux systèmes Unix"));
    #[cfg(target_os = "linux")]
    assert!(stdout.contains("Surcouche système Niveau 3 (lecture seule) : /etc/malo"));
    #[cfg(target_os = "macos")]
    assert!(stdout.contains("Surcouche système Niveau 3 (lecture seule) : /Library/Application Support/Malo"));
    #[cfg(target_os = "windows")]
    assert!(stdout.contains("Surcouche système Niveau 3 (lecture seule) :"));
    Ok(())
}
