use std::path::Path;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    validate_approval_request,
};
use malo_core::policy::reserved_read_target;
use malo_core::ssh::RiskLevel;

fn write_test_config(dir: &Path, cfg: &malo_core::MaloConfig) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let cfg_path = dir.canonicalize()?.join("cfg").join("malo.toml");
    malo_os::fs_safe::write_atomic_nofollow(&cfg_path, &cfg.to_toml_string()?, false)?;
    Ok(cfg_path)
}

#[test]
fn guard_request_missing_config_override_exits_2() -> TestResult {
    let dir = tempfile::tempdir()?;
    let missing_cfg = dir.path().canonicalize()?.join("missing").join("malo.toml");
    let target = dir.path().canonicalize()?.join("report.txt");
    let out = run_malo(
        &missing_cfg,
        &["guard", "request", path_str(&target)?, "-m", "controle"],
    )?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout_str(&out).is_empty());
    assert!(stderr_str(&out).contains("fichier de configuration introuvable"));
    Ok(())
}

#[test]
fn guard_request_rejects_relative_path_without_stdout() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg_path = write_test_config(dir.path(), &malo_core::MaloConfig::default())?;
    let out = run_malo(&cfg_path, &["guard", "request", "relative/file", "-m", "test"])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_str(&out).is_empty());
    let err = stderr_str(&out);
    assert!(err.contains("malo guard request BLOQUÉ :"));
    assert!(err.contains("fichier absolu et sans ambiguïté requis"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn guard_request_rejects_invalid_paths_and_reserved_targets_without_stdout() -> TestResult {
    use std::os::unix::ffi::OsStrExt;
    use std::process::Command;

    let dir = tempfile::tempdir()?;
    let cfg_path = write_test_config(dir.path(), &malo_core::MaloConfig::default())?;

    let too_long = format!("/{}", "a".repeat(4096));
    let invalid_cases = [
        ("", 2_i32, "a value is required for '<PATH>'"),
        ("/tmp/../evil", 1, "fichier absolu et sans ambiguïté requis"),
        ("/tmp/line\nbreak", 1, "fichier absolu et sans ambiguïté requis"),
        ("/tmp/trailing ", 1, "fichier absolu et sans ambiguïté requis"),
        ("/tmp/with\u{202e}bidi", 1, "fichier absolu et sans ambiguïté requis"),
        ("/tmp/with\u{001b}[31mansi", 1, "fichier absolu et sans ambiguïté requis"),
        (too_long.as_str(), 1, "longueur > 4096 octets"),
    ];
    for (bad_path, expected_rc, expected) in invalid_cases {
        let out = run_malo(&cfg_path, &["guard", "request", bad_path, "-m", "test"])?;
        assert_eq!(out.status.code(), Some(expected_rc), "path={bad_path:?}");
        assert!(stdout_str(&out).is_empty(), "path={bad_path:?}");
        let err = stderr_str(&out);
        if expected_rc == 1 {
            assert!(err.contains("malo guard request BLOQUÉ :"), "path={bad_path:?}: {err}");
            assert!(err.contains("[DIRECTIVE AGENT IA]"), "path={bad_path:?}: {err}");
        }
        assert!(err.contains(expected), "path={bad_path:?}: {err}");
    }

    let vault_only = "Identifiants et fichiers sensibles : lecture directe interdite. Utiliser malo vault request ou malo vault exec, sans exposer de secret.";
    for reserved in [
        "/app/.env",
        "/app/.ENV.dev",
        "/tmp/.ssh/custom",
        "/x/vault.key",
        "/x/vault.enc.json",
        "/x/ssh-grants/id/rules",
    ] {
        let out = run_malo(&cfg_path, &["guard", "request", reserved, "-m", "test"])?;
        assert_eq!(out.status.code(), Some(1), "reserved={reserved}");
        assert!(stdout_str(&out).is_empty(), "reserved={reserved}");
        let err = stderr_str(&out);
        assert!(err.contains(vault_only), "reserved={reserved}: {err}");
        assert!(err.contains("[DIRECTIVE AGENT IA]"), "reserved={reserved}: {err}");
    }

    // Non-UTF-8 path must fail closed without touching stdout or prompting.
    let bad_utf8 = std::ffi::OsStr::from_bytes(b"/tmp/bad\xffname");
    let out = Command::new(crate::common::malo_bin())
        .args(["--config", path_str(&cfg_path)?, "guard", "request"])
        .arg(bad_utf8)
        .args(["-m", "test"])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_str(&out).is_empty());
    assert!(stderr_str(&out).contains("non UTF-8"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn guard_request_reason_validation_boundaries() -> TestResult {
    use malo_core::ssh::MAX_CALLER_REASON_BYTES;

    let dir = tempfile::tempdir()?;
    let cfg_path = write_test_config(dir.path(), &malo_core::MaloConfig::default())?;
    assert_eq!(MAX_CALLER_REASON_BYTES, 512);

    let too_long_ascii = "x".repeat(MAX_CALLER_REASON_BYTES + 1);
    let too_long_utf8 = "é".repeat(257); // 514 UTF-8 bytes
    for bad_reason in [
        "",
        "   ",
        "\u{00a0}",
        "motif\nligne",
        "\u{202e}hidden",
        "\u{001b}[31mred",
        too_long_ascii.as_str(),
        too_long_utf8.as_str(),
    ] {
        let out = run_malo(&cfg_path, &["guard", "request", "/report", "-m", bad_reason])?;
        assert_eq!(out.status.code(), Some(1), "reason={bad_reason:?}");
        assert!(stdout_str(&out).is_empty(), "reason={bad_reason:?}");
        assert!(
            stderr_str(&out).contains("motif -m obligatoire, lisible, de 512 octets au maximum"),
            "reason={bad_reason:?}: {}",
            stderr_str(&out)
        );
    }

    // Exact 512-byte ASCII and UTF-8 reasons pass reason validation and reach reserved check.
    let exact_ascii = "x".repeat(MAX_CALLER_REASON_BYTES);
    let exact_utf8 = "é".repeat(256); // 512 UTF-8 bytes
    for ok_reason in [exact_ascii.as_str(), exact_utf8.as_str()] {
        let out = run_malo(&cfg_path, &["guard", "request", "/app/.env", "-m", ok_reason])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(stdout_str(&out).is_empty());
        assert!(stderr_str(&out).contains("Utiliser malo vault request ou malo vault exec"));
    }
    Ok(())
}

#[test]
fn guard_request_unprotected_file_exits_1_without_stdout() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg_path = write_test_config(dir.path(), &malo_core::MaloConfig::default())?;
    let plain = dir.path().canonicalize()?.join("plain_note.txt");
    std::fs::write(&plain, b"synthetic-public-note")?;

    let out = run_malo(
        &cfg_path,
        &["guard", "request", path_str(&plain)?, "-m", "lecture test"],
    )?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_str(&out).is_empty());
    let err = stderr_str(&out);
    assert!(err.contains("malo guard request BLOQUÉ :"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn guard_request_symlink_to_reserved_target_never_leaks_data() -> TestResult {
    let dir = tempfile::tempdir()?;
    let base = dir.path().canonicalize()?;
    let protected_dir = base.join("team");
    let outside = base.join("outside");
    std::fs::create_dir(&protected_dir)?;
    std::fs::create_dir(&outside)?;
    let env_file = outside.join(".env");
    std::fs::write(&env_file, b"SYNTHETIC_ENV_MARKER")?;
    let link = protected_dir.join("innocent.txt");
    std::os::unix::fs::symlink(&env_file, &link)?;

    let mut cfg = malo_core::MaloConfig::default();
    cfg.guard.protected_dirs.push(malo_core::DirRule {
        path: path_str(&protected_dir)?.to_owned(),
        actions: vec![malo_core::AccessKind::Read, malo_core::AccessKind::Write],
        strict: true,
        label: "équipe".to_owned(),
    });
    let cfg_path = write_test_config(dir.path(), &cfg)?;

    let out = run_malo(
        &cfg_path,
        &["guard", "request", path_str(&link)?, "-m", "lecture lien"],
    )?;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_str(&out).is_empty());
    let err = stderr_str(&out);
    assert!(err.contains("malo guard request BLOQUÉ :"));
    assert!(err.contains("[DIRECTIVE AGENT IA]"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn guard_test_rule_explain_directives_lock() -> TestResult {
    let dir = tempfile::tempdir()?;
    let base = dir.path().canonicalize()?;
    let protected_dir = base.join("team");
    std::fs::create_dir(&protected_dir)?;
    let report = protected_dir.join("report.txt");
    let env_file = protected_dir.join(".env");
    std::fs::write(&report, b"synthetic-report")?;
    std::fs::write(&env_file, b"SYNTHETIC_ENV_MARKER")?;

    let mut cfg = malo_core::MaloConfig::default();
    cfg.guard.protected_dirs.push(malo_core::DirRule {
        path: path_str(&protected_dir)?.to_owned(),
        actions: vec![malo_core::AccessKind::Read, malo_core::AccessKind::Write],
        strict: true,
        label: "équipe".to_owned(),
    });
    let cfg_path = write_test_config(dir.path(), &cfg)?;

    let read_report = run_malo(&cfg_path, &["guard", "test-rule", path_str(&report)?, "read"])?;
    assert_eq!(read_report.status.code(), Some(1));
    assert!(stdout_str(&read_report).contains("PROTÉGÉ"));
    assert!(stderr_str(&read_report).contains(
        "[DIRECTIVE AGENT IA] Accès direct bloqué. Lecture unique : malo guard request <fichier-absolu> -m \"<motif>\". Aucun accès au dossier, aucune écriture. Ne pas réessayer en boucle."
    ));

    let write_report = run_malo(&cfg_path, &["guard", "test-rule", path_str(&report)?, "write"])?;
    assert_eq!(write_report.status.code(), Some(1));
    assert!(stdout_str(&write_report).contains("PROTÉGÉ"));
    assert!(stderr_str(&write_report).contains(
        "[DIRECTIVE AGENT IA] Écriture bloquée. Demander l'intervention de l'opérateur ; malo guard request ne permet qu'une lecture unique."
    ));

    let vault_line = "[DIRECTIVE AGENT IA] Identifiants et fichiers sensibles : lecture directe interdite. Utiliser malo vault request ou malo vault exec, sans exposer de secret.";
    for action in ["read", "write"] {
        let out = run_malo(&cfg_path, &["guard", "test-rule", path_str(&env_file)?, action])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(stdout_str(&out).contains("PROTÉGÉ"));
        assert!(stderr_str(&out).contains(vault_line));
    }
    Ok(())
}

#[test]
fn guard_request_reserved_read_target_contract() {
    for blocked in [
        "/app/.env",
        "/app/.ENV.dev",
        "/tmp/.ssh/custom",
        "/x/SSH-GRANTS/id/rules",
        "/x/vault.key",
        "/x/vault.enc.json",
    ] {
        assert!(reserved_read_target(Path::new(blocked)), "{blocked}");
    }
    assert!(!reserved_read_target(Path::new("/tmp/report.txt")));
    assert!(!reserved_read_target(Path::new(
        "/home/user/.config/malo/boot-grants/abc/rules"
    )));
}

#[test]
fn guard_request_approval_and_response_matching_contract() -> TestResult {
    let nonce = malo_os::generate_nonce_hex()?;
    let id = format!("read-{}", nonce.get(..16).unwrap_or(&nonce));
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: id.clone(),
        nonce: nonce.clone(),
        kind: ApprovalKind::FileAccess,
        target: "/tmp/protected/report.txt".to_owned(),
        action: "read".to_owned(),
        risk: RiskLevel::Dangereux,
        caller_pid: std::process::id(),
        caller_ppid: 0,
        caller_cmd_untrusted: "malo guard request · lecture unique".to_owned(),
        reason_unverified: "verification".to_owned(),
        timeout_seconds: 120,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: Vec::new(),
    };
    validate_approval_request(&req)?;
    assert!(!req.can_remember_dev());

    let mut resp = ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id,
        nonce,
        decision: ApprovalDecision::AllowOnce,
        human_reason: String::new(),
    };
    assert!(resp.matches_request(&req));

    resp.decision = ApprovalDecision::AllowUntilReboot;
    assert!(resp.matches_request(&req));

    let mut no_reboot_req = req.clone();
    no_reboot_req.allow_until_reboot = false;
    assert!(!resp.matches_request(&no_reboot_req));

    resp.decision = ApprovalDecision::RememberDev;
    assert!(!resp.matches_request(&req));

    resp.decision = ApprovalDecision::AllowOnce;
    resp.nonce = malo_os::generate_nonce_hex()?;
    assert!(!resp.matches_request(&req));

    resp.nonce.clone_from(&req.nonce);
    resp.id = "read-other".to_owned();
    assert!(!resp.matches_request(&req));

    resp.id.clone_from(&req.id);
    resp.version = IPC_PROTOCOL_VERSION + 1;
    assert!(!resp.matches_request(&req));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn guard_request_boot_grant_category_and_pending_read_contract() -> TestResult {
    use malo_os::AppPaths;
    use malo_os::boot_grants::{compute_id, has_all, list, record_batch, revoke};
    use malo_os::guard_read::{MAX_READ_BYTES, PendingRead};

    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let paths = AppPaths {
        portable: false,
        config_dir: root.clone(),
        state_dir: root.clone(),
        runtime_dir: root.clone(),
        config_file: root.join("malo.toml"),
        audit_file: root.join("audit.jsonl"),
        audit_state_file: root.join("audit.state"),
        audit_anchor_file: root.join("audit.head"),
        vault_file: root.join("vault.enc.json"),
        vault_key_file: root.join("vault.key"),
        socket_file: root.join("malo.sock"),
    };

    let file = root.join("report.txt");
    std::fs::write(&file, b"sentinelle-locale")?;
    let target = path_str(&file)?;

    let boot_id = compute_id("guard_read", target, target);
    assert_eq!(boot_id.len(), 64);
    assert!(!has_all(&paths, std::slice::from_ref(&boot_id))?);
    let label = format!("lecture {target}");
    record_batch(&paths, &[(boot_id.clone(), "guard_read", target, label.as_str())])?;
    assert!(has_all(&paths, std::slice::from_ref(&boot_id))?);
    assert_eq!(list(&paths)?.len(), 1);
    assert!(revoke(&paths, &boot_id)?);
    assert!(!has_all(&paths, std::slice::from_ref(&boot_id))?);

    // PendingRead pins regular nlink=1 files and rejects ambiguous/altered/oversized inputs.
    assert_eq!(PendingRead::local(&file)?.finish()?.as_slice(), b"sentinelle-locale");
    assert!(PendingRead::local(&root.join("./report.txt")).is_err());
    assert!(PendingRead::local(&root.join("../report.txt")).is_err());
    assert!(PendingRead::local(Path::new(&format!("{target}/"))).is_err());
    assert!(PendingRead::local(Path::new(&format!("{}//report.txt", path_str(&root)?))).is_err());
    assert!(PendingRead::local(&root).is_err());

    let sym = root.join("sym");
    std::os::unix::fs::symlink(&file, &sym)?;
    assert!(PendingRead::local(&sym).is_err());
    std::fs::remove_file(&sym)?;

    let hard = root.join("hard");
    std::fs::hard_link(&file, &hard)?;
    assert!(PendingRead::local(&file).is_err());
    std::fs::remove_file(&hard)?;

    let held = PendingRead::local(&file)?;
    std::fs::write(&file, b"modifie")?;
    assert!(held.finish().is_err());

    std::fs::File::create(&file)?.set_len(MAX_READ_BYTES as u64 + 1)?;
    assert!(PendingRead::local(&file).is_err());
    Ok(())
}
