use std::path::Path;

use malo_core::config::{AccessKind, DirRule, FileRule, MaloConfig};
use malo_core::levels::SecurityLevel;

use crate::common::{TestResult, path_str, run_malo, stderr_str, stdout_str};

fn write_cfg(cfg_path: &Path, cfg: &MaloConfig) -> TestResult {
    let content = cfg.to_toml_string()?;
    std::fs::write(cfg_path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn default_actions() -> Vec<AccessKind> {
    vec![AccessKind::Read, AccessKind::Write]
}

#[test]
fn guard_missing_config_override_exits_2_for_read_and_daemon_commands() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let missing_cfg = tmp.path().join("absent.toml");
    let sample_path = tmp.path().join("sample.txt");
    let sample_s = path_str(&sample_path)?;

    let cases: [&[&str]; 5] = [
        &["guard", "status"],
        &["guard", "list"],
        &["guard", "check-config"],
        &["guard", "dry-run"],
        &["guard", "test-rule", sample_s, "read"],
    ];
    for args in cases {
        let out = run_malo(&missing_cfg, args)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected rc=2 for {args:?}, got {:?} stdout={} stderr={}",
            out.status.code(),
            stdout_str(&out),
            stderr_str(&out)
        );
        assert!(
            stderr_str(&out).contains("fichier de configuration introuvable"),
            "missing expected error for {args:?}: {}",
            stderr_str(&out)
        );
    }
    let daemon_out = run_malo(&missing_cfg, &["guard", "daemon"])?;
    assert_eq!(daemon_out.status.code(), Some(2));
    let derr = stderr_str(&daemon_out);
    assert!(
        derr.contains("fichier de configuration introuvable")
            || derr.contains("le mode portable et --config sont interdits pour le démon Niveau 3 système"),
        "unexpected daemon stderr: {derr}"
    );
    Ok(())
}

#[test]
fn guard_status_list_check_config_and_dry_run_nominal() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let protected_dir = tmp.path().join("projects");
    let excl_dir = tmp.path().join("public_cache");
    std::fs::create_dir_all(&protected_dir)?;
    std::fs::create_dir_all(&excl_dir)?;

    let mut cfg = MaloConfig::default();
    cfg.security_level = SecurityLevel::Portable;
    cfg.guard.protected_dirs = vec![DirRule {
        path: path_str(&protected_dir)?.to_owned(),
        actions: default_actions(),
        strict: true,
        label: "Projets".to_owned(),
    }];
    cfg.guard.protected_files = vec![FileRule {
        glob: "**/*.team_note".to_owned(),
        actions: default_actions(),
        strict: false,
        label: "Notes".to_owned(),
    }];
    cfg.guard.exclusions = vec![path_str(&excl_dir)?.to_owned()];
    write_cfg(&cfg_path, &cfg)?;

    let status_out = run_malo(&cfg_path, &["guard", "status"])?;
    assert_eq!(status_out.status.code(), Some(0), "{}", stderr_str(&status_out));
    let s = stdout_str(&status_out);
    assert!(s.contains("Niveau utilisateur : 1 (Portable)"));
    assert!(s.contains("Bouclier système (Niveau 3, au-dessus de 1/2) :"));
    assert!(s.contains("Garde activé : oui"));
    assert!(s.contains("Règles : 1 dossier(s), 1 glob(s) dispersé(s), 1 exclusion(s)"));
    assert!(s.contains("Démon IPC local :"));
    assert!(s.contains("Kill-switch Niveau 3 :"));

    let list_out = run_malo(&cfg_path, &["guard", "list"])?;
    assert_eq!(list_out.status.code(), Some(0), "{}", stderr_str(&list_out));
    let l = stdout_str(&list_out);
    assert!(l.contains("Règles utilisateur (1 dossier(s), 1 glob(s), 1 exclusion(s)) :"));
    assert!(l.contains("[dossier | strict]"));
    assert!(l.contains("(Projets)"));
    assert!(l.contains("[glob    | standard]"));
    assert!(l.contains("(Notes)"));
    assert!(l.contains("[exclusion]"));

    let check_out = run_malo(&cfg_path, &["guard", "check-config"])?;
    assert_eq!(check_out.status.code(), Some(0), "{}", stderr_str(&check_out));
    let c = stdout_str(&check_out);
    assert!(c.contains("Configuration valide :"));
    assert!(c.contains("(1 dossier(s), 1 glob(s))."));

    let dry_out = run_malo(&cfg_path, &["guard", "dry-run"])?;
    assert_eq!(dry_out.status.code(), Some(0), "{}", stderr_str(&dry_out));
    let d = stdout_str(&dry_out);
    assert!(d.contains("Simulation guard (aucune interception noyau installée) :"));
    assert!(d.contains("[dossier   | strict]"));
    assert!(d.contains("[glob      | standard]"));
    assert!(d.contains("[exclusion]"));
    assert!(d.contains("Support fanotify :"));
    Ok(())
}

#[test]
fn guard_add_and_remove_dir_and_file_roundtrip_and_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let dir_a = tmp.path().join("dir_a");
    let dir_b = tmp.path().join("dir_b");
    let missing_dir = tmp.path().join("not_created_yet");
    std::fs::create_dir_all(&dir_a)?;
    std::fs::create_dir_all(&dir_b)?;

    let cfg = MaloConfig::default();
    write_cfg(&cfg_path, &cfg)?;

    let add_a = run_malo(
        &cfg_path,
        &["guard", "add-dir", path_str(&dir_a)?, "--label", "Coffres"],
    )?;
    assert_eq!(add_a.status.code(), Some(0), "{}", stderr_str(&add_a));
    assert!(stdout_str(&add_a).contains("Règle dossier ajoutée :"));

    let dup_a = run_malo(&cfg_path, &["guard", "add-dir", path_str(&dir_a)?])?;
    assert_eq!(dup_a.status.code(), Some(2));
    assert!(stderr_str(&dup_a).contains("règle dossier déjà présente"));

    let add_b = run_malo(
        &cfg_path,
        &[
            "guard",
            "add-dir",
            path_str(&dir_b)?,
            "--allow-ttl",
            "--label",
            "Souple",
        ],
    )?;
    assert_eq!(add_b.status.code(), Some(0), "{}", stderr_str(&add_b));

    let add_missing = run_malo(&cfg_path, &["guard", "add-dir", path_str(&missing_dir)?])?;
    assert_eq!(add_missing.status.code(), Some(0), "{}", stderr_str(&add_missing));
    let warn_err = stderr_str(&add_missing);
    assert!(warn_err.contains("AVERTISSEMENT : le dossier"));
    assert!(warn_err.contains("n'existe pas encore sur le disque."));

    let add_file = run_malo(
        &cfg_path,
        &["guard", "add-file", "**/*.custom_lock", "--label", "Verrous"],
    )?;
    assert_eq!(add_file.status.code(), Some(0), "{}", stderr_str(&add_file));
    assert!(stdout_str(&add_file).contains("Règle glob ajoutée :"));

    let dup_file = run_malo(&cfg_path, &["guard", "add-file", "**/*.custom_lock"])?;
    assert_eq!(dup_file.status.code(), Some(2));
    assert!(stderr_str(&dup_file).contains("règle glob déjà présente"));

    let rm_a = run_malo(&cfg_path, &["guard", "remove-dir", path_str(&dir_a)?])?;
    assert_eq!(rm_a.status.code(), Some(0), "{}", stderr_str(&rm_a));
    assert!(stdout_str(&rm_a).contains("Règle dossier retirée :"));

    let rm_a_again = run_malo(&cfg_path, &["guard", "remove-dir", path_str(&dir_a)?])?;
    assert_eq!(rm_a_again.status.code(), Some(2));
    assert!(stderr_str(&rm_a_again).contains("règle dossier introuvable"));

    let rm_file = run_malo(&cfg_path, &["guard", "remove-file", "**/*.custom_lock"])?;
    assert_eq!(rm_file.status.code(), Some(0), "{}", stderr_str(&rm_file));
    assert!(stdout_str(&rm_file).contains("Règle glob retirée :"));

    let rm_file_again = run_malo(&cfg_path, &["guard", "remove-file", "**/*.custom_lock"])?;
    assert_eq!(rm_file_again.status.code(), Some(2));
    assert!(stderr_str(&rm_file_again).contains("règle glob introuvable"));

    let list_out = run_malo(&cfg_path, &["guard", "list"])?;
    assert_eq!(list_out.status.code(), Some(0), "{}", stderr_str(&list_out));
    let listed = stdout_str(&list_out);
    assert!(!listed.contains(path_str(&dir_a)?));
    assert!(!listed.contains("**/*.custom_lock"));
    assert!(listed.contains("[dossier | standard]"));
    assert!(listed.contains("(Souple)"));
    Ok(())
}

#[test]
fn guard_add_dir_overlapping_exclusion_rolls_back_without_persisting() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let parent_dir = tmp.path().join("parent");
    let sub_dir = parent_dir.join("sub");
    std::fs::create_dir_all(&sub_dir)?;

    let mut cfg = MaloConfig::default();
    cfg.guard.exclusions = vec![path_str(&sub_dir)?.to_owned()];
    write_cfg(&cfg_path, &cfg)?;

    let out = run_malo(&cfg_path, &["guard", "add-dir", path_str(&parent_dir)?])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("chevauche"));

    let reloaded = MaloConfig::load_from_path(&cfg_path)?;
    assert!(reloaded.guard.protected_dirs.is_empty());
    Ok(())
}

#[test]
fn guard_test_rule_exit_codes_and_agent_directives() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let strict_dir = tmp.path().join("strict_box");
    let flex_dir = tmp.path().join("flex_box");
    let excl_dir = tmp.path().join("excluded_box");
    let plain_dir = tmp.path().join("plain_box");
    for d in [&strict_dir, &flex_dir, &excl_dir, &plain_dir] {
        std::fs::create_dir_all(d)?;
    }

    let strict_file = strict_dir.join("report.txt");
    let flex_file = flex_dir.join("note.txt");
    let excl_file = excl_dir.join("cache.txt");
    let plain_file = plain_dir.join("readme.txt");
    for f in [&strict_file, &flex_file, &excl_file, &plain_file] {
        std::fs::write(f, "sample")?;
    }

    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs = vec![
        DirRule {
            path: path_str(&strict_dir)?.to_owned(),
            actions: default_actions(),
            strict: true,
            label: "StrictBox".to_owned(),
        },
        DirRule {
            path: path_str(&flex_dir)?.to_owned(),
            actions: default_actions(),
            strict: false,
            label: "FlexBox".to_owned(),
        },
    ];
    cfg.guard.protected_files = Vec::new();
    cfg.guard.exclusions = vec![path_str(&excl_dir)?.to_owned()];
    write_cfg(&cfg_path, &cfg)?;

    let r_strict = run_malo(&cfg_path, &["guard", "test-rule", path_str(&strict_file)?, "read"])?;
    assert_eq!(r_strict.status.code(), Some(1));
    assert!(stdout_str(&r_strict).contains("PROTÉGÉ (strict)"));
    assert!(stderr_str(&r_strict).contains("[DIRECTIVE AGENT IA]"));
    assert!(stderr_str(&r_strict).contains("malo guard request"));

    let w_strict = run_malo(
        &cfg_path,
        &["guard", "test-rule", path_str(&strict_file)?, "write"],
    )?;
    assert_eq!(w_strict.status.code(), Some(1));
    assert!(stdout_str(&w_strict).contains("PROTÉGÉ (strict)"));
    assert!(stderr_str(&w_strict).contains("Écriture bloquée"));

    let r_flex = run_malo(&cfg_path, &["guard", "test-rule", path_str(&flex_file)?, "read"])?;
    assert_eq!(r_flex.status.code(), Some(1));
    assert!(stdout_str(&r_flex).contains("PROTÉGÉ (standard)"));

    let r_excl = run_malo(&cfg_path, &["guard", "test-rule", path_str(&excl_file)?, "read"])?;
    assert_eq!(r_excl.status.code(), Some(0));
    assert!(stdout_str(&r_excl).contains("EXCLU :"));

    let r_plain = run_malo(&cfg_path, &["guard", "test-rule", path_str(&plain_file)?, "read"])?;
    assert_eq!(r_plain.status.code(), Some(0));
    assert!(stdout_str(&r_plain).contains("AUTORISÉ :"));

    let r_rel = run_malo(&cfg_path, &["guard", "test-rule", "relative/path.txt", "read"])?;
    assert_eq!(r_rel.status.code(), Some(1));
    let rel_out = stdout_str(&r_rel);
    assert!(rel_out.contains("REFUS (fail-closed) :"));
    assert!(rel_out.contains("chemin relatif"));
    assert!(rel_out.contains("action sûre : passez un chemin absolu"));
    Ok(())
}

#[test]
fn guard_list_dry_run_status_and_test_rule_when_guard_disabled() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let dir = tmp.path().join("box");
    std::fs::create_dir_all(&dir)?;
    let file = dir.join("data.txt");
    std::fs::write(&file, "x")?;

    let mut cfg = MaloConfig::default();
    cfg.guard.enabled = false;
    cfg.guard.protected_dirs = vec![DirRule {
        path: path_str(&dir)?.to_owned(),
        actions: default_actions(),
        strict: true,
        label: "Off".to_owned(),
    }];
    cfg.guard.protected_files = Vec::new();
    write_cfg(&cfg_path, &cfg)?;

    let list_out = run_malo(&cfg_path, &["guard", "list"])?;
    assert_eq!(list_out.status.code(), Some(0));
    assert!(stdout_str(&list_out).contains("ATTENTION : guard.enabled = false dans la configuration active."));

    let dry_out = run_malo(&cfg_path, &["guard", "dry-run"])?;
    assert_eq!(dry_out.status.code(), Some(0));
    assert!(stdout_str(&dry_out).contains("ATTENTION : guard.enabled = false dans la configuration active."));

    let status_out = run_malo(&cfg_path, &["guard", "status"])?;
    assert_eq!(status_out.status.code(), Some(0));
    assert!(stdout_str(&status_out).contains("Garde activé : non"));

    let test_out = run_malo(&cfg_path, &["guard", "test-rule", path_str(&file)?, "read"])?;
    assert_eq!(test_out.status.code(), Some(0));
    assert!(stdout_str(&test_out).contains("AUTORISÉ :"));
    Ok(())
}

#[test]
fn guard_display_sanitizes_ansi_and_bidi_in_labels() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let dir = tmp.path().join("sanitized");
    std::fs::create_dir_all(&dir)?;

    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs = vec![DirRule {
        path: path_str(&dir)?.to_owned(),
        actions: default_actions(),
        strict: true,
        label: "\u{001b}[31mALERT\u{001b}[0m\u{202e}evil".to_owned(),
    }];
    cfg.guard.protected_files = vec![FileRule {
        glob: "**/*.sanitized_glob".to_owned(),
        actions: default_actions(),
        strict: true,
        label: "\u{001b}[32mOK\u{001b}[0m".to_owned(),
    }];
    write_cfg(&cfg_path, &cfg)?;

    for sub in ["list", "dry-run"] {
        let out = run_malo(&cfg_path, &["guard", sub])?;
        assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
        let text = stdout_str(&out);
        assert!(text.contains("(ALERTevil)"), "stdout for {sub}: {text}");
        assert!(text.contains("(OK)"), "stdout for {sub}: {text}");
        assert!(!text.contains('\u{001b}'));
        assert!(!text.contains('\u{202e}'));
    }
    Ok(())
}

#[test]
fn guard_daemon_refuses_level_1() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let cfg = MaloConfig::default();
    write_cfg(&cfg_path, &cfg)?;

    let out = run_malo(&cfg_path, &["guard", "daemon", "--max-requests", "1"])?;
    assert_eq!(out.status.code(), Some(2));
    let err = stderr_str(&out);
    assert!(
        err.contains("le démon IPC n'est pas actif au Niveau 1")
            || err.contains("le mode portable et --config sont interdits pour le démon Niveau 3 système"),
        "unexpected stderr: {err}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn guard_daemon_level2_ipc_ping_status_and_reload() -> TestResult {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use malo_core::ipc_proto::{IPC_PROTOCOL_VERSION, IpcMessage};

    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let dir1 = tmp.path().join("d1");
    let dir2 = tmp.path().join("d2");
    std::fs::create_dir_all(&dir1)?;
    std::fs::create_dir_all(&dir2)?;

    let mut cfg = MaloConfig::default();
    cfg.security_level = SecurityLevel::Hardened;
    cfg.guard.protected_dirs = vec![DirRule {
        path: path_str(&dir1)?.to_owned(),
        actions: default_actions(),
        strict: true,
        label: "D1".to_owned(),
    }];
    cfg.guard.protected_files = Vec::new();
    write_cfg(&cfg_path, &cfg)?;

    let sock_name = if cfg!(target_os = "macos") {
        "m.sock"
    } else {
        "malo.sock"
    };
    let sock_path = tmp.path().join("runtime").join(sock_name);

    let mut child = Command::new(crate::common::malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["guard", "daemon", "--max-requests", "3"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let start = Instant::now();
    while !sock_path.exists() {
        if let Some(status) = child.try_wait()? {
            let out = child.wait_with_output()?;
            let err = stderr_str(&out);
            if status.code() == Some(2)
                && err.contains("le mode portable et --config sont interdits pour le démon Niveau 3 système")
            {
                // System Level 3 (/etc/malo/malo.toml) is active on this host and intentionally
                // refuses `--config` overrides for `guard daemon` (fail-closed lock).
                return Ok(());
            }
            return Err(format!(
                "daemon exited early ({status:?}): stdout={} stderr={err}",
                stdout_str(&out)
            )
            .into());
        }
        if start.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("timed out waiting for level2 daemon socket".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let pong = malo_ipc::send_control_request(
        &sock_path,
        &IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        pong,
        IpcMessage::Pong {
            version: IPC_PROTOCOL_VERSION,
            security_level: SecurityLevel::Hardened,
            ..
        }
    ));

    let status = malo_ipc::send_control_request(
        &sock_path,
        &IpcMessage::StatusRequest {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        status,
        IpcMessage::StatusResponse {
            version: IPC_PROTOCOL_VERSION,
            security_level: SecurityLevel::Hardened,
            daemon_running: true,
            rules_count: 1,
            ref audit_head,
            ..
        } if audit_head.is_empty()
    ));

    cfg.guard.protected_dirs.push(DirRule {
        path: path_str(&dir2)?.to_owned(),
        actions: default_actions(),
        strict: true,
        label: "D2".to_owned(),
    });
    write_cfg(&cfg_path, &cfg)?;

    let reload = malo_ipc::send_control_request(
        &sock_path,
        &IpcMessage::ReloadConfig {
            version: IPC_PROTOCOL_VERSION,
        },
    )?;
    assert!(matches!(
        reload,
        IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            ref message,
        } if message == "configuration rechargée"
    ));

    let wait_start = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if wait_start.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("daemon did not exit after reaching --max-requests 3".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output()?;
    assert_eq!(out.status.code(), Some(0), "{}", stderr_str(&out));
    assert!(stdout_str(&out).contains("Démon Malo Niveau 2 démarré sur socket local"));
    Ok(())
}
