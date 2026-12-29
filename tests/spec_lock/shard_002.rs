use std::process::Command;

use malo_core::audit::{
    AuditCategory, AuditDecision, AuditEntry, AuditEventInput, AuditRisk, GENESIS_HASH,
    compute_entry_hash, serialize_entry_jsonl,
};
use malo_core::config::MaloConfig;
use malo_core::levels::SecurityLevel;
use malo_os::fs_safe::{append_audit_entry, append_audit_entry_with_limit};

use crate::common::{TestResult, malo_bin, path_str, run_malo, stderr_str, stdout_str};

fn sample_event(detail: &str) -> AuditEventInput<'_> {
    AuditEventInput {
        category: AuditCategory::Guard,
        action: "read",
        decision: AuditDecision::Deny,
        target: "/vault/.env",
        actor: "cli",
        risk: AuditRisk::High,
        detail,
    }
}

#[test]
fn audit_tail_zero_empty_and_usize_max_exit_zero() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");

    let out_zero = run_malo(&cfg, &["audit", "tail", "-n", "0"])?;
    assert_eq!(out_zero.status.code(), Some(0));
    assert!(stdout_str(&out_zero).contains("0 entrée demandée (-n 0)."));

    let out_empty = run_malo(&cfg, &["audit", "tail"])?;
    assert_eq!(out_empty.status.code(), Some(0));
    assert!(stdout_str(&out_empty).contains("Journal d'audit vide."));

    let max_str = usize::MAX.to_string();
    let out_max = run_malo(&cfg, &["audit", "tail", "-n", &max_str])?;
    assert_eq!(out_max.status.code(), Some(0));
    assert!(stdout_str(&out_max).contains("Journal d'audit vide."));
    Ok(())
}

#[test]
fn audit_verify_empty_intact_tampered_and_missing_anchor() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let anchor_file = tmp.path().join("audit.head");

    let empty = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(empty.status.code(), Some(0));
    let empty_out = stdout_str(&empty);
    assert!(empty_out.contains("CHAÎNE VÉRIFIÉE (segment actif) : 0 entrée(s), tête = "));
    assert!(empty_out.contains(GENESIS_HASH));

    let _ = append_audit_entry(&audit_file, &anchor_file, &sample_event("first"))?;
    let e2 = append_audit_entry(&audit_file, &anchor_file, &sample_event("second"))?;

    let ok = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(ok.status.code(), Some(0));
    let ok_out = stdout_str(&ok);
    assert!(ok_out.contains("2 entrée(s)"));
    assert!(ok_out.contains(&e2.entry_hash));

    // Missing audit.head while audit.jsonl exists returns exit 1 (EXIT_ALERT).
    let saved_head = std::fs::read_to_string(&anchor_file)?;
    std::fs::remove_file(&anchor_file)?;
    let no_head = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(no_head.status.code(), Some(1));
    assert!(stderr_str(&no_head).contains("ALTÉRATION DÉTECTÉE"));

    // Restore head, tamper audit.jsonl payload -> exit 1 with line/action hint.
    std::fs::write(&anchor_file, saved_head)?;
    let tampered = std::fs::read_to_string(&audit_file)?.replace("second", "forged");
    std::fs::write(&audit_file, tampered)?;
    let bad = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(bad.status.code(), Some(1));
    let bad_err = stderr_str(&bad);
    assert!(bad_err.contains("ALTÉRATION DÉTECTÉE"));
    assert!(bad_err.contains("segment actif"));
    assert!(bad_err.contains("Action conseillée"));
    Ok(())
}

#[test]
fn audit_tail_spans_archived_segments_in_order_and_sanitizes_display() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let state_file = tmp.path().join("audit.state");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("one"),
        50,
    )?;
    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("two"),
        50,
    )?;
    let e3 = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("three"),
        10_000,
    )?;

    let ver = run_malo(&cfg, &["audit", "verify"])?;
    assert_eq!(ver.status.code(), Some(0));
    let ver_out = stdout_str(&ver);
    assert!(ver_out.contains("(segment actif (1 segment(s) archivé(s) non inclus))"));
    assert!(ver_out.contains("2 entrée(s)"));
    assert!(ver_out.contains(&e3.entry_hash));

    let tail_all = run_malo(&cfg, &["audit", "tail", "-n", "3"])?;
    assert_eq!(tail_all.status.code(), Some(0));
    let all_out = stdout_str(&tail_all);
    assert!(all_out.contains("(incluant 1 segment(s) archivé(s))"));
    let p1 = all_out.find("#1 ");
    let p2 = all_out.find("#2 ");
    let p3 = all_out.find("#3 ");
    assert!(p1.is_some() && p2.is_some() && p3.is_some());
    assert!(p1 < p2 && p2 < p3);

    let tail_one = run_malo(&cfg, &["audit", "tail", "-n", "1"])?;
    assert_eq!(tail_one.status.code(), Some(0));
    let one_out = stdout_str(&tail_one);
    assert!(!one_out.contains("segment(s) archivé(s)"));
    assert!(one_out.contains("#3 "));
    assert!(!one_out.contains("#1 "));
    assert!(!one_out.contains("#2 "));

    // Simulate a tampered log carrying raw ANSI CSI + Unicode bidi override chars.
    let tmp_ansi = tempfile::tempdir()?;
    let cfg_ansi = tmp_ansi.path().join("malo.toml");
    let mut dirty = AuditEntry {
        seq: 1,
        timestamp: "2026-01-01T00:00:00Z".to_owned(),
        category: AuditCategory::Guard,
        action: "read".to_owned(),
        decision: AuditDecision::Deny,
        target: "t".to_owned(),
        actor: "a".to_owned(),
        risk: AuditRisk::Low,
        detail: "\u{001B}[31mRAW\u{001B}[0m\u{202E}bad".to_owned(),
        prev_hash: GENESIS_HASH.to_owned(),
        entry_hash: String::new(),
    };
    dirty.entry_hash = compute_entry_hash(&dirty)?;
    std::fs::write(
        tmp_ansi.path().join("audit.jsonl"),
        serialize_entry_jsonl(&dirty)?,
    )?;

    let out_ansi = run_malo(&cfg_ansi, &["audit", "tail", "-n", "5"])?;
    assert_eq!(out_ansi.status.code(), Some(0));
    let ansi_out = stdout_str(&out_ansi);
    assert!(!ansi_out.contains('\u{001B}'));
    assert!(!ansi_out.contains('\u{202E}'));
    assert!(ansi_out.contains("RAWbad"));
    Ok(())
}

#[test]
fn audit_export_json_csv_empty_rotated_forensic_and_output_file() -> TestResult {
    let tmp_empty = tempfile::tempdir()?;
    let cfg_empty = tmp_empty.path().join("malo.toml");
    let empty_json = run_malo(&cfg_empty, &["audit", "export", "--format", "json"])?;
    assert_eq!(empty_json.status.code(), Some(0));
    assert_eq!(stdout_str(&empty_json), "[]\n");

    let empty_csv = run_malo(&cfg_empty, &["audit", "export", "--format", "csv"])?;
    assert_eq!(empty_csv.status.code(), Some(0));
    assert_eq!(
        stdout_str(&empty_csv),
        "seq,timestamp,category,action,decision,target,actor,risk,detail,prev_hash,entry_hash\n"
    );

    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let state_file = tmp.path().join("audit.state");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("one"),
        50,
    )?;
    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("=SUM(1,2)"),
        50,
    )?;
    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("three"),
        10_000,
    )?;

    let out_json = run_malo(&cfg, &["audit", "export", "--format", "json"])?;
    assert_eq!(out_json.status.code(), Some(0));
    let parsed: Vec<AuditEntry> = serde_json::from_str(&stdout_str(&out_json))?;
    let seqs: Vec<u64> = parsed.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);

    let out_csv = run_malo(&cfg, &["audit", "export", "--format", "csv"])?;
    assert_eq!(out_csv.status.code(), Some(0));
    let csv = stdout_str(&out_csv);
    assert!(csv.starts_with(
        "seq,timestamp,category,action,decision,target,actor,risk,detail,prev_hash,entry_hash\n"
    ));
    assert!(csv.contains("\"'=SUM(1,2)\""));

    // Write to an explicit absolute --output path (and verify 0600 on Unix).
    let abs_out = tmp.path().join("export.json");
    let out_file = run_malo(
        &cfg,
        &[
            "audit",
            "export",
            "--format",
            "json",
            "--output",
            path_str(&abs_out)?,
        ],
    )?;
    assert_eq!(out_file.status.code(), Some(0));
    assert!(stdout_str(&out_file).contains("3 entrée(s) exportée(s) dans "));
    let saved: Vec<AuditEntry> = serde_json::from_str(&std::fs::read_to_string(&abs_out)?)?;
    assert_eq!(saved.len(), 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&abs_out)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Write to a relative --output path inside a dedicated subdir (hermetic CWD).
    let rel_dir = tmp.path().join("rel");
    std::fs::create_dir(&rel_dir)?;
    let out_rel = Command::new(malo_bin())
        .current_dir(&rel_dir)
        .arg("--config")
        .arg(&cfg)
        .args(["audit", "export", "--format", "json", "--output", "out.json"])
        .output()?;
    assert_eq!(out_rel.status.code(), Some(0));
    let rel_saved: Vec<AuditEntry> =
        serde_json::from_str(&std::fs::read_to_string(rel_dir.join("out.json"))?)?;
    assert_eq!(rel_saved.len(), 3);

    // Forensic export still exits 0 and emits warnings when active segment contains a corrupt line.
    let mut raw = std::fs::read_to_string(&audit_file)?;
    raw.push_str("{corrupted line\n");
    std::fs::write(&audit_file, raw)?;
    let forensic = run_malo(&cfg, &["audit", "export", "--format", "json"])?;
    assert_eq!(forensic.status.code(), Some(0));
    let err = stderr_str(&forensic);
    assert!(err.contains("AVERTISSEMENT : intégrité du segment actif compromise"));
    assert!(err.contains("ligne(s) corrompue(s)/tronquée(s) ignorée(s)"));
    let recovered: Vec<AuditEntry> = serde_json::from_str(&stdout_str(&forensic))?;
    let recovered_seqs: Vec<u64> = recovered.iter().map(|e| e.seq).collect();
    assert_eq!(recovered_seqs, vec![1, 2, 3]);
    Ok(())
}

#[test]
fn audit_export_refuses_to_overwrite_protected_state_files_and_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let state_file = tmp.path().join("audit.state");
    let anchor_file = tmp.path().join("audit.head");

    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("one"),
        50,
    )?;
    let _ = append_audit_entry_with_limit(
        &audit_file,
        &state_file,
        &anchor_file,
        &sample_event("two"),
        50,
    )?;
    let orig_audit = std::fs::read_to_string(&audit_file)?;

    let mut archive_path = None;
    for entry in std::fs::read_dir(tmp.path())? {
        let p = entry?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("audit.") && name.ends_with(".jsonl") && name != "audit.jsonl" {
            archive_path = Some(p);
            break;
        }
    }
    let archive_path = archive_path.ok_or("expected rotated archive segment")?;

    #[cfg(target_os = "macos")]
    let sock_name = "m.sock";
    #[cfg(all(unix, not(target_os = "macos")))]
    let sock_name = "malo.sock";
    #[cfg(windows)]
    let sock_name = "malo.pipe";

    let mut targets = vec![
        cfg.clone(),
        audit_file.clone(),
        state_file,
        anchor_file,
        tmp.path().join("vault.enc.json"),
        tmp.path().join("vault.key"),
        tmp.path().join(".audit.lock"),
        tmp.path().join(".vault.lock"),
        archive_path,
    ];
    #[cfg(any(unix, windows))]
    targets.push(tmp.path().join("runtime").join(sock_name));

    for target in &targets {
        let out = run_malo(
            &cfg,
            &[
                "audit",
                "export",
                "--format",
                "json",
                "--output",
                path_str(target)?,
            ],
        )?;
        assert_eq!(out.status.code(), Some(2), "should refuse {}", target.display());
        assert!(stderr_str(&out).contains("refus d'écraser"));
    }

    // Relative parent traversal back onto malo.toml must also be refused.
    let sub = tmp.path().join("sub");
    std::fs::create_dir(&sub)?;
    let out_trav = Command::new(malo_bin())
        .current_dir(&sub)
        .arg("--config")
        .arg(&cfg)
        .args([
            "audit",
            "export",
            "--format",
            "json",
            "--output",
            "../malo.toml",
        ])
        .output()?;
    assert_eq!(out_trav.status.code(), Some(2));
    assert!(stderr_str(&out_trav).contains("refus d'écraser"));

    #[cfg(unix)]
    {
        let link_cfg = tmp.path().join("link-to-cfg.json");
        std::os::unix::fs::symlink(&cfg, &link_cfg)?;
        let out_link_cfg = run_malo(
            &cfg,
            &[
                "audit",
                "export",
                "--format",
                "json",
                "--output",
                path_str(&link_cfg)?,
            ],
        )?;
        assert_eq!(out_link_cfg.status.code(), Some(2));
        assert!(stderr_str(&out_link_cfg).contains("refus d'écraser"));

        let plain = tmp.path().join("plain.json");
        let link_plain = tmp.path().join("link-to-plain.json");
        std::os::unix::fs::symlink(&plain, &link_plain)?;
        let out_link_plain = run_malo(
            &cfg,
            &[
                "audit",
                "export",
                "--format",
                "json",
                "--output",
                path_str(&link_plain)?,
            ],
        )?;
        assert_eq!(out_link_plain.status.code(), Some(2));
    }

    assert_eq!(std::fs::read_to_string(&audit_file)?, orig_audit);
    Ok(())
}

#[test]
fn status_reports_defaults_and_exits_alert_on_tampered_audit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");
    let anchor_file = tmp.path().join("audit.head");

    let out = run_malo(&cfg, &["status"])?;
    assert_eq!(out.status.code(), Some(0));
    let text = stdout_str(&out);
    assert!(text.contains("malo v0.1.0"));
    assert!(text.contains("Plateforme : "));
    assert!(text.contains("config explicite (--config)"));
    assert!(text.contains("Niveau utilisateur : 1 (Portable)"));
    assert!(text.contains("Bouclier système (Niveau 3, au-dessus de 1/2) : ["));
    assert!(text.contains("Règles : 0 dossier(s), 19 glob(s), 0 hôte(s) SSH"));
    assert!(text.contains("Démon IPC local : arrêté · audit (segment actif) : chaîne vérifiée (0 entrée(s))"));

    let _ = append_audit_entry(&audit_file, &anchor_file, &sample_event("ok"))?;
    let tampered = std::fs::read_to_string(&audit_file)?.replace("ok", "bad");
    std::fs::write(&audit_file, tampered)?;

    let alert = run_malo(&cfg, &["status"])?;
    assert_eq!(alert.status.code(), Some(1));
    assert!(stdout_str(&alert).contains("ALTÉRATION DÉTECTÉE"));
    Ok(())
}

#[test]
fn level_show_preview_set_rollback_and_script_generation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let audit_file = tmp.path().join("audit.jsonl");

    let show1 = run_malo(&cfg, &["level", "show"])?;
    assert_eq!(show1.status.code(), Some(0));
    assert!(stdout_str(&show1).contains("Niveau 1 — Portable :"));

    let prev2 = run_malo(&cfg, &["level", "preview", "2"])?;
    assert_eq!(prev2.status.code(), Some(0));
    let p2_out = stdout_str(&prev2);
    assert!(p2_out.contains("Transition Niveau 1 -> Niveau 2 (Renforcé)"));
    assert!(p2_out.contains("Élévation requise : non"));

    let prev3 = run_malo(&cfg, &["level", "preview", "3"])?;
    assert_eq!(prev3.status.code(), Some(0));
    let p3_out = stdout_str(&prev3);
    assert!(p3_out.contains("Transition Niveau 1 -> Niveau 3 (Bouclier Système)"));
    assert!(p3_out.contains("Élévation requise : oui (manuelle)"));
    assert!(p3_out.contains("[manuel]"));
    assert!(p3_out.contains("fail-closed"));

    let noop1 = run_malo(&cfg, &["level", "set", "1"])?;
    assert_eq!(noop1.status.code(), Some(0));
    assert!(stdout_str(&noop1).contains("Déjà au Niveau 1 (Portable)."));
    assert!(!cfg.exists());
    assert!(!audit_file.exists());

    let refuse3 = run_malo(&cfg, &["level", "set", "3"])?;
    assert_eq!(refuse3.status.code(), Some(1));
    assert!(stderr_str(&refuse3).contains("Niveau 3 refusé automatiquement"));
    assert!(!cfg.exists());

    let bad0 = run_malo(&cfg, &["level", "set", "0"])?;
    assert_eq!(bad0.status.code(), Some(2));
    let bad4 = run_malo(&cfg, &["level", "set", "4"])?;
    assert_eq!(bad4.status.code(), Some(2));

    let set2 = run_malo(&cfg, &["level", "set", "2"])?;
    assert_eq!(set2.status.code(), Some(0));
    assert!(stdout_str(&set2).contains("Niveau 2 (Renforcé) activé."));
    let parsed_cfg2 = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    assert_eq!(parsed_cfg2.security_level, SecurityLevel::Hardened);

    let noop2 = run_malo(&cfg, &["level", "set", "2"])?;
    assert_eq!(noop2.status.code(), Some(0));
    assert!(stdout_str(&noop2).contains("Déjà au Niveau 2 (Renforcé)."));

    let set1 = run_malo(&cfg, &["level", "set", "1"])?;
    assert_eq!(set1.status.code(), Some(0));
    assert!(stdout_str(&set1).contains("Niveau 1 (Portable) activé."));
    let parsed_cfg1 = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    assert_eq!(parsed_cfg1.security_level, SecurityLevel::Portable);

    let audit_lines: Vec<AuditEntry> = std::fs::read_to_string(&audit_file)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(audit_lines.len(), 2);
    assert_eq!(audit_lines[0].category, AuditCategory::Level);
    assert_eq!(audit_lines[0].action, "level_change");
    assert_eq!(audit_lines[0].detail, "transition niveau 1 -> 2");
    assert_eq!(audit_lines[1].detail, "transition niveau 2 -> 1");

    // Corrupting the audit log makes level transitions fail closed and roll back malo.toml.
    let mut raw_audit = std::fs::read_to_string(&audit_file)?;
    raw_audit.push_str("{broken\n");
    std::fs::write(&audit_file, raw_audit)?;
    let rollback = run_malo(&cfg, &["level", "set", "2"])?;
    assert_eq!(rollback.status.code(), Some(2));
    let still_cfg1 = MaloConfig::from_toml_str(&std::fs::read_to_string(&cfg)?)?;
    assert_eq!(still_cfg1.security_level, SecurityLevel::Portable);

    // Script generation for Linux, macOS (XML escaping), and Windows, plus unsafe --bin rejection.
    let linux = run_malo(&cfg, &["level", "script", "--os", "linux"])?;
    assert_eq!(linux.status.code(), Some(0));
    let linux_out = stdout_str(&linux);
    assert!(linux_out.contains("ExecStart=\"/usr/local/bin/malo\" guard daemon"));
    assert!(linux_out.contains("RestrictAddressFamilies=AF_UNIX"));
    assert!(linux_out.contains("IPAddressDeny=any"));

    let macos = run_malo(
        &cfg,
        &["level", "script", "--os", "macos", "--bin", "/opt/a&b/malo"],
    )?;
    assert_eq!(macos.status.code(), Some(0));
    let mac_out = stdout_str(&macos);
    assert!(mac_out.contains("<string>/opt/a&amp;b/malo</string>"));
    assert!(mac_out.contains("local.malo.guard"));

    let win = run_malo(&cfg, &["level", "script", "--os", "windows"])?;
    assert_eq!(win.status.code(), Some(0));
    let win_out = stdout_str(&win);
    assert!(win_out.contains("$MaloBin = 'C:\\Program Files\\Malo\\malo.exe'"));
    assert!(win_out.contains("$LASTEXITCODE"));

    let bad_linux = run_malo(
        &cfg,
        &["level", "script", "--os", "linux", "--bin", "/tmp/%p/malo"],
    )?;
    assert_eq!(bad_linux.status.code(), Some(2));

    let bad_win = run_malo(
        &cfg,
        &[
            "level",
            "script",
            "--os",
            "windows",
            "--bin",
            "C:\\bad'path\\malo.exe",
        ],
    )?;
    assert_eq!(bad_win.status.code(), Some(2));
    Ok(())
}
