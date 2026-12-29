use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use malo_core::check::{
    CheckCategory, IndexGovEntry, MAX_SCAN_FILE_BYTES, Severity, StagedFile,
    StagedIndexGovernance, run_check, run_check_staged_blobs,
    run_check_staged_blobs_with_governance,
};
use malo_core::error::MaloError;
use malo_core::init::{
    InitProfile, MANIFEST_REL_PATH, MARKER_BEGIN, MARKER_END, RULES_REL_PATH, TargetKind,
    apply_init, build_manifest_content, plan_init,
};
use malo_core::sanitize::mask_secret_fingerprint;

use crate::common::TestResult;

#[test]
fn spec_lock_sensitive_env_and_site_config_rules_working_tree_and_staged() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let sensitive = [
        ".env",
        ".env.local",
        "site_config.json",
        "common_site_config.json",
    ];
    for name in sensitive {
        std::fs::write(root.join(name), "KEY=value\n")?;
    }

    let unignored = run_check(root, None)?;
    assert_eq!(unignored.exit_code(), 1);
    for (name, rule_id, msg) in [
        (
            ".env",
            "MALO-ENV-001",
            "Fichier .env détecté sans règle d'exclusion effective dans .gitignore.",
        ),
        (
            ".env.local",
            "MALO-ENV-001",
            "Fichier .env détecté sans règle d'exclusion effective dans .gitignore.",
        ),
        (
            "site_config.json",
            "MALO-ENV-002",
            "Fichier site_config.json détecté sans exclusion dans .gitignore.",
        ),
        (
            "common_site_config.json",
            "MALO-ENV-002",
            "Fichier site_config.json détecté sans exclusion dans .gitignore.",
        ),
    ] {
        let f = unignored
            .findings
            .iter()
            .find(|f| f.rule_id == rule_id && f.path == name)
            .ok_or_else(|| format!("missing {rule_id} for {name}"))?;
        assert_eq!(f.category, CheckCategory::Secret);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.line, 1);
        assert_eq!(f.message, msg);
        assert_eq!(f.fingerprint, mask_secret_fingerprint(name));
    }

    std::fs::write(
        root.join(".gitignore"),
        ".env\n.env.*\nsite_config.json\ncommon_site_config.json\n",
    )?;
    let ignored = run_check(root, None)?;
    assert_eq!(ignored.exit_code(), 0);
    assert!(ignored.findings.is_empty());

    let staged_paths: Vec<PathBuf> = sensitive.iter().map(PathBuf::from).collect();
    let staged_report = run_check(root, Some(&staged_paths))?;
    assert_eq!(staged_report.exit_code(), 1);
    for (name, rule_id, msg) in [
        (
            ".env",
            "MALO-ENV-001",
            "Fichier .env stagé dans l'index Git (retirez-le avec `git reset HEAD`).",
        ),
        (
            ".env.local",
            "MALO-ENV-001",
            "Fichier .env stagé dans l'index Git (retirez-le avec `git reset HEAD`).",
        ),
        (
            "site_config.json",
            "MALO-ENV-002",
            "Fichier site_config.json stagé dans l'index Git (retirez-le avec `git reset HEAD`).",
        ),
        (
            "common_site_config.json",
            "MALO-ENV-002",
            "Fichier site_config.json stagé dans l'index Git (retirez-le avec `git reset HEAD`).",
        ),
    ] {
        let f = staged_report
            .findings
            .iter()
            .find(|f| f.rule_id == rule_id && f.path == name)
            .ok_or_else(|| format!("missing staged {rule_id} for {name}"))?;
        assert_eq!(f.category, CheckCategory::Secret);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.message, msg);
    }
    Ok(())
}

#[test]
fn spec_lock_oversized_file_handling_text_config_vs_binary() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let oversized_len = usize::try_from(MAX_SCAN_FILE_BYTES.saturating_add(1))?;
    let payload = vec![b'x'; oversized_len];

    std::fs::write(root.join("big.JSON"), &payload)?;
    std::fs::write(root.join("big.bin"), &payload)?;
    std::fs::write(root.join(".env"), &payload)?;

    let report = run_check(root, None)?;
    assert_eq!(report.scanned_files, 0);
    assert_eq!(report.skipped_files, 3);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-ENV-001" && f.path == ".env")
    );
    for text_path in ["big.JSON", ".env"] {
        let f = report
            .findings
            .iter()
            .find(|f| f.rule_id == "MALO-SCAN-002" && f.path == text_path)
            .ok_or_else(|| format!("missing MALO-SCAN-002 for {text_path}"))?;
        assert_eq!(f.category, CheckCategory::Governance);
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.line, 1);
        assert_eq!(f.fingerprint, "oversized-skip");
    }
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-002" && f.path == "big.bin")
    );

    let staged = vec![
        StagedFile {
            rel_path: PathBuf::from("big.toml"),
            index_bytes: Some(payload.clone()),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("big.dat"),
            index_bytes: Some(payload),
            is_git_symlink: false,
        },
    ];
    let staged_report = run_check_staged_blobs(root, &staged)?;
    assert_eq!(staged_report.scanned_files, 0);
    assert_eq!(staged_report.skipped_files, 2);
    assert!(
        staged_report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-002" && f.path == "big.toml")
    );
    assert!(
        !staged_report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-002" && f.path == "big.dat")
    );
    Ok(())
}

#[test]
fn spec_lock_nul_and_non_utf8_tolerant_scan_vs_binary_skip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let synthetic_aws = ["AK", "IA", "1234567890", "ABCDEF"].concat();
    let mut extless = vec![b'a'; 20];
    extless.push(0xFF);
    extless.push(b' ');
    extless.extend_from_slice(synthetic_aws.as_bytes());

    let mut binary = vec![0_u8; 128];
    binary.extend_from_slice(b"abc");

    let staged = vec![
        StagedFile {
            rel_path: PathBuf::from("cfg.txt"),
            index_bytes: Some(b"ok\x00after".to_vec()),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("notes.md"),
            index_bytes: Some(b"hello \xff world".to_vec()),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("blob.bin"),
            index_bytes: Some(binary),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("extless_ascii"),
            index_bytes: Some(extless),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("Dockerfile.prod"),
            index_bytes: Some(vec![0, 1, 2, 3]),
            is_git_symlink: false,
        },
    ];

    let report = run_check_staged_blobs(tmp.path(), &staged)?;
    assert_eq!(report.scanned_files, 4);
    assert_eq!(report.skipped_files, 1);

    let cfg = report
        .findings
        .iter()
        .find(|f| f.rule_id == "MALO-SCAN-003" && f.path == "cfg.txt")
        .ok_or("missing MALO-SCAN-003 for cfg.txt")?;
    assert_eq!(cfg.category, CheckCategory::Governance);
    assert_eq!(cfg.severity, Severity::Medium);
    assert_eq!(cfg.fingerprint, "nul-byte-skip");
    assert_eq!(
        cfg.message,
        "Octet NUL détecté dans un fichier texte/config (analyse en mode tolérant effectuée)."
    );

    let notes = report
        .findings
        .iter()
        .find(|f| f.rule_id == "MALO-SCAN-003" && f.path == "notes.md")
        .ok_or("missing MALO-SCAN-003 for notes.md")?;
    assert_eq!(notes.fingerprint, "non-utf8-skip");
    assert_eq!(
        notes.message,
        "Fichier texte/config non UTF-8 détecté (analyse en mode tolérant effectuée)."
    );

    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-003" && f.path == "blob.bin")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-003" && f.path == "extless_ascii")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SEC-002" && f.path == "extless_ascii")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-003" && f.path == "Dockerfile.prod")
    );
    Ok(())
}

#[test]
fn spec_lock_verify_manifest_nominal_unsealed_empty_and_rules_missing() -> TestResult {
    // Empty repo: no manifest, no rules, no findings.
    let empty = tempfile::tempdir()?;
    let empty_report = run_check(empty.path(), None)?;
    assert!(!empty_report.manifest_checked);
    assert_eq!(empty_report.exit_code(), 0);
    assert!(empty_report.findings.is_empty());

    // Nominal init round-trip.
    let init_dir = tempfile::tempdir()?;
    let plan = plan_init(
        init_dir.path(),
        &[TargetKind::Agents],
        InitProfile::Standard,
        false,
    )?;
    apply_init(&plan)?;
    let init_report = run_check(init_dir.path(), None)?;
    assert!(init_report.manifest_checked);
    assert_eq!(init_report.exit_code(), 0);
    assert!(init_report.findings.is_empty());

    // Valid manifest sealing rules.md, plus unsealed AGENTS.md containing MARKER_BEGIN.
    let unsealed_dir = tempfile::tempdir()?;
    std::fs::create_dir(unsealed_dir.path().join(".malo"))?;
    let rules = "# rules\n";
    std::fs::write(unsealed_dir.path().join(RULES_REL_PATH), rules)?;
    let manifest = build_manifest_content(&[(RULES_REL_PATH.to_owned(), rules.to_owned())])?;
    std::fs::write(unsealed_dir.path().join(MANIFEST_REL_PATH), manifest)?;
    std::fs::write(
        unsealed_dir.path().join("AGENTS.md"),
        format!("{MARKER_BEGIN}\nrules\n{MARKER_END}\n"),
    )?;
    let unsealed_report = run_check(unsealed_dir.path(), None)?;
    assert!(unsealed_report.manifest_checked);
    let f = unsealed_report
        .findings
        .iter()
        .find(|f| f.rule_id == "MALO-TMP-006" && f.path == "AGENTS.md")
        .ok_or("missing MALO-TMP-006 for unsealed AGENTS.md")?;
    assert_eq!(f.category, CheckCategory::Tampering);
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(
        f.message,
        "Adaptateur contenant des balises Malo absent de .malo/manifest.sha256 (retrait partiel suspect)."
    );

    // Adapter with orphan MARKER_END when both manifest and rules.md are absent.
    let orphan_dir = tempfile::tempdir()?;
    std::fs::write(
        orphan_dir.path().join("CLAUDE.md"),
        format!("header\n{MARKER_END}\n"),
    )?;
    let orphan_report = run_check(orphan_dir.path(), None)?;
    assert!(!orphan_report.manifest_checked);
    let f = orphan_report
        .findings
        .iter()
        .find(|f| f.rule_id == "MALO-TMP-006" && f.path == "CLAUDE.md")
        .ok_or("missing MALO-TMP-006 for CLAUDE.md without manifest")?;
    assert_eq!(
        f.message,
        "Adaptateur contenant des balises Malo présent alors que .malo/manifest.sha256 ou .malo/rules.md est manquant."
    );

    // Empty manifest (whitespace only) with no rules.md.
    let blank_dir = tempfile::tempdir()?;
    std::fs::create_dir(blank_dir.path().join(".malo"))?;
    std::fs::write(blank_dir.path().join(MANIFEST_REL_PATH), "\n   \n")?;
    let blank_report = run_check(blank_dir.path(), None)?;
    assert!(blank_report.manifest_checked);
    assert!(blank_report.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-006"
            && f.path == MANIFEST_REL_PATH
            && f.message == "Manifeste vide ou ne scellant pas .malo/rules.md."
    }));

    // Non-empty manifest that omits an existing .malo/rules.md.
    let omitted_dir = tempfile::tempdir()?;
    std::fs::create_dir(omitted_dir.path().join(".malo"))?;
    let note = "ok\n";
    std::fs::write(omitted_dir.path().join("notes.md"), note)?;
    std::fs::write(omitted_dir.path().join(RULES_REL_PATH), rules)?;
    let note_manifest = build_manifest_content(&[("notes.md".to_owned(), note.to_owned())])?;
    std::fs::write(omitted_dir.path().join(MANIFEST_REL_PATH), &note_manifest)?;
    let omitted_report = run_check(omitted_dir.path(), None)?;
    assert!(omitted_report.manifest_checked);
    assert!(omitted_report.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-006"
            && f.path == MANIFEST_REL_PATH
            && f.message == "Manifeste vide ou ne scellant pas .malo/rules.md."
    }));

    // Same non-empty manifest without .malo/rules.md on disk passes cleanly.
    std::fs::remove_file(omitted_dir.path().join(RULES_REL_PATH))?;
    let no_rules_report = run_check(omitted_dir.path(), None)?;
    assert!(no_rules_report.manifest_checked);
    assert_eq!(no_rules_report.exit_code(), 0);
    Ok(())
}

#[test]
fn spec_lock_verify_manifest_from_index_governance_states() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();

    // Deleted manifest in index.
    let mut deleted_paths = BTreeSet::new();
    deleted_paths.insert(MANIFEST_REL_PATH.to_owned());
    let deleted_gov = StagedIndexGovernance {
        entries: BTreeMap::new(),
        deleted_paths,
    };
    let deleted_rep = run_check_staged_blobs_with_governance(root, &[], Some(&deleted_gov))?;
    assert!(!deleted_rep.manifest_checked);
    assert!(deleted_rep.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-006"
            && f.path == MANIFEST_REL_PATH
            && f.message == "Suppression stagée du manifeste d'intégrité .malo/manifest.sha256 refusée."
    }));

    // Symlink manifest in index.
    let mut sym_entries = BTreeMap::new();
    sym_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: true,
            bytes: Some(b"other".to_vec()),
        },
    );
    let sym_gov = StagedIndexGovernance {
        entries: sym_entries,
        deleted_paths: BTreeSet::new(),
    };
    let sym_rep = run_check_staged_blobs_with_governance(root, &[], Some(&sym_gov))?;
    assert!(!sym_rep.manifest_checked);
    assert!(sym_rep.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-000"
            && f.category == CheckCategory::Symlink
            && f.severity == Severity::Critical
            && f.path == MANIFEST_REL_PATH
            && f.message == "Manifeste d'intégrité stagé en lien symbolique (mode 120000) refusé."
    }));

    // Unreadable manifest (bytes: None).
    let mut none_entries = BTreeMap::new();
    none_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: None,
        },
    );
    let none_gov = StagedIndexGovernance {
        entries: none_entries,
        deleted_paths: BTreeSet::new(),
    };
    let none_rep = run_check_staged_blobs_with_governance(root, &[], Some(&none_gov))?;
    assert!(!none_rep.manifest_checked);
    assert!(none_rep.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-004"
            && f.path == MANIFEST_REL_PATH
            && f.message == "Manifeste d'intégrité illisible dans l'index Git."
    }));

    // Oversized manifest returns Config error.
    let oversized_len = usize::try_from(MAX_SCAN_FILE_BYTES.saturating_add(1))?;
    let mut big_entries = BTreeMap::new();
    big_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(vec![b'a'; oversized_len]),
        },
    );
    let big_gov = StagedIndexGovernance {
        entries: big_entries,
        deleted_paths: BTreeSet::new(),
    };
    assert!(matches!(
        run_check_staged_blobs_with_governance(root, &[], Some(&big_gov)),
        Err(MaloError::Config(_))
    ));

    // Non-UTF-8 manifest returns Config error.
    let mut bad_utf8_entries = BTreeMap::new();
    bad_utf8_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(vec![0xFF, 0xFE]),
        },
    );
    let bad_utf8_gov = StagedIndexGovernance {
        entries: bad_utf8_entries,
        deleted_paths: BTreeSet::new(),
    };
    assert!(matches!(
        run_check_staged_blobs_with_governance(root, &[], Some(&bad_utf8_gov)),
        Err(MaloError::Config(_))
    ));

    // Blank manifest in index.
    let mut blank_entries = BTreeMap::new();
    blank_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(b"  \n".to_vec()),
        },
    );
    let blank_gov = StagedIndexGovernance {
        entries: blank_entries,
        deleted_paths: BTreeSet::new(),
    };
    let blank_rep = run_check_staged_blobs_with_governance(root, &[], Some(&blank_gov))?;
    assert!(blank_rep.manifest_checked);
    assert!(blank_rep.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-006"
            && f.path == MANIFEST_REL_PATH
            && f.message == "Manifeste vide ou ne scellant pas .malo/rules.md dans l'index Git."
    }));

    // Unsealed adapter with markers in index triggers MALO-TMP-006.
    let rules = "# rules\n";
    let agents = format!("{MARKER_BEGIN}\nrules\n{MARKER_END}\n");
    let rules_only_manifest =
        build_manifest_content(&[(RULES_REL_PATH.to_owned(), rules.to_owned())])?;
    let mut unsealed_entries = BTreeMap::new();
    unsealed_entries.insert(
        RULES_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(rules.as_bytes().to_vec()),
        },
    );
    unsealed_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(rules_only_manifest.as_bytes().to_vec()),
        },
    );
    unsealed_entries.insert(
        "AGENTS.md".to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(agents.as_bytes().to_vec()),
        },
    );
    let unsealed_gov = StagedIndexGovernance {
        entries: unsealed_entries.clone(),
        deleted_paths: BTreeSet::new(),
    };
    let unsealed_rep = run_check_staged_blobs_with_governance(root, &[], Some(&unsealed_gov))?;
    assert!(unsealed_rep.manifest_checked);
    assert!(
        unsealed_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-TMP-006" && f.path == "AGENTS.md")
    );

    // Sealing AGENTS.md as well passes cleanly.
    let full_manifest = build_manifest_content(&[
        (RULES_REL_PATH.to_owned(), rules.to_owned()),
        ("AGENTS.md".to_owned(), agents),
    ])?;
    unsealed_entries.insert(
        MANIFEST_REL_PATH.to_owned(),
        IndexGovEntry {
            is_symlink: false,
            bytes: Some(full_manifest.as_bytes().to_vec()),
        },
    );
    let valid_gov = StagedIndexGovernance {
        entries: unsealed_entries,
        deleted_paths: BTreeSet::new(),
    };
    let valid_rep = run_check_staged_blobs_with_governance(root, &[], Some(&valid_gov))?;
    assert!(valid_rep.manifest_checked);
    assert_eq!(valid_rep.exit_code(), 0);
    assert!(valid_rep.findings.is_empty());
    Ok(())
}

#[test]
fn spec_lock_verify_manifest_rejects_oversized_and_non_utf8_on_disk() -> TestResult {
    let big_dir = tempfile::tempdir()?;
    std::fs::create_dir(big_dir.path().join(".malo"))?;
    let oversized_len = usize::try_from(MAX_SCAN_FILE_BYTES.saturating_add(1))?;
    std::fs::write(
        big_dir.path().join(MANIFEST_REL_PATH),
        vec![b'a'; oversized_len],
    )?;
    assert!(matches!(
        run_check(big_dir.path(), None),
        Err(MaloError::Config(_))
    ));

    let bad_dir = tempfile::tempdir()?;
    std::fs::create_dir(bad_dir.path().join(".malo"))?;
    std::fs::write(bad_dir.path().join(MANIFEST_REL_PATH), [0xFF_u8, 0xFE])?;
    assert!(matches!(
        run_check(bad_dir.path(), None),
        Err(MaloError::Io { .. })
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn spec_lock_verify_manifest_rejects_symlink_manifest() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::create_dir(tmp.path().join(".malo"))?;
    let target = tmp.path().join("real_manifest.txt");
    std::fs::write(&target, "")?;
    std::os::unix::fs::symlink(&target, tmp.path().join(MANIFEST_REL_PATH))?;

    let report = run_check(tmp.path(), None)?;
    assert!(!report.manifest_checked);
    assert!(report.findings.iter().any(|f| {
        f.rule_id == "MALO-TMP-000"
            && f.category == CheckCategory::Symlink
            && f.severity == Severity::Critical
            && f.path == MANIFEST_REL_PATH
    }));
    Ok(())
}

#[test]
fn spec_lock_gather_scan_targets_staged_empty_dir_missing_and_empty_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    std::fs::write(root.join(".env"), "LOCAL=1\n")?;
    std::fs::create_dir(root.join("subdir"))?;
    std::fs::write(root.join("empty.txt"), "")?;

    let empty_staged = run_check(root, Some(&[]))?;
    assert_eq!(empty_staged.scanned_files, 0);
    assert_eq!(empty_staged.skipped_files, 0);
    assert_eq!(empty_staged.exit_code(), 0);

    let dir_staged = run_check(root, Some(&[PathBuf::from("subdir")]))?;
    assert_eq!(dir_staged.scanned_files, 0);
    assert_eq!(dir_staged.skipped_files, 0);

    let missing_staged = run_check(root, Some(&[PathBuf::from("missing.txt")]))?;
    assert_eq!(missing_staged.scanned_files, 0);
    assert_eq!(missing_staged.skipped_files, 1);

    let empty_file = run_check(root, Some(&[PathBuf::from("empty.txt")]))?;
    assert_eq!(empty_file.scanned_files, 1);
    assert_eq!(empty_file.skipped_files, 0);
    assert_eq!(empty_file.exit_code(), 0);
    Ok(())
}
