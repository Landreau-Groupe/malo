use std::path::PathBuf;

use malo_core::check::{StagedFile, run_check, run_check_staged_blobs};

use crate::common::TestResult;

/// QUARANTINE: crates/malo-core/src/check.rs:778 | tests/fixtures/ and crates/*/tests/fixtures/ skip MALO-ENV-001 and MALO-ENV-002 even when staged | Should force-staged .env or site_config.json inside tests/fixtures/ still bypass MALO-ENV-001 and MALO-ENV-002?
#[test]
#[ignore = "QUARANTINE_PREPROD: tests/fixtures exemption applies even when staged"]
fn quarantine_fixtures_exempt_staged_env_and_site_config() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let staged = [
        StagedFile {
            rel_path: PathBuf::from("tests/fixtures/.env"),
            index_bytes: Some(b"LOCAL=1\n".to_vec()),
            is_git_symlink: false,
        },
        StagedFile {
            rel_path: PathBuf::from("crates/demo/tests/fixtures/site_config.json"),
            index_bytes: Some(b"{}\n".to_vec()),
            is_git_symlink: false,
        },
    ];
    let report = run_check_staged_blobs(tmp.path(), &staged)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-ENV-001" && f.path == "tests/fixtures/.env")
    );
    assert!(report.findings.iter().any(|f| {
        f.rule_id == "MALO-ENV-002" && f.path == "crates/demo/tests/fixtures/site_config.json"
    }));
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:784 | gitignore_ignores_file receives only file_name instead of rel path, so directory-scoped rules like apps/web/.env do not suppress MALO-ENV-001 | Should gitignore matching evaluate full repo-relative paths instead of only the basename?
#[test]
#[ignore = "QUARANTINE_PREPROD: gitignore matching ignores directory prefixes"]
fn quarantine_gitignore_directory_scoped_env_pattern_not_matched() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let web = tmp.path().join("apps").join("web");
    std::fs::create_dir_all(&web)?;
    std::fs::write(tmp.path().join(".gitignore"), "apps/web/.env\n")?;
    std::fs::write(web.join(".env"), "LOCAL=1\n")?;

    let report = run_check(tmp.path(), None)?;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-ENV-001" && f.path == "apps/web/.env")
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:783 | file_name.starts_with(".env.") flags template files like .env.example as MALO-ENV-001 when unignored or staged | Should .env.example/.env.sample/.env.template remain flagged by MALO-ENV-001?
#[test]
#[ignore = "QUARANTINE_PREPROD: .env.example flagged identically to .env"]
fn quarantine_env_example_triggers_malo_env_001() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::write(tmp.path().join(".env.example"), "API_URL=https://example.invalid\n")?;
    let report = run_check(tmp.path(), None)?;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-ENV-001" && f.path == ".env.example")
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:903 | has_nul only inspects the first 1,024 bytes, so a NUL byte at offset >= 1,024 in a valid UTF-8 text file does not trigger MALO-SCAN-003 | Should NUL detection scan the full buffered file (up to MAX_SCAN_FILE_BYTES) instead of only the first 1,024 bytes?
#[test]
#[ignore = "QUARANTINE_PREPROD: NUL detection limited to 1024-byte prefix"]
fn quarantine_nul_byte_after_1024_bytes_skips_malo_scan_003() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut bytes = vec![b'a'; 1_024];
    bytes.push(0);
    bytes.extend_from_slice(b"tail\n");

    let staged = [StagedFile {
        rel_path: PathBuf::from("config.txt"),
        index_bytes: Some(bytes),
        is_git_symlink: false,
    }];
    let report = run_check_staged_blobs(tmp.path(), &staged)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SCAN-003" && f.path == "config.txt")
    );
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/check.rs:922 | Non-UTF-8 / NUL-containing files are decoded with String::from_utf8_lossy(...).replace('\0', " "), which emits MALO-SCAN-003 but splits UTF-16LE tokens so MALO-SEC-* rules do not fire | Should UTF-16LE/BE config files be decoded before running secret regexes in addition to emitting MALO-SCAN-003?
#[test]
#[ignore = "QUARANTINE_PREPROD: UTF-16LE secret scanning depends on NUL-to-space lossy decoding"]
fn quarantine_utf16le_config_replaces_nul_with_spaces_evading_secret_regex() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let synthetic_aws = ["AK", "IA", "1234567890", "ABCDEF"].concat();
    let text = format!("aws={synthetic_aws}\n");
    let mut utf16le = vec![0xFF_u8, 0xFE];
    for unit in text.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }

    let staged = [StagedFile {
        rel_path: PathBuf::from("settings.ini"),
        index_bytes: Some(utf16le),
        is_git_symlink: false,
    }];
    let report = run_check_staged_blobs(tmp.path(), &staged)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MALO-SEC-002" && f.path == "settings.ini")
    );
    Ok(())
}
