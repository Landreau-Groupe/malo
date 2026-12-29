use malo_os::AppPaths;
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict};
use malo_ui::backend::MaloBackend;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::common::{TestResult, path_str};

fn make_temp_backend() -> Result<(TempDir, AppPaths, MaloBackend), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&cfg_dir)?;
    std::fs::create_dir_all(&state_dir)?;
    let paths = AppPaths {
        portable: true,
        config_dir: cfg_dir.clone(),
        state_dir: state_dir.clone(),
        runtime_dir: state_dir.clone(),
        config_file: cfg_dir.join("malo.toml"),
        audit_file: state_dir.join("audit.jsonl"),
        audit_state_file: state_dir.join("audit.state"),
        audit_anchor_file: state_dir.join("audit.head"),
        vault_file: cfg_dir.join("vault.enc.json"),
        vault_key_file: cfg_dir.join("vault.key"),
        socket_file: state_dir.join("malo.sock"),
    };
    let backend = MaloBackend::load(&paths, &malo_os::current_platform_info());
    Ok((dir, paths, backend))
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1015 | Adding an SSH host whose derived `ssh-<alias>` secret name matches an existing host's `password_secret` (either after alias rename or via >60-char truncation) silently overwrites the first host's vault password | Should `add_ssh_host` and `update_ssh_host` reject secret-name collisions or generate a distinct vault entry name?
#[test]
#[ignore = "QUARANTINE_PREPROD: secret-name collision handling (reject vs disambiguate) changes naming/UX contract"]
fn add_ssh_host_password_secret_name_collision_overwrites_other_host() -> TestResult {
    let (_dir, paths, mut backend) = make_temp_backend()?;
    let empty = Zeroizing::new(String::new());
    let first_pw = Zeroizing::new(format!("{}{}", "FirstHostPw", "!111"));
    let second_pw = Zeroizing::new(format!("{}{}", "SecondHostPw", "!222"));

    assert!(
        backend
            .add_ssh_host("dev", 0, "alice", "dev1.example.test", "22", "", &first_pw)
            .1
    );
    assert!(
        backend
            .update_ssh_host(
                0,
                "dev-old",
                0,
                "alice",
                "dev1.example.test",
                "22",
                "",
                &empty,
                false,
            )
            .1
    );
    assert!(
        backend
            .add_ssh_host("dev", 0, "bob", "dev2.example.test", "22", "", &second_pw)
            .1
    );

    let key = load_or_create_vault_key(&paths.vault_key_file)?;
    let vault = load_vault_strict(&paths.vault_file)?;
    let h0_sec = backend.config.ssh.hosts[0]
        .password_secret
        .as_deref()
        .ok_or("missing h0 password_secret")?;
    assert_eq!(
        vault.get_decrypted(&key, h0_sec)?.as_str(),
        first_pw.as_str()
    );
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:1051 | `remove_ssh_host` and `update_ssh_host(clear_password = true)` unlink `password_secret` from config while retaining the `ssh-<alias>` entry in `vault.enc.json` | Should unlinking or removing an SSH host keep its vault secret (safer if shared) or delete it when no other host references it?
#[test]
#[ignore = "QUARANTINE_PREPROD: vault secret retention vs cleanup policy on host removal/clear_password"]
fn remove_ssh_host_retains_ssh_password_secret_in_vault() -> TestResult {
    let (_dir, paths, mut backend) = make_temp_backend()?;
    let pw = Zeroizing::new(format!("{}{}", "RetainCheck", "!333"));
    assert!(
        backend
            .add_ssh_host("temp", 0, "alice", "temp.example.test", "22", "", &pw)
            .1
    );
    assert_eq!(backend.remove_ssh_host(0), "Hôte SSH retiré.");
    assert!(load_vault_strict(&paths.vault_file)?.find("ssh-temp").is_some());
    Ok(())
}

/// QUARANTINE: crates/malo-ui/src/backend.rs:825 | `add_guard_rule` checks duplicates by raw string equality (`d.path == val`, `f.glob == val`), allowing equivalent paths with/without trailing slashes | Should `add_guard_rule` normalize directory paths before checking for duplicates?
#[test]
#[ignore = "QUARANTINE_PREPROD: raw vs normalized duplicate rule detection UX policy"]
fn add_guard_rule_allows_trailing_slash_duplicate_dir() -> TestResult {
    let (dir, _paths, mut backend) = make_temp_backend()?;
    let p = dir.path().join("data");
    let raw = path_str(&p)?;
    let with_slash = format!("{raw}/");

    assert!(backend.add_guard_rule(raw, "Data 1", false, true).1);
    let (_, second_ok) = backend.add_guard_rule(&with_slash, "Data 2", false, true);
    assert!(!second_ok);
    Ok(())
}
