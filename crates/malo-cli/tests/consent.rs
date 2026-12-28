#![forbid(unsafe_code)]
//! Only isolated configurations, no SSH client, graphical session or real secret.
use std::path::Path;
use std::process::Command;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn cli(config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_malo"));
    cmd.arg("--config")
        .arg(config)
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS");
    cmd
}

#[test]
fn implicit_guard_denial_explains_the_official_route_without_opening_a_popup() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let cfg = root.join("local/malo.toml");
    let protected = root.join("restricted");
    std::fs::create_dir(&protected)?;
    let added = cli(&cfg)
        .args(["guard", "add-dir"])
        .arg(&protected)
        .arg("--allow-ttl")
        .output()?;
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let checked = cli(&cfg)
        .args(["guard", "test-rule"])
        .arg(&protected)
        .arg("read")
        .output()?;
    assert_eq!(checked.status.code(), Some(1));
    let err = String::from_utf8_lossy(&checked.stderr);
    assert!(
        err.contains("[DIRECTIVE AGENT IA]") && err.contains("malo guard request"),
        "{err}"
    );
    for arg in ["relative", "../other", ""] {
        let result = cli(&cfg)
            .args(["guard", "request", arg, "-m", "Évaluer le rapport"])
            .output()?;
        assert!(!result.status.success() && result.stdout.is_empty());
    }
    for path in [
        protected.join("vault.key"),
        protected.join(".env"),
        protected.join("site_config.json"),
    ] {
        let result = cli(&cfg)
            .args(["guard", "request"])
            .arg(path)
            .args(["-m", "test"])
            .output()?;
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(result.stdout.len(), 0);
        assert!(String::from_utf8_lossy(&result.stderr).contains("malo vault"));
    }
    let no_reason = cli(&cfg)
        .args(["guard", "request"])
        .arg(&protected)
        .output()?;
    assert_eq!(no_reason.status.code(), Some(2));
    assert_eq!(no_reason.stdout.len(), 0);
    let mock = cli(&cfg)
        .args(["guard", "request"])
        .arg(&protected)
        .args(["-m", "test", "--mock-decision", "allow"])
        .output()?;
    assert_eq!(mock.status.code(), Some(2));
    assert_eq!(mock.stdout.len(), 0);
    Ok(())
}

#[test]
#[cfg(unix)]
fn saved_read_is_limited_visible_and_revocable_but_never_minted_by_mock() -> TestResult {
    use malo_core::ssh::{SshFilterOutcome, evaluate_ssh_for_host};
    use malo_core::{Environment, MaloConfig, SshHost};
    use malo_os::ssh_grants;
    let dir = tempfile::tempdir()?;
    let base = dir.path().canonicalize()?.join("user");
    let cfg = base.join("example.toml");
    let host = SshHost::simple("dev".into(), Environment::Dev, "dev.example.invalid".into());
    let mut profile = MaloConfig::default();
    profile.ssh.hosts.push(host.clone());
    profile.ssh.allow_raw_approved = true;
    malo_os::fs_safe::write_atomic_nofollow(&cfg, &profile.to_toml_string()?, false)?;
    let mut paths = malo_os::resolve_level3_system_paths()?;
    paths.config_file.clone_from(&cfg);
    paths.config_dir = base;
    let sql = "mariadb -e 'SELECT 1'";
    let SshFilterOutcome::AllowedForApproval(req) =
        evaluate_ssh_for_host(&profile.ssh, &host, "test", &[sql.into()])
    else {
        return Err(std::io::Error::other("diagnostic SQL refusé").into());
    };
    let key =
        malo_core::ssh_grants::candidate("dev", &host, &req).ok_or("commande non éligible")?;
    let run = |opts: &[&str]| {
        cli(&cfg)
            .args(["ssh", "exec", "--host", "dev", "-m", "Diagnostic de test"])
            .args(opts)
            .args(["--", sql])
            .output()
    };
    let mock = run(&["--mock-decision", "allow"])?;
    assert_eq!(mock.status.code(), Some(0));
    assert_eq!(ssh_grants::list(&paths)?.len(), 0);
    // Seed a synthetic rule directly in the fresh test scope; the production
    // CLI deliberately has no create/import command for an authorization.
    ssh_grants::remember(&paths, &key)?;
    let id = key.id(&cfg, false);
    let before = ssh_grants::list(&paths)?;
    let list = cli(&cfg).args(["ssh", "grants", "list"]).output()?;
    let output = String::from_utf8(list.stdout)?;
    assert!(output.contains(&id) && output.contains("dev") && !output.contains("SELECT"));
    assert!(run(&["--dry-run"])?.status.success());
    assert_eq!(ssh_grants::list(&paths)?, before);
    let blocked = run(&[])?;
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("60 s minimum"));
    assert_eq!(ssh_grants::list(&paths)?, before);
    let revoked = cli(&cfg).args(["ssh", "grants", "revoke", &id]).output()?;
    assert!(revoked.status.success());
    assert_eq!(ssh_grants::list(&paths)?.len(), 0);
    let audit = std::fs::read_to_string(paths.config_dir.join("audit.jsonl"))?;
    assert!(audit.contains("ssh_grant_revoke") && audit.contains("ssh_grant_rate_limit"));
    Ok(())
}
