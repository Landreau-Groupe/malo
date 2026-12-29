use std::path::Path;
use std::process::Command;

use crate::common::{TestResult, malo_bin, path_str, run_malo, stderr_str, stdout_str};

fn make_private_cfg_dir(tmp: &tempfile::TempDir, name: &str) -> std::io::Result<std::path::PathBuf> {
    let dir = tmp.path().join(name);
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[test]
#[cfg(unix)]
fn config_override_rejects_shared_dirs_root_empty_and_traversal() -> TestResult {
    for raw in [
        "/tmp/malo.toml",
        "/var/tmp/malo.toml",
        "/dev/shm/malo.toml",
        "/dev/shm/nested/malo.toml",
        "/malo.toml",
        "/tmp/sub/../malo.toml",
        "/tmp//malo.toml",
    ] {
        let out = run_malo(Path::new(raw), &["status"])?;
        assert_eq!(out.status.code(), Some(2), "expected rc=2 for {raw}");
        let err = stderr_str(&out);
        assert!(
            err.contains("dossier partagé"),
            "unexpected stderr for {raw}: {err}"
        );
    }

    let root_out = run_malo(Path::new("/"), &["status"])?;
    assert_eq!(root_out.status.code(), Some(2));
    assert!(
        stderr_str(&root_out).contains("sans dossier parent"),
        "stderr: {}",
        stderr_str(&root_out)
    );

    let empty_out = run_malo(Path::new(""), &["status"])?;
    assert_eq!(empty_out.status.code(), Some(2));
    assert!(
        stderr_str(&empty_out).contains("a value is required for '--config <FICHIER>'"),
        "stderr: {}",
        stderr_str(&empty_out)
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn config_override_rejects_symlink_insecure_perms_hardlink_oversized_and_non_utf8() -> TestResult {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir()?;
    let dir = make_private_cfg_dir(&tmp, "cfg")?;
    let valid_cfg = dir.join("valid.toml");
    std::fs::write(&valid_cfg, "security_level = 1\n")?;
    set_mode(&valid_cfg, 0o600)?;

    // Symlink to valid config file
    let link_cfg = dir.join("link.toml");
    std::os::unix::fs::symlink(&valid_cfg, &link_cfg)?;
    let out = run_malo(&link_cfg, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("lien symbolique"));

    // Dangling symlink
    let dangling = dir.join("dangling.toml");
    std::os::unix::fs::symlink(dir.join("absent-target.toml"), &dangling)?;
    let out = run_malo(&dangling, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("lien symbolique"));

    // Directory instead of regular file
    let out = run_malo(&dir, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("fichier régulier"));

    // World-writable config file
    let world_cfg = dir.join("world.toml");
    std::fs::write(&world_cfg, "security_level = 1\n")?;
    set_mode(&world_cfg, 0o666)?;
    let out = run_malo(&world_cfg, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("permissions trop larges"));

    // Group-writable parent directory
    let group_dir = make_private_cfg_dir(&tmp, "grp_dir")?;
    let group_cfg = group_dir.join("malo.toml");
    std::fs::write(&group_cfg, "security_level = 1\n")?;
    set_mode(&group_cfg, 0o600)?;
    set_mode(&group_dir, 0o770)?;
    let out = run_malo(&group_cfg, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("permissions trop larges"));

    // Symlink parent directory
    let link_parent = tmp.path().join("link_parent");
    std::os::unix::fs::symlink(&dir, &link_parent)?;
    let out = run_malo(&link_parent.join("valid.toml"), &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("lien symbolique"));

    // Hard link (nlink == 2)
    let hl_dir = make_private_cfg_dir(&tmp, "hl")?;
    let hl_a = hl_dir.join("a.toml");
    let hl_b = hl_dir.join("b.toml");
    std::fs::write(&hl_a, "security_level = 1\n")?;
    set_mode(&hl_a, 0o600)?;
    std::fs::hard_link(&hl_a, &hl_b)?;
    let out = run_malo(&hl_a, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("lien physique multiple"));

    // Oversized config (> MAX_CONFIG_FILE_BYTES)
    let big_cfg = dir.join("big.toml");
    let oversized_len = usize::try_from(malo_core::config::MAX_CONFIG_FILE_BYTES)? + 1;
    std::fs::write(&big_cfg, " ".repeat(oversized_len))?;
    set_mode(&big_cfg, 0o600)?;
    let out = run_malo(&big_cfg, &["status"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("taille excessive"));

    // Non-UTF-8 --config path
    let non_utf8 = Path::new(OsStr::from_bytes(b"\xff/malo.toml"));
    let out = Command::new(malo_bin())
        .arg("--config")
        .arg(non_utf8)
        .arg("status")
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_str(&out).contains("UTF-8"));
    Ok(())
}

#[test]
fn portable_exclusivity_level3_refusal_toml_errors_and_safe_disp() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = make_private_cfg_dir(&tmp, "cfg")?;
    let cfg = dir.join("malo.toml");

    // --portable and --config are mutually exclusive (rc=2)
    let excl = Command::new(malo_bin())
        .arg("--portable")
        .arg("--config")
        .arg(&cfg)
        .arg("status")
        .output()?;
    assert_eq!(excl.status.code(), Some(2));

    // User --config declaring security_level = 3 is strictly refused
    std::fs::write(&cfg, "security_level = 3\n")?;
    #[cfg(unix)]
    set_mode(&cfg, 0o600)?;
    let l3 = run_malo(&cfg, &["status"])?;
    assert_eq!(l3.status.code(), Some(2));
    let l3_err = stderr_str(&l3);
    assert!(
        l3_err.contains("Niveau 3") || l3_err.contains("Bouclier Système"),
        "stderr: {l3_err}"
    );

    // Unknown TOML key rejected (deny_unknown_fields)
    std::fs::write(&cfg, "security_level = 1\nunknown_field = true\n")?;
    #[cfg(unix)]
    set_mode(&cfg, 0o600)?;
    let unk = run_malo(&cfg, &["status"])?;
    assert_eq!(unk.status.code(), Some(2));

    // Invalid TOML syntax rejected
    std::fs::write(&cfg, "security_level = [broken\n")?;
    #[cfg(unix)]
    set_mode(&cfg, 0o600)?;
    let bad = run_malo(&cfg, &["status"])?;
    assert_eq!(bad.status.code(), Some(2));

    // safe_disp strips ANSI escape sequences from missing --config path errors
    let ansi_cfg = dir.join("pre\u{001b}[31mpost.toml");
    let ansi_out = run_malo(&ansi_cfg, &["guard", "status"])?;
    assert_eq!(ansi_out.status.code(), Some(2));
    let ansi_err = stderr_str(&ansi_out);
    assert!(!ansi_err.contains('\u{001b}'), "ANSI leaked: {ansi_err:?}");
    assert!(
        ansi_err.contains("prepost.toml"),
        "sanitized path missing: {ansi_err}"
    );
    Ok(())
}

#[test]
fn require_existing_config_override_guards_eval_commands_only() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = make_private_cfg_dir(&tmp, "cfg")?;
    let missing = dir.join("absent.toml");

    // `status` tolerates an absent config override by defaulting to MaloConfig::default()
    let status_out = run_malo(&missing, &["status"])?;
    assert_eq!(
        status_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&status_out)
    );
    assert!(stdout_str(&status_out).contains("config explicite (--config)"));

    let sample_path = dir.join("sample.txt");
    let test_target = path_str(&sample_path)?;
    for args in [
        &["guard", "status"][..],
        &["guard", "list"][..],
        &["guard", "check-config"][..],
        &["guard", "dry-run"][..],
        &["guard", "test-rule", test_target, "read"][..],
    ] {
        let out = run_malo(&missing, args)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected rc=2 for {args:?}, stderr: {}",
            stderr_str(&out)
        );
        assert!(
            stderr_str(&out).contains("fichier de configuration introuvable"),
            "stderr for {args:?}: {}",
            stderr_str(&out)
        );
    }
    Ok(())
}

#[test]
fn noninteractive_reason_enforcement_and_agent_denial_directives() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = make_private_cfg_dir(&tmp, "cfg")?;
    let cfg = dir.join("malo.toml");

    for bad_reason in [
        "",
        "   \t\n  ",
        "\u{200b}\u{202e}\u{feff}",
        "\u{001b}[31m\u{001b}[0m",
        "\u{001b}]0;hidden",
    ] {
        let out = run_malo(
            &cfg,
            &["ssh", "host", "request", "--alias", "devbox", "--reason", bad_reason],
        )?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected rc=1 for reason {bad_reason:?}, stderr: {}",
            stderr_str(&out)
        );
        assert!(
            stderr_str(&out).contains("motif obligatoire"),
            "stderr: {}",
            stderr_str(&out)
        );
    }

    let vault_out = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "TEST_TOKEN",
            "--reason",
            "\u{001b}]0;hidden",
        ],
    )?;
    assert_eq!(vault_out.status.code(), Some(1));
    assert!(stderr_str(&vault_out).contains("motif obligatoire"));

    // --mock-decision bypasses non-interactive reason check and emits agent directives (rc=3)
    let ssh_deny = run_malo(
        &cfg,
        &[
            "ssh",
            "host",
            "request",
            "--alias",
            "devbox",
            "--reason",
            "",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(ssh_deny.status.code(), Some(3));
    let ssh_err = stderr_str(&ssh_deny);
    assert!(ssh_err.contains("Refus humain :"), "stderr: {ssh_err}");
    assert!(ssh_err.contains("[DIRECTIVE AGENT IA]"), "stderr: {ssh_err}");
    assert!(ssh_err.contains("[ALTERNATIVES]"), "stderr: {ssh_err}");
    assert!(ssh_err.contains("malo ssh host list"), "stderr: {ssh_err}");

    let vault_deny = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "TEST_TOKEN",
            "--reason",
            "",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(vault_deny.status.code(), Some(3));
    let vault_err = stderr_str(&vault_deny);
    assert!(vault_err.contains("Refus humain :"), "stderr: {vault_err}");
    assert!(vault_err.contains("[DIRECTIVE AGENT IA]"), "stderr: {vault_err}");
    assert!(vault_err.contains("malo vault list"), "stderr: {vault_err}");
    Ok(())
}

#[test]
#[cfg(unix)]
fn save_config_level1_best_effort_vs_level2_rollback_and_mode_0600() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;

    // A & B: pre-existing Level 1 config with insecure audit.jsonl (0644) forcing audit failure
    let dir1 = make_private_cfg_dir(&tmp, "rollback_existing")?;
    let cfg1 = dir1.join("malo.toml");
    std::fs::write(&cfg1, "security_level = 1\n")?;
    set_mode(&cfg1, 0o600)?;
    let bad_audit1 = dir1.join("audit.jsonl");
    std::fs::write(&bad_audit1, "")?;
    set_mode(&bad_audit1, 0o644)?;

    // Level 1 (enforce_audit = false): saves config and emits audit warning on stderr
    let add_out = run_malo(
        &cfg1,
        &[
            "ssh",
            "host",
            "add",
            "--alias",
            "dev1",
            "--env",
            "dev",
            "--target",
            "alice@127.0.0.1",
        ],
    )?;
    assert_eq!(
        add_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&add_out)
    );
    let add_err = stderr_str(&add_out);
    assert!(add_err.contains("ALERTE :"), "stderr: {add_err}");
    assert!(add_err.contains("échec écriture audit"), "stderr: {add_err}");
    let before = std::fs::read_to_string(&cfg1)?;
    assert!(before.contains("dev1"));

    // Transition 1 -> 2 (enforce_audit = true): fails closed and restores exact previous config
    let set2_fail = run_malo(&cfg1, &["level", "set", "2"])?;
    assert_eq!(set2_fail.status.code(), Some(2));
    assert!(
        stderr_str(&set2_fail).contains("écriture audit obligatoire échouée (configuration restaurée)"),
        "stderr: {}",
        stderr_str(&set2_fail)
    );
    assert_eq!(std::fs::read_to_string(&cfg1)?, before);

    // C: first save with enforce_audit = true removes newly created config on audit failure
    let dir2 = make_private_cfg_dir(&tmp, "rollback_new")?;
    let cfg2 = dir2.join("malo.toml");
    let bad_audit2 = dir2.join("audit.jsonl");
    std::fs::write(&bad_audit2, "")?;
    set_mode(&bad_audit2, 0o644)?;
    let set2_new = run_malo(&cfg2, &["level", "set", "2"])?;
    assert_eq!(set2_new.status.code(), Some(2));
    assert!(!cfg2.exists(), "newly written config must be rolled back");

    // D: healthy transition 1 -> 2 tightens 0644 config to 0600, blocks auto-elevation to 3, and
    // enforces audit on 2 -> 1 downgrade
    let dir3 = make_private_cfg_dir(&tmp, "nominal")?;
    let cfg3 = dir3.join("malo.toml");
    std::fs::write(&cfg3, "security_level = 1\n")?;
    set_mode(&cfg3, 0o644)?;
    let up = run_malo(&cfg3, &["level", "set", "2"])?;
    assert_eq!(up.status.code(), Some(0), "stderr: {}", stderr_str(&up));
    let mode = std::fs::symlink_metadata(&cfg3)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(std::fs::read_to_string(&cfg3)?.contains("security_level = 2"));

    let l3 = run_malo(&cfg3, &["level", "set", "3"])?;
    assert_eq!(l3.status.code(), Some(1));
    assert!(stderr_str(&l3).contains("Niveau 3 refusé automatiquement"));

    let down = run_malo(&cfg3, &["level", "set", "1"])?;
    assert_eq!(down.status.code(), Some(0), "stderr: {}", stderr_str(&down));
    let verify = run_malo(&cfg3, &["audit", "verify"])?;
    assert_eq!(
        verify.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&verify)
    );
    Ok(())
}
