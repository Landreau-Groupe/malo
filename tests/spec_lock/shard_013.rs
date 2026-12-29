use std::io::Write;
use std::process::{Command, Stdio};

use malo_core::config::{Environment, MAX_CONFIG_FILE_BYTES, MaloConfig};
use malo_core::vault::SecretKind;
use malo_os::fs_safe::write_atomic_nofollow;
use malo_os::vault_fs::{load_or_create_vault_key, load_vault_strict, mutate_vault_locked};

use crate::common::{TestResult, malo_bin, path_str, run_malo, run_malo_env, stderr_str, stdout_str};

const HEADLESS_ENV: &[(&str, &str)] = &[
    ("DISPLAY", ""),
    ("WAYLAND_DISPLAY", ""),
    ("SSH_CONNECTION", "1"),
];

#[test]
fn ssh_host_show_exact_prefix_metadata_prod_and_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "bastion"
environment = "dev"
target = "ops@bastion.example.invalid:2222"
tags = ["infra", "eu"]
description = "Bastion principal"
identity_file = "~/.ssh/id_dev"
password_secret = "ssh-bastion"

[[ssh.hosts]]
alias = "app-dev"
environment = "dev"
target = "deploy@10.0.0.9"
jump_host = "bastion"

[[ssh.hosts]]
alias = "web-prod"
environment = "prod"
target = "admin@prod.example.invalid"

[[ssh.hosts]]
alias = "web-staging"
environment = "staging"
target = "admin@staging.example.invalid"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let out_prefix = run_malo(&cfg_path, &["ssh", "host", "show", "app"])?;
    assert_eq!(out_prefix.status.code(), Some(0));
    let s = stdout_str(&out_prefix);
    assert!(s.contains("Alias       : app-dev"), "stdout: {s}");
    assert!(s.contains("Profil      : dev"), "stdout: {s}");
    assert!(s.contains("Cible       : deploy@10.0.0.9"), "stdout: {s}");
    assert!(
        s.contains("Rebond (-J) : bastion (résolu : ops@bastion.example.invalid:2222)"),
        "stdout: {s}"
    );
    assert!(
        s.contains("-J ops@bastion.example.invalid:2222"),
        "stdout: {s}"
    );
    assert!(s.contains("-- deploy@10.0.0.9"), "stdout: {s}");

    let out_full = run_malo(&cfg_path, &["ssh", "host", "show", "bastion"])?;
    assert_eq!(out_full.status.code(), Some(0));
    let sf = stdout_str(&out_full);
    assert!(sf.contains("Tags        : infra, eu"), "stdout: {sf}");
    assert!(
        sf.contains("Description : Bastion principal"),
        "stdout: {sf}"
    );
    assert!(sf.contains("Clé (-i)    : ~/.ssh/id_dev"), "stdout: {sf}");
    assert!(
        sf.contains("Mot de passe: coffre Malo (ssh-bastion)"),
        "stdout: {sf}"
    );

    let out_prod = run_malo(&cfg_path, &["ssh", "host", "show", "web-prod"])?;
    assert_eq!(out_prod.status.code(), Some(0));
    assert!(stdout_str(&out_prod).contains("Profil      : prod"));

    let out_ambig = run_malo(&cfg_path, &["ssh", "host", "show", "web"])?;
    assert_eq!(out_ambig.status.code(), Some(2));
    assert!(stderr_str(&out_ambig).contains("ambigu"));

    let out_missing = run_malo(&cfg_path, &["ssh", "host", "show", "missing"])?;
    assert_eq!(out_missing.status.code(), Some(2));
    assert!(stderr_str(&out_missing).contains("inconnu"));
    Ok(())
}

#[test]
fn ssh_host_show_sanitizes_ansi_bidi_and_newlines_in_description() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "desc-host"
environment = "dev"
target = "ops@10.0.0.5"
description = "ok\u001b[31mALERT\u001b[0m\u202etxt\nnext"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let out = run_malo(&cfg_path, &["ssh", "host", "show", "desc-host"])?;
    assert_eq!(out.status.code(), Some(0));
    let s = stdout_str(&out);
    assert!(s.contains("Description : okALERTtxt next"), "stdout: {s:?}");
    assert!(!s.contains('\u{001B}'));
    assert!(!s.contains('\u{202E}'));
    Ok(())
}

#[test]
fn ssh_host_edit_updates_clears_redacts_and_validates_tags() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "bastion"
environment = "dev"
target = "ops@10.0.0.2"

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@10.0.0.1"
tags = ["old"]
description = "init"
jump_host = "bastion"
identity_file = "~/.ssh/id_old"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let desc_with_secret = format!("Updated {}={}", "password", "SyntheticVal123456");
    let out = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "edit",
            "dev-api",
            "--env",
            "staging",
            "--target",
            "deploy@10.0.0.20:2222",
            "--tags",
            " web , db, web , ",
            "--description",
            &desc_with_secret,
            "--clear-jump",
            "--clear-identity",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    assert!(
        stdout_str(&out)
            .contains("Hôte SSH 'dev-api' [staging] mis à jour -> deploy@10.0.0.20:2222.")
    );

    let cfg = MaloConfig::load_from_path(&cfg_path)?;
    let host = cfg
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "dev-api")
        .ok_or("dev-api missing")?;
    assert_eq!(host.environment, Environment::Staging);
    assert_eq!(host.target, "deploy@10.0.0.20:2222");
    assert_eq!(host.tags, vec!["web".to_owned(), "db".to_owned()]);
    assert!(!host.description.contains("SyntheticVal123456"));
    assert!(host.description.contains("[REDACTED "));
    assert_eq!(host.jump_host, None);
    assert_eq!(host.identity_file, None);

    let out_clear_tags = run_malo(&cfg_path, &["ssh", "host", "edit", "dev-api", "--tags", ""])?;
    assert_eq!(out_clear_tags.status.code(), Some(0));
    let cfg_cleared = MaloConfig::load_from_path(&cfg_path)?;
    let host_cleared = cfg_cleared
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "dev-api")
        .ok_or("dev-api missing")?;
    assert!(host_cleared.tags.is_empty());

    let seventeen_tags = (1..=17)
        .map(|n| format!("t{n}"))
        .collect::<Vec<_>>()
        .join(",");
    let out_too_many = run_malo(
        &cfg_path,
        &["ssh", "host", "edit", "dev-api", "--tags", &seventeen_tags],
    )?;
    assert_eq!(out_too_many.status.code(), Some(2));
    assert!(stderr_str(&out_too_many).contains("trop de tags SSH : maximum 16"));

    // Edit requires exact alias match (unlike `show`).
    let out_prefix = run_malo(
        &cfg_path,
        &["ssh", "host", "edit", "dev-a", "--description", "nope"],
    )?;
    assert_eq!(out_prefix.status.code(), Some(2));
    assert!(stderr_str(&out_prefix).contains("hôte SSH introuvable"));

    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_host_edit"));
    Ok(())
}

#[test]
fn ssh_host_edit_rename_rewrites_jump_aliases_and_rolls_back_on_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "gw"
environment = "dev"
target = "ops@10.0.0.1"

[[ssh.hosts]]
alias = "other"
environment = "dev"
target = "ops@10.0.0.3"

[[ssh.hosts]]
alias = "app"
environment = "dev"
target = "ops@10.0.0.2"
jump_host = "gw, other"

[[ssh.hosts]]
alias = "edge"
environment = "dev"
target = "ops@10.0.0.4"
jump_host = "gw@10.0.0.9"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let out_ren = run_malo(&cfg_path, &["ssh", "host", "edit", "gw", "--rename", "gw-new"])?;
    assert_eq!(
        out_ren.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_ren)
    );
    let cfg = MaloConfig::load_from_path(&cfg_path)?;
    assert!(cfg.ssh.hosts.iter().any(|h| h.alias == "gw-new"));
    assert!(!cfg.ssh.hosts.iter().any(|h| h.alias == "gw"));
    let app = cfg
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "app")
        .ok_or("app missing")?;
    assert_eq!(app.jump_host.as_deref(), Some("gw-new,other"));
    let edge = cfg
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "edge")
        .ok_or("edge missing")?;
    assert_eq!(edge.jump_host.as_deref(), Some("gw@10.0.0.9"));

    let out_dup = run_malo(
        &cfg_path,
        &["ssh", "host", "edit", "gw-new", "--rename", "other"],
    )?;
    assert_eq!(out_dup.status.code(), Some(2));
    assert!(stderr_str(&out_dup).contains("alias SSH déjà utilisé"));

    // Promoting `gw-new` to prod must fail because dev host `app` jumps through it.
    let out_prod = run_malo(
        &cfg_path,
        &["ssh", "host", "edit", "gw-new", "--env", "prod"],
    )?;
    assert_eq!(out_prod.status.code(), Some(2));
    let cfg_after = MaloConfig::load_from_path(&cfg_path)?;
    let gw_after = cfg_after
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "gw-new")
        .ok_or("gw-new missing")?;
    assert_eq!(gw_after.environment, Environment::Dev);

    // Renaming to the same alias is a no-op success.
    let out_same = run_malo(
        &cfg_path,
        &["ssh", "host", "edit", "gw-new", "--rename", "gw-new"],
    )?;
    assert_eq!(out_same.status.code(), Some(0));
    Ok(())
}

#[test]
fn ssh_host_edit_password_secret_clear_and_stdin_with_rename() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let key_path = tmp.path().join("vault.key");
    let vault_path = tmp.path().join("vault.enc.json");
    let toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-api"
environment = "dev"
target = "ops@10.0.0.1"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let key = load_or_create_vault_key(&key_path)?;
    let nonce = malo_os::generate_random_bytes::<12>()?;
    let val = format!("{}-{}", "synth-pw", "existing-01");
    mutate_vault_locked(&vault_path, |vault| {
        vault.upsert_secret(
            &key,
            &nonce,
            "my-pass",
            SecretKind::Password,
            None,
            "test",
            &val,
        )?;
        Ok(((), true))
    })?;

    let out_bind = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "edit",
            "dev-api",
            "--password-secret",
            "my-pass",
        ],
    )?;
    assert_eq!(out_bind.status.code(), Some(0));
    assert_eq!(
        MaloConfig::load_from_path(&cfg_path)?
            .ssh
            .hosts
            .first()
            .and_then(|h| h.password_secret.as_deref()),
        Some("my-pass")
    );

    let out_missing = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "edit",
            "dev-api",
            "--password-secret",
            "missing-sec",
        ],
    )?;
    assert_eq!(out_missing.status.code(), Some(2));
    assert!(stderr_str(&out_missing).contains("introuvable dans le coffre"));

    let out_clear = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "edit",
            "dev-api",
            "--clear-password-secret",
        ],
    )?;
    assert_eq!(out_clear.status.code(), Some(0));
    assert_eq!(
        MaloConfig::load_from_path(&cfg_path)?
            .ssh
            .hosts
            .first()
            .and_then(|h| h.password_secret.as_deref()),
        None
    );

    let stdin_pw = format!("{}-{}", "synth-stdin", "val-99");
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ssh",
            "host",
            "edit",
            "dev-api",
            "--rename",
            "dev-renamed",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{stdin_pw}")?;
    }
    let out_stdin = child.wait_with_output()?;
    assert_eq!(
        out_stdin.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_stdin)
    );

    let raw_toml = std::fs::read_to_string(&cfg_path)?;
    assert!(!raw_toml.contains(&stdin_pw));
    let cfg = MaloConfig::load_from_path(&cfg_path)?;
    let host = cfg.ssh.hosts.first().ok_or("host missing")?;
    assert_eq!(host.alias, "dev-renamed");
    assert_eq!(host.password_secret.as_deref(), Some("ssh-dev-renamed"));
    let vault = load_vault_strict(&vault_path)?;
    assert!(vault.find("ssh-dev-renamed").is_some());
    Ok(())
}

#[test]
fn ssh_host_import_dry_run_dedup_cycle_oversized_and_symlink() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let base_toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "existing"
environment = "dev"
target = "ops@10.9.9.1"
"#;
    write_atomic_nofollow(&cfg_path, base_toml, false)?;

    let ssh_cfg = tmp.path().join("ssh_config");
    let ssh_cfg_text = r#"
Host *
    User ignored
Host existing
    HostName 10.9.9.9
Host alpha
    HostName 10.1.0.1
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_alpha
Host alpha
    HostName 10.1.0.99
Host beta
    HostName 10.1.0.2
    ProxyJump alpha
"#;
    write_atomic_nofollow(&ssh_cfg, ssh_cfg_text, false)?;

    let out_dry = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "import",
            "--file",
            path_str(&ssh_cfg)?,
            "--env",
            "staging",
            "--dry-run",
        ],
    )?;
    assert_eq!(
        out_dry.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&out_dry)
    );
    let sd = stdout_str(&out_dry);
    assert!(
        sd.contains("2 hôte(s) à ajouter, 2 déjà présent(s)."),
        "stdout: {sd}"
    );
    assert!(
        sd.contains("+ alpha [staging] -> ops@10.1.0.1:2222"),
        "stdout: {sd}"
    );
    assert!(sd.contains("+ beta [staging] -> 10.1.0.2"), "stdout: {sd}");
    assert!(sd.contains("Mode --dry-run : configuration fusionnée valide, aucune modification effectuée."));
    assert_eq!(MaloConfig::load_from_path(&cfg_path)?.ssh.hosts.len(), 1);

    let out_imp = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "import",
            "--file",
            path_str(&ssh_cfg)?,
            "--env",
            "staging",
        ],
    )?;
    assert_eq!(out_imp.status.code(), Some(0));
    assert!(stdout_str(&out_imp).contains("2 hôte(s) importé(s) dans malo.toml."));
    let cfg = MaloConfig::load_from_path(&cfg_path)?;
    assert_eq!(cfg.ssh.hosts.len(), 3);
    let alpha = cfg
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "alpha")
        .ok_or("alpha missing")?;
    assert_eq!(alpha.environment, Environment::Staging);
    assert_eq!(alpha.target, "ops@10.1.0.1:2222");
    assert_eq!(alpha.identity_file.as_deref(), Some("~/.ssh/id_alpha"));
    let beta = cfg
        .ssh
        .hosts
        .iter()
        .find(|h| h.alias == "beta")
        .ok_or("beta missing")?;
    assert_eq!(beta.jump_host.as_deref(), Some("alpha"));
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_host_import"));

    // Re-importing the same file skips everything and exits 0.
    let out_re = run_malo(
        &cfg_path,
        &["ssh", "host", "import", "--file", path_str(&ssh_cfg)?],
    )?;
    assert_eq!(out_re.status.code(), Some(0));
    assert!(stdout_str(&out_re).contains("0 hôte(s) à ajouter, 4 déjà présent(s)."));

    // Cyclic ProxyJump import must fail validation and leave config untouched.
    let cycle_cfg = tmp.path().join("cycle_ssh_config");
    write_atomic_nofollow(
        &cycle_cfg,
        "Host c1\n  HostName 10.2.0.1\n  ProxyJump c2\nHost c2\n  HostName 10.2.0.2\n  ProxyJump c1\n",
        false,
    )?;
    let out_cyc = run_malo(
        &cfg_path,
        &[
            "ssh",
            "host",
            "import",
            "--file",
            path_str(&cycle_cfg)?,
            "--dry-run",
        ],
    )?;
    assert_eq!(out_cyc.status.code(), Some(2));
    let out_cyc_real = run_malo(
        &cfg_path,
        &["ssh", "host", "import", "--file", path_str(&cycle_cfg)?],
    )?;
    assert_eq!(out_cyc_real.status.code(), Some(2));
    assert_eq!(MaloConfig::load_from_path(&cfg_path)?.ssh.hosts.len(), 3);

    // Oversized OpenSSH config (> MAX_CONFIG_FILE_BYTES) is rejected.
    let big_cfg = tmp.path().join("big_ssh_config");
    let big_len = usize::try_from(MAX_CONFIG_FILE_BYTES)?.saturating_add(1);
    std::fs::write(&big_cfg, vec![b'#'; big_len])?;
    let out_big = run_malo(
        &cfg_path,
        &["ssh", "host", "import", "--file", path_str(&big_cfg)?],
    )?;
    assert_eq!(out_big.status.code(), Some(2));

    #[cfg(unix)]
    {
        let link_cfg = tmp.path().join("link_ssh_config");
        std::os::unix::fs::symlink(&ssh_cfg, &link_cfg)?;
        let out_link = run_malo(
            &cfg_path,
            &["ssh", "host", "import", "--file", path_str(&link_cfg)?],
        )?;
        assert_eq!(out_link.status.code(), Some(2));
    }
    Ok(())
}

#[test]
fn ssh_host_export_outputs_openssh_config_without_password_secret() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "bastion"
environment = "dev"
target = "ops@bastion.example.invalid:2222"
description = "Bastion dev"
identity_file = "~/.ssh/id with space"
password_secret = "ssh-bastion"

[[ssh.hosts]]
alias = "prod-db"
environment = "prod"
target = "pg@db.example.invalid"
jump_host = "bastion"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let out = run_malo(&cfg_path, &["ssh", "host", "export"])?;
    assert_eq!(out.status.code(), Some(0));
    let s = stdout_str(&out);
    assert!(s.starts_with("# Généré par malo ssh host export\n"));
    assert!(s.contains("# Bastion dev"), "stdout: {s}");
    assert!(s.contains("Host bastion"), "stdout: {s}");
    assert!(s.contains("    HostName bastion.example.invalid"));
    assert!(s.contains("    User ops"));
    assert!(s.contains("    Port 2222"));
    assert!(s.contains("    IdentityFile \"~/.ssh/id with space\""));
    assert!(s.contains("Host prod-db"));
    assert!(s.contains("    ProxyJump bastion"));
    assert!(!s.contains("ssh-bastion"));
    assert!(!s.to_ascii_lowercase().contains("password"));
    Ok(())
}

#[test]
fn ssh_op_approval_fails_closed_headless_and_respects_prod_opt_in() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("malo.toml");
    let toml = r#"
schema_version = 1
security_level = 1

[guard]
notify_before_popup = false

[[ssh.hosts]]
alias = "dev-box"
environment = "dev"
target = "ops@127.0.0.1:22"

[[ssh.hosts]]
alias = "prod-box"
environment = "prod"
target = "ops@prod.example.invalid:22"
"#;
    write_atomic_nofollow(&cfg_path, toml, false)?;

    let out_dev = run_malo_env(
        &cfg_path,
        &["ssh", "connect", "dev-box", "-m", "Audit test"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out_dev.status.code(), Some(3));
    assert!(stderr_str(&out_dev).contains("[DIRECTIVE AGENT IA]"));
    let audit = std::fs::read_to_string(tmp.path().join("audit.jsonl"))?;
    assert!(audit.contains("ssh_connect"));
    assert!(audit.contains("deny"));

    let out_prod_blocked = run_malo_env(
        &cfg_path,
        &["ssh", "connect", "prod-box", "-m", "Prod check"],
        HEADLESS_ENV,
    )?;
    assert_eq!(out_prod_blocked.status.code(), Some(1));

    let toml_opt_in = toml.replace("[guard]", "[ssh]\nallow_prod_approved = true\n\n[guard]");
    write_atomic_nofollow(&cfg_path, &toml_opt_in, false)?;
    let out_prod_dry = run_malo(&cfg_path, &["ssh", "connect", "prod-box", "--dry-run"])?;
    assert_eq!(out_prod_dry.status.code(), Some(0));
    assert!(stdout_str(&out_prod_dry).contains("Mode critique PROD"));
    Ok(())
}
