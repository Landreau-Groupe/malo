use malo_core::config::{
    AccessKind, DEFAULT_APPROVAL_TIMEOUT_SECONDS, DEFAULT_DEV_GRANT_COOLDOWN_SECONDS,
    DEFAULT_INPUT_PROMPT_TIMEOUT_SECONDS, DirRule, Environment, FileRule, GuardConfig,
    HARD_MAX_DEV_SSH_COMMANDS, HARD_MAX_DEV_SSH_TOTAL_CHARS, HARD_MAX_SSH_COMMANDS,
    HARD_MAX_SSH_TOTAL_CHARS, MAX_ALLOW_TTL_SECONDS, MAX_CONFIG_FILE_BYTES,
    MAX_CRITICAL_TIMEOUT_SECONDS, MAX_DEV_GRANT_COOLDOWN_SECONDS, MAX_TIMEOUT_SECONDS,
    MIN_DEV_GRANT_COOLDOWN_SECONDS, MIN_TIMEOUT_SECONDS, MaloConfig, SCHEMA_VERSION, SshConfig,
    SshHost, SudoConfig, critical_approval_timeout, default_file_rules,
    is_overly_broad_exclusion, is_overly_broad_normalized_prefix,
};
use malo_core::levels::SecurityLevel;
use malo_core::paths::OsPathFlavor;

use crate::common::TestResult;

#[test]
fn constants_and_critical_approval_timeout_contract() {
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(MIN_TIMEOUT_SECONDS, 5);
    assert_eq!(MAX_TIMEOUT_SECONDS, 300);
    assert_eq!(MAX_CRITICAL_TIMEOUT_SECONDS, 600);
    assert_eq!(DEFAULT_APPROVAL_TIMEOUT_SECONDS, 120);
    assert_eq!(DEFAULT_INPUT_PROMPT_TIMEOUT_SECONDS, 180);
    assert_eq!(MAX_ALLOW_TTL_SECONDS, 900);
    assert_eq!(MIN_DEV_GRANT_COOLDOWN_SECONDS, 15);
    assert_eq!(DEFAULT_DEV_GRANT_COOLDOWN_SECONDS, 60);
    assert_eq!(MAX_DEV_GRANT_COOLDOWN_SECONDS, 300);
    assert_eq!(HARD_MAX_SSH_COMMANDS, 5);
    assert_eq!(HARD_MAX_SSH_TOTAL_CHARS, 1_000);
    assert_eq!(HARD_MAX_DEV_SSH_COMMANDS, 10);
    assert_eq!(HARD_MAX_DEV_SSH_TOTAL_CHARS, 1_500);
    assert_eq!(MAX_CONFIG_FILE_BYTES, 262_144);

    assert_eq!(critical_approval_timeout(0), 120);
    assert_eq!(critical_approval_timeout(5), 120);
    assert_eq!(critical_approval_timeout(59), 120);
    assert_eq!(critical_approval_timeout(60), 120);
    assert_eq!(critical_approval_timeout(61), 122);
    assert_eq!(critical_approval_timeout(120), 240);
    assert_eq!(critical_approval_timeout(300), 600);
    assert_eq!(critical_approval_timeout(301), 600);
    assert_eq!(critical_approval_timeout(u64::MAX), 600);
}

#[test]
fn access_kind_and_environment_serde_ordering_and_helpers() -> TestResult {
    assert_eq!(AccessKind::Read.as_str(), "read");
    assert_eq!(AccessKind::Write.as_str(), "write");
    assert_eq!(serde_json::to_string(&AccessKind::Read)?, "\"read\"");
    assert_eq!(serde_json::to_string(&AccessKind::Write)?, "\"write\"");
    assert_eq!(
        serde_json::from_str::<AccessKind>("\"read\"")?,
        AccessKind::Read
    );
    assert_eq!(
        serde_json::from_str::<AccessKind>("\"write\"")?,
        AccessKind::Write
    );

    assert_eq!(Environment::Dev.as_str(), "dev");
    assert_eq!(Environment::Staging.as_str(), "staging");
    assert_eq!(Environment::Prod.as_str(), "prod");
    assert!(!Environment::Dev.is_prod());
    assert!(!Environment::Staging.is_prod());
    assert!(Environment::Prod.is_prod());
    assert!(Environment::Dev < Environment::Staging);
    assert!(Environment::Staging < Environment::Prod);
    assert_eq!(serde_json::to_string(&Environment::Dev)?, "\"dev\"");
    assert_eq!(
        serde_json::to_string(&Environment::Staging)?,
        "\"staging\""
    );
    assert_eq!(serde_json::to_string(&Environment::Prod)?, "\"prod\"");
    Ok(())
}

#[test]
fn default_config_matches_empty_toml_and_roundtrips() -> TestResult {
    let default_cfg = MaloConfig::default();
    let parsed_empty = MaloConfig::from_toml_str("")?;
    assert_eq!(parsed_empty, default_cfg);

    assert_eq!(default_cfg.schema_version, SCHEMA_VERSION);
    assert_eq!(default_cfg.security_level, SecurityLevel::Portable);
    assert!(default_cfg.guard.enabled);
    assert!(default_cfg.guard.notify_before_popup);
    assert_eq!(default_cfg.guard.timeout_seconds, 120);
    assert_eq!(default_cfg.guard.allow_ttl_seconds, 300);
    assert!(default_cfg.guard.exclusions.is_empty());
    assert!(default_cfg.guard.protected_dirs.is_empty());
    assert_eq!(default_cfg.guard.protected_files, default_file_rules());

    assert_eq!(default_cfg.ssh.max_commands, HARD_MAX_SSH_COMMANDS);
    assert_eq!(default_cfg.ssh.max_total_chars, HARD_MAX_SSH_TOTAL_CHARS);
    assert_eq!(default_cfg.ssh.dev_max_commands, HARD_MAX_DEV_SSH_COMMANDS);
    assert_eq!(
        default_cfg.ssh.dev_max_total_chars,
        HARD_MAX_DEV_SSH_TOTAL_CHARS
    );
    assert_eq!(
        default_cfg.ssh.dev_grant_cooldown_seconds,
        DEFAULT_DEV_GRANT_COOLDOWN_SECONDS
    );
    assert!(!default_cfg.ssh.allow_prod_readonly);
    assert!(!default_cfg.ssh.allow_prod_approved);
    assert!(!default_cfg.ssh.allow_raw_approved);
    assert_eq!(
        default_cfg.ssh.prod_readonly_allowlist,
        vec![
            "uptime".to_owned(),
            "df -h".to_owned(),
            "uname -a".to_owned(),
        ]
    );
    assert!(default_cfg.ssh.hosts.is_empty());

    assert!(!default_cfg.sudo.allow_sudo_approved);
    assert_eq!(default_cfg.sudo.password_secret, None);

    let encoded = default_cfg.to_toml_string()?;
    assert_eq!(MaloConfig::from_toml_str(&encoded)?, default_cfg);
    Ok(())
}

#[test]
fn intentional_opt_in_flags_and_dev_batch_ceilings_locked() -> TestResult {
    let raw = r#"
schema_version = 1
security_level = 2

[ssh]
max_commands = 3
max_total_chars = 500
dev_max_commands = 9
dev_max_total_chars = 1400
dev_grant_cooldown_seconds = 15
allow_prod_readonly = true
allow_prod_approved = true
allow_raw_approved = true

[sudo]
allow_sudo_approved = true
password_secret = "ssh-dev-api"
"#;
    let cfg = MaloConfig::from_toml_str(raw)?;
    assert_eq!(cfg.security_level, SecurityLevel::Hardened);
    assert!(cfg.ssh.allow_prod_readonly);
    assert!(cfg.ssh.allow_prod_approved);
    assert!(cfg.ssh.allow_raw_approved);
    assert!(cfg.sudo.allow_sudo_approved);
    assert_eq!(cfg.sudo.password_secret.as_deref(), Some("ssh-dev-api"));

    assert_eq!(cfg.ssh.effective_max_commands(Environment::Dev), 9);
    assert_eq!(cfg.ssh.effective_max_commands(Environment::Staging), 3);
    assert_eq!(cfg.ssh.effective_max_commands(Environment::Prod), 3);
    assert_eq!(cfg.ssh.effective_max_total_chars(Environment::Dev), 1_400);
    assert_eq!(cfg.ssh.effective_max_total_chars(Environment::Staging), 500);
    assert_eq!(cfg.ssh.effective_max_total_chars(Environment::Prod), 500);

    let encoded = cfg.to_toml_string()?;
    assert_eq!(MaloConfig::from_toml_str(&encoded)?, cfg);
    Ok(())
}

#[test]
fn ssh_host_simple_and_optional_field_skip_serializing() -> TestResult {
    let host = SshHost::simple(
        "dev-box".to_owned(),
        Environment::Dev,
        "deploy@dev.example.invalid".to_owned(),
    );
    assert!(host.tags.is_empty());
    assert!(host.description.is_empty());
    assert_eq!(host.jump_host, None);
    assert_eq!(host.identity_file, None);
    assert_eq!(host.password_secret, None);

    let host_json = serde_json::to_value(&host)?;
    let host_obj = host_json
        .as_object()
        .ok_or("serialized SshHost must be a JSON object")?;
    assert_eq!(host_obj.len(), 3);
    assert!(host_obj.contains_key("alias"));
    assert!(host_obj.contains_key("environment"));
    assert!(host_obj.contains_key("target"));
    for omitted in [
        "tags",
        "description",
        "jump_host",
        "identity_file",
        "password_secret",
    ] {
        assert!(!host_obj.contains_key(omitted), "unexpected key {omitted}");
    }

    let sudo_json = serde_json::to_value(SudoConfig::default())?;
    let sudo_obj = sudo_json
        .as_object()
        .ok_or("serialized SudoConfig must be a JSON object")?;
    assert_eq!(sudo_obj.get("allow_sudo_approved"), Some(&serde_json::json!(false)));
    assert!(!sudo_obj.contains_key("password_secret"));
    Ok(())
}

#[test]
fn deny_unknown_fields_on_all_config_structs() {
    assert!(toml::from_str::<MaloConfig>("unknown = true").is_err());
    assert!(toml::from_str::<SudoConfig>("unknown = true").is_err());
    assert!(toml::from_str::<GuardConfig>("unknown = true").is_err());
    assert!(toml::from_str::<DirRule>("path = \"./a\"\nunknown = true").is_err());
    assert!(toml::from_str::<FileRule>("glob = \"**/.env\"\nunknown = true").is_err());
    assert!(toml::from_str::<SshConfig>("unknown = true").is_err());
    assert!(
        toml::from_str::<SshHost>(
            "alias = \"dev\"\nenvironment = \"dev\"\ntarget = \"h\"\nunknown = true"
        )
        .is_err()
    );
}

#[test]
fn rule_defaults_and_default_file_rules_inventory() -> TestResult {
    let dir_rule: DirRule = toml::from_str("path = \"./secrets\"")?;
    assert_eq!(dir_rule.actions, vec![AccessKind::Read, AccessKind::Write]);
    assert!(dir_rule.strict);
    assert!(dir_rule.label.is_empty());

    let file_rule: FileRule = toml::from_str("glob = \"**/.env\"")?;
    assert_eq!(file_rule.actions, vec![AccessKind::Read, AccessKind::Write]);
    assert!(file_rule.strict);
    assert!(file_rule.label.is_empty());

    let rules = default_file_rules();
    let expected_globs = [
        "**/.env",
        "**/.env.*",
        "**/.envrc",
        "**/site_config.json",
        "**/.ssh/id_*",
        "**/.ssh/authorized_keys",
        "**/.ssh/config",
        "**/*.pem",
        "**/*.key",
        "**/.aws/credentials",
        "**/.kube/config",
        "**/.docker/config.json",
        "**/.netrc",
        "**/.npmrc",
        "**/.pypirc",
        "**/.git-credentials",
        "**/.config/gh/hosts.yml",
        "**/vault.enc.json",
        "**/vault.key",
    ];
    assert_eq!(rules.len(), expected_globs.len());
    for (rule, expected_glob) in rules.iter().zip(expected_globs) {
        assert_eq!(rule.glob, expected_glob);
        assert_eq!(rule.actions, vec![AccessKind::Read, AccessKind::Write]);
        assert!(rule.strict);
        assert!(!rule.label.is_empty());
    }
    Ok(())
}

#[test]
fn overly_broad_exclusion_and_normalized_prefix_contract() {
    let oversized = format!("/{}", "a".repeat(4_096));
    let rejected_linux = [
        "/",
        "~",
        "**",
        "*",
        ".",
        "..",
        "~/secrets",
        "~\\secrets",
        "/tmp/a*",
        "/tmp/a?",
        "/tmp/[a]",
        "/tmp/a]b",
        "",
        "   ",
        "/tmp/\0a",
        oversized.as_str(),
        "/home",
        "/home/",
        "/HOME",
        "/users",
        "/root",
        "/etc",
        "/var",
        "/usr",
        "/private",
        "/private/etc",
        "/private/var",
        "/private/tmp",
        "../outside",
        "a/../../b",
    ];
    for excl in rejected_linux {
        assert!(
            is_overly_broad_exclusion(excl, OsPathFlavor::Linux),
            "expected Linux rejection for {excl:?}"
        );
    }

    for excl in [
        r"C:\",
        "C:/",
        "C:",
        r"D:\",
        "//?/C:/",
        r"C:\Users",
        r"C:\Users\",
        r"C:\Users\..\Users",
    ] {
        assert!(
            is_overly_broad_exclusion(excl, OsPathFlavor::Windows),
            "expected Windows rejection for {excl:?}"
        );
    }

    assert!(is_overly_broad_normalized_prefix("c:/", OsPathFlavor::Linux));
    assert!(is_overly_broad_normalized_prefix("d:/", OsPathFlavor::MacOs));
    assert!(!is_overly_broad_exclusion("c:/", OsPathFlavor::Linux));

    assert!(!is_overly_broad_exclusion(
        "/home/alice/project/target",
        OsPathFlavor::Linux
    ));
    assert!(!is_overly_broad_exclusion("./target", OsPathFlavor::Linux));
    assert!(!is_overly_broad_exclusion(
        r"C:\work\project\target",
        OsPathFlavor::Windows
    ));
}

#[test]
fn overly_broad_file_glob_and_forbidden_protected_dir_via_validate() {
    for broad_glob in [
        "**",
        "*",
        "**/*",
        "**/.*",
        "**/*.*",
        "**/?*",
        "/*/*",
        "\\",
        "/",
        "  **/*  ",
        "**/{*.txt,*.dat}",
        "**/*[!0-9]",
        "",
    ] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_files = vec![FileRule {
            glob: broad_glob.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(
            cfg.validate(OsPathFlavor::Linux).is_err(),
            "expected broad glob rejection for {broad_glob:?}"
        );
    }

    for valid_glob in ["**/.env", "**/*.pem"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_files = vec![FileRule {
            glob: valid_glob.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(
            cfg.validate(OsPathFlavor::Linux).is_ok(),
            "expected glob acceptance for {valid_glob:?}"
        );
    }

    for forbidden_dir in [
        "/",
        "/etc",
        "/ETC",
        "/usr",
        "/var",
        "/home",
        "/home/.",
        "/users",
        "/private",
        "/private/etc",
        "/private/var",
        "/proc",
        "/sys",
        "/dev",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
    ] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs = vec![DirRule {
            path: forbidden_dir.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(
            cfg.validate(OsPathFlavor::Linux).is_err(),
            "expected forbidden dir rejection for {forbidden_dir:?}"
        );
    }

    for forbidden_win_dir in [r"C:\", "D:/", r"C:\Windows", r"C:\Users", "//?/C:/Windows"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs = vec![DirRule {
            path: forbidden_win_dir.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(
            cfg.validate(OsPathFlavor::Windows).is_err(),
            "expected forbidden Windows dir rejection for {forbidden_win_dir:?}"
        );
    }

    let mut valid_linux = MaloConfig::default();
    valid_linux.guard.protected_dirs = vec![
        DirRule {
            path: "/opt/app/secrets".to_owned(),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: String::new(),
        },
        DirRule {
            path: "./secrets".to_owned(),
            actions: vec![AccessKind::Write],
            strict: false,
            label: "local".to_owned(),
        },
    ];
    assert!(valid_linux.validate(OsPathFlavor::Linux).is_ok());

    let mut valid_win = MaloConfig::default();
    valid_win.guard.protected_dirs = vec![DirRule {
        path: r"C:\app\secrets".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    }];
    assert!(valid_win.validate(OsPathFlavor::Windows).is_ok());
}
