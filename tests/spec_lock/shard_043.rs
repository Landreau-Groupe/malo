use malo_core::config::{HARD_MAX_SSH_TOTAL_CHARS, SudoConfig};
use malo_core::error::MaloError;
use malo_core::sudo::validate_sudo_argv;

fn enabled_cfg() -> SudoConfig {
    SudoConfig {
        allow_sudo_approved: true,
        password_secret: Some("sudo-local".to_owned()),
    }
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_owned()).collect()
}

fn policy_msg(res: malo_core::error::Result<String>) -> String {
    match res {
        Err(MaloError::Policy(msg)) => msg,
        other => panic!("expected Err(MaloError::Policy(_)), got {other:?}"),
    }
}

#[test]
fn disabled_by_default_blocks_before_argv_checks() {
    let default_cfg = SudoConfig::default();
    assert!(!default_cfg.allow_sudo_approved);
    assert!(default_cfg.password_secret.is_none());

    let expected = "`malo sudo exec` est désactivé par défaut. Pour l'autoriser avec fenêtre critique (timer doublé, sans TTL), activez `[sudo] allow_sudo_approved = true` et `password_secret = \"<nom-secret-vault>\"` dans `malo.toml` (ou via `malo gui > Paramètres`).";

    for argv in [
        s(&["systemctl", "status"]),
        Vec::new(),
        s(&[""]),
        s(&["echo", "\u{0000}"]),
    ] {
        assert_eq!(policy_msg(validate_sudo_argv(&default_cfg, &argv)), expected);
    }

    let secret_only_cfg = SudoConfig {
        allow_sudo_approved: false,
        password_secret: Some("sudo-local".to_owned()),
    };
    assert_eq!(
        policy_msg(validate_sudo_argv(
            &secret_only_cfg,
            &s(&["systemctl", "status"])
        )),
        expected
    );
}

#[test]
fn enabled_without_password_secret_passes_pure_argv_filter() {
    let cfg = SudoConfig {
        allow_sudo_approved: true,
        password_secret: None,
    };
    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["systemctl", "status"])).unwrap(),
        "systemctl status"
    );
}

#[test]
fn rejects_empty_argv_and_enforces_total_bytes_limit() {
    let cfg = enabled_cfg();
    assert_eq!(policy_msg(validate_sudo_argv(&cfg, &[])), "commande sudo vide");

    let exact_single = vec!["a".repeat(HARD_MAX_SSH_TOTAL_CHARS)];
    assert_eq!(
        validate_sudo_argv(&cfg, &exact_single).unwrap().len(),
        HARD_MAX_SSH_TOTAL_CHARS
    );

    let exact_two = vec!["a".repeat(500), "b".repeat(500)];
    let preview = validate_sudo_argv(&cfg, &exact_two).unwrap();
    assert_eq!(preview.len(), HARD_MAX_SSH_TOTAL_CHARS + 1);

    let over_single = vec!["a".repeat(HARD_MAX_SSH_TOTAL_CHARS + 1)];
    assert_eq!(
        policy_msg(validate_sudo_argv(&cfg, &over_single)),
        format!(
            "commande sudo trop longue ({} > plafond {HARD_MAX_SSH_TOTAL_CHARS})",
            HARD_MAX_SSH_TOTAL_CHARS + 1
        )
    );

    let over_two = vec!["a".repeat(500), "b".repeat(501)];
    assert_eq!(
        policy_msg(validate_sudo_argv(&cfg, &over_two)),
        format!(
            "commande sudo trop longue ({} > plafond {HARD_MAX_SSH_TOTAL_CHARS})",
            HARD_MAX_SSH_TOTAL_CHARS + 1
        )
    );

    // Length check precedes printable-ASCII validation (501 * 2 UTF-8 bytes = 1002).
    let over_utf8 = vec!["é".repeat(501)];
    assert_eq!(
        policy_msg(validate_sudo_argv(&cfg, &over_utf8)),
        format!("commande sudo trop longue (1002 > plafond {HARD_MAX_SSH_TOTAL_CHARS})")
    );
}

#[test]
fn rejects_empty_arg_controls_and_non_ascii_fail_closed() {
    let cfg = enabled_cfg();
    let expected = "argument sudo vide ou non ASCII imprimable refusé (fail-closed)";
    for bad in [
        &[""][..],
        &["ls", ""][..],
        &["echo", "a\nb"][..],
        &["echo", "a\rb"][..],
        &["echo", "a\tb"][..],
        &["echo", "a\0b"][..],
        &["echo", "\u{001b}[31mred"][..],
        &["echo", "\u{007f}"][..],
        &["echo", "café"][..],
        &["echo", "\u{202e}id"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "unexpected result for {bad:?}"
        );
    }

    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["echo", "hello world ~"])).unwrap(),
        "echo \"hello world ~\""
    );
}

#[test]
fn rejects_flag_or_assignment_as_first_argv_element() {
    let cfg = enabled_cfg();
    let expected = "exécutable sudo invalide (drapeau ou affectation interdit en tête)";
    for bad in [
        &["-i"][..],
        &["--version"][..],
        &["VAR=1", "id"][..],
        &["/usr/bin/a=b"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "unexpected result for {bad:?}"
        );
    }

    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["systemctl", "set-environment", "FOO=bar"])).unwrap(),
        "systemctl set-environment FOO=bar"
    );
}

#[test]
fn blocks_all_listed_sudo_commands_case_and_path_insensitively() {
    let cfg = enabled_cfg();
    const BLOCKED: &[&str] = &[
        "sh",
        "rbash",
        "bash",
        "zsh",
        "dash",
        "ash",
        "fish",
        "ksh",
        "mksh",
        "csh",
        "tcsh",
        "env",
        "eval",
        "exec",
        "xargs",
        "parallel",
        "timeout",
        "nohup",
        "setsid",
        "chroot",
        "nsenter",
        "unshare",
        "systemd-run",
        "sudo",
        "su",
        "pkexec",
        "doas",
        "runuser",
        "run0",
        "visudo",
        "passwd",
        "chpasswd",
        "usermod",
        "base64",
        "base32",
        "basenc",
        "xxd",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ssh",
        "scp",
        "sftp",
        "crontab",
        "at",
        "dd",
        "fdisk",
        "parted",
        "wipefs",
        "shred",
        "vi",
        "vim",
        "nvim",
        "nano",
        "emacs",
        "less",
        "more",
        "ed",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "expect",
    ];

    for cmd in BLOCKED {
        let expected = format!(
            "commande '{cmd}' interdite avec `malo sudo exec` (shell, interpréteur, élévation chaînée ou commande disque destructive)"
        );
        let upper = cmd.to_ascii_uppercase();
        let unix_path = format!("/usr/bin/{upper}");
        let win_path = format!("C:\\Windows\\System32\\{cmd}");

        for candidate in [*cmd, upper.as_str(), unix_path.as_str(), win_path.as_str()] {
            assert_eq!(
                policy_msg(validate_sudo_argv(&cfg, &s(&[candidate]))),
                expected,
                "failed to block {candidate:?}"
            );
        }
    }
}

#[test]
fn blocks_versioned_prefixes_and_allows_unrelated_lookalikes() {
    let cfg = enabled_cfg();
    for (bin, expected_base) in [
        ("python", "python"),
        ("python3", "python3"),
        ("python3.12", "python3.12"),
        ("python-config", "python-config"),
        ("/usr/bin/PYPY3", "pypy3"),
        ("perl5.38", "perl5.38"),
        ("ruby3.2", "ruby3.2"),
        ("php8.3", "php8.3"),
        ("lua5.4", "lua5.4"),
        ("node20", "node20"),
        ("nodejs18", "nodejs18"),
        ("deno2", "deno2"),
        ("bun1", "bun1"),
        ("mkfs.ext4", "mkfs.ext4"),
        ("mkfs.xfs", "mkfs.xfs"),
        ("bash5", "bash5"),
        ("bash-static", "bash-static"),
        ("sh.distrib", "sh.distrib"),
        ("zsh5", "zsh5"),
        ("ksh93", "ksh93"),
        ("busybox.static", "busybox.static"),
        ("nc.openbsd", "nc.openbsd"),
        ("ncat-ssl", "ncat-ssl"),
        ("bash.exe", "bash.exe"),
        ("sh.exe", "sh.exe"),
        ("python.exe", "python.exe"),
    ] {
        let expected = format!(
            "commande '{expected_base}' interdite avec `malo sudo exec` (shell, interpréteur, élévation chaînée ou commande disque destructive)"
        );
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(&[bin]))),
            expected,
            "prefix rule must block {bin:?}"
        );
    }

    for allowed in [
        &["sha256sum", "/etc/hosts"][..],
        &["shellcheck", "script.sh"][..],
        &["sshd", "-t"][..],
        &["ncdu", "/var/log"][..],
        &["nodetool", "status"][..],
        &["phpstorm", "--version"][..],
        &["systemctl", "restart", "malo-guard.service"][..],
        &["apt-get", "update"][..],
        &["ls", "-la", "/var/lib/malo"][..],
        &[
            "install",
            "-o",
            "root",
            "-g",
            "root",
            "-m",
            "0755",
            "/home/u/.local/bin/malo",
            "/usr/local/bin/malo",
        ][..],
    ] {
        assert!(
            validate_sudo_argv(&cfg, &s(allowed)).is_ok(),
            "unexpected rejection for {allowed:?}"
        );
    }
}

#[test]
fn blocks_git_exec_overrides_and_allows_safe_git() {
    let cfg = enabled_cfg();
    let expected = "option ou sous-commande git dangereuse interdite avec `malo sudo exec`";
    for bad in [
        &["git", "-c", "core.pager=id", "status"][..],
        &["/usr/bin/GIT", "-C", "/repo", "status"][..],
        &["git", "config", "--list"][..],
        &["git", "rebase", "-x", "id", "HEAD~1"][..],
        &["git", "--exec-path=/tmp", "status"][..],
        &["git", "clone", "ext::sh -c id", "/tmp/r"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "git rule must block {bad:?}"
        );
    }

    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["git", "status"])).unwrap(),
        "git status"
    );
    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["git", "log", "-n", "5"])).unwrap(),
        "git log -n 5"
    );
}

#[test]
fn blocks_find_exec_and_delete_flags_and_allows_search_only_find() {
    let cfg = enabled_cfg();
    let expected = "`find` avec `-exec`/`-delete` interdit avec `malo sudo exec`";
    for bad in [
        &["find", "/tmp", "-exec", "id", ";"][..],
        &["find", "/tmp", "-execdir", "id", ";"][..],
        &["find", "/tmp", "-ok", "id", ";"][..],
        &["find", "/tmp", "-okdir", "id", ";"][..],
        &["/usr/bin/FIND", "/tmp", "-delete"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "find rule must block {bad:?}"
        );
    }

    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["find", "/var/log", "-name", "*.log"])).unwrap(),
        "find /var/log -name *.log"
    );
}

#[test]
fn blocks_sensitive_sudo_targets_and_allows_benign_lookalikes() {
    let cfg = enabled_cfg();
    let expected = "cible sensible (sudoers, shadow, .env, clés SSH, coffre, .git-credentials) interdite avec `malo sudo exec`";
    for bad in [
        &["cat", "/etc/sudoers"][..],
        &["cat", "/etc/sudoers.d/local"][..],
        &["cat", "/etc/SHADOW"][..],
        &["cat", "/etc/gshadow"][..],
        &["cat", "/home/u/.local/state/malo/vault.key"][..],
        &["cat", "/home/u/.local/state/malo/vault.enc.json"][..],
        &["cat", "/home/u/.ssh/id_ed25519"][..],
        &["cat", "/home/u/.ssh/authorized_keys"][..],
        &["cat", "C:\\Users\\u\\.ssh\\id_rsa"][..],
        &["cat", "/home/u/.git-credentials"][..],
        &["cat", "/home/u/.env"][..],
        &["cat", ".env"][..],
        &["cat", ".env.production"][..],
        &["cat", "/srv/app/.env.local"][..],
        &["cat", "--file=/etc/sudoers"][..],
        &["cat", "/srv/app/dir/../.env"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "sensitive-target rule must block {bad:?}"
        );
    }

    assert!(validate_sudo_argv(&cfg, &s(&["cat", "/etc/hosts"])).is_ok());
    assert!(validate_sudo_argv(&cfg, &s(&["ls", "/srv/app/config.env"])).is_ok());
}

#[test]
fn blocks_catastrophic_root_targets_only_for_rm_chmod_chown() {
    let cfg = enabled_cfg();
    let expected = "opération destructive/recursive sur `/`, `/*`, `/home`, `/root` ou `~` interdite";
    for bad in [
        &["rm", "-rf", "/"][..],
        &["rm", "-rf", "--", "/"][..],
        &["rm", "-rf", "/*"][..],
        &["rm", "-rf", "~"][..],
        &["rm", "-rf", "~/"][..],
        &["rm", "-rf", "/home"][..],
        &["rm", "-rf", "/home/"][..],
        &["rm", "-rf", "/home//"][..],
        &["rm", "-rf", "/root"][..],
        &["rm", "-rf", "/root/"][..],
        &["chmod", "-R", "777", "/"][..],
        &["chown", "-R", "nobody:nobody", "/root"][..],
    ] {
        assert_eq!(
            policy_msg(validate_sudo_argv(&cfg, &s(bad))),
            expected,
            "catastrophic-root rule must block {bad:?}"
        );
    }

    assert!(validate_sudo_argv(&cfg, &s(&["ls", "-la", "/"])).is_ok());
    assert!(validate_sudo_argv(&cfg, &s(&["stat", "/home"])).is_ok());
    assert!(validate_sudo_argv(&cfg, &s(&["rm", "-rf", "/tmp/malo-build"])).is_ok());
    assert!(validate_sudo_argv(&cfg, &s(&["chmod", "0755", "/home/u/app"])).is_ok());
}

#[test]
fn formats_command_preview_with_vault_quoting_rules() {
    let cfg = enabled_cfg();
    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["echo", "hello world"])).unwrap(),
        r#"echo "hello world""#
    );
    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["echo", "it's"])).unwrap(),
        r#"echo "it's""#
    );
    assert_eq!(
        validate_sudo_argv(&cfg, &s(&["echo", r#"a"b\c"#])).unwrap(),
        r#"echo "a\"b\\c""#
    );

    // Total raw arg length is 504 (<= 1000), while escaped preview length is 1007.
    let quotes_arg = vec!["echo".to_owned(), "\"".repeat(500)];
    let preview = validate_sudo_argv(&cfg, &quotes_arg).unwrap();
    assert_eq!(preview.len(), 1007);
}
