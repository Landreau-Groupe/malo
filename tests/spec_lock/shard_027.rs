use crate::common::TestResult;
use malo_core::config::{
    AccessKind, DirRule, Environment, FileRule, MAX_CONFIG_FILE_BYTES, MaloConfig, SshHost,
    build_ssh_target_from_parts, default_ssh_password_secret_name, validate_ssh_alias,
    validate_ssh_identity_file, validate_ssh_jump_host, validate_ssh_tag, validate_ssh_target,
};
use malo_core::error::MaloError;
use malo_core::paths::OsPathFlavor;

#[test]
fn from_toml_str_empty_yields_default_and_roundtrips() -> TestResult {
    let cfg = MaloConfig::from_toml_str("")?;
    assert_eq!(cfg, MaloConfig::default());

    let serialized = cfg.to_toml_string()?;
    let roundtripped = MaloConfig::from_toml_str(&serialized)?;
    assert_eq!(roundtripped, cfg);
    Ok(())
}

#[test]
fn load_from_path_nominal_and_size_and_dir_rejections() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cfg_path = dir.path().join("malo.toml");

    let prefix = "schema_version = 1\n# ";
    let max_len = usize::try_from(MAX_CONFIG_FILE_BYTES)?;
    let exact = format!("{prefix}{}", "a".repeat(max_len - prefix.len()));
    assert_eq!(exact.len(), max_len);
    std::fs::write(&cfg_path, &exact)?;
    let loaded = MaloConfig::load_from_path(&cfg_path)?;
    assert_eq!(loaded, MaloConfig::default());

    let too_large = format!("{exact}a");
    std::fs::write(&cfg_path, &too_large)?;
    let err = MaloConfig::load_from_path(&cfg_path)
        .err()
        .ok_or("expected oversized config error")?;
    assert!(matches!(err, MaloError::Config(_)), "unexpected error: {err}");

    let dir_err = MaloConfig::load_from_path(dir.path())
        .err()
        .ok_or("expected directory rejection")?;
    assert!(
        matches!(dir_err, MaloError::Config(_)),
        "unexpected error: {dir_err}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn load_from_path_rejects_symlink() -> TestResult {
    let dir = tempfile::tempdir()?;
    let real_path = dir.path().join("real.toml");
    let link_path = dir.path().join("link.toml");
    std::fs::write(&real_path, "schema_version = 1\n")?;
    std::os::unix::fs::symlink(&real_path, &link_path)?;

    let err = MaloConfig::load_from_path(&link_path)
        .err()
        .ok_or("expected symlink rejection")?;
    assert!(
        matches!(err, MaloError::SymlinkRejected(ref p) if p == &link_path),
        "unexpected error: {err}"
    );
    Ok(())
}

#[test]
fn validate_schema_version_and_guard_bounds() {
    for bad_ver in [0, 2] {
        let mut cfg = MaloConfig::default();
        cfg.schema_version = bad_ver;
        assert!(matches!(
            cfg.validate(OsPathFlavor::Linux),
            Err(MaloError::Config(_))
        ));
    }

    for bad_timeout in [4, 301] {
        let mut cfg = MaloConfig::default();
        cfg.guard.timeout_seconds = bad_timeout;
        assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    }
    for ok_timeout in [5, 300] {
        let mut cfg = MaloConfig::default();
        cfg.guard.timeout_seconds = ok_timeout;
        assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    }

    for ok_ttl in [0, 900] {
        let mut cfg = MaloConfig::default();
        cfg.guard.allow_ttl_seconds = ok_ttl;
        assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    }
    let mut cfg = MaloConfig::default();
    cfg.guard.allow_ttl_seconds = 901;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());

    let mut cfg_dirs = MaloConfig::default();
    cfg_dirs.guard.protected_dirs = (0..256)
        .map(|i| DirRule {
            path: format!("/tmp/dir_{i}"),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        })
        .collect();
    assert!(cfg_dirs.validate(OsPathFlavor::Linux).is_ok());
    cfg_dirs.guard.protected_dirs.push(DirRule {
        path: "/tmp/dir_256".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    });
    assert!(cfg_dirs.validate(OsPathFlavor::Linux).is_err());

    let mut cfg_files = MaloConfig::default();
    cfg_files.guard.protected_files = (0..256)
        .map(|i| FileRule {
            glob: format!("**/.secret_{i}"),
            actions: vec![AccessKind::Read, AccessKind::Write],
            strict: true,
            label: String::new(),
        })
        .collect();
    assert!(cfg_files.validate(OsPathFlavor::Linux).is_ok());
    cfg_files.guard.protected_files.push(FileRule {
        glob: "**/.secret_256".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    });
    assert!(cfg_files.validate(OsPathFlavor::Linux).is_err());

    let mut cfg_excl = MaloConfig::default();
    cfg_excl.guard.exclusions = (0..128).map(|i| format!("/tmp/excl_{i}")).collect();
    assert!(cfg_excl.validate(OsPathFlavor::Linux).is_ok());
    cfg_excl.guard.exclusions.push("/tmp/excl_128".to_owned());
    assert!(cfg_excl.validate(OsPathFlavor::Linux).is_err());
}

#[test]
fn validate_guard_dirs_files_and_exclusions_policies() {
    for bad_tilde in ["~", "~/secrets", r"~\secrets", "  ~/secrets"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: bad_tilde.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        });
        assert!(cfg.validate(OsPathFlavor::Linux).is_err());

        let mut excl_cfg = MaloConfig::default();
        excl_cfg.guard.exclusions.push(bad_tilde.to_owned());
        assert!(excl_cfg.validate(OsPathFlavor::Linux).is_err());
    }

    for bad_dir in ["/", "/etc", "/home"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: bad_dir.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        });
        assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    }
    let mut win_cfg = MaloConfig::default();
    win_cfg.guard.protected_dirs.push(DirRule {
        path: r"C:\".to_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: String::new(),
    });
    assert!(win_cfg.validate(OsPathFlavor::Windows).is_err());

    let mut empty_dir_actions = MaloConfig::default();
    empty_dir_actions.guard.protected_dirs.push(DirRule {
        path: "./secrets".to_owned(),
        actions: Vec::new(),
        strict: true,
        label: String::new(),
    });
    assert!(empty_dir_actions.validate(OsPathFlavor::Linux).is_err());

    for bad_glob in ["", "a\0b", "*", "**", "**/*", "[unclosed"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_files = vec![FileRule {
            glob: bad_glob.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: String::new(),
        }];
        assert!(cfg.validate(OsPathFlavor::Linux).is_err(), "glob: {bad_glob}");
    }
    let mut empty_file_actions = MaloConfig::default();
    empty_file_actions.guard.protected_files = vec![FileRule {
        glob: "**/.env".to_owned(),
        actions: Vec::new(),
        strict: true,
        label: String::new(),
    }];
    assert!(empty_file_actions.validate(OsPathFlavor::Linux).is_err());

    for bad_excl in ["/etc", "/private/tmp", "*.log"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.exclusions.push(bad_excl.to_owned());
        assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    }

    let mut ok_cfg = MaloConfig::default();
    ok_cfg.guard.protected_dirs.push(DirRule {
        path: "./secrets".to_owned(),
        actions: vec![AccessKind::Read, AccessKind::Write],
        strict: true,
        label: "local".to_owned(),
    });
    ok_cfg.guard.exclusions.push("/tmp/my-cache".to_owned());
    assert!(ok_cfg.validate(OsPathFlavor::Linux).is_ok());
}

#[test]
fn validate_ssh_limits_exact_boundaries() {
    for (bad, ok_low, ok_high, bad_high) in [
        (0_usize, 1_usize, 5_usize, 6_usize),
        (0, 1, 1_000, 1_001),
    ] {
        let mut cfg = MaloConfig::default();
        if ok_high == 5 {
            cfg.ssh.max_commands = bad;
            assert!(cfg.validate(OsPathFlavor::Linux).is_err());
            cfg.ssh.max_commands = ok_low;
            assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
            cfg.ssh.max_commands = ok_high;
            assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
            cfg.ssh.max_commands = bad_high;
            assert!(cfg.validate(OsPathFlavor::Linux).is_err());
        } else {
            cfg.ssh.max_total_chars = bad;
            assert!(cfg.validate(OsPathFlavor::Linux).is_err());
            cfg.ssh.max_total_chars = ok_low;
            assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
            cfg.ssh.max_total_chars = ok_high;
            assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
            cfg.ssh.max_total_chars = bad_high;
            assert!(cfg.validate(OsPathFlavor::Linux).is_err());
        }
    }

    let mut cfg = MaloConfig::default();
    cfg.ssh.dev_max_commands = 0;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    cfg.ssh.dev_max_commands = 1;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_max_commands = 10;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_max_commands = 11;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());

    let mut cfg = MaloConfig::default();
    cfg.ssh.dev_max_total_chars = 0;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    cfg.ssh.dev_max_total_chars = 1;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_max_total_chars = 1_500;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_max_total_chars = 1_501;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());

    let mut cfg = MaloConfig::default();
    cfg.ssh.dev_grant_cooldown_seconds = 14;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    cfg.ssh.dev_grant_cooldown_seconds = 15;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_grant_cooldown_seconds = 300;
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());
    cfg.ssh.dev_grant_cooldown_seconds = 301;
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
}

#[test]
fn validate_ssh_opt_ins_hosts_and_allowlist() {
    let mut cfg = MaloConfig::default();
    cfg.ssh.allow_prod_readonly = true;
    cfg.ssh.allow_prod_approved = true;
    cfg.ssh.allow_raw_approved = true;
    cfg.sudo.allow_sudo_approved = true;
    cfg.sudo.password_secret = Some("sudo-pass".to_owned());
    cfg.ssh.prod_readonly_allowlist.clear();
    assert!(cfg.validate(OsPathFlavor::Linux).is_ok());

    cfg.sudo.password_secret = Some("-invalid".to_owned());
    assert!(cfg.validate(OsPathFlavor::Linux).is_err());
    cfg.sudo.password_secret = None;

    let mut dup = MaloConfig::default();
    dup.ssh.hosts.push(SshHost::simple(
        "dev-1".to_owned(),
        Environment::Dev,
        "dev@192.0.2.1".to_owned(),
    ));
    dup.ssh.hosts.push(SshHost::simple(
        "dev-1".to_owned(),
        Environment::Dev,
        "dev@192.0.2.2".to_owned(),
    ));
    assert!(dup.validate(OsPathFlavor::Linux).is_err());

    let mut many_hosts = MaloConfig::default();
    many_hosts.ssh.hosts = (0..256)
        .map(|i| SshHost::simple(format!("h-{i}"), Environment::Dev, "dev@192.0.2.1".to_owned()))
        .collect();
    assert!(many_hosts.validate(OsPathFlavor::Linux).is_ok());
    many_hosts.ssh.hosts.push(SshHost::simple(
        "h-256".to_owned(),
        Environment::Dev,
        "dev@192.0.2.1".to_owned(),
    ));
    assert!(many_hosts.validate(OsPathFlavor::Linux).is_err());

    let mut tags_cfg = MaloConfig::default();
    let mut h = SshHost::simple("dev-1".to_owned(), Environment::Dev, "dev@192.0.2.1".to_owned());
    h.tags = (0..16).map(|i| format!("t{i}")).collect();
    h.description = "a".repeat(256);
    tags_cfg.ssh.hosts.push(h);
    assert!(tags_cfg.validate(OsPathFlavor::Linux).is_ok());

    tags_cfg.ssh.hosts[0].tags.push("t16".to_owned());
    assert!(tags_cfg.validate(OsPathFlavor::Linux).is_err());
    tags_cfg.ssh.hosts[0].tags.pop();
    tags_cfg.ssh.hosts[0].description = "a".repeat(257);
    assert!(tags_cfg.validate(OsPathFlavor::Linux).is_err());

    let mut allow_cfg = MaloConfig::default();
    allow_cfg.ssh.prod_readonly_allowlist = vec!["uptime".to_owned(); 128];
    assert!(allow_cfg.validate(OsPathFlavor::Linux).is_ok());
    allow_cfg.ssh.prod_readonly_allowlist.push("uptime".to_owned());
    assert!(allow_cfg.validate(OsPathFlavor::Linux).is_err());

    for bad_cmd in ["uptime\n", "uptime; id", "mkdir /tmp/x", "rm -rf /tmp/x", "café"] {
        let mut c = MaloConfig::default();
        c.ssh.prod_readonly_allowlist = vec![bad_cmd.to_owned()];
        assert!(c.validate(OsPathFlavor::Linux).is_err(), "cmd: {bad_cmd}");
    }
}

#[test]
fn validate_ssh_alias_tag_jump_and_identity_contracts() {
    assert!(validate_ssh_alias("a._-1").is_ok());
    assert!(validate_ssh_alias(&"a".repeat(64)).is_ok());
    for bad in ["", "-a", "a..b", "a b", &"a".repeat(65)] {
        assert!(validate_ssh_alias(bad).is_err(), "alias: {bad}");
    }

    assert!(validate_ssh_tag("web._-1").is_ok());
    assert!(validate_ssh_tag(&"t".repeat(32)).is_ok());
    for bad in ["", "-web", "a/b", &"t".repeat(33)] {
        assert!(validate_ssh_tag(bad).is_err(), "tag: {bad}");
    }

    for ok_jump in ["b1", "b1, b2", "b1,b2,b3,b4,b5", "ops@[::1]:2222,b1"] {
        assert!(validate_ssh_jump_host(ok_jump).is_ok(), "jump: {ok_jump}");
    }
    for bad_jump in [
        "",
        "   ",
        "b1,b2,b3,b4,b5,b6",
        "a,,b",
        "a,",
        "a b",
        "a\nb",
        "a\u{202E}b",
        "-oProxyCommand=id",
        &"a".repeat(513),
    ] {
        assert!(validate_ssh_jump_host(bad_jump).is_err(), "jump: {bad_jump}");
    }

    assert!(validate_ssh_identity_file("/home/u/.ssh/id_ed25519").is_ok());
    assert!(validate_ssh_identity_file("~/.ssh/%h.key").is_ok());
    for bad_id in [
        "",
        "   ",
        "-oProxyCommand=id",
        "a\nb",
        "a\0b",
        "a\u{202E}b",
        "$(id)",
        "a;b",
        "a|b",
        "a&b",
        "\"a\"",
        "'a'",
        "`a`",
        "<a>",
        &"a".repeat(513),
    ] {
        assert!(
            validate_ssh_identity_file(bad_id).is_err(),
            "identity: {bad_id}"
        );
    }
    #[cfg(not(windows))]
    assert!(validate_ssh_identity_file(r"/tmp\key").is_err());
}

#[test]
fn validate_ssh_jump_chains_policies_cycles_and_bounds() {
    // PROD -> PROD jump is intentionally allowed.
    let mut prod_ok = MaloConfig::default();
    prod_ok.ssh.hosts.push(SshHost::simple(
        "prod-bastion".to_owned(),
        Environment::Prod,
        "ops@prod.example.invalid:22".to_owned(),
    ));
    let mut prod_db = SshHost::simple(
        "prod-db".to_owned(),
        Environment::Prod,
        "ops@[::1]:22".to_owned(),
    );
    prod_db.jump_host = Some("prod-bastion".to_owned());
    prod_ok.ssh.hosts.push(prod_db);
    assert!(prod_ok.validate(OsPathFlavor::Linux).is_ok());

    // Non-PROD -> PROD (alias, transitive, case/trailing-dot, expanded IPv6) must fail.
    for env in [Environment::Dev, Environment::Staging] {
        let mut via_alias = prod_ok.clone();
        let mut app = SshHost::simple("app".to_owned(), env, "dev@192.0.2.50".to_owned());
        app.jump_host = Some("prod-bastion".to_owned());
        via_alias.ssh.hosts.push(app);
        assert!(via_alias.validate(OsPathFlavor::Linux).is_err());

        let mut via_fqdn = prod_ok.clone();
        let mut app2 = SshHost::simple("app".to_owned(), env, "dev@192.0.2.50".to_owned());
        app2.jump_host = Some("ops@PROD.EXAMPLE.INVALID.:2222".to_owned());
        via_fqdn.ssh.hosts.push(app2);
        assert!(via_fqdn.validate(OsPathFlavor::Linux).is_err());

        let mut via_ip6 = prod_ok.clone();
        let mut app3 = SshHost::simple("app".to_owned(), env, "dev@192.0.2.50".to_owned());
        app3.jump_host = Some("ops@[0:0:0:0:0:0:0:1]:22".to_owned());
        via_ip6.ssh.hosts.push(app3);
        assert!(via_ip6.validate(OsPathFlavor::Linux).is_err());
    }

    let mut transitive = prod_ok;
    let mut hop = SshHost::simple("dev-hop".to_owned(), Environment::Dev, "dev@192.0.2.30".to_owned());
    hop.jump_host = Some("prod-bastion".to_owned());
    let mut leaf = SshHost::simple("dev-leaf".to_owned(), Environment::Dev, "dev@192.0.2.40".to_owned());
    leaf.jump_host = Some("dev-hop".to_owned());
    transitive.ssh.hosts.push(hop);
    transitive.ssh.hosts.push(leaf);
    assert!(transitive.validate(OsPathFlavor::Linux).is_err());

    // Self-loop and 2-cycle rejected.
    let mut self_loop = MaloConfig::default();
    let mut a = SshHost::simple("a".to_owned(), Environment::Dev, "dev@192.0.2.1".to_owned());
    a.jump_host = Some("a".to_owned());
    self_loop.ssh.hosts.push(a);
    assert!(self_loop.validate(OsPathFlavor::Linux).is_err());

    let mut cycle = MaloConfig::default();
    let mut ca = SshHost::simple("a".to_owned(), Environment::Dev, "dev@192.0.2.1".to_owned());
    ca.jump_host = Some("b".to_owned());
    let mut cb = SshHost::simple("b".to_owned(), Environment::Dev, "dev@192.0.2.2".to_owned());
    cb.jump_host = Some("a".to_owned());
    cycle.ssh.hosts.extend([ca, cb]);
    assert!(cycle.validate(OsPathFlavor::Linux).is_err());

    // Diamond DAG is allowed.
    let mut diamond = MaloConfig::default();
    let mut da = SshHost::simple("a".to_owned(), Environment::Dev, "dev@192.0.2.1".to_owned());
    da.jump_host = Some("b,c".to_owned());
    let mut db = SshHost::simple("b".to_owned(), Environment::Dev, "dev@192.0.2.2".to_owned());
    db.jump_host = Some("d".to_owned());
    let mut dc = SshHost::simple("c".to_owned(), Environment::Dev, "dev@192.0.2.3".to_owned());
    dc.jump_host = Some("d".to_owned());
    let dd = SshHost::simple("d".to_owned(), Environment::Dev, "dev@192.0.2.4".to_owned());
    diamond.ssh.hosts.extend([da, db, dc, dd]);
    assert!(diamond.validate(OsPathFlavor::Linux).is_ok());

    // Depth 5 allowed; depth 6 rejected.
    let make_chain = |len: usize| {
        let mut c = MaloConfig::default();
        for i in 0..len {
            let mut h = SshHost::simple(
                format!("h{i}"),
                Environment::Dev,
                "dev@192.0.2.1".to_owned(),
            );
            h.jump_host = Some(if i + 1 < len {
                format!("h{}", i + 1)
            } else {
                "ext.example.invalid".to_owned()
            });
            c.ssh.hosts.push(h);
        }
        c
    };
    assert!(make_chain(5).validate(OsPathFlavor::Linux).is_ok());
    assert!(make_chain(6).validate(OsPathFlavor::Linux).is_err());

    // Total resolved hops: 16 allowed, 17 rejected.
    let mut fanout = MaloConfig::default();
    let mut root = SshHost::simple("root".to_owned(), Environment::Dev, "dev@192.0.2.1".to_owned());
    root.jump_host = Some("b1,b2,b3,b4".to_owned());
    fanout.ssh.hosts.push(root);
    for b in ["b1", "b2", "b3", "b4"] {
        let mut bh = SshHost::simple(b.to_owned(), Environment::Dev, "dev@192.0.2.2".to_owned());
        bh.jump_host = Some("c1,c2,c3".to_owned());
        fanout.ssh.hosts.push(bh);
    }
    for c_name in ["c1", "c2", "c3", "c4"] {
        fanout.ssh.hosts.push(SshHost::simple(
            c_name.to_owned(),
            Environment::Dev,
            "dev@192.0.2.3".to_owned(),
        ));
    }
    assert!(fanout.validate(OsPathFlavor::Linux).is_ok());
    fanout.ssh.hosts[4].jump_host = Some("c1,c2,c3,c4".to_owned());
    assert!(fanout.validate(OsPathFlavor::Linux).is_err());
}

#[test]
fn build_target_default_secret_name_and_validate_target() -> TestResult {
    assert_eq!(
        build_ssh_target_from_parts(" deploy ", " 192.0.2.9 ", " 2222 ")?,
        "deploy@192.0.2.9:2222"
    );
    assert_eq!(
        build_ssh_target_from_parts("deploy", "dev.example.invalid", "22")?,
        "deploy@dev.example.invalid"
    );
    assert_eq!(build_ssh_target_from_parts("", "::1", "2222")?, "[::1]:2222");
    assert_eq!(build_ssh_target_from_parts("ops", "[::1]", "")?, "ops@[::1]");
    for (u, h, p) in [
        ("ops", "", "22"),
        ("", "ops@host", "22"),
        ("ops", "host", "0"),
        ("ops", "host", "022"),
        ("ops", "host", "+22"),
        ("ops", "host", "65536"),
    ] {
        assert!(
            build_ssh_target_from_parts(u, h, p).is_err(),
            "parts: ({u}, {h}, {p})"
        );
    }

    assert_eq!(default_ssh_password_secret_name("dev-api")?, "ssh-dev-api");
    let alias_60 = "a".repeat(60);
    let alias_61 = "a".repeat(61);
    assert_eq!(
        default_ssh_password_secret_name(&alias_60)?,
        format!("ssh-{alias_60}")
    );
    assert_eq!(
        default_ssh_password_secret_name(&alias_61)?,
        format!("ssh-{alias_60}")
    );
    let alias_dot_trunc = format!("{}.a", "a".repeat(59));
    let alias_dash_trunc = format!("{}-a", "a".repeat(59));
    let expected_59 = format!("ssh-{}", "a".repeat(59));
    assert_eq!(default_ssh_password_secret_name(&alias_dot_trunc)?, expected_59);
    assert_eq!(default_ssh_password_secret_name(&alias_dash_trunc)?, expected_59);
    assert!(default_ssh_password_secret_name("-bad").is_err());

    assert!(validate_ssh_target(&"a".repeat(255)).is_ok());
    assert!(validate_ssh_target(&"a".repeat(256)).is_err());
    assert!(validate_ssh_target("ops@[::1]").is_ok());
    assert!(validate_ssh_target("ops@[::1]:2222").is_ok());
    for bad in [
        "",
        "-oX",
        "a..b",
        "@host",
        "ops@",
        "a@b@c",
        "ops@-h",
        "ops@[::1",
        "ops@[::1]x",
        "ops@[::1]:",
        "ops@[not-ip]",
        "a:b:c",
        "host:0",
        "host:65536",
        "host:+22",
    ] {
        assert!(validate_ssh_target(bad).is_err(), "target: {bad}");
    }
    Ok(())
}
