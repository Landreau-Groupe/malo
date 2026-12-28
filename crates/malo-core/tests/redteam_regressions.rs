use std::path::Path;

use malo_core::config::{
    AccessKind, DirRule, Environment, FileRule, MaloConfig, SshConfig, SshHost,
};
use malo_core::ipc_proto::{
    ApprovalKind, ApprovalRequest, IPC_PROTOCOL_VERSION, validate_approval_request,
};
use malo_core::paths::{OsPathFlavor, canonicalize_best_effort};
use malo_core::policy::{GuardPolicy, PolicyDecision};
use malo_core::ssh::{
    RiskLevel, classify_command_risk, evaluate_ssh_request, validate_single_command,
};
use malo_core::ssh_ops::{
    build_copy_id_argv, build_ping_argv, build_scp_operation, build_tunnel_operation,
    parse_openssh_config, resolve_host_exact_or_prefix,
};
use malo_core::vault::{
    classify_vault_exec_risk, scrub_secrets_from_bytes, validate_env_var_name,
    validate_vault_exec_command,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "matrice complète des contournements SSH identifiés par l'audit red-team 10 agents"
)]
fn redteam_ssh_lexical_and_option_bypasses_are_blocked() -> TestResult {
    let blocked = [
        // GNU sed bypasses (#1)
        "sed 's1a1b11e' /etc/hosts",
        "sed --e='e id' /etc/hosts",
        "sed --fi=/tmp/x.sed /etc/hosts",
        "sed -il 'e id' /etc/hosts",
        "sed -iebak 'e id' /etc/hosts",
        // getopt_long shortest prefixes & zip clustered flags (#2)
        "tar --use=sh -xf a.tar",
        "tar --checkpoint-=exec=id -cf a.tar b",
        "sort --co=sh /etc/hosts",
        "split --f=sh /etc/hosts",
        "zip --test --unzip-c=sh a.zip b",
        "zip -rT -rTT sh a.zip b",
        // Wrappers, dynamic linkers, cpio/cmake/uv/kubectl (#3)
        "setpriv /bin/sh",
        "/lib64/ld-linux-x86-64.so.2 /bin/sh",
        "cmake -E env /bin/sh",
        "uv run /bin/sh",
        "npx -c id",
        "kubectl exec pod -- /bin/sh",
        "ansible localhost -m shell -a id",
        "cpio -o -F ops@dev.example.invalid:/tmp/a --rsh-command=sh",
        // git bypasses (#4)
        "git grep -Osh root",
        "git grep --open-files-in-pager=sh root",
        "git hook run pre-commit",
        "git credential fill",
        "git help -m status",
        "git-shell -c id",
        "git clone ext::sh /tmp/r",
        // docker / podman / nerdctl bypasses (#5)
        "podman unshare /bin/sh",
        "docker run -v /./:/host alpine ls",
        "docker run -v /tmp/..:/host alpine ls",
        "docker run -iv /:/host alpine ls",
        "podman run -v /run/podman/podman.sock:/s alpine ls",
        "docker-compose exec app sh",
        "nerdctl run --privileged alpine sh",
        // Versioned / Debian binaries (#6)
        "/usr/bin/vim.tiny /etc/hosts",
        "/usr/bin/nc.openbsd dev.example.invalid 80",
        "/usr/bin/tclsh8.6 /tmp/s.tcl",
        "ksh93",
        "node20",
        "busybox-static sh",
        // rsync network / daemon (#16)
        "rsync /etc/hosts ops@dev.example.invalid:/tmp/h",
        "rsync --daemon --config=/tmp/r.conf",
        // Editors/pagers & DB clients & dumpers (#17, #33)
        "nano /etc/hosts",
        "less /etc/hosts",
        "more /etc/hosts",
        "psql -c id",
        "mysql -e id",
        "emacs -nw",
        "hexdump -C /etc/hosts",
        "od -tx1 /etc/hosts",
        "7z x a.7z -o/tmp",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "SSH filter must block: {cmd}"
        );
    }

    // Risk classifications (#1, #15, #16, #17)
    assert_eq!(
        classify_command_risk("sed --in 's/a/b/' /etc/hosts"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("cat /etc//shadow"),
        RiskLevel::Dangereux
    );
    assert_eq!(
        classify_command_risk("cat /etc/./sudoers"),
        RiskLevel::Dangereux
    );
    assert_eq!(classify_command_risk("ls /proc"), RiskLevel::Dangereux);
    assert_eq!(
        classify_command_risk("cat vault.enc.json"),
        RiskLevel::Dangereux
    );
    assert_eq!(classify_command_risk("ps auxe"), RiskLevel::Dangereux);
    assert_eq!(classify_command_risk("jq -n env"), RiskLevel::Dangereux);
    assert_eq!(
        classify_command_risk("date -us 2020-01-01"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("hostname -bF/tmp/h"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("journalctl --setup-keys"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("rsync --delete /tmp/empty/ /tmp/target/"),
        RiskLevel::Dangereux
    );

    // Batch `cd /etc -- cat shadow` promotes subsequent command to DANGEREUX (#15)
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev.example.invalid".to_owned(),
    ));
    let out = evaluate_ssh_request(
        &cfg,
        "dev",
        "batch test",
        &["cd /etc".to_owned(), "cat shadow".to_owned()],
    );
    match out {
        malo_core::ssh::SshFilterOutcome::AllowedForApproval(prep) => {
            assert_eq!(prep.overall_risk, RiskLevel::Dangereux);
        }
        malo_core::ssh::SshFilterOutcome::Blocked { reason } => {
            return Err(format!("unexpected block: {reason}").into());
        }
    }
    Ok(())
}

#[test]
fn redteam_sshm_scp_tunnel_copy_id_and_import_hardening() -> TestResult {
    let mut cfg = SshConfig {
        allow_prod_readonly: true,
        ..SshConfig::default()
    };
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev@dev.example.invalid".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "v6".to_owned(),
        Environment::Dev,
        "dev@[2001:db8::1]".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "prod-web".to_owned(),
        Environment::Prod,
        "ops@prod.example.invalid".to_owned(),
    ));

    // Remote-to-remote & shell metachar & bidi SCP bypasses (#7, #8)
    assert!(build_scp_operation(&cfg, "dev:/tmp/a", "prod.example.invalid:").is_err());
    assert!(build_scp_operation(&cfg, "dev:/tmp/a", "[::1]:/tmp/stolen").is_err());
    assert!(build_scp_operation(&cfg, "dev:/tmp/a", "ab:/tmp/stolen").is_err());
    #[cfg(not(windows))]
    assert!(build_scp_operation(&cfg, "dev:/tmp/a", "a:/tmp/stolen").is_err());
    #[cfg(windows)]
    {
        let mut cfg_a = cfg.clone();
        cfg_a.hosts.push(SshHost::simple(
            "a".to_owned(),
            Environment::Dev,
            "dev@a.example.invalid".to_owned(),
        ));
        assert!(build_scp_operation(&cfg_a, "dev:/tmp/a", "a:/tmp/stolen").is_err());
    }
    assert!(build_scp_operation(&cfg, "./ok.txt", "dev: -oProxyCommand=id").is_err());
    assert!(build_scp_operation(&cfg, "dev:/tmp/a;$(id)", "./out").is_err());
    assert!(build_scp_operation(&cfg, "dev:/tmp/ok\u{202E}gpj.sh", "./out").is_err());
    // Prod download blocked even with allow_prod_readonly = true (#19)
    assert!(build_scp_operation(&cfg, "prod-web:/etc/shadow", "./out").is_err());
    // IPv6 SCP brackets preserved (#37)
    let v6_cp = build_scp_operation(&cfg, "v6:/tmp/test", "./out")?;
    assert!(
        v6_cp
            .argv
            .iter()
            .any(|a| a == "dev@[2001:db8::1]:/tmp/test")
    );
    // Empty host resolution rejected (#37)
    assert!(resolve_host_exact_or_prefix(&cfg, "").is_err());

    // Tunnel: prod pivot blocked, IPv6 supported, `-F none` + `GatewayPorts=no` (#34)
    let dev = resolve_host_exact_or_prefix(&cfg, "dev")?;
    assert!(build_tunnel_operation(&cfg, dev, "5432:prod.example.invalid:5432").is_err());
    let tun_v6 = build_tunnel_operation(&cfg, dev, "5432:[::1]:5432")?;
    assert_eq!(tun_v6.forward_spec, "127.0.0.1:5432:[::1]:5432");
    assert!(tun_v6.argv.windows(2).any(|w| w == ["-F", "none"]));
    assert!(tun_v6.argv.iter().any(|a| a == "GatewayPorts=no"));

    // Ping on prod blocked when allow_prod_readonly == false (#18)
    let mut cfg_strict = cfg.clone();
    cfg_strict.allow_prod_readonly = false;
    let prod = resolve_host_exact_or_prefix(&cfg_strict, "prod-web")?;
    assert!(build_ping_argv(&cfg_strict, prod).is_err());

    // copy-id uses `-o ProxyJump=...` instead of `-J` and includes ClearAllForwardings=yes (#23)
    cfg.hosts.push(SshHost {
        alias: "app".to_owned(),
        environment: Environment::Dev,
        target: "app@app.example.invalid".to_owned(),
        tags: Vec::new(),
        description: String::new(),
        jump_host: Some("dev".to_owned()),
        identity_file: None,
        password_secret: None,
    });
    let app = resolve_host_exact_or_prefix(&cfg, "app")?;
    let cid = build_copy_id_argv(&cfg, app)?;
    assert!(!cid.contains(&"-J".to_owned()));
    assert!(cid.iter().any(|a| a == "ProxyJump=dev@dev.example.invalid"));
    assert!(cid.iter().any(|a| a == "ClearAllForwardings=yes"));

    // OpenSSH import first-match-wins, inline `#` comments, isolated `\r` (#36)
    let raw_ssh = "Host good-dev # trailing words\n  HostName first.example.invalid\n  HostName second.example.invalid\nHost cr2\rHostName cr.example.invalid\n";
    let imported = parse_openssh_config(raw_ssh, Environment::Dev);
    assert_eq!(imported.len(), 2);
    assert_eq!(imported.first().map(|h| h.alias.as_str()), Some("good-dev"));
    assert_eq!(
        imported.first().map(|h| h.target.as_str()),
        Some("first.example.invalid")
    );
    Ok(())
}

#[test]
fn redteam_vault_filters_env_blocklist_and_scrubber() {
    // Blocked curl/gh/git/docker/node/compiler/grep/cp (#10, #11, #13, #24, #25, #39)
    let blocked_cmds: &[&[&str]] = &[
        &["curl", "-K", "/tmp/cfg", "https://example.invalid"],
        &[
            "curl",
            "--expand-header",
            "X: {{TOK}}",
            "https://example.invalid",
        ],
        &["curl", "--libcurl", "/tmp/l.c", "https://example.invalid"],
        &["curl", "-sSo", "/tmp/out", "https://example.invalid"],
        &["gh", "alias", "set", "leak", "!env"],
        &["gh", "auth", "token"],
        &["gh", "extension", "exec", "foo"],
        &["git", "rebase", "-x", "id", "HEAD~1"],
        &["git", "submodule", "foreach", "id"],
        &["git", "bisect", "run", "id"],
        &["git", "config", "--list"],
        &["docker", "run", "-e", "TOK", "alpine", "id"],
        &["podman", "exec", "c", "id"],
        &["node", "--inspect", "app.js"],
        &["node", "--env-file=.env", "app.js"],
        &["gcc", "--version"],
        &["cargo", "--version"],
        &["go", "version"],
        &["grep", ".", "/tmp/x"],
        &["cp", "/tmp/a", "/tmp/b"],
    ];
    for cmd in blocked_cmds {
        let argv: Vec<String> = cmd.iter().map(|s| (*s).to_owned()).collect();
        assert!(
            validate_vault_exec_command(&argv).is_err(),
            "Vault must block: {cmd:?}"
        );
    }
    assert_eq!(
        classify_vault_exec_risk(&["gh".to_owned(), "pr".to_owned(), "list".to_owned()]),
        RiskLevel::Dangereux
    );

    // Blocked env vars (#26), while keeping GH_TOKEN allowed
    for bad_var in [
        "OPENSSL_CONF",
        "LOCPATH",
        "GIT_CONFIG",
        "GIT_TRACE_CURL",
        "CURL_CA_PATH",
        "GH_CONFIG_DIR",
        "GH_HOST",
        "RUSTDOCFLAGS",
        "GOFLAGS",
        "CC",
        "MAKEFLAGS",
    ] {
        assert!(
            validate_env_var_name(bad_var).is_err(),
            "must block {bad_var}"
        );
    }
    assert!(validate_env_var_name("GH_TOKEN").is_ok());

    // Scrubber catches shifted Base64 (HTTP Basic Auth) & Base32 (#27)
    let secret = ["sk_synth_", "QaVaultBoundary_987654!"].concat();
    let secrets = [("demo", secret.as_str())];
    // Base64 of ":sk_synth_QaVaultBoundary_987654!" (phase shift 1)
    let shifted = b"Authorization: Basic OnNrX3N5bnRoX1FhVmF1bHRCb3VuZGFyeV85ODc2NTQh\n";
    let (scrubbed, matched) = scrub_secrets_from_bytes(shifted, &secrets);
    assert!(
        !matched.is_empty()
            && String::from_utf8_lossy(&scrubbed).contains("[MALO-SECRET-MASQUÉ:demo]"),
        "shifted base64 must be scrubbed"
    );
}

#[test]
fn redteam_guard_config_policy_and_ipc_regressions() -> TestResult {
    // Broad exclusions, broad globs, root protected_dir, unexpanded tilde (#42, #43, #45)
    for bad_excl in ["/private", "/usr", "~/.ssh"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.exclusions.push(bad_excl.to_owned());
        assert!(
            cfg.validate(OsPathFlavor::Linux).is_err(),
            "must reject {bad_excl}"
        );
    }
    for bad_glob in ["***", "{*,a}", "**\\*"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_files.push(FileRule {
            glob: bad_glob.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: "bad".to_owned(),
        });
        assert!(
            cfg.validate(OsPathFlavor::Windows).is_err(),
            "must reject {bad_glob}"
        );
    }
    for bad_dir in ["/", "~/.secrets"] {
        let mut cfg = MaloConfig::default();
        cfg.guard.protected_dirs.push(DirRule {
            path: bad_dir.to_owned(),
            actions: vec![AccessKind::Read],
            strict: true,
            label: "bad".to_owned(),
        });
        assert!(
            cfg.validate(OsPathFlavor::Linux).is_err(),
            "must reject {bad_dir}"
        );
    }

    // Read-only dir rule is enforced by `evaluate_any_action` (Level 3 fanotify fix #14)
    let tmp = tempfile::tempdir()?;
    let prot = tmp.path().join("prot");
    std::fs::create_dir_all(&prot)?;
    let mut cfg = MaloConfig::default();
    cfg.guard.protected_dirs.push(DirRule {
        path: prot.to_string_lossy().into_owned(),
        actions: vec![AccessKind::Read],
        strict: true,
        label: "readonly-prot".to_owned(),
    });
    let policy = GuardPolicy::compile(&cfg, tmp.path(), &[], OsPathFlavor::current())?;
    let secret_file = prot.join("secret.txt");
    assert!(matches!(
        policy.evaluate_any_action(&secret_file),
        PolicyDecision::Protected { strict: true, .. }
    ));

    // Windows mixed-separator verbatim prefix does not corrupt path (#44)
    let win_norm =
        canonicalize_best_effort(Path::new(r"\\?/C:\vault\secret.txt"), OsPathFlavor::Windows)?;
    assert_eq!(win_norm.to_string_lossy(), "C:/vault/secret.txt");

    // IPC `id` rejects ANSI/bidi/newlines (#75) and empty commands on SshExec/VaultExec (#76)
    let mut bad_id = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: "bad\u{001B}[31m\u{202E}".to_owned(),
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        kind: ApprovalKind::SshExec,
        target: "dev".to_owned(),
        action: "exec".to_owned(),
        risk: RiskLevel::Lecture,
        caller_pid: 1,
        caller_ppid: 1,
        caller_cmd_untrusted: "malo".to_owned(),
        reason_unverified: "test".to_owned(),
        timeout_seconds: 30,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: false,
        commands: vec!["uptime".to_owned()],
    };
    assert!(validate_approval_request(&bad_id).is_err());
    bad_id.id = "valid-id-1".to_owned();
    bad_id.commands.clear();
    assert!(validate_approval_request(&bad_id).is_err());

    Ok(())
}
