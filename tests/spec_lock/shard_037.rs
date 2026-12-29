use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh::{
    MAX_CALLER_REASON_BYTES, RiskLevel, SshFilterOutcome, build_ssh_argv, evaluate_ssh_for_host,
    evaluate_ssh_request, validate_raw_approved_command, validate_single_command,
};

use crate::common::TestResult;

fn sample_config() -> SshConfig {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "staging".to_owned(),
        Environment::Staging,
        "ops@staging.example.invalid".to_owned(),
    ));
    cfg.hosts.push(SshHost::simple(
        "prod".to_owned(),
        Environment::Prod,
        "ops@prod.example.invalid".to_owned(),
    ));
    cfg
}

#[test]
fn risk_level_ordering_labels_and_serde() -> TestResult {
    assert_eq!(MAX_CALLER_REASON_BYTES, 512);
    assert!(RiskLevel::Lecture < RiskLevel::Ecriture);
    assert!(RiskLevel::Ecriture < RiskLevel::Dangereux);
    assert_eq!(RiskLevel::Lecture.label_fr(), "LECTURE");
    assert_eq!(RiskLevel::Ecriture.label_fr(), "ÉCRITURE");
    assert_eq!(RiskLevel::Dangereux.label_fr(), "DANGEREUX");

    assert_eq!(serde_json::to_string(&RiskLevel::Lecture)?, "\"lecture\"");
    assert_eq!(serde_json::to_string(&RiskLevel::Ecriture)?, "\"ecriture\"");
    assert_eq!(
        serde_json::to_string(&RiskLevel::Dangereux)?,
        "\"dangereux\""
    );
    assert_eq!(
        serde_json::from_str::<RiskLevel>("\"lecture\"")?,
        RiskLevel::Lecture
    );
    assert_eq!(
        serde_json::from_str::<RiskLevel>("\"ecriture\"")?,
        RiskLevel::Ecriture
    );
    assert_eq!(
        serde_json::from_str::<RiskLevel>("\"dangereux\"")?,
        RiskLevel::Dangereux
    );
    Ok(())
}

#[test]
fn build_ssh_argv_hardens_options_and_rejects_leading_dash() -> TestResult {
    assert!(build_ssh_argv("-oProxyCommand=id").is_err());

    let argv = build_ssh_argv("user@dev.example.invalid")?;
    let sep_pos = argv
        .iter()
        .position(|a| a == "--")
        .ok_or("missing '--' separator")?;
    let options = &argv[..sep_pos];
    for required in [
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "RequestTTY=no",
        "ClearAllForwardings=yes",
        "BatchMode=no",
    ] {
        assert!(
            options.iter().any(|o| o == required),
            "missing hardened option {required}"
        );
    }
    assert_eq!(
        argv.get(sep_pos + 1).map(String::as_str),
        Some("user@dev.example.invalid")
    );
    assert_eq!(argv.len(), sep_pos + 2);
    Ok(())
}

#[test]
fn evaluate_ssh_request_unknown_host_and_sanitized_reason() -> TestResult {
    let cfg = sample_config();
    let unknown = evaluate_ssh_request(
        &cfg,
        "bad\u{001B}[31m\u{202E}host",
        "check",
        &["uptime".to_owned()],
    );
    match unknown {
        SshFilterOutcome::Blocked { reason } => {
            assert_eq!(reason, "hôte SSH inconnu : 'badhost'");
        }
        SshFilterOutcome::AllowedForApproval(_) => return Err("unknown host must be blocked".into()),
    }

    let synthetic_secret = ["pass", "word=VerySecretValue123"].concat();
    let dirty_reason = format!("ok\u{001B}[31mALERT\u{001B}[0m\u{202E} {synthetic_secret}\nnext");
    match evaluate_ssh_request(&cfg, "dev", &dirty_reason, &["uptime".to_owned()]) {
        SshFilterOutcome::AllowedForApproval(prep) => {
            assert_eq!(prep.host_alias, "dev");
            assert_eq!(prep.environment, Environment::Dev);
            assert_eq!(prep.target, "ops@dev.example.invalid");
            assert_eq!(prep.commands.len(), 1);
            assert_eq!(prep.commands[0].index, 1);
            assert_eq!(prep.commands[0].raw, "uptime");
            assert_eq!(prep.commands[0].risk, RiskLevel::Lecture);
            assert_eq!(prep.overall_risk, RiskLevel::Lecture);
            assert!(!prep.requires_critical_popup);
            assert!(!prep.reason_unverified.contains('\u{001B}'));
            assert!(!prep.reason_unverified.contains('\u{202E}'));
            assert!(!prep.reason_unverified.contains('\n'));
            assert!(!prep.reason_unverified.contains("VerySecretValue123"));
            assert!(prep.ssh_argv.contains(&"ForwardAgent=no".to_owned()));
            assert_eq!(
                prep.ssh_argv.last().map(String::as_str),
                Some("ops@dev.example.invalid")
            );
        }
        SshFilterOutcome::Blocked { reason } => {
            return Err(format!("expected allowed request, got blocked: {reason}").into());
        }
    }

    let long_utf8_reason = "😀".repeat(200);
    match evaluate_ssh_request(&cfg, "dev", &long_utf8_reason, &["uptime".to_owned()]) {
        SshFilterOutcome::AllowedForApproval(prep) => {
            assert!(prep.reason_unverified.len() <= MAX_CALLER_REASON_BYTES);
            assert_eq!(prep.reason_unverified.len(), MAX_CALLER_REASON_BYTES);
        }
        SshFilterOutcome::Blocked { reason } => {
            return Err(format!("expected allowed request, got blocked: {reason}").into());
        }
    }
    Ok(())
}

#[test]
fn evaluate_ssh_for_host_limits_and_invalid_target() {
    let mut cfg = sample_config();
    cfg.allow_prod_approved = true;

    let bad_host = SshHost::simple("bad".to_owned(), Environment::Dev, "-oProxy=id".to_owned());
    assert!(matches!(
        evaluate_ssh_for_host(&cfg, &bad_host, "r", &["uptime".to_owned()]),
        SshFilterOutcome::Blocked { reason } if reason.starts_with("cible SSH invalide :")
    ));

    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "empty", &[]),
        SshFilterOutcome::Blocked { reason } if reason == "aucune commande fournie"
    ));

    let five: Vec<String> = (0..5).map(|_| "uptime".to_owned()).collect();
    let six: Vec<String> = (0..6).map(|_| "uptime".to_owned()).collect();
    let ten: Vec<String> = (0..10).map(|_| "uptime".to_owned()).collect();
    let eleven: Vec<String> = (0..11).map(|_| "uptime".to_owned()).collect();

    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "ok", &ten),
        SshFilterOutcome::AllowedForApproval(_)
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "too many", &eleven),
        SshFilterOutcome::Blocked { reason } if reason.contains("11 > plafond 10")
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "staging", "ok", &five),
        SshFilterOutcome::AllowedForApproval(_)
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "staging", "too many", &six),
        SshFilterOutcome::Blocked { reason } if reason.contains("6 > plafond 5")
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "ok", &five),
        SshFilterOutcome::AllowedForApproval(_)
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "too many", &six),
        SshFilterOutcome::Blocked { reason } if reason.contains("6 > plafond 5")
    ));

    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "ok", &["a".repeat(1500)]),
        SshFilterOutcome::AllowedForApproval(_)
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "too long", &["a".repeat(1501)]),
        SshFilterOutcome::Blocked { reason } if reason.contains("1501 > plafond 1500")
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "staging", "ok", &["a".repeat(1000)]),
        SshFilterOutcome::AllowedForApproval(_)
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "staging", "too long", &["a".repeat(1001)]),
        SshFilterOutcome::Blocked { reason } if reason.contains("1001 > plafond 1000")
    ));
}

#[test]
fn evaluate_ssh_prod_policies_default_readonly_and_opt_in_approved() {
    let mut cfg = sample_config();
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "check", &["uptime".to_owned()]),
        SshFilterOutcome::Blocked { reason } if reason.contains("bloqué par défaut")
    ));

    cfg.allow_prod_readonly = true;
    cfg.allow_raw_approved = true;
    cfg.prod_readonly_allowlist.push("printenv".to_owned());

    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "status", &["uptime".to_owned()]),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.overall_risk == RiskLevel::Lecture && !prep.requires_critical_popup
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "space", &["uptime ".to_owned()]),
        SshFilterOutcome::Blocked { .. }
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "env", &["printenv".to_owned()]),
        SshFilterOutcome::Blocked { .. }
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "raw", &["sudo uptime".to_owned()]),
        SshFilterOutcome::Blocked { .. }
    ));

    // When opt-in `allow_prod_approved` is also enabled, it takes precedence and forces critical popup.
    cfg.allow_prod_approved = true;
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "status", &["uptime".to_owned()]),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.overall_risk == RiskLevel::Dangereux && prep.requires_critical_popup
    ));
}

#[test]
fn evaluate_ssh_allow_raw_approved_opt_in_behavior() {
    let mut cfg = sample_config();
    let sudo_docker = vec!["sudo docker ps -a".to_owned()];
    let sql_cmd = vec![
        r#"docker exec app mariadb -e "SELECT COUNT(*) FROM tabA; SELECT COUNT(*) FROM tabB WHERE x>0;""#
            .to_owned(),
    ];

    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "docker", &sudo_docker),
        SshFilterOutcome::Blocked { .. }
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "sql", &sql_cmd),
        SshFilterOutcome::Blocked { .. }
    ));

    cfg.allow_raw_approved = true;
    assert!(matches!(
        evaluate_ssh_request(
            &cfg,
            "dev",
            "mixed",
            &["uptime".to_owned(), "sudo docker ps -a".to_owned()]
        ),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.requires_critical_popup
                && prep.overall_risk == RiskLevel::Dangereux
                && prep.commands[0].risk == RiskLevel::Lecture
                && prep.commands[1].risk == RiskLevel::Dangereux
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "dev", "sql", &sql_cmd),
        SshFilterOutcome::AllowedForApproval(prep) if prep.requires_critical_popup
    ));
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "docker", &sudo_docker),
        SshFilterOutcome::Blocked { .. }
    ));

    cfg.allow_prod_approved = true;
    assert!(matches!(
        evaluate_ssh_request(&cfg, "prod", "docker", &sudo_docker),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.requires_critical_popup && prep.overall_risk == RiskLevel::Dangereux
    ));

    assert!(validate_raw_approved_command("").is_err());
    assert!(validate_raw_approved_command("   ").is_err());
    assert!(validate_raw_approved_command("echo é").is_err());
    assert!(validate_raw_approved_command("ls\nid").is_err());
    assert!(validate_raw_approved_command("ls\u{001B}[31m").is_err());
    assert!(validate_raw_approved_command("ls\u{202E}").is_err());
    assert!(validate_raw_approved_command("ls\0id").is_err());

    let blocked_raw = [
        ["echo ZQ== | ", "base", "64 -d"].concat(),
        ["echo ZQ== | ", "base", "64 --decode"].concat(),
        ["echo AA== | ", "base", "32 -d"].concat(),
        ["echo AA== | ", "base", "32 --decode"].concat(),
        ["echo 61 | ", "xx", "d -r"].concat(),
        ["pw", "sh -Enco", "dedCommand AAA"].concat(),
        ["pw", "sh -enc AAA"].concat(),
        ["ev", "al id"].concat(),
        ["uptime;", "ev", "al id"].concat(),
        ["true&&", "ev", "al id"].concat(),
        ["uptime|", "ev", "al id"].concat(),
        ["uptime| ", "ev", "al id"].concat(),
    ];
    for cmd in &blocked_raw {
        assert!(
            validate_raw_approved_command(cmd).is_err(),
            "expected raw validation rejection for {cmd:?}"
        );
    }
}

#[test]
fn evaluate_batch_cd_sensitivity_propagation_and_reset() {
    let cfg = sample_config();
    assert!(matches!(
        evaluate_ssh_request(
            &cfg,
            "dev",
            "etc read",
            &["cd /etc".to_owned(), "ls".to_owned()]
        ),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.overall_risk == RiskLevel::Dangereux
                && prep.commands[0].risk == RiskLevel::Dangereux
                && prep.commands[1].risk == RiskLevel::Dangereux
    ));
    assert!(matches!(
        evaluate_ssh_request(
            &cfg,
            "dev",
            "cd reset",
            &[
                "cd /etc".to_owned(),
                "cd /tmp".to_owned(),
                "ls".to_owned()
            ]
        ),
        SshFilterOutcome::AllowedForApproval(prep)
            if prep.commands[0].risk == RiskLevel::Dangereux
                && prep.commands[1].risk == RiskLevel::Ecriture
                && prep.commands[2].risk == RiskLevel::Lecture
    ));
}

#[test]
fn validate_single_command_lexical_syntax_and_quotes() {
    for ok in [
        "ls -la",
        "echo 'a|b' | cat",
        "echo \"a'b\" | head -n 5",
        "sha256sum file.txt",
        "show status",
    ] {
        assert!(
            validate_single_command(ok).is_ok(),
            "expected allowed command: {ok:?}"
        );
    }

    for meta in [
        ";", "&", ">", "<", "$", "`", "\\", "^", "*", "?", "[", "]", "(", ")", "{", "}", "~", "#",
    ] {
        let cmd = format!("echo {meta}");
        assert!(
            validate_single_command(&cmd).is_err(),
            "expected metachar rejection for {cmd:?}"
        );
    }

    let invalid = [
        "".to_owned(),
        "   ".to_owned(),
        "ls\t-la".to_owned(),
        "ls\nid".to_owned(),
        "ls\rid".to_owned(),
        "ls\0id".to_owned(),
        "ls\u{001B}[31m".to_owned(),
        "ls\u{202E}".to_owned(),
        "ls é".to_owned(),
        "ls || uptime".to_owned(),
        "| ls".to_owned(),
        "ls |".to_owned(),
        "ls |   ".to_owned(),
        "echo 'unclosed".to_owned(),
        "'ls'".to_owned(),
        "\"ls\"".to_owned(),
        "FOO=1 ls".to_owned(),
        "/".to_owned(),
        ".".to_owned(),
        "..".to_owned(),
        ["/bin/", "sh -c id"].concat(),
        ["./", "ba", "sh"].concat(),
        "/tmp/script.ps1".to_owned(),
        "/tmp/script.bat".to_owned(),
        "/tmp/script.cmd".to_owned(),
        "ld-linux-x86-64.so.2".to_owned(),
        "ld-musl-x86_64.so.1".to_owned(),
        "ld.so".to_owned(),
        "ld-2.39.so".to_owned(),
    ];
    for cmd in &invalid {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected rejection for {cmd:?}"
        );
    }
}

#[test]
fn validate_single_command_blocked_commands_and_versioned_prefixes() {
    let blocked = [
        "env ls".to_owned(),
        "sudo ls".to_owned(),
        "curl example.invalid".to_owned(),
        "wget example.invalid".to_owned(),
        "nc 127.0.0.1 80".to_owned(),
        "xargs ls".to_owned(),
        "timeout 5 ls".to_owned(),
        "nohup ls".to_owned(),
        "ssh host".to_owned(),
        "scp a b".to_owned(),
        "sshm list".to_owned(),
        "sftp host".to_owned(),
        "awk 1".to_owned(),
        "busybox ls".to_owned(),
        "luajit".to_owned(),
        "git-shell".to_owned(),
        "trap ls".to_owned(),
        "export FOO".to_owned(),
        "source f".to_owned(),
        "! ls".to_owned(),
        ["py", "thon3 -c 1"].concat(),
        ["py", "thon3.12"].concat(),
        ["py", "thon-config"].concat(),
        ["pe", "rl5.38"].concat(),
        ["ru", "by3.2"].concat(),
        ["ph", "p8.3"].concat(),
        "lua".to_owned(),
        "lua5.4".to_owned(),
        "luac".to_owned(),
        "vim.basic".to_owned(),
        "sqlite".to_owned(),
        "nc.openbsd".to_owned(),
        ["PY", "THON3.EXE"].concat(),
        ["S", "H.COM"].concat(),
        ["s", "h.."].concat(),
    ];
    for cmd in &blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked command {cmd:?}"
        );
    }
}

#[test]
fn validate_single_command_dangerous_options_per_tool() {
    let allowed = [
        "printf '%s' ok",
        "rg foo bar",
        "find . -name app.log",
        "sed -n '1,5p' app.log",
        "sed -i 's/a/b/g' file.txt",
        "tar -xf archive.tar",
        "tar -cf a.tar --force-local host:dir",
        "zip archive.zip file.txt",
        "sort -u file.txt",
        "split -l 100 file.txt",
        "cpio --force-local -o",
        "cmake --version",
        "uv --version",
        "kubectl get pods",
        "rsync -av src dst",
        "git status",
        "git log -n 5",
        "docker ps",
        "docker logs app",
        "docker run --rm -v /tmp/ok:/ok alpine ls",
    ];
    for cmd in allowed {
        assert!(
            validate_single_command(cmd).is_ok(),
            "expected allowed command: {cmd:?}"
        );
    }

    let sh_tok = ["s", "h"].concat();
    let blocked = [
        "printf '%b' x".to_owned(),
        "rg --pre=cat foo".to_owned(),
        "rg --pre cat foo".to_owned(),
        "find . -exec id".to_owned(),
        "find . -execdir id".to_owned(),
        "find . -ok id".to_owned(),
        "find . -okdir id".to_owned(),
        "find . -delete".to_owned(),
        "find . -fprint out".to_owned(),
        "find . -fprint0 out".to_owned(),
        "find . -fprintf out a".to_owned(),
        "find . -fls out".to_owned(),
        "sed -f script.sed".to_owned(),
        "sed --file=script.sed".to_owned(),
        "sed 'e id'".to_owned(),
        "sed '1,2e id'".to_owned(),
        "sed 's/a/b/e'".to_owned(),
        "sed 's/a/b/w out'".to_owned(),
        "sed 'r /etc/passwd'".to_owned(),
        format!("tar --to-command={sh_tok}"),
        format!("tar --use-compress-program={sh_tok}"),
        "tar --checkpoint-action=exec=id".to_owned(),
        "tar -I id".to_owned(),
        "tar cf host:a.tar dir".to_owned(),
        "zip -T a.zip".to_owned(),
        "zip -TT id a.zip".to_owned(),
        "zip --test a.zip".to_owned(),
        "zip --unzip-command=id a.zip".to_owned(),
        "sort --compress-program=id".to_owned(),
        "split --filter=id".to_owned(),
        "cpio --rsh-command=id".to_owned(),
        "cpio -o host:arc".to_owned(),
        "cmake -E echo hi".to_owned(),
        "cmake -P script.cmake".to_owned(),
        "cmake --build dir".to_owned(),
        "cmake --install dir".to_owned(),
        "cmake --workflow --preset p".to_owned(),
        "cmake --open dir".to_owned(),
        "uv run app".to_owned(),
        "uv tool install x".to_owned(),
        "uv python list".to_owned(),
        "uv x ruff".to_owned(),
        "kubectl exec pod -- id".to_owned(),
        "kubectl run p --image=alpine".to_owned(),
        "kubectl apply -f m.yaml".to_owned(),
        "kubectl delete pod p".to_owned(),
        "kubectl proxy".to_owned(),
        "kubectl port-forward pod/p 8080:80".to_owned(),
        "kubectl auth can-i get pods".to_owned(),
        "kubectl cp a b".to_owned(),
        "rsync -e id a b".to_owned(),
        "rsync -M foo a b".to_owned(),
        "rsync --rsh=id a b".to_owned(),
        "rsync --daemon".to_owned(),
        "rsync --config=f".to_owned(),
        "rsync rsync://host/mod dst".to_owned(),
        "rsync a host:dst".to_owned(),
        "git -c core.pager=id status".to_owned(),
        "git -C /tmp status".to_owned(),
        "git --git-dir=/tmp status".to_owned(),
        "git clone ext::id".to_owned(),
        "git rebase -x id".to_owned(),
        "git config --list".to_owned(),
        "git log --pager=id".to_owned(),
        "docker unshare id".to_owned(),
        "docker build .".to_owned(),
        "docker buildx build .".to_owned(),
        "docker compose ps".to_owned(),
        format!("docker exec c {sh_tok}"),
        format!("docker exec c '{sh_tok}'"),
        "docker run --privileged alpine ls".to_owned(),
        "docker run --pid=host alpine ls".to_owned(),
        "docker run --pid host alpine ls".to_owned(),
        "docker run --entrypoint=id alpine".to_owned(),
        "docker run --cap-add=ALL alpine ls".to_owned(),
        "docker run -v /etc:/mnt alpine ls".to_owned(),
        "docker run --mount type=bind,source=/etc,target=/x alpine ls".to_owned(),
        "docker run -v /var/run/docker.sock:/sock alpine ls".to_owned(),
        format!("podman exec c {sh_tok}"),
    ];
    for cmd in &blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked dangerous option command: {cmd:?}"
        );
    }
}
