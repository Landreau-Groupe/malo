use crate::common::TestResult;
use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh::{
    RiskLevel, SshFilterOutcome, classify_command_risk, evaluate_ssh_request,
    validate_single_command,
};

fn dev_cfg() -> SshConfig {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev.example.invalid".to_owned(),
    ));
    cfg
}

#[test]
fn find_blocks_dangerous_actions_and_allows_safe_listing() {
    let blocked = [
        "find . -exec id",
        "find . -execdir id",
        "find . -ok id",
        "find . -okdir id",
        "find . -delete",
        "find . -fprint out.txt",
        "find . -fprint0 out.txt",
        "find . -fprintf out.txt hi",
        "find . -fls out.txt",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let safe = "find . -maxdepth 2 -name app.log";
    assert!(validate_single_command(safe).is_ok());
    assert_eq!(classify_command_risk(safe), RiskLevel::Ecriture);
}

#[test]
fn zip_blocks_test_and_unzip_command_flags_and_allows_archive_creation() {
    let blocked = [
        "zip -T a.zip",
        "zip -TT id a.zip b",
        "zip -TTid a.zip b",
        "zip -qT a.zip b",
        "zip --test a.zip",
        "zip --te a.zip",
        "zip --unzip-command=id a.zip",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let safe = "zip -r out.zip dir";
    assert!(validate_single_command(safe).is_ok());
    assert_eq!(classify_command_risk(safe), RiskLevel::Ecriture);
}

#[test]
fn cmake_blocks_exec_and_build_modes_and_allows_simple_configure() {
    let blocked = [
        "cmake -E echo hi",
        "cmake -Eecho hi",
        "cmake -P script.cmake",
        "cmake -Pscript.cmake",
        "cmake --build out",
        "cmake --build=out",
        "cmake --install out",
        "cmake --install=out",
        "cmake --workflow --preset dev",
        "cmake --workflow=dev",
        "cmake --open out",
        "cmake --open=out",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    // Intentional behavior documented by suggest_ssh_alternatives.
    assert!(validate_single_command("cmake -S . -B build").is_ok());
}

#[test]
fn kubectl_blocks_listed_subcommands_and_allows_inspection() {
    let blocked_verbs = [
        "exec",
        "run",
        "debug",
        "cp",
        "proxy",
        "port-forward",
        "edit",
        "apply",
        "patch",
        "auth",
        "attach",
        "create",
        "replace",
        "delete",
        "plugin",
    ];
    for verb in blocked_verbs {
        let cmd = format!("kubectl -n default {verb} app");
        assert!(
            validate_single_command(&cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    assert!(validate_single_command("kubectl get pods").is_ok());
    assert!(validate_single_command("kubectl logs --tail 50 app").is_ok());
}

#[test]
fn rsync_blocks_network_rsh_daemon_and_config_and_allows_local_copy() {
    let blocked = [
        "rsync -e id a b",
        "rsync -ae id a b",
        "rsync -M--id a b",
        "rsync -aM a b",
        "rsync --rsh=id a b",
        "rsync --rsync-path=id a b",
        "rsync --daemon",
        "rsync --config=r.conf a b",
        "rsync --remote-option=x a b",
        "rsync rsync://host/mod dst",
        "rsync user@host:/tmp/a dst",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let safe = "rsync -av src dst";
    assert!(validate_single_command(safe).is_ok());
    assert_eq!(classify_command_risk(safe), RiskLevel::Ecriture);
}

#[test]
fn cpio_and_tar_enforce_force_local_and_exec_option_blocks() {
    let blocked = [
        "cpio --rsh-command=id",
        "cpio -i -F user@host:a.cpio",
        "tar xIf id a.tar",
        "tar xFf id a.tar",
        "tar -xf user@host:a.tar",
        "tar --checkpoint-action=exec=id -cf a.tar b",
        "tar --to-command=id -xf a.tar",
        "tar --use-compress-program=id -xf a.tar",
        "tar --rsh-command=id -xf a.tar",
        "tar --rmt-command=id -xf a.tar",
        "tar --info-script=id -xf a.tar",
        "tar --new-volume-script=id -xf a.tar",
        "tar -xIf id a.tar",
        "tar -xFf id a.tar",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let allowed = [
        "cpio --force-local -i -F my:a.cpio",
        "cpio -o -H newc",
        "tar --force-local -cf my:archive.tar dir",
        "tar --force-local --file=my:archive.tar -tf",
        "tar -tzf archive.tar.gz",
        "tar xf archive.tar",
    ];
    for cmd in allowed {
        assert!(
            validate_single_command(cmd).is_ok(),
            "expected allowed: {cmd}"
        );
    }
}

#[test]
fn git_blocks_overrides_and_restricted_subcommands_and_allows_safe_workflows() {
    let blocked = [
        "git clone EXT::id dest",
        "git rebase -x id main",
        "git rebase --exec=id main",
        "git -c core.pager=id log",
        "git -C /tmp status",
        "git --git-dir=/tmp/g status",
        "git --work-tree=/tmp/w status",
        "git --template=/tmp/t init",
        "git --config-env=a=b status",
        "git --exec-path=/tmp status",
        "git --upload-pack=id fetch",
        "git --receive-pack=id push",
        "git grep -O id foo",
        "git diff --ext-diff",
        "git diff --textconv",
        "git log --pager=id",
        "git log --paginate",
        "git log --open-files-in-pager=id",
        "git difftool",
        "git mergetool",
        "git config --list",
        "git submodule status",
        "git bisect start",
        "git filter-branch HEAD",
        "git send-email",
        "git hook run pre-commit",
        "git credential fill",
        "git help log",
        "git instaweb",
        "git daemon",
        "git shell",
        "git alias",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let allowed = [
        "git status",
        "git log -p -n 5",
        "git push -u origin main",
        "git diff HEAD",
        "git -- -c core.pager=id log",
    ];
    for cmd in allowed {
        assert!(
            validate_single_command(cmd).is_ok(),
            "expected allowed: {cmd}"
        );
    }
}

#[test]
fn container_commands_block_dangerous_mounts_namespaces_flags_and_shells() {
    let blocked = [
        "docker unshare id",
        "docker build .",
        "docker buildx build .",
        "docker compose up",
        "docker exec app sh",
        "docker run --rm alpine bash",
        "docker create alpine python3",
        "docker run --rm --pid host alpine ls",
        "docker run --rm --net host alpine ls",
        "docker run --rm --network host alpine ls",
        "docker run --rm --ipc host alpine ls",
        "docker run --rm --userns host alpine ls",
        "docker run --rm --uts host alpine ls",
        "docker run --rm --privileged alpine ls",
        "docker run --rm --pid=host alpine ls",
        "docker run --rm --entrypoint /bin/id alpine",
        "docker run --rm --entrypoint=/bin/id alpine",
        "docker run --rm --cap-add SYS_ADMIN alpine ls",
        "docker run --rm --cap-add=ALL alpine ls",
        "docker run --rm --device /dev/null alpine ls",
        "docker run --rm --device=/dev/null alpine ls",
        "docker run --rm --security-opt seccomp=unconfined alpine ls",
        "docker run --rm --volumes-from other alpine ls",
        "docker run --rm -v /:/host alpine ls",
        "docker run --rm -v /etc:/host alpine ls",
        "docker run --rm -v /proc:/host alpine ls",
        "docker run --rm -v /sys:/host alpine ls",
        "docker run --rm -v /dev:/host alpine ls",
        "docker run --rm -v /root:/host alpine ls",
        "docker run --rm -v /boot:/host alpine ls",
        "docker run --rm -v /var/run:/host alpine ls",
        "docker run --rm -v /run:/host alpine ls",
        "docker run --rm -v /home:/host alpine ls",
        "docker run --rm -v /users:/host alpine ls",
        "docker run --rm -v /opt/a/../etc:/host alpine ls",
        "docker run --rm -v /opt/docker.sock:/d.sock alpine ls",
        "docker run --rm -v /opt/podman.sock:/p.sock alpine ls",
        "docker run --rm -v /opt/containerd.sock:/c.sock alpine ls",
        "docker run --rm -v /opt/crio.sock:/r.sock alpine ls",
        "docker run --rm --volume=/etc/nginx:/host alpine ls",
        "docker run --rm -dv /etc:/host alpine ls",
        "docker run --rm -dv/etc:/host alpine ls",
        "docker run --rm --mount type=bind,src=/etc,dst=/host alpine ls",
        "docker run --rm --mount=type=bind,source=/root,dst=/host alpine ls",
        "podman run --rm --privileged alpine ls",
        "nerdctl run --rm --net=host alpine ls",
        "docker-compose exec app sh",
        "crictl exec app sh",
        "ctr run --rm --privileged alpine ls",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let allowed = [
        "docker ps",
        "docker exec app uptime",
        "docker run --rm -v /opt/app:/app alpine ls",
        "docker run --rm --mount type=bind,src=/opt/app,dst=/app alpine ls",
        "docker run --rm --mount type=volume,dst=/data alpine ls",
    ];
    for cmd in allowed {
        assert!(
            validate_single_command(cmd).is_ok(),
            "expected allowed: {cmd}"
        );
    }
}

#[test]
fn sed_enforces_allowlist_blocks_dangerous_scripts_and_classifies_in_place() {
    let blocked = [
        "sed -f script.sed f",
        "sed -nf script.sed f",
        "sed --file=script.sed f",
        "sed --fi script.sed f",
        "sed --unknown-flag '1p' f",
        "sed -f script.sed app.log",
        "sed 'e id' f",
        "sed 'w out.txt' f",
        "sed 'W out.txt' f",
        "sed 'r /etc/hosts' f",
        "sed 'R /etc/hosts' f",
        "sed 's/a/b/e' f",
        "sed 's/a/b/gw out.txt' f",
        "sed 's/a/b/W out.txt' f",
        "sed '1e id' f",
        "sed '$!e id' f",
        "sed '/a/Ie id' f",
        "sed '/a/Me id' f",
        "sed '0,/a/e id' f",
        "sed '1,+2s/a/b/e' f",
        "sed '1~2e id' f",
        "sed --expression='1p' --expression='e id' f",
        "sed --e='s/a/b/e' f",
        "sed -es/a/b/e f",
        "sed -- 'e id' f",
    ];
    for cmd in blocked {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected blocked: {cmd}"
        );
    }

    let allowed = [
        "sed -n '1,10p' app.log",
        "sed --quiet --regexp-extended --sandbox 's/a/b/g' app.log",
        "sed --silent --posix --separate --unbuffered --null-data '1p' app.log",
        "sed --zero-terminated --follow-symlinks --binary --debug '1p' app.log",
        "sed --line-length 80 '1p' app.log",
        "sed --l=80 '1p' app.log",
        "sed -in 's/a/b/' app.log",
        "sed --in-place=.bak 's/a/b/' app.log",
        "sed -l 80 '1p' app.log",
    ];
    for cmd in allowed {
        assert!(
            validate_single_command(cmd).is_ok(),
            "expected allowed: {cmd}"
        );
    }

    assert_eq!(
        classify_command_risk("sed -n '1,10p' app.log"),
        RiskLevel::Lecture
    );
    assert_eq!(
        classify_command_risk("sed -i 's/a/b/' app.log"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("sed -ni 's/a/b/' app.log"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("sed --in-place=.bak 's/a/b/' app.log"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("sed -n -ei '1p' app.log"),
        RiskLevel::Lecture
    );
    assert_eq!(classify_command_risk("sed '1p' -- -i"), RiskLevel::Lecture);
    assert_eq!(
        classify_command_risk("sed -i '1p' -- app.log"),
        RiskLevel::Ecriture
    );
}

#[test]
fn classify_command_risk_handles_pipes_quotes_sensitive_targets_and_parse_errors() {
    let fail_closed = [
        "",
        "   ",
        "ls |",
        "| ls",
        "ls || echo ok",
        "cat 'unterminated",
    ];
    for cmd in fail_closed {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Dangereux,
            "expected Dangereux for malformed input: {cmd:?}"
        );
    }

    assert_eq!(
        classify_command_risk("echo hi | rm /tmp/x"),
        RiskLevel::Dangereux
    );
    assert_eq!(
        classify_command_risk("echo hi | tee /tmp/x"),
        RiskLevel::Ecriture
    );
    assert_eq!(
        classify_command_risk("echo hi | head -n 5"),
        RiskLevel::Lecture
    );
    assert_eq!(
        classify_command_risk("echo \"hi | rm /tmp/x\""),
        RiskLevel::Lecture
    );

    let sensitive = [
        "cat /etc/shadow",
        "cat /etc//./foo/../shadow",
        "cat '/etc/'\"sha\"dow",
        "cat /etc/gshadow",
        "cat /etc/sudoers",
        "ls /etc/ssl/private",
        "cat /var/run/secrets/token",
        "ls /proc",
        "ls /proc/",
        "cat /proc/self/environ",
        "ls /root",
        "ls /etc/../root",
        "cat /home/u/.ssh/id_ed25519",
        "cat /home/u/.env",
        "cat site_config.json",
        "cat cert.pem",
        "cat priv.key",
        "printenv",
        "systemctl show-environment",
        "cat /home/u/.aws/credentials",
        "cat /home/u/.kube/config",
        "cat /home/u/.docker/config.json",
        "cat /home/u/.netrc",
        "cat /home/u/.npmrc",
        "cat /home/u/.pgpass",
        "cat /home/u/.pypirc",
        "cat /home/u/.git-credentials",
        "cat /home/u/.my.cnf",
        "cat /home/u/.bash_history",
        "cat vault.enc.json",
        "cat vault.key",
        "cat terraform.tfstate",
    ];
    for cmd in sensitive {
        assert_eq!(
            classify_command_risk(cmd),
            RiskLevel::Dangereux,
            "expected Dangereux for sensitive target: {cmd}"
        );
    }

    assert_eq!(
        classify_command_risk("cat /etc/nginx/nginx.conf"),
        RiskLevel::Lecture
    );
    assert_eq!(
        classify_command_risk("cat /var/log/app.log"),
        RiskLevel::Lecture
    );
}

#[test]
fn batch_cd_sensitivity_tracks_sensitive_dirs_and_resets_on_safe_absolute_cd() -> TestResult {
    let cfg = dev_cfg();

    let seq = ["cd /etc", "cat hosts", "cd /tmp", "cat hosts"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &seq)
    else {
        return Err("expected AllowedForApproval for cd/cat sequence".into());
    };
    assert_eq!(prep.commands[0].risk, RiskLevel::Dangereux);
    assert_eq!(prep.commands[1].risk, RiskLevel::Dangereux);
    assert_eq!(prep.commands[2].risk, RiskLevel::Ecriture);
    assert_eq!(prep.commands[3].risk, RiskLevel::Lecture);
    assert_eq!(prep.overall_risk, RiskLevel::Dangereux);

    let ssh_dir = ["cd /home/u/.ssh", "ls"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_ssh) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &ssh_dir)
    else {
        return Err("expected AllowedForApproval for .ssh cd sequence".into());
    };
    assert_eq!(prep_ssh.commands[0].risk, RiskLevel::Dangereux);
    assert_eq!(prep_ssh.commands[1].risk, RiskLevel::Dangereux);

    let piped_cd = ["cd /etc/ssl | cat", "ls"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_pipe) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &piped_cd)
    else {
        return Err("expected AllowedForApproval for piped cd sequence".into());
    };
    assert_eq!(prep_pipe.commands[0].risk, RiskLevel::Dangereux);
    assert_eq!(prep_pipe.commands[1].risk, RiskLevel::Lecture);

    let dashdash_cd = ["cd -- /var/run/secrets", "ls"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_dd) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &dashdash_cd)
    else {
        return Err("expected AllowedForApproval for cd -- sequence".into());
    };
    assert_eq!(prep_dd.commands[0].risk, RiskLevel::Dangereux);
    assert_eq!(prep_dd.commands[1].risk, RiskLevel::Dangereux);

    let norm_cd = ["cd /tmp/../etc", "ls"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_norm) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &norm_cd)
    else {
        return Err("expected AllowedForApproval for normalized cd sequence".into());
    };
    assert_eq!(prep_norm.commands[0].risk, RiskLevel::Dangereux);
    assert_eq!(prep_norm.commands[1].risk, RiskLevel::Dangereux);

    Ok(())
}
