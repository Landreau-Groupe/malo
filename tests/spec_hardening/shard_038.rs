use crate::common::TestResult;
use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh::{RiskLevel, SshFilterOutcome, evaluate_ssh_request, validate_single_command};

fn dev_cfg() -> SshConfig {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "dev.example.invalid".to_owned(),
    ));
    cfg
}

/// HARDENING-ID: shard_038-H01 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:825 cpio_has_remote_or_rsh
#[test]
fn cpio_force_local_after_double_dash_bypasses_remote_check() {
    let cmd = "cpio -i -F user@host:archive.cpio -- --force-local";
    assert!(
        validate_single_command(cmd).is_err(),
        "cpio '--force-local' after '--' is a pattern argument, not an option, and must not bypass remote ':' rejection: {cmd}"
    );
}

/// HARDENING-ID: shard_038-H02 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:831 tar_has_exec_option
#[test]
fn tar_force_local_after_double_dash_bypasses_remote_check() {
    let cmd = "tar -xf user@host:archive.tar -- --force-local";
    assert!(
        validate_single_command(cmd).is_err(),
        "tar '--force-local' after '--' is a member name, not an option, and must not bypass remote ':' rejection: {cmd}"
    );
}

/// HARDENING-ID: shard_038-H03 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:886 find_git_exec_override
#[test]
fn git_namespace_value_flips_seen_subcommand_and_bypasses_c_override() {
    let cmd = "git --namespace x -c core.fsmonitor=id status";
    assert!(
        validate_single_command(cmd).is_err(),
        "value-taking global git option '--namespace x' must not end global-option scanning before '-c': {cmd}"
    );
}

/// HARDENING-ID: shard_038-H04 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:881 find_git_exec_override
#[test]
fn git_init_and_clone_template_after_subcommand_bypass_template_block() {
    for cmd in [
        "git init --template=/tmp/evil repo",
        "git clone --template=/tmp/evil repo dest",
    ] {
        assert!(
            validate_single_command(cmd).is_err(),
            "subcommand '--template=' must be blocked on init/clone just like before the subcommand: {cmd}"
        );
    }
}

/// HARDENING-ID: shard_038-H05 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:915 git_dangerous_token_anywhere
#[test]
fn git_clone_short_u_bypasses_upload_pack_block() {
    let cmd = "git clone -u /bin/id repo dest";
    assert!(
        validate_single_command(cmd).is_err(),
        "git clone '-u' is the short-flag alias for blocked '--upload-pack': {cmd}"
    );
}

/// HARDENING-ID: shard_038-H06 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:861 find_git_exec_override
#[test]
fn git_rebase_bundled_ix_bypasses_exec_block() {
    let cmd = "git rebase -ix id main";
    assert!(
        validate_single_command(cmd).is_err(),
        "bundled '-ix' passes '-x' to git rebase and must be rejected: {cmd}"
    );
}

/// HARDENING-ID: shard_038-H07 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:1022 container_mount_arg_is_dangerous
#[test]
fn docker_short_v_equals_bypasses_sensitive_host_mount_block() {
    for cmd in [
        "docker run --rm -v=/:/host alpine ls",
        "docker run --rm -v=/etc:/host alpine ls",
    ] {
        assert!(
            validate_single_command(cmd).is_err(),
            "short flag '-v=' must strip leading '=' before checking host mount source: {cmd}"
        );
    }
}

/// HARDENING-ID: shard_038-H08 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:1084 container_has_dangerous_exec
#[test]
fn docker_privileged_equals_true_bypasses_privileged_block() {
    let cmd = "docker run --rm --privileged=true alpine ls";
    assert!(
        validate_single_command(cmd).is_err(),
        "'--privileged=true' must be rejected just like '--privileged': {cmd}"
    );
}

/// HARDENING-ID: shard_038-H09 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:1270 update_batch_cd_sensitivity
#[test]
fn batch_cd_dot_and_cd_dash_clear_sensitive_cwd_tracking() -> TestResult {
    let cfg = dev_cfg();

    let dot_seq = ["cd /etc", "cd .", "cat shadow"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_dot) =
        evaluate_ssh_request(&cfg, "dev", "read", &dot_seq)
    else {
        return Err("expected AllowedForApproval for cd /etc && cd . && cat shadow".into());
    };
    assert_eq!(
        prep_dot.commands[2].risk,
        RiskLevel::Dangereux,
        "'cd .' stays inside '/etc', so 'cat shadow' must remain RiskLevel::Dangereux"
    );

    let dash_seq = ["cd /etc", "cd /tmp", "cd -", "cat shadow"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep_dash) =
        evaluate_ssh_request(&cfg, "dev", "read", &dash_seq)
    else {
        return Err(
            "expected AllowedForApproval for cd /etc && cd /tmp && cd - && cat shadow".into(),
        );
    };
    assert_eq!(
        prep_dash.commands[3].risk,
        RiskLevel::Dangereux,
        "'cd -' returns to '/etc', so 'cat shadow' must remain RiskLevel::Dangereux"
    );

    Ok(())
}
