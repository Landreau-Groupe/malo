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

/// QUARANTINE: crates/malo-core/src/ssh.rs:769 | cmake -S . -B build is currently allowed even though configuring executes arbitrary CMakeLists.txt execute_process() commands | Should cmake configure/generate mode require allow_raw_approved instead of being allowed in strict mode?
#[test]
#[ignore = "QUARANTINE_PREPROD: cmake configure mode runs CMakeLists.txt code; policy tradeoff between documented allow and stricter block"]
fn cmake_allows_configure_mode_which_executes_cmakelists() {
    assert!(validate_single_command("cmake -S . -B build").is_ok());
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:786 | kubectl blocks listed exec/mutation verbs but allows config, --kubeconfig, scale, set, rollout, label, annotate, drain, cordon, taint, and expose | Should kubectl also block --kubeconfig and mutating subcommands (preserving read-only rollout status)?
#[test]
#[ignore = "QUARANTINE_PREPROD: kubectl verb and --kubeconfig scope involves legitimate inspection workflows (e.g. rollout status)"]
fn kubectl_allows_config_kubeconfig_and_cluster_mutating_verbs() {
    for cmd in [
        "kubectl --kubeconfig=/tmp/evil.yaml get pods",
        "kubectl config view --raw",
        "kubectl scale deployment app --replicas=0",
        "kubectl rollout restart deployment app",
    ] {
        assert!(validate_single_command(cmd).is_ok());
    }
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:741 | find blocks exec/write/delete actions but allows GNU find -files0-from to read arbitrary files as path lists | Should -files0-from be added to find_has_dangerous_action?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy question whether -files0-from (file read, non-exec) should be blocked in strict mode"]
fn find_allows_files0_from_arbitrary_file_read() {
    assert!(validate_single_command("find -files0-from /etc/hosts -print").is_ok());
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:950 | container mounts allow /var/lib/docker, --cgroupns=host, and docker cp even though they can access host/daemon data | Should /var/lib/docker, --cgroupns=host, or docker cp be blocked in strict mode?
#[test]
#[ignore = "QUARANTINE_PREPROD: restricting /var/lib/docker, --cgroupns=host, or docker cp may alter legitimate admin/dev usage"]
fn container_allows_var_lib_docker_mount_cgroupns_host_and_docker_cp() {
    for cmd in [
        "docker run --rm -v /var/lib/docker:/d alpine ls",
        "docker run --rm --cgroupns=host alpine ls",
        "docker cp app:/etc/hosts ./hosts",
    ] {
        assert!(validate_single_command(cmd).is_ok());
    }
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1066 | scanning all args after exec/run/create with is_blocked_command_name rejects benign container names matching versioned prefixes like php-fpm or node-api | Should container name/image arguments be exempted or kept fail-closed?
#[test]
#[ignore = "QUARANTINE_PREPROD: fail-closed prefix match blocks container names like php-fpm and node-api; usability vs strictness tradeoff"]
fn container_blocks_benign_names_matching_versioned_interpreter_prefixes() {
    assert!(validate_single_command("docker exec php-fpm uptime").is_err());
    assert!(validate_single_command("docker exec node-api uptime").is_err());
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1254 | is_sensitive_directory_path covers /etc, /proc, /root, /var/run/secrets, and dot-dirs but not /sys, /dev, /boot, /var/run, /run, or /home | Should those directories also be classified Dangereux for cd tracking?
#[test]
#[ignore = "QUARANTINE_PREPROD: promoting cd into /home, /run, or /var/run to Dangereux is a click-fatigue vs sensitivity policy choice"]
fn sensitive_directory_path_excludes_sys_dev_boot_run_and_home() -> TestResult {
    let cfg = dev_cfg();
    let seq = ["cd /sys", "ls"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let SshFilterOutcome::AllowedForApproval(prep) =
        evaluate_ssh_request(&cfg, "dev", "inspect", &seq)
    else {
        return Err("expected AllowedForApproval for cd /sys && ls".into());
    };
    assert_eq!(prep.commands[0].risk, RiskLevel::Ecriture);
    assert_eq!(prep.commands[1].risk, RiskLevel::Lecture);
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:1330 | SENSITIVE_TARGETS omits container runtime sockets (docker.sock, podman.sock, containerd.sock, crio.sock) that is_sensitive_host_mount_source treats as sensitive | Should container runtime sockets also promote command risk to Dangereux?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy decision whether accessing socket paths without bind-mounting should be classified Dangereux"]
fn sensitive_targets_excludes_container_runtime_sockets() {
    assert_eq!(
        classify_command_risk("ls -la /var/run/docker.sock"),
        RiskLevel::Lecture
    );
}
