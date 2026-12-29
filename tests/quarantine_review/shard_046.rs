use malo_core::ssh::RiskLevel;
use malo_core::vault::{
    classify_vault_exec_risk, scrub_secrets_from_bytes, validate_vault_exec_command,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1217 | validate_container_args allows docker inspect, logs, -H/--host, --config, and context | Should container inspection and remote-daemon/config flags be blocked during secret injection?
#[test]
#[ignore = "QUARANTINE_PREPROD: ambiguous container subcommand/flag policy (inspect, logs, -H, --config, context)"]
fn container_args_inspect_and_remote_daemon_flags_policy() {
    for cmd in [
        &["docker", "inspect", "my-container"][..],
        &["docker", "logs", "my-container"][..],
        &["docker", "-H", "unix:///tmp/other.sock", "ps"][..],
        &["docker", "--config=/tmp/cfg", "ps"][..],
    ] {
        assert!(validate_vault_exec_command(&argv(cmd)).is_err());
    }
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1331 | docker-compose, podman-compose, ctr, and crictl are restricted by validate_container_args yet classify as RiskLevel::Ecriture | Should container companion binaries classify as RiskLevel::Dangereux?
#[test]
#[ignore = "QUARANTINE_PREPROD: risk badge consistency for docker-compose, podman-compose, ctr, crictl"]
fn container_companion_binaries_risk_level_policy() {
    for bin in ["docker-compose", "podman-compose", "ctr", "crictl"] {
        assert_eq!(
            classify_vault_exec_risk(&argv(&[bin, "ps"])),
            RiskLevel::Dangereux
        );
    }
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1320 | /proc/ and encodedcommand checks only inspect rest (argv[1..]), so argv[0] = "/proc/self/exe" passes when resolved_binary is None | Should validate_vault_exec_with_resolved_binary also reject /proc/ in argv[0]?
#[test]
#[ignore = "QUARANTINE_PREPROD: whether argv[0] under /proc/ should be rejected before symlink resolution"]
fn vault_exec_argv0_proc_path_policy() {
    assert!(validate_vault_exec_command(&argv(&["/proc/self/exe", "--help"])).is_err());
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1249 | short_flag_cluster_has_any(arg, b"ve") is case-sensitive so -qE is allowed while -E and -qe are blocked | Should short flag cluster checks be case-insensitive?
#[test]
#[ignore = "QUARANTINE_PREPROD: case sensitivity of short flag clusters in validate_container_args"]
fn container_args_short_flag_cluster_case_policy() {
    assert!(validate_vault_exec_command(&argv(&["docker", "ps", "-qE"])).is_err());
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1488 | json_escape_secret emits lowercase \u00xx for control chars only and does not emit \uXXXX for non-ASCII UTF-8 (e.g. Python ensure_ascii=True) | Should JSON scrubbing also match \uXXXX escapes for non-ASCII characters and uppercase \u00XX?
#[test]
#[ignore = "QUARANTINE_PREPROD: whether scrubber should generate ensure_ascii \\uXXXX JSON escape variants"]
fn scrubber_json_unicode_escape_policy() {
    let (out, names) =
        scrub_secrets_from_bytes(br"caf\u00e91234", &[("u_json", "caf\u{00e9}1234")]);
    assert_eq!(names, vec!["u_json".to_owned()]);
    assert!(!String::from_utf8_lossy(&out).contains(r"\u00e9"));
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1258. High-risk binaries (kubectl, terraform, ansible, psql, mysql, wget) have no dedicated argument validator in validate_tool_specific_args. Question: should these tools have dedicated subcommand/flag blocklists during secret injection?
#[test]
#[ignore = "QUARANTINE_PREPROD: scope of per-tool argument restrictions for kubectl/psql/wget/terraform/ansible/mysql"]
fn high_risk_tools_without_arg_validator_policy() {
    assert!(validate_vault_exec_command(&argv(&["kubectl", "exec", "pod", "--", "env"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["wget", "-O", "/tmp/out", "https://example.invalid"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["psql", "-c", "SELECT 1"])).is_err());
}
