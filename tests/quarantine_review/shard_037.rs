use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh::{
    RiskLevel, SshFilterOutcome, evaluate_ssh_request, validate_raw_approved_command,
    validate_single_command,
};

fn dev_config() -> SshConfig {
    let mut cfg = SshConfig::default();
    cfg.hosts.push(SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    ));
    cfg
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:394 | Bare `cd` (to `$HOME`) and `cd -` (to previous dir) reset `cwd_sensitive` to false, lowering subsequent `ls` from `Dangereux` to `Lecture` | Should bare `cd` and `cd -` keep or set `cwd_sensitive = true`?
#[test]
#[ignore = "QUARANTINE_PREPROD: risk policy decision for bare cd and cd - resetting batch cwd_sensitive"]
fn bare_cd_and_cd_dash_reset_cwd_sensitivity() {
    let cfg = dev_config();
    for second in ["cd", "cd -"] {
        assert!(matches!(
            evaluate_ssh_request(
                &cfg,
                "dev",
                "cd check",
                &["cd /etc".to_owned(), second.to_owned(), "ls".to_owned()]
            ),
            SshFilterOutcome::AllowedForApproval(prep)
                if prep.commands[2].risk == RiskLevel::Dangereux
        ));
    }
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:614 | `is_blocked_command_name` blocks exact `luac` as a special case inside `BLOCKED_VERSIONED_PREFIXES`, leaving versioned `luac5.4`/`luac-5.4` allowed | Should `luac` be moved into `BLOCKED_VERSIONED_PREFIXES`?
#[test]
#[ignore = "QUARANTINE_PREPROD: command blocklist scope decision for versioned luac binaries"]
fn versioned_luac_binaries_allowed_despite_exact_luac_block() {
    assert!(validate_single_command("luac").is_err());
    assert!(validate_single_command("luac5.4").is_err());
    assert!(validate_single_command("luac-5.4").is_err());
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:686 | Strict `kubectl` filter blocks 15 subcommands but allows `scale`, `rollout`, `drain`, `cordon`, `config`, and `--kubeconfig=...` as `Ecriture` | Should those subcommands and `--kubeconfig` be blocked in strict mode?
#[test]
#[ignore = "QUARANTINE_PREPROD: kubectl subcommand allow/block policy scope decision"]
fn kubectl_extra_mutating_subcommands_and_kubeconfig_allowed() {
    for cmd in [
        "kubectl scale deploy app --replicas=0",
        "kubectl drain node-1",
        "kubectl config view",
        "kubectl --kubeconfig=/tmp/alt get pods",
    ] {
        assert!(
            validate_single_command(cmd).is_err(),
            "expected policy decision on {cmd:?}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/ssh.rs:421 | `validate_raw_approved_command` uses naive substring matching (can block benign prose arguments and miss `openssl enc -d`, `--dec`, or quote-split `ev'al'`) | Should `allow_raw_approved` replace substring checks with POSIX-aware tokenization?
#[test]
#[ignore = "QUARANTINE_PREPROD: raw-mode filter tradeoff between literal substrings and POSIX tokenization"]
fn raw_approved_substring_matching_tradeoffs() {
    let benign_msg = ["echo note: ", "base", "64 -d disabled"].concat();
    let quote_split = ["ev", "'al' id"].concat();
    assert!(validate_raw_approved_command(&benign_msg).is_ok());
    assert!(validate_raw_approved_command(&quote_split).is_err());
    assert!(validate_raw_approved_command("openssl enc -d -aes-256-cbc").is_err());
}
