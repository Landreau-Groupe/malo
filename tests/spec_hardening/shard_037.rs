use malo_core::ssh::{build_ssh_argv, validate_raw_approved_command};

use crate::common::TestResult;

/// HARDENING-ID: shard_037-H01 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:428 validate_raw_approved_command
#[test]
fn raw_approved_rejects_whitespace_obfuscated_binary_decode() {
    let payloads = [
        ["echo ZQ== | ", "base", "64  -d"].concat(),
        ["echo ZQ== | ", "base", "64  --decode"].concat(),
        ["echo AA== | ", "base", "32  -d"].concat(),
        ["echo AA== | ", "base", "32  --decode"].concat(),
        ["echo 61 | ", "xx", "d  -r"].concat(),
    ];
    for cmd in &payloads {
        assert!(
            validate_raw_approved_command(cmd).is_err(),
            "obfuscated binary decoding with repeated spaces bypassed raw filter: {cmd:?}"
        );
    }
}

/// HARDENING-ID: shard_037-H02 | RISK: Injection | TARGET: crates/malo-core/src/ssh.rs:450 validate_raw_approved_command
#[test]
fn raw_approved_rejects_spaced_and_subshell_eval() {
    let payloads = [
        ["uptime; ", "ev", "al id"].concat(),
        ["true && ", "ev", "al id"].concat(),
        ["false || ", "ev", "al id"].concat(),
        ["echo $(", "ev", "al id)"].concat(),
        ["(", "ev", "al id)"].concat(),
    ];
    for cmd in &payloads {
        assert!(
            validate_raw_approved_command(cmd).is_err(),
            "dynamic eval after separator/subshell bypassed raw filter: {cmd:?}"
        );
    }
}

/// HARDENING-ID: shard_037-H03 | RISK: IO | TARGET: crates/malo-core/src/ssh.rs:241 build_ssh_argv
#[test]
fn build_ssh_argv_splits_port_and_unbrackets_ipv6_for_openssh() -> TestResult {
    let with_port = build_ssh_argv("user@dev.example.invalid:2222")?;
    let sep = with_port
        .iter()
        .position(|a| a == "--")
        .ok_or("missing '--' separator")?;
    let p_pos = with_port[..sep]
        .iter()
        .position(|a| a == "-p")
        .ok_or("expected '-p' before '--' for host:port target")?;
    assert_eq!(with_port.get(p_pos + 1).map(String::as_str), Some("2222"));
    assert_eq!(
        with_port.last().map(String::as_str),
        Some("user@dev.example.invalid")
    );

    let ipv6_port = build_ssh_argv("user@[::1]:2222")?;
    let sep6 = ipv6_port
        .iter()
        .position(|a| a == "--")
        .ok_or("missing '--' separator for IPv6 target")?;
    let p6_pos = ipv6_port[..sep6]
        .iter()
        .position(|a| a == "-p")
        .ok_or("expected '-p' before '--' for [ipv6]:port target")?;
    assert_eq!(ipv6_port.get(p6_pos + 1).map(String::as_str), Some("2222"));
    assert_eq!(ipv6_port.last().map(String::as_str), Some("user@::1"));

    let ipv6_only = build_ssh_argv("user@[::1]")?;
    assert_eq!(ipv6_only.last().map(String::as_str), Some("user@::1"));
    Ok(())
}
