use malo_core::ssh_ops::{resolve_host_exact_or_prefix, resolve_jump_spec};
use malo_core::{Environment, SshConfig, SshHost};

use crate::common::TestResult;

fn host_with_jump(alias: &str, env: Environment, target: &str, jump: &str) -> SshHost {
    let mut h = SshHost::simple(alias.to_owned(), env, target.to_owned());
    h.jump_host = Some(jump.to_owned());
    h
}

/// HARDENING-ID: shard_041-H01 | RISK: Injection | TARGET: crates/malo-core/src/ssh_ops.rs:217 expand_jump_recursive
#[test]
fn resolve_jump_spec_rejects_invalid_alias_hop_target() {
    for bad_target in ["-oProxyCommand=id", "ops@bastion.invalid,ops@evil.invalid"] {
        let cfg = SshConfig {
            hosts: vec![SshHost::simple(
                "bastion".to_owned(),
                Environment::Dev,
                bad_target.to_owned(),
            )],
            ..SshConfig::default()
        };
        let app = host_with_jump("app", Environment::Dev, "ops@app.invalid", "bastion");
        let res = resolve_jump_spec(&cfg, &app);
        assert!(
            res.is_err(),
            "invalid alias hop target {bad_target:?} must be rejected, got {res:?}"
        );
    }
}

/// HARDENING-ID: shard_041-H02 | RISK: Overflow | TARGET: crates/malo-core/src/ssh_ops.rs:217 expand_jump_recursive
#[test]
fn resolve_jump_spec_enforces_max_16_hops_post_order() -> TestResult {
    let cfg = SshConfig {
        hosts: vec![
            host_with_jump(
                "a1",
                Environment::Dev,
                "ops@a1.invalid",
                "r1.invalid,r2.invalid,r3.invalid,r4.invalid,r5.invalid",
            ),
            host_with_jump(
                "a2",
                Environment::Dev,
                "ops@a2.invalid",
                "r6.invalid,r7.invalid,r8.invalid,r9.invalid,r10.invalid",
            ),
            host_with_jump(
                "a3",
                Environment::Dev,
                "ops@a3.invalid",
                "r11.invalid,r12.invalid,r13.invalid",
            ),
            host_with_jump("j1", Environment::Dev, "ops@j1.invalid", "a1,a2,a3"),
        ],
        ..SshConfig::default()
    };
    let app = host_with_jump("app", Environment::Dev, "ops@app.invalid", "j1");
    if let Some(spec) = resolve_jump_spec(&cfg, &app)? {
        let count = spec.split(',').count();
        assert!(
            count <= 16,
            "ProxyJump chain exceeded max 16 hops: got {count} ({spec})"
        );
    }
    Ok(())
}

/// HARDENING-ID: shard_041-H03 | RISK: Injection | TARGET: crates/malo-core/src/ssh_ops.rs:64 resolve_host_exact_or_prefix
#[test]
fn resolve_host_exact_or_prefix_sanitizes_ambiguous_aliases() {
    let cfg = SshConfig {
        hosts: vec![
            SshHost::simple(
                "app\u{001B}[31m1\u{001B}[0m".to_owned(),
                Environment::Dev,
                "ops@a1.invalid".to_owned(),
            ),
            SshHost::simple(
                "app\u{202E}2".to_owned(),
                Environment::Dev,
                "ops@a2.invalid".to_owned(),
            ),
        ],
        ..SshConfig::default()
    };
    let res = resolve_host_exact_or_prefix(&cfg, "app");
    assert!(res.is_err(), "expected ambiguous prefix error");
    if let Err(err) = res {
        let msg = err.to_string();
        assert!(
            !msg.contains('\u{001B}') && !msg.contains('\u{202E}'),
            "ambiguous alias error leaked raw ANSI/bidi chars: {msg:?}"
        );
    }
}
