use malo_core::ssh_ops::{build_host_ssh_argv, build_scp_operation, resolve_jump_spec};
use malo_core::{Environment, SshConfig, SshHost};

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:193 | Non-prod ProxyJump alias hops check only `jump_host.environment.is_prod()`, whereas raw hops (line 220) also reject targets whose normalized hostname matches a prod host | Should alias-resolved ProxyJump hops also be blocked if their normalized target hostname matches a prod host?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether dev aliases sharing a prod hostname must be blocked as ProxyJump hops"]
fn q_alias_jump_hop_sharing_prod_hostname() {
    let mut app = SshHost::simple(
        "dev-app".to_owned(),
        Environment::Dev,
        "ops@app.invalid".to_owned(),
    );
    app.jump_host = Some("dev-pivot".to_owned());
    let cfg = SshConfig {
        hosts: vec![
            SshHost::simple(
                "prod-db".to_owned(),
                Environment::Prod,
                "ops@shared.invalid:22".to_owned(),
            ),
            SshHost::simple(
                "dev-pivot".to_owned(),
                Environment::Dev,
                "ops@shared.invalid:2222".to_owned(),
            ),
            app.clone(),
        ],
        ..SshConfig::default()
    };
    assert!(resolve_jump_spec(&cfg, &app).is_err());
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:274 | `build_host_ssh_argv` does not check `host.environment.is_prod()` or `allow_prod_approved`, unlike `build_ping_argv` (line 306) and `build_scp_operation` (line 482) | Should `build_host_ssh_argv` itself reject prod hosts when `allow_prod_approved` is false, or leave prod gating to callers?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether prod gating belongs inside build_host_ssh_argv or only in callers"]
fn q_build_host_ssh_argv_prod_gate() {
    let prod = SshHost::simple(
        "prod-1".to_owned(),
        Environment::Prod,
        "ops@prod.invalid".to_owned(),
    );
    let cfg = SshConfig {
        allow_prod_approved: false,
        hosts: vec![prod.clone()],
        ..SshConfig::default()
    };
    assert!(build_host_ssh_argv(&cfg, &prod, false).is_err());
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:393 | `validate_cp_remote_path` blocks `*`, `?`, `{`, `}`, `~`, etc., but allows `[` and `]` (glob brackets in legacy `scp -O`, yet valid in routes like `[id].tsx`) | Should `validate_cp_remote_path` reject `[` and `]` or keep allowing them?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether '[' and ']' should be rejected in remote scp paths"]
fn q_scp_remote_path_allows_brackets() {
    let cfg = SshConfig {
        hosts: vec![SshHost::simple(
            "dev".to_owned(),
            Environment::Dev,
            "ops@dev.invalid".to_owned(),
        )],
        ..SshConfig::default()
    };
    assert!(build_scp_operation(&cfg, "./local", "dev:/tmp/[a].log").is_err());
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:259 | `push_common_host_opts` validates `id_file.trim()` inside `validate_ssh_identity_file` but pushes untrimmed `id_file.clone()` after `-i` | Should `push_common_host_opts` pass `id_file.trim()` to `-i` or reject padded whitespace in `identity_file`?
#[test]
#[ignore = "QUARANTINE_PREPROD: decide whether identity_file should be trimmed when pushed to -i"]
fn q_identity_file_whitespace_padding_passed_untrimmed() {
    let mut dev = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.invalid".to_owned(),
    );
    dev.identity_file = Some("  /tmp/id_ed25519  ".to_owned());
    let cfg = SshConfig {
        hosts: vec![dev.clone()],
        ..SshConfig::default()
    };
    let argv = build_host_ssh_argv(&cfg, &dev, false);
    assert!(matches!(
        argv,
        Ok(ref args) if args.windows(2).any(|w| {
            w.first().map(String::as_str) == Some("-i")
                && w.get(1).map(String::as_str) == Some("/tmp/id_ed25519")
        })
    ));
}
