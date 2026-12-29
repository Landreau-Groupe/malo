use crate::common::TestResult;
use malo_core::config::{Environment, SshConfig, SshHost};
use malo_core::ssh_ops::{build_tunnel_operation, parse_openssh_config};

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:614 | A `prod` host registered at `127.0.0.1` blocks `dev` local-port forwards (`"5432"` -> remote `127.0.0.1`, i.e., `dev`'s own loopback) | Should a `prod` loopback entry block `dev` tunnels targeting `127.0.0.1`?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether prod target 127.0.0.1 should block dev loopback tunnels"]
fn tunnel_dev_loopback_blocked_by_prod_loopback_target() -> TestResult {
    let mut cfg = SshConfig::default();
    let dev = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    );
    let prod = SshHost::simple(
        "prod-local".to_owned(),
        Environment::Prod,
        "deploy@127.0.0.1".to_owned(),
    );
    cfg.hosts.push(dev.clone());
    cfg.hosts.push(prod);
    assert!(build_tunnel_operation(&cfg, &dev, "5432").is_ok());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:618 | `h.alias.eq_ignore_ascii_case(&remote_host)` uses raw `remote_host` instead of trailing-dot-normalized `norm_rhost`, so `"5432:prod-web.:5432"` is not blocked (whereas `"5432:prod.example.invalid.:5432"` is) | Should trailing dots be stripped when comparing against `prod` aliases in tunnel pivot checks?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm trailing-dot normalization policy for prod alias pivot check"]
fn tunnel_prod_alias_with_trailing_dot_not_blocked() -> TestResult {
    let mut cfg = SshConfig::default();
    let dev = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    );
    let prod = SshHost::simple(
        "prod-web".to_owned(),
        Environment::Prod,
        "deploy@prod.example.invalid".to_owned(),
    );
    cfg.hosts.push(dev.clone());
    cfg.hosts.push(prod);
    assert!(build_tunnel_operation(&cfg, &dev, "5432:prod-web.:5432").is_err());
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:572 | `parse_tunnel_spec` accepts non-canonical numeric IPv4 forms (`012.0.0.5`, `0x0a000005`, `167772165`) that bypass exact string matching against `prod` IPv4 `10.0.0.5` on `inet_aton`-compatible resolvers | Should non-canonical numeric IPv4 literals be rejected or normalized in tunnel specs?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm policy for octal/hex/integer IPv4 tunnel remote hosts"]
fn tunnel_non_canonical_numeric_ipv4_not_matched_against_prod_ip() -> TestResult {
    let mut cfg = SshConfig::default();
    let dev = SshHost::simple(
        "dev".to_owned(),
        Environment::Dev,
        "ops@dev.example.invalid".to_owned(),
    );
    let prod = SshHost::simple(
        "prod-ip".to_owned(),
        Environment::Prod,
        "deploy@10.0.0.5".to_owned(),
    );
    cfg.hosts.push(dev.clone());
    cfg.hosts.push(prod);
    for spec in [
        "5432:012.0.0.5:5432",
        "5432:0x0a000005:5432",
        "5432:167772165:5432",
    ] {
        assert!(build_tunnel_operation(&cfg, &dev, spec).is_err());
    }
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:781 | `parse_openssh_config` strips `"` before splitting `#` comments and before splitting multiple `Host` aliases, silently dropping `Host "web-1" # note` and `Host "a" "b"` | Should comments be stripped before unquoting each `Host` alias?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm quote-stripping order for OpenSSH Host lines"]
fn parse_openssh_config_quoted_host_with_inline_comment_or_multiple_quoted_aliases() -> TestResult {
    let raw = "Host \"web-1\" # note\n    HostName 10.0.0.1\nHost \"a\" \"b\"\n    HostName 10.0.0.2\n";
    let parsed = parse_openssh_config(raw, Environment::Dev);
    let aliases: Vec<&str> = parsed.iter().map(|h| h.alias.as_str()).collect();
    assert_eq!(aliases, vec!["web-1", "a", "b"]);
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:781 | A malformed bare `Match` line (empty value) hits `continue` before closing the active `Host` block, allowing subsequent directives to bleed into it, and repeated `Host dev` blocks emit duplicate entries instead of merging | Should bare `Match` terminate the preceding `Host` block and should duplicate aliases merge?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm bare Match handling and duplicate Host block merging"]
fn parse_openssh_config_bare_match_bleeds_and_duplicate_hosts_not_merged() -> TestResult {
    let raw = "Host dev\nMatch\n    HostName 10.0.0.2\nHost dev\n    HostName 10.0.0.3\n";
    let parsed = parse_openssh_config(raw, Environment::Dev);
    assert_eq!(parsed.len(), 1);
    let first = parsed.first().ok_or("missing dev")?;
    assert_eq!(first.target, "dev");
    Ok(())
}

/// QUARANTINE: crates/malo-core/src/ssh_ops.rs:828 | `ProxyJump none` is preserved verbatim as `jump_host: Some("none")` instead of clearing `jump_host` to `None` | Should `ProxyJump none` normalize `jump_host` to `None` during OpenSSH config import?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether ProxyJump none should import as None"]
fn parse_openssh_config_proxyjump_none_preserved_literally() -> TestResult {
    let raw = "Host dev\n    HostName 10.0.0.2\n    ProxyJump none\n";
    let parsed = parse_openssh_config(raw, Environment::Dev);
    let first = parsed.first().ok_or("missing dev")?;
    assert!(first.jump_host.is_none());
    Ok(())
}
