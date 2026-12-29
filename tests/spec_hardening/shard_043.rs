use malo_core::config::SudoConfig;
use malo_core::sudo::validate_sudo_argv;

fn enabled_cfg() -> SudoConfig {
    SudoConfig {
        allow_sudo_approved: true,
        password_secret: Some("sudo-local".to_owned()),
    }
}

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_owned()).collect()
}

/// HARDENING-ID: shard_043-H01 | RISK: Injection | TARGET: crates/malo-core/src/sudo.rs:128 touches_forbidden_sudo_target
#[test]
fn forbidden_sudo_target_rejects_unnormalized_paths() {
    let cfg = enabled_cfg();
    let cases: &[&[&str]] = &[
        &["cat", "/etc//sudoers"],
        &["cat", "/etc/./sudoers"],
        &["cat", "/etc/pam.d/../sudoers"],
        &["cat", "/etc/pam.d/../sudoers.d/local"],
        &["cat", "/etc//shadow"],
        &["cat", "/etc/./shadow"],
        &["cat", "/etc/pam.d/../shadow"],
        &["cat", "/etc/./gshadow"],
        &["cat", "/home/u/.ssh/./id_ed25519"],
        &["cat", "/home/u/.ssh//id_rsa"],
        &["cat", "/home/u/.ssh/tmp/../id_ed25519"],
        &["cat", "/home/u/.ssh//authorized_keys"],
        &["cat", "/home/u/.ssh/tmp/../authorized_keys"],
    ];

    let bypassed: Vec<&[&str]> = cases
        .iter()
        .copied()
        .filter(|argv| validate_sudo_argv(&cfg, &s(argv)).is_ok())
        .collect();

    assert!(
        bypassed.is_empty(),
        "touches_forbidden_sudo_target bypassed by unnormalized paths: {bypassed:?}"
    );
}

/// HARDENING-ID: shard_043-H02 | RISK: Injection | TARGET: crates/malo-core/src/sudo.rs:123 is_catastrophic_root_arg
#[test]
fn catastrophic_root_arg_rejects_unnormalized_paths() {
    let cfg = enabled_cfg();
    let cases: &[&[&str]] = &[
        &["rm", "-rf", "//"],
        &["rm", "-rf", "///"],
        &["rm", "-rf", "/."],
        &["rm", "-rf", "/./"],
        &["rm", "-rf", "/tmp/.."],
        &["rm", "-rf", "/home/."],
        &["rm", "-rf", "/home/./"],
        &["rm", "-rf", "/home/u/.."],
        &["chmod", "-R", "000", "/root/."],
        &["chown", "-R", "nobody:nobody", "/root/sub/.."],
        &["rm", "-rf", "//*"],
        &["rm", "-rf", "~//"],
    ];

    let bypassed: Vec<&[&str]> = cases
        .iter()
        .copied()
        .filter(|argv| validate_sudo_argv(&cfg, &s(argv)).is_ok())
        .collect();

    assert!(
        bypassed.is_empty(),
        "is_catastrophic_root_arg bypassed by unnormalized paths: {bypassed:?}"
    );
}
