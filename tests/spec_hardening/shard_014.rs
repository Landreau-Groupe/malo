use std::path::PathBuf;

use tempfile::TempDir;

use crate::common::{TestResult, run_malo, stdout_str};

fn write_hermetic_config(toml_content: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let cfg_path = root.join("malo.toml");
    std::fs::write(&cfg_path, toml_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok((dir, cfg_path))
}

/// HARDENING-ID: shard_014-H01 | RISK: Injection | TARGET: crates/malo-cli/src/commands/ssh_extra.rs:793 select_ping_hosts
#[test]
fn ssh_ping_tag_rejects_multi_host_selector_injection() -> TestResult {
    let (_dir, cfg) = write_hermetic_config(
        r#"
schema_version = 1
security_level = 1

[[ssh.hosts]]
alias = "dev-web"
environment = "dev"
target = "ops@web.example.invalid"
tags = ["web"]

[[ssh.hosts]]
alias = "staging-db"
environment = "staging"
target = "ops@db.example.invalid"
tags = ["db"]
"#,
    )?;

    // `--tag` is a single tag filter (unlike `--host`); interpolating raw `tag` into
    // `format!("#{tag}")` and passing it to `resolve_host_selectors` splits on `,` and lets
    // untagged hosts or additional `#tag` groups leak into the selection.
    let out_host = run_malo(&cfg, &["ssh", "ping", "--tag", "web,staging-db", "--dry-run"])?;
    let stdout_host = stdout_str(&out_host);
    assert!(
        !out_host.status.success() && !stdout_host.contains("staging-db"),
        "comma-injected host alias was selected via --tag: status={:?}, stdout={stdout_host}",
        out_host.status.code()
    );

    let out_tag = run_malo(&cfg, &["ssh", "ping", "--tag", "web,#db", "--dry-run"])?;
    let stdout_tag = stdout_str(&out_tag);
    assert!(
        !out_tag.status.success() && !stdout_tag.contains("staging-db"),
        "comma-injected #tag was selected via --tag: status={:?}, stdout={stdout_tag}",
        out_tag.status.code()
    );
    Ok(())
}
