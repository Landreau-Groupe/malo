use malo_core::config::validate_ssh_alias;
use malo_core::ssh_grants::{can_remember_command, valid_alias};

/// QUARANTINE: crates/malo-core/src/ssh_grants.rs:40 | `valid_alias` accepts lengths 65..=128 and `..` (rejected by `config::validate_ssh_alias`), while rejecting leading `.` and `_` (accepted by `config::validate_ssh_alias`). | Should `ssh_grants::valid_alias` match `config::validate_ssh_alias` exactly?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy divergence between ssh_grants::valid_alias and config::validate_ssh_alias"]
fn ssh_grants_valid_alias_matches_config_validate_ssh_alias() {
    let len_65 = "a".repeat(65);
    for sample in ["a..b", len_65.as_str(), ".dev", "_dev"] {
        assert_eq!(
            valid_alias(sample),
            validate_ssh_alias(sample).is_ok(),
            "alias rule mismatch for {sample:?}"
        );
    }
}

/// QUARANTINE: crates/malo-core/src/ssh_grants.rs:176 | `docker logs`, `docker compose logs`, and `journalctl` allow omitting `--tail`/`-n`/`--lines`, unlike `git log` which requires `-n`/`--max-count`. | Should rememberable log commands require an explicit bounded line count?
#[test]
#[ignore = "QUARANTINE_PREPROD: usability vs output-size cap tradeoff for log commands"]
fn ssh_grants_log_commands_require_explicit_line_cap() {
    assert!(!can_remember_command("docker logs leo-web", false));
    assert!(!can_remember_command("docker compose logs backend", true));
    assert!(!can_remember_command("journalctl -u nginx", false));
}

/// QUARANTINE: crates/malo-core/src/ssh_grants.rs:60 | `sql_diagnostic` allows system schemas (e.g., `mysql.user`) in `SELECT COUNT(*)`/`DESCRIBE` and `diagnostic` accepts repeated `-N`/`-B`/`--skip-column-names`/`--batch` flags. | Should system schemas be excluded or repeated boolean flags deduplicated in `mariadb` diagnostic grants?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy question on system schemas and repeated mariadb flags"]
fn ssh_grants_mariadb_excludes_system_schemas_and_duplicate_flags() {
    assert!(!can_remember_command(
        "mariadb -e 'SELECT COUNT(*) FROM mysql.user'",
        true
    ));
    assert!(!can_remember_command("mariadb -N -N -e 'SELECT 1'", true));
}

/// QUARANTINE: crates/malo-core/src/ssh_grants.rs:144 | `docker info` is rememberable as a non-critical dev read command even though it prints daemon configuration metadata while `docker inspect` is deliberately excluded. | Should `docker info` remain rememberable without a critical prompt?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy tradeoff on daemon metadata exposed by docker info"]
fn ssh_grants_docker_info_requires_non_remembered_review() {
    assert!(!can_remember_command("docker info", false));
}
