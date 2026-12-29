/// QUARANTINE: crates/malo-cli/src/commands/sudo.rs:99,146,245 | `ApprovalKind::SudoExec` sets `allow_until_reboot: true`, letting subsequent identical `(secret_name, preview)` calls bypass the Critical Red Alert window and reason prompt until reboot | Should critical local `sudo` elevation (`allow_ttl_seconds == 0`) allow `AllowUntilReboot` session persistence?
#[test]
#[ignore = "QUARANTINE_PREPROD: policy question on AllowUntilReboot persistence for critical sudo exec"]
fn quarantine_sudo_critical_action_allows_until_reboot_persistence() {}

/// QUARANTINE: crates/malo-cli/src/commands/sudo.rs:320 | `execute_sudo_blind` does not call `cmd.env_clear()` (unlike `commands/vault.rs`), inheriting the caller's environment when invoking `sudo -A -k` | Should `execute_sudo_blind` clear the child environment to a strict allowlist (potentially breaking `sudoers` `env_keep` vars like `LANG`/`DISPLAY`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: security/usability tradeoff on env_clear() for sudo child process"]
fn quarantine_sudo_blind_exec_inherits_full_caller_environment() {}

/// QUARANTINE: crates/malo-cli/src/commands/sudo.rs:332 | `scrub_secrets_from_bytes` return value `redacted_names` is discarded with `_`, emitting no `secret_output_redacted` audit event and no stderr alert (unlike `commands/vault.rs:1545`) | Should `malo sudo exec` log an audit alert and stderr warning when output scrubbing masks the sudo password?
#[test]
#[ignore = "QUARANTINE_PREPROD: audit and stderr alerting policy when sudo output contains the password"]
fn quarantine_sudo_output_redaction_discards_alert_and_audit() {}

/// QUARANTINE: crates/malo-cli/src/commands/sudo.rs:50,65,73,37,133,168,186 | Missing `[sudo] password_secret`, missing vault entry, and missing non-interactive `--reason` emit no audit entry, and `append_audit` errors are ignored with `let _ =` on deny/mock paths | Should those pre-flight blocks also emit `sudo_exec_blocked` audit entries and surface audit write failures on stderr?
#[test]
#[ignore = "QUARANTINE_PREPROD: audit completeness policy for sudo pre-flight blocks and ignored audit errors"]
fn quarantine_sudo_missing_secret_or_reason_not_audited() {}

/// QUARANTINE: crates/malo-cli/src/commands/sudo.rs:64 | `--dry-run` and `--mock-decision allow` check `vault.find(secret_name)` in `vault.enc.json` but do not validate `vault.key` presence/format or trusted `sudo` binary availability | Should `--dry-run` and `--mock-decision allow` also verify `vault.key` and trusted `sudo` binary availability?
#[test]
#[ignore = "QUARANTINE_PREPROD: scope of pre-flight checks in sudo --dry-run and --mock-decision"]
fn quarantine_sudo_mock_allow_and_dry_run_skip_vault_key_and_sudo_binary_checks() {}
