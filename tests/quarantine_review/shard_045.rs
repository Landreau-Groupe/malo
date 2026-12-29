use malo_core::vault::{
    MAX_SECRET_NAME_BYTES, default_env_var_for_name, validate_vault_exec_binary_name,
    validate_vault_exec_command,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// QUARANTINE: crates/malo-core/src/vault.rs:668 | Two distinct 64-byte secret names starting with a digit silently truncate to the exact same default env var after prepending `SECRET_`. | Should `default_env_var_for_name` return an error instead of silently truncating past 64 bytes?
#[test]
#[ignore = "QUARANTINE_PREPROD: silent truncation collision on 64-byte prefixed secret names"]
fn default_env_var_truncation_collision() {
    let a = format!("1{}b", "a".repeat(MAX_SECRET_NAME_BYTES - 2));
    let b = format!("1{}c", "a".repeat(MAX_SECRET_NAME_BYTES - 2));
    assert_ne!(
        default_env_var_for_name(&a).ok(),
        default_env_var_for_name(&b).ok()
    );
}

/// QUARANTINE: crates/malo-core/src/vault.rs:680 | `BLOCKED_VAULT_BINARIES` omits several shells, privilege/namespace wrappers, editors, and utilities blocked by `ssh.rs` (`rbash`, `mksh`, `pdksh`, `oksh`, `setpriv`, `systemd-run`, `run0`, `runuser`, `sg`, `newgrp`, `fakeroot`, `fakechroot`, `setarch`, `emacs`, `screen`, `tmux`, `zip`, `unzip`, `sort`, `split`, `cpio`, `cmake`, `uv`). | Should `BLOCKED_VAULT_BINARIES` align with `ssh.rs`'s shell/wrapper blocklist?
#[test]
#[ignore = "QUARANTINE_PREPROD: align BLOCKED_VAULT_BINARIES with ssh.rs blocklist?"]
fn blocked_vault_binaries_vs_ssh_blocklist() {
    for bin in [
        "rbash",
        "mksh",
        "pdksh",
        "oksh",
        "setpriv",
        "systemd-run",
        "run0",
        "runuser",
        "sg",
        "newgrp",
        "fakeroot",
        "fakechroot",
        "setarch",
        "emacs",
        "screen",
        "tmux",
        "zip",
        "unzip",
        "sort",
        "split",
        "cpio",
        "cmake",
        "uv",
    ] {
        assert!(validate_vault_exec_binary_name(bin).is_err(), "{bin}");
    }
}

/// QUARANTINE: crates/malo-core/src/vault.rs:844 | `is_versioned_prefix` accepts only ASCII digits and `.` (not `-`), and `is_js_runtime_base` does not check versioned `deno`/`bun`. | Should hyphenated versioned binaries (`python-3.12`, `bash-5.2`, `node-20`, `php-8.3`) and versioned `deno`/`bun` be matched as interpreters/shells?
#[test]
#[ignore = "QUARANTINE_PREPROD: hyphenated versioned binaries and versioned deno/bun"]
fn hyphenated_versioned_binaries_and_versioned_deno_bun() {
    assert!(validate_vault_exec_binary_name("bash-5.2").is_err());
    assert!(validate_vault_exec_command(&argv(&["python-3.12", "-c", "print(1)"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["node-20", "-e", "console.log(1)"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["php-8.3", "-r", "echo 1;"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["deno2", "eval", "console.log(1)"])).is_err());
}

/// QUARANTINE: crates/malo-core/src/vault.rs:959 | Passing only non-blocked flags with no script (e.g. `python3 -u`, `python3 -W ignore`, `php -n`, `node --no-warnings`) bypasses the empty-args interactive REPL rejection. | Should flags-only invocations require an explicit allowlist of info flags (`-V`, `--version`, `-h`, `--help`)?
#[test]
#[ignore = "QUARANTINE_PREPROD: flags-only interpreter invocation policy"]
fn flags_only_interpreter_invocation_allows_repl() {
    for cmd in [
        &["python3", "-u"][..],
        &["python3", "-W", "ignore"][..],
        &["php", "-n"][..],
        &["node", "--no-warnings"][..],
    ] {
        assert!(validate_vault_exec_command(&argv(cmd)).is_err(), "{cmd:?}");
    }
}

/// QUARANTINE: crates/malo-core/src/vault.rs:999 | PHP `-z <extension.so>` is allowed before a script path, enabling arbitrary native Zend extension loading with injected secrets. | Should `-z` be blocked in `validate_interpreter_args` for PHP?
#[test]
#[ignore = "QUARANTINE_PREPROD: PHP -z Zend extension loading policy"]
fn php_zend_extension_flag_allowed() {
    assert!(
        validate_vault_exec_command(&argv(&["php", "-z", "/tmp/ext.so", "app.php"])).is_err()
    );
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1053 | Node.js `--env-file-if-exists=.env` is not matched by `--env-file` / `--env-file=` checks. | Should `--env-file-if-exists` and `--env-file-if-exists=` be blocked alongside `--env-file`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Node --env-file-if-exists parity with --env-file"]
fn node_env_file_if_exists_flag_allowed() {
    assert!(
        validate_vault_exec_command(&argv(&[
            "node",
            "--env-file-if-exists=.env",
            "app.js",
        ]))
        .is_err()
    );
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1197 | `gh api /user --jq env` passes `validate_gh_args` (gojq supports `env`), and `gh -R org/repo pr list` is rejected because `first_sub` treats `org/repo` as the subcommand. | Should `gh` inspect `--jq` for `env` and handle leading `-R`/`--repo` flags?
#[test]
#[ignore = "QUARANTINE_PREPROD: gh --jq env exposure and leading -R flag parsing"]
fn gh_jq_env_builtin_and_leading_repo_flag() {
    assert!(validate_vault_exec_command(&argv(&["gh", "api", "/user", "--jq", "env"])).is_err());
    assert!(validate_vault_exec_command(&argv(&["gh", "-R", "org/repo", "pr", "list"])).is_ok());
}

/// QUARANTINE: crates/malo-core/src/vault.rs:1157 | `curl` blocks `--trace`, `--stderr`, `--expand-*`, `--output`, and `--cookie-jar`, but permits `-v`, `--variable`, `--etag-save`, `--hsts`, `--alt-svc`, and `--ssl-sessions`. | Should those additional curl flags be blocked for secret-injected commands?
#[test]
#[ignore = "QUARANTINE_PREPROD: curl verbose/variable/file-writing flag scope"]
fn curl_verbose_and_file_writing_flags() {
    for cmd in [
        &["curl", "-v", "https://api.example.invalid"][..],
        &["curl", "--variable", "x=1", "https://api.example.invalid"][..],
        &["curl", "--etag-save", "/tmp/etag", "https://api.example.invalid"][..],
        &["curl", "--hsts", "/tmp/hsts", "https://api.example.invalid"][..],
        &["curl", "--alt-svc", "/tmp/alt", "https://api.example.invalid"][..],
        &["curl", "--ssl-sessions", "/tmp/sess", "https://api.example.invalid"][..],
    ] {
        assert!(validate_vault_exec_command(&argv(cmd)).is_err(), "{cmd:?}");
    }
}

/// QUARANTINE: crates/malo-core/src/vault.rs:675 | `BLOCKED_SCRIPT_EXTENSIONS` rejects Windows script launchers (`.bat`, `.cmd`, `.ps1`, `.js`, etc.) but omits `.mjs`, `.cjs`, `.sh`, `.py`, `.pl`, `.rb`. | Should Unix/ESM script extensions also be rejected when executed directly?
#[test]
#[ignore = "QUARANTINE_PREPROD: script extension blocklist scope for .mjs/.cjs/.sh/.py/.pl/.rb"]
fn script_extensions_shebang_omissions() {
    for script in ["a.mjs", "a.cjs", "a.sh", "a.py", "a.pl", "a.rb"] {
        assert!(validate_vault_exec_binary_name(script).is_err(), "{script}");
    }
}
