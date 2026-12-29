use crate::common::TestResult;
use malo_core::ssh::RiskLevel;
use malo_core::vault::{
    MAX_SECRET_NAME_BYTES, classify_vault_exec_risk, classify_vault_exec_risk_with_resolved,
    default_env_var_for_name, format_command_preview, validate_env_var_name,
    validate_vault_exec_binary_name, validate_vault_exec_command,
    validate_vault_exec_with_resolved_binary,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn env_var_validation_locks_syntax_and_blocklists() -> TestResult {
    let max_ok = "A".repeat(MAX_SECRET_NAME_BYTES);
    let too_long = "A".repeat(MAX_SECRET_NAME_BYTES + 1);
    let dirty = "BAD\u{001B}[31m\u{202E}_VAR";

    let dirty_err = validate_env_var_name(dirty)
        .err()
        .ok_or("expected invalid env var error")?;
    let dirty_msg = dirty_err.to_string();
    assert!(!dirty_msg.contains('\u{001B}'));
    assert!(!dirty_msg.contains('\u{202E}'));

    for bad in [
        "",
        too_long.as_str(),
        "lowercase",
        "Mixed_Case",
        "1LEADING_DIGIT",
        "HAS-HYPHEN",
        "HAS SPACE",
        // Exact blocked variables
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "NODE_OPTIONS",
        "GIT_SSH_COMMAND",
        "HTTP_PROXY",
        "SSLKEYLOGFILE",
        "DOCKER_HOST",
        "KUBECONFIG",
        "HOME",
        "COMSPEC",
        "WINDIR",
        // Every blocked prefix in BLOCKED_ENV_PREFIXES
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONHOME",
        "CARGO_HOME",
        "GIT_CONFIG_COUNT",
        "GIT_TRACE_PACKET",
        "GIT_SSL_NO_VERIFY",
        "OPENSSL_CONF",
        "CURL_CA_BUNDLE",
        "XDG_CONFIG_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "MALO_CONFIG",
    ] {
        assert!(
            validate_env_var_name(bad).is_err(),
            "expected env var to be rejected: {bad}"
        );
    }

    for good in [
        max_ok.as_str(),
        "_TOKEN_1",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "GIT_TOKEN",
        "STRIPE_KEY",
        "MY_SECRET_42",
    ] {
        assert!(
            validate_env_var_name(good).is_ok(),
            "expected env var to be accepted: {good}"
        );
    }
    Ok(())
}

#[test]
fn default_env_var_derivation_locks_normalization_and_prefixing() -> TestResult {
    assert_eq!(default_env_var_for_name("openai-api-key")?, "OPENAI_API_KEY");
    assert_eq!(default_env_var_for_name("db.prod_pass")?, "DB_PROD_PASS");
    assert_eq!(default_env_var_for_name("123-key")?, "SECRET_123_KEY");
    assert_eq!(default_env_var_for_name("path")?, "SECRET_PATH");
    assert_eq!(default_env_var_for_name("ld-preload")?, "SECRET_LD_PRELOAD");
    assert_eq!(default_env_var_for_name("malo-token")?, "SECRET_MALO_TOKEN");

    // Current behavior: 64-byte digit-prefixed names get `SECRET_` prepended then truncated to 64 bytes.
    let long_digit = format!("1{}", "a".repeat(MAX_SECRET_NAME_BYTES - 1));
    let derived = default_env_var_for_name(&long_digit)?;
    assert_eq!(derived.len(), MAX_SECRET_NAME_BYTES);
    assert!(derived.starts_with("SECRET_1"));
    assert!(validate_env_var_name(&derived).is_ok());

    for invalid in ["", "-leading", ".hidden", "a..b", "bad name"] {
        assert!(
            default_env_var_for_name(invalid).is_err(),
            "expected invalid secret name to fail: {invalid}"
        );
    }
    Ok(())
}

#[test]
fn binary_validation_locks_normalization_and_block_categories() -> TestResult {
    assert_eq!(validate_vault_exec_binary_name("/usr/bin/CURL.EXE")?, "curl");
    assert_eq!(
        validate_vault_exec_binary_name(r"C:\Tools\git.exe.")?,
        "git"
    );
    assert_eq!(validate_vault_exec_binary_name("my-tool.com")?, "my-tool");
    assert_eq!(validate_vault_exec_binary_name("psql")?, "psql");
    assert_eq!(validate_vault_exec_binary_name("mysql")?, "mysql");

    for bad in [
        "",
        "   ",
        "-sh",
        "run.bat",
        "run.CMD",
        "run.PS1",
        "a.vbs",
        "a.vbe",
        "a.js",
        "a.jse",
        "a.wsf",
        "a.wsh",
        "a.hta",
        "a.scr",
        "a.pif",
        "a.msc",
        // Blocked binary categories
        "sh",
        "bash",
        "busybox",
        "timeout",
        "nohup",
        "xargs",
        "env",
        "printenv",
        "echo",
        "printf",
        "cat",
        "grep",
        "rg",
        "awk",
        "sed",
        "perl",
        "ruby",
        "lua",
        "jq",
        "openssl",
        "gdb",
        "sudo",
        "nc",
        "ssh",
        "scp",
        "rsync",
        "cscript",
        "certutil",
        "rundll32",
        "findstr",
        // Versioned blocked binaries
        "bash5",
        "zsh5.9",
        "ksh93",
        "pwsh7",
        "perl5.38",
        "ruby3.2",
        "lua5.4",
        "gawk5",
        "tclsh8.6",
        // Dynamic loaders
        "ld-linux-x86-64.so.2",
        "ld-musl-aarch64.so.1",
        "ld.so",
        "ld-2.39.so",
        // Compilers
        "x86_64-linux-gnu-gcc",
        "arm-linux-gcc-13",
        "x86_64-linux-gnu-g++",
        "gcc-14",
        "g++-13",
        "clang-18",
        "clang-format",
        "go1.22",
    ] {
        assert!(
            validate_vault_exec_binary_name(bad).is_err(),
            "expected binary to be rejected: {bad}"
        );
    }

    for allowed in [
        "curl",
        "git",
        "gh",
        "docker",
        "podman",
        "kubectl",
        "terraform",
        "python3",
        "node",
        "deno",
        "bun",
        "php8.3",
    ] {
        assert!(
            validate_vault_exec_binary_name(allowed).is_ok(),
            "expected binary to be allowed: {allowed}"
        );
    }
    Ok(())
}

#[test]
fn format_command_preview_locks_quoting_and_escaping() {
    assert_eq!(format_command_preview(&[]), "");
    assert_eq!(
        format_command_preview(&argv(&["curl", "-sS", "https://api.example.invalid"])),
        "curl -sS https://api.example.invalid"
    );
    assert_eq!(
        format_command_preview(&argv(&["tool", "", "hello world", "a'b", r#"a\"b"#])),
        r#"tool "" "hello world" "a'b" "a\\\"b""#
    );
}

#[test]
fn interpreter_validation_locks_python_js_and_php_rules() {
    let blocked: &[&[&str]] = &[
        // Python
        &["python"],
        &["python3.12"],
        &["python3.12t"],
        &["python3.12d"],
        &["py"],
        &["pypy3"],
        &["ipython3"],
        &["python3", "-c", "print(1)"],
        &["python3", "-uc", "print(1)"],
        &["python3", "-m", "http.server"],
        &["python3", "-i", "app.py"],
        &["python3", "-"],
        &["python3", "--command", "print(1)"],
        &["python3", "--command=print(1)"],
        // JS runtimes
        &["node"],
        &["node20"],
        &["nodejs20"],
        &["deno"],
        &["bun"],
        &["node", "-e", "console.log(1)"],
        &["node", "-pe", "process.env"],
        &["node", "-r", "./hook.js", "app.js"],
        &["node", "-i"],
        &["node", "-"],
        &["deno", "eval", "console.log(1)"],
        &["bun", "repl"],
        &["node", "--eval=1"],
        &["node", "--print", "1"],
        &["node", "--require=./hook.js", "app.js"],
        &["node", "--import=./hook.js", "app.js"],
        &["node", "--loader=./l.js", "app.js"],
        &["node", "--experimental-loader=./l.js", "app.js"],
        &["node", "--preload=./x.js", "app.js"],
        &["node", "--interactive", "app.js"],
        &["node", "--inspect", "app.js"],
        &["node", "--inspect-brk", "app.js"],
        &["node", "--inspect-wait", "app.js"],
        &["node", "--inspect-port=9229", "app.js"],
        &["node", "--env-file=.env", "app.js"],
        // PHP
        &["php"],
        &["php8.3"],
        &["php", "-"],
        &["php", "-r", "echo 1;"],
        &["php", "-c", "/tmp/php.ini", "app.php"],
        &["php", "-B", "echo 1;"],
        &["php", "-R", "echo 1;"],
        &["php", "-E", "echo 1;"],
        &["php", "-F", "app.php"],
        &["php", "-a"],
        &["php", "-S", "127.0.0.1:8080"],
        &["php", "-d", "auto_prepend_file=/tmp/x.php", "app.php"],
        &["php", "--run=echo 1;"],
        &["php", "--interactive"],
        &["php", "--define=x=1", "app.php"],
        &["php", "--php-ini=/tmp/php.ini", "app.php"],
        &["php", "--process-begin", "echo 1;"],
        &["php", "--process-code=echo 1;"],
        &["php", "--process-file=app.php"],
        &["php", "--process-end", "echo 1;"],
    ];
    for cmd in blocked {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "expected interpreter cmd to be rejected: {cmd:?}"
        );
    }

    // Intentional behavior: flags after the positional script path or `--` remain allowed.
    let allowed: &[&[&str]] = &[
        &["python3", "app.py", "-c", "staging.yaml"],
        &["python3", "--", "app.py", "-c"],
        &["node", "app.js", "-e", "arg"],
        &["deno", "run", "app.ts"],
        &["php8.3", "app.php", "-r", "val"],
    ];
    for cmd in allowed {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_ok(),
            "expected interpreter cmd to be allowed: {cmd:?}"
        );
    }
}

#[test]
fn git_curl_and_gh_validation_lock_allow_and_block_contracts() {
    let allowed: &[&[&str]] = &[
        &["git", "status"],
        &["git", "log", "-n", "5"],
        &["git", "push", "-u", "origin", "main"],
        &[
            "curl",
            "-sS",
            "-XPOST",
            "-HContent-Type: application/json",
            "-dfoo=bar",
            "https://api.example.invalid",
        ],
        &["curl", "-H", "-K", "https://api.example.invalid"],
        &["curl", "-d", "x=1", "--", "-K"],
        &["gh", "--version"],
        &["gh", "pr", "list", "-R", "org/repo"],
    ];
    for cmd in allowed {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_ok(),
            "expected command to be allowed: {cmd:?}"
        );
    }

    for sub in [
        "api", "run", "workflow", "pr", "issue", "release", "repo", "status", "search", "cache",
        "label", "ruleset", "project",
    ] {
        assert!(
            validate_vault_exec_command(&argv(&["gh", sub])).is_ok(),
            "expected gh subcommand to be allowed: {sub}"
        );
    }

    let blocked: &[&[&str]] = &[
        // Git
        &["git", "-c", "core.sshCommand=id", "status"],
        &["git", "-C", "/tmp", "status"],
        &["git", "--git-dir=/tmp/evil", "status"],
        &["git", "--work-tree=/tmp/evil", "status"],
        &["git", "--config-env", "core.pager=KEY", "status"],
        &["git", "--config-env=core.pager=KEY", "status"],
        &["git", "--exec-path", "/tmp", "status"],
        &["git", "--exec-path=/tmp", "status"],
        &["git", "config", "--list"],
        &["git", "alias"],
        &["git", "clone", "ext::sh"],
        // Curl
        &["curl", "-K", "/tmp/evil.cfg"],
        &["curl", "-o", "/tmp/out", "https://example.invalid"],
        &["curl", "-o/tmp/out", "https://example.invalid"],
        &["curl", "-sO", "https://example.invalid/a"],
        &["curl", "-T", "/tmp/in", "https://example.invalid"],
        &["curl", "-D/tmp/h", "https://example.invalid"],
        &["curl", "-c", "/tmp/jar", "https://example.invalid"],
        &["curl", "-w", "%{http_code}", "https://example.invalid"],
        &["curl", "-:", "https://example.invalid"],
        &["curl", "--config", "/tmp/c"],
        &["curl", "--CONFIG", "/tmp/c"],
        &["curl", "--config=/tmp/c"],
        &["curl", "--expand-header", "X-A: {{x}}"],
        &["curl", "--libcurl", "/tmp/a.c"],
        &["curl", "--trace", "/tmp/t"],
        &["curl", "--trace-ascii=/tmp/t"],
        &["curl", "--trace-config=all"],
        &["curl", "--dump-header", "/tmp/h"],
        &["curl", "--stderr", "/tmp/e"],
        &["curl", "--output", "/tmp/o"],
        &["curl", "--output-dir", "/tmp"],
        &["curl", "--remote-name", "https://example.invalid/a"],
        &["curl", "--remote-name-all", "https://example.invalid/a"],
        &["curl", "--upload-file", "/tmp/in"],
        &["curl", "--next", "https://example.invalid"],
        &["curl", "--cookie-jar", "/tmp/jar"],
        &["curl", "--write-out=%{http_code}"],
        // Gh
        &["gh", "auth", "token"],
        &["gh", "alias", "list"],
        &["gh", "config", "list"],
        &["gh", "secret", "list"],
        &["gh", "extension", "list"],
        &["gh", "ssh-key", "list"],
        &["gh", "gpg-key", "list"],
        &["gh", "codespace", "list"],
        &["gh", "browse"],
        &["gh", "--", "auth", "token"],
    ];
    for cmd in blocked {
        assert!(
            validate_vault_exec_command(&argv(cmd)).is_err(),
            "expected command to be rejected: {cmd:?}"
        );
    }

    // Symlink resolution guard & risk classification
    let alias = argv(&["helper-tool", "status"]);
    assert!(validate_vault_exec_command(&alias).is_ok());
    assert!(validate_vault_exec_with_resolved_binary(&alias, Some("/usr/bin/env")).is_err());
    assert_eq!(classify_vault_exec_risk(&alias), RiskLevel::Ecriture);
    assert_eq!(
        classify_vault_exec_risk_with_resolved(&alias, Some("/usr/bin/curl")),
        RiskLevel::Dangereux
    );
}
