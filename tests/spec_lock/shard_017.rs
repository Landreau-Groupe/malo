use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::common::{TestResult, malo_bin, path_str, run_malo, run_malo_env, stderr_str, stdout_str};

fn synthetic_secret(tag: &str) -> String {
    format!("{}_{tag}_2026", "synth_val")
}

fn run_malo_stdin(cfg_path: &Path, args: &[&str], input: &[u8]) -> std::io::Result<Output> {
    let mut child = Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let payload = input.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let output = child.wait_with_output()?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    Ok(output)
}

fn read_json_file(path: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

fn read_audit_entries(path: &Path) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in raw.lines() {
        if !line.trim().is_empty() {
            out.push(serde_json::from_str(line)?);
        }
    }
    Ok(out)
}

#[test]
fn vault_list_empty_vault_exits_0_and_never_creates_files() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");

    let out = run_malo(&cfg, &["vault", "list"])?;
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    assert!(stdout_str(&out).contains("Coffre à secrets vide."));
    assert!(!tmp.path().join("vault.enc.json").exists());
    assert!(!tmp.path().join("vault.key").exists());
    Ok(())
}

#[test]
fn vault_set_from_stdin_creates_0600_vault_and_key_and_never_leaks_plaintext() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let secret = synthetic_secret("alpha");
    let input = format!("{secret}\n");

    let out = run_malo_stdin(
        &cfg,
        &[
            "vault",
            "set",
            "my-api",
            "--kind",
            "token",
            "--env-var",
            "MY_API_TOK",
            "--description",
            "Desc initiale",
            "--from-stdin",
        ],
        input.as_bytes(),
    )?;
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));

    let out_s = stdout_str(&out);
    let err_s = stderr_str(&out);
    assert!(out_s.contains("Secret 'my-api' enregistré chiffré (ChaCha20-Poly1305)"));
    assert!(out_s.contains("$MY_API_TOK"));
    assert!(out_s.contains("keyed:"));
    assert!(!out_s.contains(&secret));
    assert!(!err_s.contains(&secret));
    assert!(!err_s.contains("Saisissez la valeur"));

    let vault_path = tmp.path().join("vault.enc.json");
    let raw_vault = std::fs::read_to_string(&vault_path)?;
    assert!(!raw_vault.contains(&secret));
    let parsed: serde_json::Value = serde_json::from_str(&raw_vault)?;
    let entry = &parsed["entries"][0];
    assert_eq!(entry["name"], "my-api");
    assert_eq!(entry["kind"], "token");
    assert_eq!(entry["env_var_default"], "MY_API_TOK");
    assert_eq!(entry["description"], "Desc initiale");
    assert_eq!(entry["use_count"], 0);
    assert!(
        entry["fingerprint"]
            .as_str()
            .is_some_and(|fp| fp.starts_with("keyed:"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_path = tmp.path().join("vault.key");
        assert_eq!(
            std::fs::symlink_metadata(&vault_path)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(&key_path)?.permissions().mode() & 0o777,
            0o600
        );
    }

    let entries = read_audit_entries(&tmp.path().join("audit.jsonl"))?;
    let audit = entries
        .iter()
        .find(|e| e["action"] == "vault_set")
        .ok_or("missing vault_set audit entry")?;
    assert_eq!(audit["category"], "vault");
    assert_eq!(audit["decision"], "info");
    assert_eq!(audit["target"], "my-api");
    assert_eq!(audit["actor"], "cli");
    assert_eq!(audit["risk"], "medium");
    assert!(!audit.to_string().contains(&secret));
    Ok(())
}

#[test]
fn vault_set_update_preserves_metadata_when_omitted_and_overrides_when_passed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let vault_path = tmp.path().join("vault.enc.json");
    let s1 = synthetic_secret("upd1");
    let s2 = synthetic_secret("upd2");
    let s3 = synthetic_secret("upd3");

    let out1 = run_malo_stdin(
        &cfg,
        &[
            "vault",
            "set",
            "svc-key",
            "--kind",
            "password",
            "--env-var",
            "SVC_CUSTOM",
            "--description",
            "Initiale",
            "--from-stdin",
        ],
        s1.as_bytes(),
    )?;
    assert_eq!(out1.status.code(), Some(0), "stderr={}", stderr_str(&out1));
    let v1 = read_json_file(&vault_path)?;
    let fp1 = v1["entries"][0]["fingerprint"]
        .as_str()
        .ok_or("missing fingerprint")?
        .to_owned();
    let created1 = v1["entries"][0]["created_at"]
        .as_str()
        .ok_or("missing created_at")?
        .to_owned();

    let out2 = run_malo_stdin(
        &cfg,
        &["vault", "set", "svc-key", "--from-stdin"],
        s2.as_bytes(),
    )?;
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr_str(&out2));
    let v2 = read_json_file(&vault_path)?;
    assert_eq!(v2["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(v2["entries"][0]["kind"], "password");
    assert_eq!(v2["entries"][0]["env_var_default"], "SVC_CUSTOM");
    assert_eq!(v2["entries"][0]["description"], "Initiale");
    assert_eq!(v2["entries"][0]["created_at"], created1);
    assert_ne!(v2["entries"][0]["fingerprint"].as_str(), Some(fp1.as_str()));

    let out3 = run_malo_stdin(
        &cfg,
        &[
            "vault",
            "set",
            "svc-key",
            "--kind",
            "generic",
            "--env-var",
            "SVC_NEW",
            "--description",
            "",
            "--from-stdin",
        ],
        s3.as_bytes(),
    )?;
    assert_eq!(out3.status.code(), Some(0), "stderr={}", stderr_str(&out3));
    let v3 = read_json_file(&vault_path)?;
    assert_eq!(v3["entries"][0]["kind"], "generic");
    assert_eq!(v3["entries"][0]["env_var_default"], "SVC_NEW");
    assert_eq!(v3["entries"][0]["description"], "");

    let list = run_malo(&cfg, &["vault", "list"])?;
    assert_eq!(list.status.code(), Some(0), "stderr={}", stderr_str(&list));
    let list_s = stdout_str(&list);
    assert!(list_s.contains("svc-key [Identifiant]"));
    assert!(list_s.contains("$SVC_NEW"));
    assert!(list_s.contains("0 utilisation(s)"));
    assert!(!list_s.contains(" — Initiale"));
    Ok(())
}

#[test]
fn vault_set_derives_default_env_var_and_prefixes_blocked_or_digit_names() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let secret = synthetic_secret("envderive");

    let cases = [
        ("path", "$SECRET_PATH"),
        ("123api", "$SECRET_123API"),
        ("my-service.key", "$MY_SERVICE_KEY"),
    ];
    for (name, expected_var) in cases {
        let out = run_malo_stdin(
            &cfg,
            &["vault", "set", name, "--from-stdin"],
            secret.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
        assert!(
            stdout_str(&out).contains(expected_var),
            "name={name} stdout={}",
            stdout_str(&out)
        );
    }
    Ok(())
}

#[test]
fn vault_set_supports_multiline_and_rejects_invalid_inputs_or_non_tty() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let multi = format!("{}\n{}\r\n", "line_one_synth", "line_two_synth");

    let ok_out = run_malo_stdin(
        &cfg,
        &["vault", "set", "multi-key", "--from-stdin"],
        multi.as_bytes(),
    )?;
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&ok_out)
    );
    let key = malo_os::vault_fs::load_or_create_vault_key(&tmp.path().join("vault.key"))?;
    let vault = malo_os::vault_fs::load_vault_strict(&tmp.path().join("vault.enc.json"))?;
    assert_eq!(
        vault.get_decrypted(&key, "multi-key")?.as_str(),
        "line_one_synth\nline_two_synth"
    );

    let oversized = vec![b'a'; 16_385];
    let bad_values: [&[u8]; 5] = [b"", b"   \n", &[0xff, 0xfe, b'\n'], b"abc\0def", &oversized];
    for val in bad_values {
        let out = run_malo_stdin(&cfg, &["vault", "set", "bad-val", "--from-stdin"], val)?;
        assert_eq!(out.status.code(), Some(2), "len={}", val.len());
    }

    let non_tty = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg)
        .args(["vault", "set", "no-tty"])
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(non_tty.status.code(), Some(2));
    assert!(stderr_str(&non_tty).contains("--from-stdin"));

    let valid_s = synthetic_secret("valid");
    for bad_name in ["-bad", ".hidden", "a..b", "a.", "a/b"] {
        let out = run_malo_stdin(
            &cfg,
            &["vault", "set", "--from-stdin", "--", bad_name],
            valid_s.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(2), "bad_name={bad_name}");
    }
    for bad_env in ["LD_PRELOAD", "PATH", "lower"] {
        let out = run_malo_stdin(
            &cfg,
            &[
                "vault",
                "set",
                "env-check",
                "--env-var",
                bad_env,
                "--from-stdin",
            ],
            valid_s.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(2), "bad_env={bad_env}");
    }
    Ok(())
}

#[test]
fn vault_list_reads_metadata_without_vault_key_and_rejects_wide_perms() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let secret = synthetic_secret("listmeta");

    let set_out = run_malo_stdin(
        &cfg,
        &[
            "vault",
            "set",
            "alpha-tok",
            "--kind",
            "api-key",
            "--description",
            "Ma cle",
            "--from-stdin",
        ],
        secret.as_bytes(),
    )?;
    assert_eq!(set_out.status.code(), Some(0));

    std::fs::remove_file(tmp.path().join("vault.key"))?;
    let list_out = run_malo(&cfg, &["vault", "list"])?;
    assert_eq!(
        list_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&list_out)
    );
    let list_s = stdout_str(&list_out);
    assert!(
        list_s.contains("Coffre à secrets (1 identifiant(s) chiffré(s) — valeurs jamais exposées)")
    );
    assert!(list_s.contains("alpha-tok [Clé API]"));
    assert!(list_s.contains("$ALPHA_TOK"));
    assert!(list_s.contains("0 utilisation(s) — Ma cle"));
    assert!(!list_s.contains(&secret));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            tmp.path().join("vault.enc.json"),
            std::fs::Permissions::from_mode(0o644),
        )?;
        let denied = run_malo(&cfg, &["vault", "list"])?;
        assert_eq!(denied.status.code(), Some(2));
    }
    Ok(())
}

#[test]
fn vault_remove_deletes_existing_audits_and_fails_rc2_when_missing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");

    let missing = run_malo(&cfg, &["vault", "remove", "nonexistent"])?;
    assert_eq!(missing.status.code(), Some(2));
    assert!(stderr_str(&missing).contains("secret introuvable dans le coffre"));
    assert!(!tmp.path().join("vault.enc.json").exists());

    let invalid = run_malo(&cfg, &["vault", "remove", "--", "-bad"])?;
    assert_eq!(invalid.status.code(), Some(2));

    let secret = synthetic_secret("remove");
    let set_out = run_malo_stdin(
        &cfg,
        &["vault", "set", "rem-key", "--from-stdin"],
        secret.as_bytes(),
    )?;
    assert_eq!(set_out.status.code(), Some(0));

    let rm_out = run_malo(&cfg, &["vault", "remove", "rem-key"])?;
    assert_eq!(
        rm_out.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&rm_out)
    );
    assert!(stdout_str(&rm_out).contains("Secret 'rem-key' retiré du coffre."));

    let entries = read_audit_entries(&tmp.path().join("audit.jsonl"))?;
    let audit = entries
        .iter()
        .find(|e| e["action"] == "vault_remove")
        .ok_or("missing vault_remove audit entry")?;
    assert_eq!(audit["decision"], "info");
    assert_eq!(audit["target"], "rem-key");
    assert_eq!(audit["actor"], "cli");

    let list_out = run_malo(&cfg, &["vault", "list"])?;
    assert_eq!(list_out.status.code(), Some(0));
    assert!(stdout_str(&list_out).contains("Coffre à secrets vide."));
    Ok(())
}

#[test]
fn vault_request_idempotent_existing_mock_decisions_and_missing_reason() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let secret = synthetic_secret("req");

    let set_out = run_malo_stdin(
        &cfg,
        &[
            "vault",
            "set",
            "exists-key",
            "--env-var",
            "EXISTING_VAR",
            "--from-stdin",
        ],
        secret.as_bytes(),
    )?;
    assert_eq!(set_out.status.code(), Some(0));

    let existing_deny = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "exists-key",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(
        existing_deny.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&existing_deny)
    );
    assert!(stdout_str(&existing_deny).contains("Secret 'exists-key' déjà présent dans le coffre"));
    assert!(stdout_str(&existing_deny).contains("$EXISTING_VAR"));

    let existing_override = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "exists-key",
            "--env-var",
            "OTHER_VAR",
        ],
    )?;
    assert_eq!(existing_override.status.code(), Some(0));
    assert!(stdout_str(&existing_override).contains("$EXISTING_VAR"));

    let mock_allow = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "missing-a",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(mock_allow.status.code(), Some(0));
    assert!(stdout_str(&mock_allow).contains(
        "Simulation (--mock-decision allow) : la fenêtre de saisie s'ouvrirait pour 'missing-a' ($MISSING_A)."
    ));

    let mock_deny = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "missing-b",
            "--env-var",
            "CUSTOM_B",
            "--mock-decision",
            "deny",
        ],
    )?;
    assert_eq!(mock_deny.status.code(), Some(3));
    let deny_err = stderr_str(&mock_deny);
    assert!(deny_err.contains("Refus humain :"));
    assert!(deny_err.contains("[DIRECTIVE AGENT IA]"));
    assert!(deny_err.contains("[ALTERNATIVES]"));

    let entries = read_audit_entries(&tmp.path().join("audit.jsonl"))?;
    let allow_ev = entries
        .iter()
        .find(|e| e["action"] == "vault_request_mock" && e["target"] == "missing-a")
        .ok_or("missing allow mock audit")?;
    assert_eq!(allow_ev["decision"], "allow");
    assert_eq!(allow_ev["risk"], "low");
    assert_eq!(allow_ev["actor"], "mock");

    let deny_ev = entries
        .iter()
        .find(|e| e["action"] == "vault_request_mock" && e["target"] == "missing-b")
        .ok_or("missing deny mock audit")?;
    assert_eq!(deny_ev["decision"], "deny");
    assert_eq!(deny_ev["risk"], "medium");
    assert_eq!(deny_ev["actor"], "mock");
    assert!(
        !entries
            .iter()
            .any(|e| e["action"] == "vault_request_mock" && e["target"] == "exists-key")
    );

    let no_reason = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg)
        .args(["vault", "request", "--name", "missing-c"])
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(no_reason.status.code(), Some(1));
    assert!(stderr_str(&no_reason).contains("malo vault request BLOQUÉ :"));

    let invisible_reason = Command::new(malo_bin())
        .arg("--config")
        .arg(&cfg)
        .args([
            "vault",
            "request",
            "--name",
            "missing-c",
            "--reason=\u{200b}\x1b[0m",
        ])
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(invisible_reason.status.code(), Some(1));
    assert!(stderr_str(&invisible_reason).contains("malo vault request BLOQUÉ :"));

    let bad_name = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "../bad",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(bad_name.status.code(), Some(2));

    let bad_env = run_malo(
        &cfg,
        &[
            "vault",
            "request",
            "--name",
            "good-name",
            "--env-var",
            "PATH",
            "--mock-decision",
            "allow",
        ],
    )?;
    assert_eq!(bad_env.status.code(), Some(2));
    Ok(())
}

#[test]
fn vault_exec_parse_secret_specs_enforces_count_uniqueness_and_env_validation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");
    let tool = tmp.path().join("safe_tool");
    std::fs::write(&tool, b"")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))?;
    }
    let tool_s = path_str(&tool)?;

    let five = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1=V1",
            "--secret",
            "s2=V2",
            "--secret",
            "s3=V3",
            "--secret",
            "s4=V4",
            "--secret",
            "s5=V5",
            "-n",
            "--",
            tool_s,
        ],
    )?;
    assert_eq!(five.status.code(), Some(0), "stderr={}", stderr_str(&five));
    let out_s = stdout_str(&five);
    assert!(out_s.contains("risque : DANGEREUX"));
    assert!(out_s.contains("secret 's1' : absent ($V1 — pop-up de saisie requis)"));

    let six = run_malo(
        &cfg,
        &[
            "vault", "exec", "--secret", "s1", "--secret", "s2", "--secret", "s3", "--secret",
            "s4", "--secret", "s5", "--secret", "s6", "-n", "--", tool_s,
        ],
    )?;
    assert_eq!(six.status.code(), Some(2));
    assert!(stderr_str(&six).contains("nombre de secrets attendu 1..=5"));

    let dup = run_malo(
        &cfg,
        &[
            "vault", "exec", "--secret", "dup=A", "--secret", "dup=B", "-n", "--", tool_s,
        ],
    )?;
    assert_eq!(dup.status.code(), Some(2));
    assert!(stderr_str(&dup).contains("secret spécifié plusieurs fois"));

    for bad_spec in [
        "--secret==VAL",
        "--secret=a=",
        "--secret=a=B=C",
        "--secret=-bad",
        "--secret=a=LD_PRELOAD",
    ] {
        let out = run_malo(&cfg, &["vault", "exec", bad_spec, "-n", "--", tool_s])?;
        assert_eq!(out.status.code(), Some(2), "bad_spec={bad_spec}");
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn vault_exec_resolve_canonical_executable_unix_guards_and_no_path_lookup() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("malo.toml");

    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir(&bin_dir)?;
    let custom_bare = bin_dir.join("custom-bare");
    std::fs::write(&custom_bare, b"")?;
    std::fs::set_permissions(&custom_bare, std::fs::Permissions::from_mode(0o755))?;
    let path_env = format!("{}:/usr/bin:/bin", path_str(&bin_dir)?);
    let bare_out = run_malo_env(
        &cfg,
        &["vault", "exec", "--secret", "s1", "-n", "--", "custom-bare"],
        &[("PATH", &path_env)],
    )?;
    assert_eq!(bare_out.status.code(), Some(0));
    assert!(stderr_str(&bare_out).contains("introuvable dans les chemins système sûrs"));

    let nonexec = tmp.path().join("nonexec");
    std::fs::write(&nonexec, b"")?;
    std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o644))?;
    let out_ne = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1",
            "-n",
            "--",
            path_str(&nonexec)?,
        ],
    )?;
    assert_eq!(out_ne.status.code(), Some(1));
    assert!(stderr_str(&out_ne).contains("non exécutable"));

    for (name, mode) in [("groupw", 0o775), ("worldw", 0o777)] {
        let p = tmp.path().join(name);
        std::fs::write(&p, b"")?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode))?;
        let out = run_malo(
            &cfg,
            &["vault", "exec", "--secret", "s1", "-n", "--", path_str(&p)?],
        )?;
        assert_eq!(out.status.code(), Some(1), "name={name}");
        assert!(stderr_str(&out).contains("inscriptible groupe/tous"));
    }

    let dir_target = tmp.path().join("dir_target");
    std::fs::create_dir(&dir_target)?;
    let out_dir = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1",
            "-n",
            "--",
            path_str(&dir_target)?,
        ],
    )?;
    assert_eq!(out_dir.status.code(), Some(1));
    assert!(stderr_str(&out_dir).contains("pas un fichier régulier"));

    let non_ascii = tmp.path().join("outil-é");
    std::fs::write(&non_ascii, b"")?;
    std::fs::set_permissions(&non_ascii, std::fs::Permissions::from_mode(0o755))?;
    let out_na = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1",
            "-n",
            "--",
            path_str(&non_ascii)?,
        ],
    )?;
    assert_eq!(out_na.status.code(), Some(1));
    assert!(stderr_str(&out_na).contains("non ASCII imprimable"));

    let secret = synthetic_secret("dangling");
    let set_out = run_malo_stdin(
        &cfg,
        &["vault", "set", "s1", "--from-stdin"],
        secret.as_bytes(),
    )?;
    assert_eq!(set_out.status.code(), Some(0));

    let broken = tmp.path().join("broken_link");
    std::os::unix::fs::symlink(tmp.path().join("does-not-exist"), &broken)?;
    let dry_broken = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1",
            "-n",
            "--",
            path_str(&broken)?,
        ],
    )?;
    assert_eq!(dry_broken.status.code(), Some(0));
    assert!(stderr_str(&dry_broken).contains("AVERTISSEMENT : exécutable"));

    let real_broken = run_malo(
        &cfg,
        &[
            "vault",
            "exec",
            "--secret",
            "s1",
            "--no-prompt",
            "-m",
            "check dangling",
            "--",
            path_str(&broken)?,
        ],
    )?;
    assert_eq!(real_broken.status.code(), Some(2));
    assert!(stderr_str(&real_broken).contains("introuvable dans les chemins système sûrs"));

    let entries = read_audit_entries(&tmp.path().join("audit.jsonl"))?;
    let blocked_count = entries
        .iter()
        .filter(|e| {
            e["action"] == "vault_exec_blocked" && e["decision"] == "deny" && e["risk"] == "high"
        })
        .count();
    assert!(blocked_count >= 5, "blocked_count={blocked_count}");
    Ok(())
}
