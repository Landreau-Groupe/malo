use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Barrier, mpsc};
use std::time::{Duration, Instant};

use malo_core::error::MaloError;
use malo_core::hex::encode_lower;
use malo_core::vault::{MAX_SECRET_VALUE_BYTES, MAX_VAULT_FILE_BYTES, SecretKind, VaultFile};
use malo_os::vault_fs::{
    load_or_create_vault_key, load_vault_strict, lock_vault, mutate_vault_locked,
    save_vault_atomic, validate_existing_vault_key_strict,
};

use crate::common::{TestResult, malo_bin, path_str};

fn write_file_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn run_malo_vault_set(
    cfg_path: &Path,
    name: &str,
    from_stdin: bool,
    input: Option<&[u8]>,
) -> std::result::Result<(ExitStatus, String), Box<dyn std::error::Error>> {
    let mut cmd = Command::new(malo_bin());
    cmd.arg("--config")
        .arg(path_str(cfg_path)?)
        .args(["vault", "set", name]);
    if from_stdin {
        cmd.arg("--from-stdin");
    }
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let writer = match (input, child.stdin.take()) {
        (Some(data), Some(mut stdin)) => {
            let owned = data.to_vec();
            Some(std::thread::spawn(move || -> std::io::Result<()> {
                let _ = stdin.write_all(&owned);
                let _ = stdin.flush();
                Ok(())
            }))
        }
        _ => None,
    };
    let stdout_reader = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("malo vault set timed out after 10s".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    if let Some(h) = writer {
        let _ = h.join();
    }
    if let Some(h) = stdout_reader {
        let _ = h.join();
    }
    let stderr_bytes = match stderr_reader {
        Some(h) => h.join().map_err(|_| "stderr reader panicked")?,
        None => Vec::new(),
    };
    Ok((status, String::from_utf8_lossy(&stderr_bytes).into_owned()))
}

#[test]
fn vault_key_creation_format_reuse_and_missing_validation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("vault_dir");
    let key_path = dir.join("vault.key");

    let missing_dir = tmp.path().join("never_created");
    let missing_key = missing_dir.join("vault.key");
    let err = validate_existing_vault_key_strict(&missing_key)
        .err()
        .ok_or("expected missing key error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("absent")),
        "unexpected error: {err}"
    );
    assert!(!missing_dir.exists());

    let no_parent_err = load_or_create_vault_key(Path::new(""))
        .err()
        .ok_or("expected empty key path error")?;
    assert!(
        matches!(&no_parent_err, MaloError::Vault(msg) if msg.contains("sans dossier parent")),
        "unexpected error: {no_parent_err}"
    );

    let key1 = load_or_create_vault_key(&key_path)?;
    let key2 = load_or_create_vault_key(&key_path)?;
    assert_eq!(*key1, *key2);
    validate_existing_vault_key_strict(&key_path)?;

    let raw_key_file = std::fs::read_to_string(&key_path)?;
    assert_eq!(raw_key_file.len(), 65);
    assert!(raw_key_file.ends_with('\n'));
    assert_eq!(raw_key_file.trim_end(), encode_lower(key1.as_slice()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&dir)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&key_path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn vault_key_accepts_uppercase_hex_padded_to_128_bytes_and_rejects_corrupt() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("keys");
    let key_path = dir.join("vault.key");

    let expected = [0xAB_u8; 32];
    let upper_hex = encode_lower(&expected).to_ascii_uppercase();
    let padded_128 = format!("  {upper_hex}\r\n{}", " ".repeat(60));
    assert_eq!(padded_128.len(), 128);
    write_file_0600(&key_path, padded_128.as_bytes())?;

    let loaded = load_or_create_vault_key(&key_path)?;
    assert_eq!(*loaded, expected);
    validate_existing_vault_key_strict(&key_path)?;

    // 129 bytes exceeds the 128-byte strict key limit.
    let too_long = format!("{padded_128} ");
    assert_eq!(too_long.len(), 129);
    write_file_0600(&key_path, too_long.as_bytes())?;
    let err = validate_existing_vault_key_strict(&key_path)
        .err()
        .ok_or("expected oversized key error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("trop volumineux")),
        "unexpected error: {err}"
    );

    // Non-UTF-8 bytes fail closed without overwriting.
    let non_utf8 = [0xff_u8, 0xfe, 0x00];
    write_file_0600(&key_path, &non_utf8)?;
    let err = load_or_create_vault_key(&key_path)
        .err()
        .ok_or("expected non-UTF-8 key error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("non UTF-8")),
        "unexpected error: {err}"
    );
    assert_eq!(std::fs::read(&key_path)?, non_utf8);

    // Empty, odd/short, and non-hex contents all fail closed without overwriting.
    let short_hex = b"aa".repeat(31);
    let bad_hex = b"zz".repeat(32);
    for bad in [b"".as_slice(), short_hex.as_slice(), bad_hex.as_slice()] {
        write_file_0600(&key_path, bad)?;
        let err = load_or_create_vault_key(&key_path)
            .err()
            .ok_or("expected corrupt key error")?;
        assert!(
            matches!(&err, MaloError::Vault(msg) if msg.contains("corrompu (64 hex attendus)")),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&key_path)?, bad);
    }
    Ok(())
}

#[test]
fn vault_key_concurrent_creation_returns_identical_key() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let key_path = Arc::new(tmp.path().join("concurrent").join("vault.key"));
    let workers = 6_usize;
    let barrier = Arc::new(Barrier::new(workers));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let path = Arc::clone(&key_path);
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            gate.wait();
            load_or_create_vault_key(&path).map(|k| *k)
        }));
    }

    let mut first = None;
    for h in handles {
        let key = h.join().map_err(|_| "worker thread panicked")??;
        if let Some(expected) = first {
            assert_eq!(key, expected);
        } else {
            first = Some(key);
        }
    }
    assert!(first.is_some());
    assert_eq!(std::fs::read_to_string(key_path.as_ref())?.len(), 65);
    Ok(())
}

#[cfg(unix)]
#[test]
fn vault_fs_strict_0600_rejects_symlinks_hardlinks_dirs_and_bad_modes() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("strict_dir");
    let key_path = dir.join("vault.key");
    let vault_path = dir.join("vault.enc.json");

    let key = load_or_create_vault_key(&key_path)?;
    save_vault_atomic(&vault_path, &VaultFile::default())?;

    // Dangling symlink rejected as SymlinkRejected.
    let dangling = tmp.path().join("dangling.key");
    symlink(tmp.path().join("does-not-exist"), &dangling)?;
    assert!(matches!(
        load_or_create_vault_key(&dangling),
        Err(MaloError::SymlinkRejected(_))
    ));
    assert!(matches!(
        validate_existing_vault_key_strict(&dangling),
        Err(MaloError::SymlinkRejected(_))
    ));
    assert!(matches!(
        load_vault_strict(&dangling),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Symlink to valid 0600 file rejected.
    let link_to_valid = tmp.path().join("link_valid.enc.json");
    symlink(&vault_path, &link_to_valid)?;
    assert!(matches!(
        load_vault_strict(&link_to_valid),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Directory rejected as non-regular file.
    let sub_dir = dir.join("as_dir");
    std::fs::create_dir(&sub_dir)?;
    let err = load_vault_strict(&sub_dir)
        .err()
        .ok_or("expected directory error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("fichier régulier")),
        "unexpected error: {err}"
    );

    // Hard link (nlink == 2) rejected.
    let hard = dir.join("vault.key.hard");
    std::fs::hard_link(&key_path, &hard)?;
    let err = validate_existing_vault_key_strict(&key_path)
        .err()
        .ok_or("expected hardlink error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("lien physique multiple")),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&hard)?;

    // Disallowed permission bits rejected (group/other/owner-exec).
    for mode in [0o640_u32, 0o604, 0o620, 0o602, 0o700, 0o644] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode))?;
        let err = validate_existing_vault_key_strict(&key_path)
            .err()
            .ok_or("expected bad mode error")?;
        assert!(
            matches!(&err, MaloError::Vault(msg) if msg.contains("permissions trop larges ou spéciales")),
            "unexpected error for mode {mode:o}: {err}"
        );
    }

    // Current mask (0o7177) accepts 0o400 (owner read-only).
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400))?;
    assert_eq!(*load_or_create_vault_key(&key_path)?, *key);
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;

    // Lockfile symlink / wide mode / hardlink all fail closed.
    let lock_dir = tmp.path().join("lock_checks");
    std::fs::create_dir(&lock_dir)?;
    std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o700))?;
    let lock_vault_path = lock_dir.join("vault.enc.json");
    let lock_file = lock_dir.join(".vault.lock");

    let target = tmp.path().join("lock_target");
    write_file_0600(&target, b"")?;
    symlink(&target, &lock_file)?;
    assert!(matches!(
        lock_vault(&lock_vault_path),
        Err(MaloError::Io { .. })
    ));
    std::fs::remove_file(&lock_file)?;

    write_file_0600(&lock_file, b"")?;
    std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o644))?;
    let err = lock_vault(&lock_vault_path)
        .err()
        .ok_or("expected bad lock mode error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("permissions trop larges ou spéciales")),
        "unexpected error: {err}"
    );
    std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o600))?;

    let lock_hard = lock_dir.join("lock.hard");
    std::fs::hard_link(&lock_file, &lock_hard)?;
    let err = lock_vault(&lock_vault_path)
        .err()
        .ok_or("expected hardlinked lock error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("lien physique multiple")),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&lock_hard)?;
    std::fs::remove_file(&lock_file)?;

    // Linux FIFO does not block on O_NONBLOCK read or O_RDWR lock open and is rejected as non-regular.
    #[cfg(target_os = "linux")]
    {
        let fifo_path = lock_dir.join("vault.fifo");
        let st = Command::new("mkfifo").arg(&fifo_path).status()?;
        assert!(st.success());
        let err = load_vault_strict(&fifo_path)
            .err()
            .ok_or("expected FIFO error on load_vault_strict")?;
        assert!(
            matches!(&err, MaloError::Vault(msg) if msg.contains("fichier régulier")),
            "unexpected error: {err}"
        );

        let st2 = Command::new("mkfifo").arg(&lock_file).status()?;
        assert!(st2.success());
        let err = lock_vault(&lock_vault_path)
            .err()
            .ok_or("expected FIFO error on lock_vault")?;
        assert!(
            matches!(&err, MaloError::Vault(msg) if msg.contains("fichier régulier")),
            "unexpected error: {err}"
        );
    }

    Ok(())
}

#[test]
fn vault_load_save_lock_and_mutate_locked_contracts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("store");
    let key_path = dir.join("vault.key");
    let vault_path = dir.join("vault.enc.json");

    // Empty vault path parent rejected.
    let err = lock_vault(Path::new(""))
        .err()
        .ok_or("expected empty vault path error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("sans dossier parent")),
        "unexpected error: {err}"
    );

    // Absent vault returns empty default without creating files.
    let empty = load_vault_strict(&vault_path)?;
    assert!(empty.entries.is_empty());
    assert!(!vault_path.exists());

    // Empty 0-byte existing file fails closed.
    write_file_0600(&vault_path, b"")?;
    assert!(matches!(
        load_vault_strict(&vault_path),
        Err(MaloError::Vault(_))
    ));

    // Non-UTF-8 vault file fails closed.
    write_file_0600(&vault_path, &[0xff, 0xfe, 0x80])?;
    let err = load_vault_strict(&vault_path)
        .err()
        .ok_or("expected non-UTF-8 vault error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("non UTF-8")),
        "unexpected error: {err}"
    );

    // Oversized file (> MAX_VAULT_FILE_BYTES) with strict 0600 mode fails closed on size.
    write_file_0600(&vault_path, b"")?;
    {
        let f = std::fs::OpenOptions::new().write(true).open(&vault_path)?;
        f.set_len(MAX_VAULT_FILE_BYTES + 1)?;
    }
    let err = load_vault_strict(&vault_path)
        .err()
        .ok_or("expected oversized vault error")?;
    assert!(
        matches!(&err, MaloError::Vault(msg) if msg.contains("trop volumineux")),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&vault_path)?;

    // dirty == false does not create vault.enc.json when absent.
    let key = load_or_create_vault_key(&key_path)?;
    let count = mutate_vault_locked(&vault_path, |v| Ok((v.entries.len(), false)))?;
    assert_eq!(count, 0);
    assert!(!vault_path.exists());

    // Returning Err from mutate closure does not create or overwrite vault.enc.json.
    let res: malo_core::error::Result<()> = mutate_vault_locked(&vault_path, |v| {
        v.upsert_secret(
            &key,
            &[0x11_u8; 12],
            "discarded-entry",
            SecretKind::Token,
            None,
            "should not save",
            "synthetic_discard_val",
        )?;
        Err(MaloError::Vault("abort".to_owned()))
    });
    assert!(res.is_err());
    assert!(!vault_path.exists());

    // save_vault_atomic rejects symlink target without modifying target.
    #[cfg(unix)]
    {
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, "untouched")?;
        let sym = dir.join("sym.enc.json");
        std::os::unix::fs::symlink(&victim, &sym)?;
        assert!(matches!(
            save_vault_atomic(&sym, &VaultFile::default()),
            Err(MaloError::SymlinkRejected(_))
        ));
        assert_eq!(std::fs::read_to_string(&victim)?, "untouched");
    }

    // Exclusive lock blocks a second acquirer until released.
    let guard = lock_vault(&vault_path)?;
    let (tx, rx) = mpsc::channel();
    let lock_path_clone = vault_path.clone();
    let waiter = std::thread::spawn(move || {
        let acquired = lock_vault(&lock_path_clone);
        let _ = tx.send(acquired.is_ok());
    });
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(guard);
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    waiter.join().map_err(|_| "lock waiter panicked")?;

    // Concurrent mutate_vault_locked across 4 threads loses zero updates.
    let threads = 4_u32;
    let per_thread = 5_u32;
    let barrier = Arc::new(Barrier::new(usize::try_from(threads)?));
    let mut handles = Vec::new();
    for tid in 0..threads {
        let vp = vault_path.clone();
        let k = *key;
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> malo_core::error::Result<()> {
            gate.wait();
            for idx in 0..per_thread {
                let mut nonce = [0_u8; 12];
                nonce[..4].copy_from_slice(&tid.to_le_bytes());
                nonce[4..8].copy_from_slice(&idx.to_le_bytes());
                nonce[11] = 0x55;
                let name = format!("s-{tid}-{idx}");
                let val = format!("synthetic-val-{tid}-{idx}");
                mutate_vault_locked(&vp, |v| {
                    v.upsert_secret(&k, &nonce, &name, SecretKind::Generic, None, "", &val)?;
                    Ok(((), true))
                })?;
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join().map_err(|_| "mutator thread panicked")??;
    }

    let reloaded = load_vault_strict(&vault_path)?;
    assert_eq!(
        reloaded.entries.len(),
        usize::try_from(threads * per_thread)?
    );
    for tid in 0..threads {
        for idx in 0..per_thread {
            let name = format!("s-{tid}-{idx}");
            let expected = format!("synthetic-val-{tid}-{idx}");
            assert_eq!(reloaded.get_decrypted(&key, &name)?.as_str(), expected);
        }
    }
    Ok(())
}

#[test]
fn cli_vault_set_stdin_pipe_and_non_tty_contracts() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_dir = tmp.path().join("vault_cli");
    let cfg_path = cfg_dir.join("malo.toml");
    let key_path = cfg_dir.join("vault.key");
    let vault_path = cfg_dir.join("vault.enc.json");

    // Non-TTY stdin without --from-stdin fails closed.
    let (status, stderr) = run_malo_vault_set(&cfg_path, "no-tty-secret", false, None)?;
    assert!(!status.success());
    assert!(stderr.contains("non-TTY"), "unexpected stderr: {stderr}");

    // Single CRLF stripped cleanly.
    let (status, stderr) =
        run_malo_vault_set(&cfg_path, "crlf-secret", true, Some(b"synthetic-val-01\r\n"))?;
    assert!(status.success(), "unexpected stderr: {stderr}");

    // Multiline value keeps interior newline and strips only trailing newline.
    let (status, stderr) =
        run_malo_vault_set(&cfg_path, "multi-secret", true, Some(b"line-one\nline-two\n"))?;
    assert!(status.success(), "unexpected stderr: {stderr}");

    // Exact MAX_SECRET_VALUE_BYTES + CRLF succeeds.
    let max_val = "x".repeat(MAX_SECRET_VALUE_BYTES);
    let max_input = format!("{max_val}\r\n");
    let (status, stderr) =
        run_malo_vault_set(&cfg_path, "exact-max", true, Some(max_input.as_bytes()))?;
    assert!(status.success(), "unexpected stderr: {stderr}");

    let key = load_or_create_vault_key(&key_path)?;
    let vault = load_vault_strict(&vault_path)?;
    assert_eq!(
        vault.get_decrypted(&key, "crlf-secret")?.as_str(),
        "synthetic-val-01"
    );
    assert_eq!(
        vault.get_decrypted(&key, "multi-secret")?.as_str(),
        "line-one\nline-two"
    );
    assert_eq!(
        vault.get_decrypted(&key, "exact-max")?.len(),
        MAX_SECRET_VALUE_BYTES
    );

    // Oversize (MAX_SECRET_VALUE_BYTES + 1 + LF) rejected.
    let over_input = format!("{}\n", "y".repeat(MAX_SECRET_VALUE_BYTES + 1));
    let (status, stderr) =
        run_malo_vault_set(&cfg_path, "too-big", true, Some(over_input.as_bytes()))?;
    assert!(!status.success());
    assert!(
        stderr.contains("trop volumineuse"),
        "unexpected stderr: {stderr}"
    );

    // Whitespace-only, NUL byte, and invalid UTF-8 rejected.
    let (status, stderr) = run_malo_vault_set(&cfg_path, "blank-secret", true, Some(b"   \r\n"))?;
    assert!(!status.success());
    assert!(stderr.contains("vide"), "unexpected stderr: {stderr}");

    let (status, stderr) = run_malo_vault_set(&cfg_path, "nul-secret", true, Some(b"abc\0def\n"))?;
    assert!(!status.success());
    assert!(stderr.contains("NUL"), "unexpected stderr: {stderr}");

    let (status, stderr) = run_malo_vault_set(&cfg_path, "bad-utf8", true, Some(&[0xff, 0xfe, b'\n']))?;
    assert!(!status.success());
    assert!(stderr.contains("non UTF-8"), "unexpected stderr: {stderr}");
    Ok(())
}
