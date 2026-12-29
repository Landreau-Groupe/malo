//! Cross-platform blind `SSH_ASKPASS` responder (zero `sshpass -p`, zero password in `argv`,
//! zero password in environment variables, zero plaintext secret written to disk).
//!
//! Spawns a short-lived local authenticated socket (Unix `0700` dir / `0600` socket / `SO_PEERCRED`
//! or `getpeereid`) or Windows Named Pipe (`SYSTEM` + current user SID, `PIPE_REJECT_REMOTE_CLIENTS`)
//! guarded by a CSPRNG 32-hex one-time session token. OpenSSH invokes `malo __internal-ssh-askpass`
//! via a tiny secret-free wrapper script; the client verifies that OpenSSH is actually prompting
//! for an account password (never host-key confirmation or key passphrase) before requesting the
//! secret over the local channel.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::{Duration, Instant};

use malo_core::error::{MaloError, Result};
use malo_core::hex::{ct_eq_hex, is_valid_nonce_hex};
use malo_core::sanitize::is_strict_printable_ascii;
use malo_core::vault::MAX_SECRET_VALUE_BYTES;
use zeroize::Zeroizing;

use crate::context::{AppContext, EXIT_ALERT, EXIT_OK};

const MAX_ASKPASS_SERVES: usize = 3;
#[cfg(unix)]
const ASKPASS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const ASKPASS_ENV_SOCK: &str = "MALO_ASKPASS_SOCK";
const ASKPASS_ENV_TOKEN: &str = "MALO_ASKPASS_TOKEN";

struct PrivateTempDir(std::path::PathBuf);

impl PrivateTempDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// RAII guard owning the temporary wrapper script and local askpass IPC listener for the lifetime
/// of a single approved OpenSSH child process. Stops the listener, deletes temp files, and
/// zeroizes the decrypted password on `Drop`.
pub struct AskpassGuard {
    _temp_dir: PrivateTempDir,
    script_path: std::path::PathBuf,
    endpoint: String,
    token: Zeroizing<String>,
    stop: Arc<AtomicBool>,
    #[cfg(windows)]
    pipe_name: String,
    worker: Option<JoinHandle<()>>,
}

impl AskpassGuard {
    /// Decrypts `secret_name` from the Malo vault and starts a local blind askpass listener.
    ///
    /// # Errors
    /// Returns an error if decrypting the secret, creating the private temp dir, binding the
    /// local socket/Named Pipe, or writing the wrapper script fails.
    pub fn start_for_secret(ctx: &AppContext, secret_name: &str) -> Result<Self> {
        let secret = crate::commands::vault::load_decrypted_secret(ctx, secret_name)?;
        Self::start_with_secret(secret)
    }

    /// Starts a local blind askpass listener serving `secret` up to `MAX_ASKPASS_SERVES` times.
    ///
    /// # Errors
    /// Returns an error if CSPRNG, temp dir creation, local IPC bind, or wrapper script creation fails.
    pub fn start_with_secret(secret: Zeroizing<String>) -> Result<Self> {
        if secret.contains('\0') {
            return Err(MaloError::Vault(
                "mot de passe SSH contenant un octet NUL refusé".to_owned(),
            ));
        }
        let token = Zeroizing::new(malo_os::generate_nonce_hex()?);
        let temp_dir = create_private_temp_dir()?;
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|err| MaloError::io("localisation binaire malo pour SSH_ASKPASS", err))?;
        let exe_utf8 =
            malo_core::paths::path_to_strict_utf8(&exe, malo_os::current_platform_info().flavor)?;
        if !is_strict_printable_ascii(&exe_utf8) {
            return Err(MaloError::SshRejected(
                "chemin du binaire malo non ASCII imprimable pour SSH_ASKPASS".to_owned(),
            ));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let secret_arc = Arc::new(secret);

        #[cfg(unix)]
        {
            let sock_path = temp_dir.path().join("ap.sock");
            let script_path = temp_dir.path().join("askpass.sh");
            write_unix_askpass_wrapper(&script_path, &exe_utf8)?;
            let listener = malo_os::fs_safe::bind_unix_socket_0600(&sock_path)?;
            listener
                .set_nonblocking(true)
                .map_err(|err| MaloError::io("set_nonblocking socket askpass", err))?;
            let expected_uid = malo_os::current_euid();
            let stop_bg = Arc::clone(&stop);
            let tok_bg = token.clone();
            let worker = std::thread::spawn(move || {
                serve_unix_askpass(&listener, expected_uid, &tok_bg, &secret_arc, &stop_bg);
            });
            let endpoint = malo_core::paths::path_to_strict_utf8(
                &sock_path,
                malo_core::paths::OsPathFlavor::Linux,
            )?;
            Ok(Self {
                _temp_dir: temp_dir,
                script_path,
                endpoint,
                token,
                stop,
                worker: Some(worker),
            })
        }

        #[cfg(windows)]
        {
            let script_path = temp_dir.path().join("askpass.cmd");
            write_windows_askpass_wrapper(&script_path, &exe_utf8)?;
            let pipe_hint = temp_dir.path().join("ap.pipe");
            let pipe_name = malo_os::windows::resolve_named_pipe_path(&pipe_hint)?;
            let pipe_bg = pipe_name.clone();
            let stop_bg = Arc::clone(&stop);
            let tok_bg = token.clone();
            // Bind inside the worker thread so `WindowsNamedPipeServer` (`HANDLE` is `!Send`)
            // never crosses thread boundaries; wait synchronously for bind confirmation.
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
            let worker = std::thread::spawn(move || {
                match malo_os::windows::WindowsNamedPipeServer::bind(&pipe_bg) {
                    Ok(server) => {
                        let _ = ready_tx.send(Ok(()));
                        serve_windows_askpass(&server, &tok_bg, &secret_arc, &stop_bg);
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                    }
                }
            });
            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let _ = worker.join();
                    return Err(err);
                }
                Err(_) => {
                    let _ = worker.join();
                    return Err(MaloError::Ipc(
                        "thread askpass Windows interrompu avant bind".to_owned(),
                    ));
                }
            }
            Ok(Self {
                _temp_dir: temp_dir,
                script_path,
                endpoint: pipe_name.clone(),
                token,
                stop,
                pipe_name,
                worker: Some(worker),
            })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (temp_dir, exe_utf8, stop, secret_arc, token);
            Err(MaloError::LevelUnavailable(
                "injection mot de passe SSH_ASKPASS non prise en charge sur cet OS".to_owned(),
            ))
        }
    }

    /// Configures `cmd` to invoke this temporary blind askpass wrapper via OpenSSH.
    pub fn apply_to(&self, cmd: &mut Command) {
        cmd.env("SSH_ASKPASS", &self.script_path)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ASKPASS_ENV_SOCK, &self.endpoint)
            .env(ASKPASS_ENV_TOKEN, self.token.as_str());
        #[cfg(unix)]
        if std::env::var_os("DISPLAY").is_none() {
            cmd.env("DISPLAY", "malo:0");
        }
    }

    /// Configures `cmd` to invoke this temporary blind askpass wrapper via `sudo -A -k`.
    #[cfg(unix)]
    pub fn apply_to_sudo(&self, cmd: &mut Command) {
        cmd.env("SUDO_ASKPASS", &self.script_path)
            .env(ASKPASS_ENV_SOCK, &self.endpoint)
            .env(ASKPASS_ENV_TOKEN, self.token.as_str());
    }
}

impl Drop for AskpassGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(windows)]
        if let Ok(mut client) = malo_os::windows::connect_named_pipe_client(&self.pipe_name) {
            let _ = client.write_all(b"0");
            let _ = client.flush();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Validates that OpenSSH is asking for an account password (never host-key acceptance or key passphrase).
#[must_use]
pub fn is_account_password_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    if lower.contains("continue connecting")
        || lower.contains("fingerprint")
        || lower.contains("yes/no")
        || lower.contains("passphrase")
    {
        return false;
    }
    lower.contains("password") || lower.contains("mot de passe")
}

/// Executes the hidden `malo __internal-ssh-askpass <prompt>` helper invoked by OpenSSH.
/// Never logs or prints secret values; emits static safe diagnostics on rejection.
#[allow(
    clippy::print_stderr,
    reason = "diagnostic statique sans secret pour les refus askpass OpenSSH"
)]
pub fn run_internal_ssh_askpass(prompt_args: &[String]) -> i32 {
    let prompt = prompt_args.join(" ");
    if !is_account_password_prompt(&prompt) {
        let lower = prompt.to_ascii_lowercase();
        if lower.contains("continue connecting")
            || lower.contains("fingerprint")
            || lower.contains("yes/no")
        {
            eprintln!(
                "malo askpass : vérification d'empreinte hôte refusée (ajoutez manuellement la clé dans known_hosts après vérification humaine)."
            );
        } else if lower.contains("passphrase") {
            eprintln!(
                "malo askpass : passphrase de clé privée refusée (chargez la clé via `ssh-agent` ou utilisez une session interactive humaine)."
            );
        } else {
            eprintln!("malo askpass : invite OpenSSH non reconnue refusée (fail-closed).");
        }
        return EXIT_ALERT;
    }
    let Ok(endpoint) = std::env::var(ASKPASS_ENV_SOCK) else {
        eprintln!("malo askpass : socket IPC local manquant (fail-closed).");
        return EXIT_ALERT;
    };
    let Ok(token) = std::env::var(ASKPASS_ENV_TOKEN).map(Zeroizing::new) else {
        eprintln!("malo askpass : jeton de session manquant (fail-closed).");
        return EXIT_ALERT;
    };
    if !is_valid_nonce_hex(&token) {
        eprintln!("malo askpass : jeton de session invalide (fail-closed).");
        return EXIT_ALERT;
    }
    let Ok(secret) = fetch_password_from_local_ipc(&endpoint, &token) else {
        eprintln!(
            "malo askpass : impossible de récupérer le mot de passe via IPC local (fail-closed)."
        );
        return EXIT_ALERT;
    };
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(secret.as_slice()).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        return EXIT_ALERT;
    }
    EXIT_OK
}

fn create_private_temp_dir() -> Result<PrivateTempDir> {
    let suffix = malo_os::generate_nonce_hex()?;
    let short = suffix.get(..16).unwrap_or(&suffix);
    let path = std::env::temp_dir().join(format!("malo-ap-{short}"));
    #[cfg(unix)]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&path)
        .map_err(|err| MaloError::io("création dossier temporaire SSH_ASKPASS", err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir_all(&path);
            return Err(MaloError::io("chmod 0700 dossier SSH_ASKPASS", err));
        }
    }
    Ok(PrivateTempDir(path))
}

#[cfg(unix)]
fn write_unix_askpass_wrapper(path: &Path, exe_utf8: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::fs::PermissionsExt;
    let escaped = exe_utf8.replace('\'', "'\\''");
    let content = format!("#!/bin/sh\nexec '{escaped}' __internal-ssh-askpass \"$@\"\n");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(path)
        .map_err(|err| MaloError::io("création script wrapper SSH_ASKPASS", err))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|err| MaloError::io("écriture script wrapper SSH_ASKPASS", err))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| MaloError::io("chmod 0700 script wrapper SSH_ASKPASS", err))?;
    Ok(())
}

#[cfg(windows)]
fn write_windows_askpass_wrapper(path: &Path, exe_utf8: &str) -> Result<()> {
    if exe_utf8.chars().any(|c| {
        matches!(
            c,
            '"' | '%' | '!' | '&' | '|' | '^' | '<' | '>' | '\r' | '\n'
        )
    }) {
        return Err(MaloError::SshRejected(
            "caractère interdit dans le chemin malo.exe pour SSH_ASKPASS".to_owned(),
        ));
    }
    let content = format!("@echo off\r\n\"{exe_utf8}\" __internal-ssh-askpass %*\r\n");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| MaloError::io("création askpass.cmd", err))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|err| MaloError::io("écriture askpass.cmd", err))?;
    Ok(())
}

#[cfg(unix)]
fn serve_unix_askpass(
    listener: &std::os::unix::net::UnixListener,
    expected_uid: u32,
    expected_token: &Zeroizing<String>,
    secret: &Arc<Zeroizing<String>>,
    stop: &Arc<AtomicBool>,
) {
    let mut served = 0_usize;
    while !stop.load(Ordering::Acquire) && served < MAX_ASKPASS_SERVES {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(ASKPASS_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(ASKPASS_IO_TIMEOUT));
                let Ok(creds) = malo_os::ipc_peer_creds(&stream) else {
                    continue;
                };
                if creds.uid != expected_uid {
                    continue;
                }
                let mut tok_buf = Zeroizing::new([0_u8; 32]);
                if stream.read_exact(tok_buf.as_mut()).is_err() {
                    continue;
                }
                let Ok(tok_str) = std::str::from_utf8(tok_buf.as_slice()) else {
                    continue;
                };
                if !is_valid_nonce_hex(tok_str) || !ct_eq_hex(tok_str, expected_token.as_str()) {
                    continue;
                }
                if stream.write_all(secret.as_bytes()).is_ok() && stream.flush().is_ok() {
                    served = served.saturating_add(1);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

#[cfg(windows)]
fn serve_windows_askpass(
    server: &malo_os::windows::WindowsNamedPipeServer,
    expected_token: &Zeroizing<String>,
    secret: &Arc<Zeroizing<String>>,
    stop: &Arc<AtomicBool>,
) {
    let mut responses_sent = 0_usize;
    while !stop.load(Ordering::Acquire) && responses_sent < MAX_ASKPASS_SERVES {
        let mut ok_served = false;
        let res = server.accept_one(|conn, _pid| {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut tok_buf = Zeroizing::new([0_u8; 32]);
            if conn.read_exact(tok_buf.as_mut()).is_err() {
                return Ok(());
            }
            let Ok(tok_str) = std::str::from_utf8(tok_buf.as_slice()) else {
                return Ok(());
            };
            if !is_valid_nonce_hex(tok_str) || !ct_eq_hex(tok_str, expected_token.as_str()) {
                return Ok(());
            }
            if conn.write_all(secret.as_bytes()).is_ok() && conn.flush().is_ok() {
                ok_served = true;
            }
            Ok(())
        });
        if res.is_err() {
            break;
        }
        if ok_served {
            responses_sent = responses_sent.saturating_add(1);
        }
    }
}

#[cfg(unix)]
fn fetch_password_from_local_ipc(endpoint: &str, token: &str) -> Result<Zeroizing<Vec<u8>>> {
    let sock_path = Path::new(endpoint);
    let parent = sock_path
        .parent()
        .ok_or_else(|| MaloError::Ipc("socket askpass sans parent".to_owned()))?;
    malo_os::fs_safe::validate_secure_dir(parent)?;
    let mut stream = std::os::unix::net::UnixStream::connect(sock_path)
        .map_err(|err| MaloError::io("connexion socket askpass", err))?;
    let deadline = Instant::now()
        .checked_add(ASKPASS_IO_TIMEOUT)
        .ok_or_else(|| MaloError::Ipc("calcul deadline askpass invalide".to_owned()))?;
    stream
        .set_read_timeout(Some(ASKPASS_IO_TIMEOUT))
        .map_err(|err| MaloError::io("set_read_timeout askpass", err))?;
    stream
        .set_write_timeout(Some(ASKPASS_IO_TIMEOUT))
        .map_err(|err| MaloError::io("set_write_timeout askpass", err))?;
    let creds = malo_os::ipc_peer_creds(&stream)?;
    if creds.uid != malo_os::current_euid() {
        return Err(MaloError::Policy("serveur askpass non fiable".to_owned()));
    }
    stream
        .write_all(token.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|err| MaloError::io("écriture jeton askpass", err))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    let mut chunk = Zeroizing::new([0_u8; 4096]);
    let max_read = MAX_SECRET_VALUE_BYTES.saturating_add(1);
    loop {
        let remaining_bytes = max_read.saturating_sub(buf.len());
        if remaining_bytes == 0 {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(MaloError::Ipc(
                "deadline de lecture askpass dépassée".to_owned(),
            ));
        }
        let remaining_time = deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        if let Err(err) = stream.set_read_timeout(Some(remaining_time))
            && !(cfg!(target_os = "macos") && err.kind() == std::io::ErrorKind::InvalidInput)
        {
            return Err(MaloError::io("set_read_timeout askpass", err));
        }
        let to_read = remaining_bytes.min(chunk.len());
        let Some(slice) = chunk.get_mut(..to_read) else {
            break;
        };
        match stream.read(slice) {
            Ok(0) => break,
            Ok(n) => {
                let Some(data) = slice.get(..n) else {
                    return Err(MaloError::Ipc(
                        "taille de lecture askpass invalide".to_owned(),
                    ));
                };
                buf.extend_from_slice(data);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(MaloError::io("lecture réponse askpass", err)),
        }
    }
    if buf.is_empty() || buf.len() > MAX_SECRET_VALUE_BYTES {
        return Err(MaloError::Vault(
            "réponse askpass vide ou hors bornes".to_owned(),
        ));
    }
    Ok(buf)
}

#[cfg(windows)]
fn fetch_password_from_local_ipc(endpoint: &str, token: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut client = malo_os::windows::connect_named_pipe_client(endpoint)?;
    client
        .write_all(token.as_bytes())
        .and_then(|()| client.flush())
        .map_err(|err| MaloError::io("écriture jeton askpass Windows", err))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    let max_read = u64::try_from(MAX_SECRET_VALUE_BYTES.saturating_add(1)).unwrap_or(16_385);
    client
        .take(max_read)
        .read_to_end(&mut buf)
        .map_err(|err| MaloError::io("lecture réponse askpass Windows", err))?;
    if buf.is_empty() || buf.len() > MAX_SECRET_VALUE_BYTES {
        return Err(MaloError::Vault(
            "réponse askpass Windows vide ou hors bornes".to_owned(),
        ));
    }
    Ok(buf)
}

#[cfg(not(any(unix, windows)))]
fn fetch_password_from_local_ipc(_endpoint: &str, _token: &str) -> Result<Zeroizing<Vec<u8>>> {
    Err(MaloError::LevelUnavailable(
        "askpass non supporté".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn prompt_filter_accepts_passwords_and_rejects_hostkey_or_passphrase() {
        assert!(is_account_password_prompt(
            "deploy@dev.example.invalid's password:"
        ));
        assert!(is_account_password_prompt("Mot de passe :"));
        assert!(!is_account_password_prompt(
            "Are you sure you want to continue connecting (yes/no/[fingerprint])?"
        ));
        assert!(!is_account_password_prompt(
            "Enter passphrase for key '/home/u/.ssh/id_ed25519':"
        ));
        assert!(!is_account_password_prompt("continue connecting password?"));
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn askpass_roundtrip_requires_valid_token_and_stops_cleanly() -> TestResult {
        let synthetic = ["synth_ssh_", "Pw_2026!"].concat();
        let guard = AskpassGuard::start_with_secret(Zeroizing::new(synthetic.clone()))?;
        let wrong_token = "00000000000000000000000000000000";
        assert!(fetch_password_from_local_ipc(&guard.endpoint, wrong_token).is_err());

        let got = fetch_password_from_local_ipc(&guard.endpoint, &guard.token)?;
        assert_eq!(got.as_slice(), synthetic.as_bytes());
        Ok(())
    }
}
