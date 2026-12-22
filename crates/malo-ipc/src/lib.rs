#![forbid(unsafe_code)]
//! IPC local strictement authentifié (socket Unix `SO_PEERCRED`/`getpeereid` ou Named Pipe ACL).
//! **Zéro port TCP ouvert.**
//! Les messages `ApprovalRequest`/`ApprovalResponse` sont strictement refusés sur tout socket
//! exposé dans le système de fichiers : ils ne transitent que par canal anonyme (stdin/stdout pipe
//! ou `socketpair` hérité) avec nonce CSPRNG.

use std::io::{Read, Write};
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::time::Duration;

use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION, IpcMessage,
    MAX_IPC_FRAME_BYTES, decode_payload, encode_frame,
};

pub const MAX_CONCURRENT_CONNECTIONS: usize = 8;
pub const CONTROL_TIMEOUT_SECS: u64 = 5;

/// Writes a length-prefixed JSON frame to any stream.
///
/// # Errors
/// Returns an error if encoding fails or writing to the stream fails.
pub fn write_frame<W: Write>(writer: &mut W, msg: &IpcMessage) -> Result<()> {
    let frame = encode_frame(msg)?;
    writer
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture trame IPC", err))?;
    writer
        .flush()
        .map_err(|err| MaloError::io("flush trame IPC", err))?;
    Ok(())
}

/// Reads and strictly validates a single length-prefixed JSON frame from any stream.
///
/// # Errors
/// Returns an error if length is `0` or `> MAX_IPC_FRAME_BYTES`, EOF occurs, or validation fails.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<IpcMessage> {
    let mut len_buf = [0_u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|err| MaloError::io("lecture longueur trame IPC", err))?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| MaloError::Ipc("longueur de trame invalide".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_IPC_FRAME_BYTES {
        return Err(MaloError::Ipc(format!(
            "longueur de trame IPC refusée ({payload_len} octets, bornes 1..={MAX_IPC_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0_u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(|err| MaloError::io("lecture corps trame IPC", err))?;
    decode_payload(&payload)
}

/// Verifies an `ApprovalResponse` received strictly on an anonymous inherited channel (never FS socket).
/// Fails closed to `ApprovalDecision::Deny` on any mismatch, corruption, trailing bytes, or wrong type.
#[must_use]
pub fn validate_anonymous_approval_reply(
    request: &ApprovalRequest,
    raw_reply_bytes: &[u8],
) -> ApprovalResponse {
    let deny = |reason: &str| ApprovalResponse {
        version: IPC_PROTOCOL_VERSION,
        id: request.id.clone(),
        nonce: request.nonce.clone(),
        decision: ApprovalDecision::Deny,
        human_reason: reason.to_owned(),
    };

    let mut cursor = std::io::Cursor::new(raw_reply_bytes);
    let Ok(msg) = read_frame(&mut cursor) else {
        return deny("réponse pop-up absente ou corrompue (fail-closed)");
    };
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw_reply_bytes.len() {
        return deny("octets résiduels détectés après la trame pop-up (fail-closed)");
    }
    let IpcMessage::ApprovalResponse(resp) = msg else {
        return deny("type de message pop-up invalide (fail-closed)");
    };
    if !resp.matches_request(request) {
        return deny("nonce/id/version de réponse invalide (fail-closed)");
    }
    if resp.decision == ApprovalDecision::AllowTtl && request.allow_ttl_seconds == 0 {
        return deny("autorisation temporaire interdite sur règle stricte (fail-closed)");
    }
    resp
}

#[cfg(unix)]
struct ConnPermit {
    active: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reads a single frame enforcing a global deadline across all reads (anti-slowloris).
#[cfg(unix)]
fn read_frame_with_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    total_timeout: Duration,
) -> Result<IpcMessage> {
    let deadline = std::time::Instant::now()
        .checked_add(total_timeout)
        .ok_or_else(|| MaloError::Ipc("calcul deadline IPC invalide".to_owned()))?;

    let mut len_buf = [0_u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline)?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| MaloError::Ipc("longueur de trame invalide".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_IPC_FRAME_BYTES {
        return Err(MaloError::Ipc(format!(
            "longueur de trame IPC refusée ({payload_len} octets, bornes 1..={MAX_IPC_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0_u8; payload_len];
    read_exact_deadline(stream, &mut payload, deadline)?;
    decode_payload(&payload)
}

#[cfg(unix)]
fn read_exact_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    mut buf: &mut [u8],
    deadline: std::time::Instant,
) -> Result<()> {
    while !buf.is_empty() {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(MaloError::Ipc(
                "deadline de lecture IPC dépassée".to_owned(),
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|err| MaloError::io("set_read_timeout IPC", err))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(MaloError::Ipc(
                    "connexion IPC fermée prématurément".to_owned(),
                ));
            }
            Ok(n) => {
                buf = buf.get_mut(n..).unwrap_or(&mut []);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(MaloError::io("lecture IPC", err)),
        }
    }
    Ok(())
}

/// Validates a Unix socket node (not a symlink, is a socket, owned by euid or root, no group/world write).
#[cfg(unix)]
fn validate_socket_node(socket_path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|err| MaloError::io("stat socket IPC", err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(MaloError::Policy(
            "le chemin IPC n'est pas un socket Unix régulier".to_owned(),
        ));
    }
    let euid = malo_os::current_euid();
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(MaloError::Policy(format!(
            "propriétaire socket IPC non autorisé (uid={})",
            meta.uid()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(MaloError::Policy(format!(
            "permissions socket IPC trop larges (mode {:o})",
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

/// Local Unix domain socket IPC server (`0700` dir, `0600` socket, `SO_PEERCRED`/`getpeereid`,
/// bounded concurrent connections, global read deadline, rejects `ApprovalRequest`/`ApprovalResponse`).
#[cfg(unix)]
pub struct LocalIpcServer {
    listener: std::os::unix::net::UnixListener,
    active_conns: Arc<AtomicUsize>,
    expected_uid: u32,
}

#[cfg(unix)]
impl LocalIpcServer {
    /// Binds a local authenticated Unix socket server (never TCP).
    ///
    /// # Errors
    /// Returns an error if the directory/socket security checks or bind fail.
    pub fn bind(socket_path: &Path) -> Result<Self> {
        let listener = malo_os::fs_safe::bind_unix_socket_0600(socket_path)?;
        Ok(Self {
            listener,
            active_conns: Arc::new(AtomicUsize::new(0)),
            expected_uid: malo_os::current_euid(),
        })
    }

    /// Accepts and handles a single authenticated control request with strict timeouts and role checks.
    ///
    /// # Errors
    /// Returns an error if accept, peer credential verification, framing, or handler writing fails.
    pub fn serve_one<F>(&self, handler: F) -> Result<()>
    where
        F: FnOnce(IpcMessage) -> IpcMessage,
    {
        let (mut stream, _) = self
            .listener
            .accept()
            .map_err(|err| MaloError::io("accept IPC", err))?;

        let prev = self.active_conns.fetch_add(1, Ordering::AcqRel);
        let _permit = ConnPermit {
            active: Arc::clone(&self.active_conns),
        };
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            return Err(MaloError::Ipc(
                "plafond de connexions IPC concurrentes atteint".to_owned(),
            ));
        }

        let timeout = Duration::from_secs(CONTROL_TIMEOUT_SECS);
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| MaloError::io("set_write_timeout IPC", err))?;

        let creds = malo_os::ipc_peer_creds(&stream)?;
        if creds.uid != self.expected_uid {
            return Err(MaloError::Policy(format!(
                "pair IPC non autorisé (uid={}, attendu={})",
                creds.uid, self.expected_uid
            )));
        }

        let msg = read_frame_with_deadline(&mut stream, timeout)?;
        if msg.is_forbidden_on_fs_socket() {
            let reject = IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message:
                    "les messages d'approbation sont interdits sur un socket système de fichiers"
                        .to_owned(),
            };
            let _ = write_frame(&mut stream, &reject);
            return Err(MaloError::Policy(
                "tentative de transmission ApprovalRequest/ApprovalResponse sur socket filesystem bloquée".to_owned(),
            ));
        }

        let reply = handler(msg);
        if reply.is_forbidden_on_fs_socket() {
            return Err(MaloError::Policy(
                "le serveur refuse d'émettre un message d'approbation sur socket filesystem"
                    .to_owned(),
            ));
        }
        write_frame(&mut stream, &reply)
    }
}

/// Sends a control request to the local Unix IPC daemon after checking dir, socket node, and peer UID.
///
/// # Errors
/// Returns an error if connecting, node/peer verification, writing, or reading fails.
#[cfg(unix)]
pub fn send_control_request(socket_path: &Path, request: &IpcMessage) -> Result<IpcMessage> {
    if request.is_forbidden_on_fs_socket() {
        return Err(MaloError::Policy(
            "refus d'envoyer un message d'approbation sur un socket filesystem".to_owned(),
        ));
    }
    malo_os::fs_safe::validate_secure_dir(
        socket_path
            .parent()
            .ok_or_else(|| MaloError::Ipc("chemin socket sans parent".to_owned()))?,
    )?;
    validate_socket_node(socket_path)?;

    let mut stream = std::os::unix::net::UnixStream::connect(socket_path)
        .map_err(|err| MaloError::io("connexion socket IPC", err))?;
    let timeout = Duration::from_secs(CONTROL_TIMEOUT_SECS);
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| MaloError::io("set_write_timeout client IPC", err))?;

    let creds = malo_os::ipc_peer_creds(&stream)?;
    let euid = malo_os::current_euid();
    if creds.uid != euid && creds.uid != 0 {
        return Err(MaloError::Policy(format!(
            "serveur IPC non fiable (uid={}, attendu {euid} ou 0)",
            creds.uid
        )));
    }

    write_frame(&mut stream, request)?;
    let reply = read_frame_with_deadline(&mut stream, timeout)?;
    if reply.is_forbidden_on_fs_socket() {
        return Err(MaloError::Policy(
            "réponse d'approbation inattendue sur socket filesystem".to_owned(),
        ));
    }
    Ok(reply)
}

/// Checks if a local IPC daemon responds to `Ping` without opening any TCP port.
#[cfg(unix)]
#[must_use]
pub fn ping_daemon(socket_path: &Path) -> bool {
    matches!(
        send_control_request(
            socket_path,
            &IpcMessage::Ping {
                version: IPC_PROTOCOL_VERSION,
            },
        ),
        Ok(IpcMessage::Pong { .. })
    )
}

#[cfg(not(unix))]
#[must_use]
pub fn ping_daemon(_socket_path: &Path) -> bool {
    false
}

/// Windows Named Pipe transport contract placeholder (strictly no TCP fallback).
///
/// # Errors
/// Always returns `MaloError::LevelUnavailable` until the Win32 broker service is registered.
#[cfg(not(unix))]
pub fn send_control_request(_socket_path: &Path, _request: &IpcMessage) -> Result<IpcMessage> {
    Err(MaloError::LevelUnavailable(
        "transport IPC Windows Named Pipe (`\\\\.\\pipe\\malo-<SID>`, PIPE_REJECT_REMOTE_CLIENTS) requis (aucun repli TCP)".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use malo_core::ipc_proto::ApprovalKind;
    use malo_core::ssh::RiskLevel;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn sample_req() -> ApprovalRequest {
        ApprovalRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            kind: ApprovalKind::FileAccess,
            target: "/vault/.env".to_owned(),
            action: "read".to_owned(),
            risk: RiskLevel::Dangereux,
            caller_pid: 10,
            caller_ppid: 1,
            caller_cmd_untrusted: "cat".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 30,
            allow_ttl_seconds: 0,
            commands: Vec::new(),
        }
    }

    #[test]
    fn read_frame_rejects_zero_and_oversized_lengths() {
        let mut zero_cursor = std::io::Cursor::new(0_u32.to_be_bytes());
        assert!(read_frame(&mut zero_cursor).is_err());

        let too_big = u32::try_from(MAX_IPC_FRAME_BYTES).unwrap_or(65_536) + 1;
        let mut big_cursor = std::io::Cursor::new(too_big.to_be_bytes());
        assert!(read_frame(&mut big_cursor).is_err());
    }

    #[test]
    fn anonymous_reply_fails_closed_on_wrong_nonce_id_type_trailing_or_ttl() -> TestResult {
        let req = sample_req();

        let bad_nonce = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: "fedcba9876543210fedcba9876543210".to_owned(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        });
        assert_eq!(
            validate_anonymous_approval_reply(&req, &encode_frame(&bad_nonce)?).decision,
            ApprovalDecision::Deny
        );

        let bad_id = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "wrong-id".to_owned(),
            nonce: req.nonce.clone(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        });
        assert_eq!(
            validate_anonymous_approval_reply(&req, &encode_frame(&bad_id)?).decision,
            ApprovalDecision::Deny
        );

        let wrong_type = IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        };
        assert_eq!(
            validate_anonymous_approval_reply(&req, &encode_frame(&wrong_type)?).decision,
            ApprovalDecision::Deny
        );

        let ttl_on_strict = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: req.nonce.clone(),
            decision: ApprovalDecision::AllowTtl,
            human_reason: String::new(),
        });
        assert_eq!(
            validate_anonymous_approval_reply(&req, &encode_frame(&ttl_on_strict)?).decision,
            ApprovalDecision::Deny
        );

        let ok = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: req.nonce.clone(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        });
        let ok_frame = encode_frame(&ok)?;
        assert_eq!(
            validate_anonymous_approval_reply(&req, &ok_frame).decision,
            ApprovalDecision::AllowOnce
        );

        let mut trailing = ok_frame;
        trailing.push(b' ');
        assert_eq!(
            validate_anonymous_approval_reply(&req, &trailing).decision,
            ApprovalDecision::Deny
        );
        assert_eq!(
            validate_anonymous_approval_reply(&req, &[0, 0, 0, 5]).decision,
            ApprovalDecision::Deny
        );
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn unix_socket_authenticates_peer_checks_modes_and_blocks_approval_messages() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let rt_dir = tmp.path().join("rt");
        let sock = rt_dir.join("malo.sock");
        let server = LocalIpcServer::bind(&sock)?;

        assert_eq!(
            std::fs::symlink_metadata(&rt_dir)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&sock)?.permissions().mode() & 0o777,
            0o600
        );

        let sock_clone = sock.clone();
        let client_handle = std::thread::spawn(move || {
            send_control_request(
                &sock_clone,
                &IpcMessage::Ping {
                    version: IPC_PROTOCOL_VERSION,
                },
            )
        });
        server.serve_one(|msg| match msg {
            IpcMessage::Ping { version } => IpcMessage::Pong {
                version,
                security_level: malo_core::SecurityLevel::Hardened,
                pid: std::process::id(),
            },
            _ => IpcMessage::Ack {
                version: IPC_PROTOCOL_VERSION,
                ok: false,
                message: "unexpected".to_owned(),
            },
        })?;
        let reply = client_handle
            .join()
            .map_err(|_| MaloError::Ipc("thread client paniqué".to_owned()))??;
        assert!(matches!(reply, IpcMessage::Pong { .. }));

        let forged_resp = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        });
        let forged_req = IpcMessage::ApprovalRequest(Box::new(sample_req()));
        assert!(send_control_request(&sock, &forged_resp).is_err());
        assert!(send_control_request(&sock, &forged_req).is_err());

        let sock_raw = sock.clone();
        let raw_bytes = encode_frame(&forged_resp)?;
        let attacker = std::thread::spawn(move || {
            if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&sock_raw) {
                let _ = s.write_all(&raw_bytes);
                let _ = s.flush();
            }
        });
        let srv_res = server.serve_one(|_| IpcMessage::Ack {
            version: IPC_PROTOCOL_VERSION,
            ok: true,
            message: "should never run".to_owned(),
        });
        let _ = attacker.join();
        assert!(srv_res.is_err());
        Ok(())
    }
}
