//! Linux N3, separate from both the root-only control socket and fanotify.
//! No caller can send an approval, a PID, credentials, a file descriptor or an
//! access mode. Each authenticated connection carries exactly one request.
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{IpcMessage, encode_frame};
use malo_core::policy::{GuardPolicy, PolicyDecision};
use malo_core::sanitize::strip_unsafe_display_chars;
use malo_os::guard_read::{MAX_READ_BYTES, PendingRead};
use malo_os::linux::{
    PopupStdioMode, extract_safe_display_env, ipc_peer_creds, spawn_popup_mode_stdio,
};
use malo_os::{AppPaths, PeerCreds};
use zeroize::Zeroizing;

use super::request::{self, Outcome};
use crate::context::AppContext;

const NAME: &[u8] = b"malo.guard.read.v1";
const MAX_REQUEST: usize = 1 + 4096 + 1 + 512;
const MAX_PENDING: usize = 4;
const TRANSFER: Duration = Duration::from_secs(5);
const APPROVAL: Duration = Duration::from_secs(2 * malo_core::config::MAX_TIMEOUT_SECONDS + 30);
const READ: u8 = 1;
const PROBE: u8 = 2;
const DATA: u8 = 0;
const BLOCKED: u8 = 1;
const NO_RULE: u8 = 2;
const DENIED: u8 = 3;
const PROTECTED: u8 = 4;

struct Broker {
    paths: AppPaths,
    policy: Arc<GuardPolicy>,
    exe: PathBuf,
    timeout: u64,
}

fn protocol() -> MaloError {
    MaloError::Ipc("demande officielle de lecture N3 invalide ou interrompue".into())
}
fn io(e: std::io::Error) -> MaloError {
    MaloError::io("canal de lecture unique N3", e)
}
fn address() -> Result<SocketAddr> {
    SocketAddr::from_abstract_name(NAME).map_err(io)
}

/// Half-close bounds a single request. No parsing until EOF. A deadline also
/// applies to slow peers sending one byte at a time. Never read unbounded data.
fn receive(
    stream: &mut UnixStream,
    first_wait: Duration,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    stream.set_read_timeout(Some(first_wait)).map_err(io)?;
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut result = Zeroizing::new(Vec::new());
    let mut started = None;
    loop {
        let n = stream.read(&mut *chunk).map_err(io)?;
        if n == 0 {
            break;
        }
        if result.len().saturating_add(n) > max {
            return Err(protocol());
        }
        result.extend_from_slice(chunk.get(..n).ok_or_else(protocol)?);
        let elapsed = started.get_or_insert_with(Instant::now).elapsed();
        let remaining = TRANSFER.checked_sub(elapsed).ok_or_else(protocol)?;
        stream.set_read_timeout(Some(remaining)).map_err(io)?;
    }
    Ok(result)
}

fn respond(stream: &mut UnixStream, status: u8, body: &[u8]) -> Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| protocol())?;
    stream.set_write_timeout(Some(TRANSFER)).map_err(io)?;
    stream
        .write_all(&[status])
        .and_then(|()| stream.write_all(&len.to_be_bytes()))
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.shutdown(Shutdown::Write))
        .map_err(io)
}

fn unpack(data: &[u8]) -> Result<(u8, &[u8])> {
    let (&code, tail) = data.split_first().ok_or_else(protocol)?;
    let (length, body) = tail.split_at_checked(4).ok_or_else(protocol)?;
    let expected = u32::from_be_bytes(length.try_into().map_err(|_| protocol())?);
    if usize::try_from(expected).ok() != Some(body.len()) || body.len() > MAX_READ_BYTES {
        return Err(protocol());
    }
    Ok((code, body))
}

fn connect() -> Result<Option<UnixStream>> {
    let stream = match UnixStream::connect_addr(&address()?) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            return Ok(None);
        }
        Err(e) => return Err(io(e)),
    };
    // Abstract names have no Unix modes. Authenticate **before** transmitting
    // even the path, so a name squatter can only cause safe unavailability.
    let peer = ipc_peer_creds(&stream)?;
    if peer.uid != 0 || peer.pid.is_none() {
        return Err(protocol());
    }
    Ok(Some(stream))
}

fn exchange(kind: u8, path: &str, reason: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(mut stream) = connect()? else {
        return Ok(None);
    };
    stream.set_write_timeout(Some(TRANSFER)).map_err(io)?;
    stream
        .write_all(&[kind])
        .and_then(|()| stream.write_all(path.as_bytes()))
        .and_then(|()| stream.write_all(&[0]))
        .and_then(|()| stream.write_all(reason.as_bytes()))
        .and_then(|()| stream.shutdown(Shutdown::Write))
        .map_err(io)?;
    let wait = if kind == PROBE { TRANSFER } else { APPROVAL };
    Ok(Some(receive(&mut stream, wait, MAX_READ_BYTES + 5)?))
}

pub(super) fn request(target: &str, reason: &str) -> Result<Option<Outcome>> {
    let Some(mut data) = exchange(READ, target, reason)? else {
        // A disabled/offline N3 broker cannot be replaced by local consent.
        if crate::context::system_level3_is_active()?.is_some() {
            return Err(MaloError::Policy(
                "service de lecture N3 indisponible".into(),
            ));
        }
        return Ok(None);
    };
    let (code, body) = unpack(&data)?;
    match code {
        DATA => {
            // Keep the only content buffer zeroizing, including the old tail.
            let bytes = Zeroizing::new(body.to_vec());
            data.fill(0);
            Ok(Some(Outcome::Read(bytes)))
        }
        DENIED => Ok(Some(Outcome::Denied(strip_unsafe_display_chars(
            &String::from_utf8_lossy(body),
        )))),
        BLOCKED => Ok(Some(Outcome::Blocked(
            "lecture N3 refusée : vérifier fichier, droits, règle et disponibilité de la session"
                .into(),
        ))),
        NO_RULE if body.is_empty() => Ok(None), // local cooperative rule, still subject to fanotify
        _ => Err(protocol()),
    }
}

/// Ask about the real system overlay without requiring read access to the
/// root-only TOML file. A probe can never open a file or launch a pop-up.
pub(super) fn protected(path: &Path) -> Result<bool> {
    let Some(target) = path
        .to_str()
        .filter(|s| path.is_absolute() && s.len() <= 4096)
    else {
        return Ok(false);
    };
    let Some(data) = exchange(PROBE, target, "")? else {
        return Ok(false);
    };
    match unpack(&data)? {
        (PROTECTED, []) => Ok(true),
        (NO_RULE, []) => Ok(false),
        _ => Err(protocol()),
    }
}

fn parse(frame: &[u8]) -> Result<(u8, &str, &str)> {
    let (&kind, fields) = frame.split_first().ok_or_else(protocol)?;
    let (name, reason) = std::str::from_utf8(fields)
        .map_err(|_| protocol())?
        .split_once('\0')
        .ok_or_else(protocol)?;
    if !Path::new(name).is_absolute()
        || name.len() > 4096
        || name.chars().any(malo_core::sanitize::is_dangerous_unicode)
    {
        return Err(protocol());
    }
    match kind {
        READ => {
            request::validate(Path::new(name), reason)?;
        }
        PROBE if reason.is_empty() => (),
        _ => return Err(protocol()),
    }
    Ok((kind, name, reason))
}

impl Broker {
    fn read(&self, peer: &PeerCreds, name: &str, reason: &str) -> Result<Outcome> {
        let pid = peer.pid.ok_or_else(protocol)?;
        let path = Path::new(name);
        request::protected(&self.policy, path)?;
        // No FAN_ALLOW is ever sent to the client. Only the dedicated thread
        // with permanently reduced credentials can acquire the data handle.
        let pending = PendingRead::for_peer(path, peer.uid, peer.gid)?;
        let req = request::approval(name.into(), reason, pid, Some(peer.uid), self.timeout)?;
        let frame = encode_frame(&IpcMessage::ApprovalRequest(Box::new(req.clone())))?;
        let env = extract_safe_display_env(pid, peer.uid);
        let refs: Vec<_> = env
            .iter()
            .map(|(key, val)| (key.as_str(), val.as_str()))
            .collect();
        let reply = spawn_popup_mode_stdio(
            &self.exe,
            PopupStdioMode::ApprovalNotify,
            Some((peer.uid, peer.gid)),
            &refs,
            &frame,
            self.timeout,
            |_, _| {},
        );
        let response = match reply {
            Ok(bytes) => malo_ipc::validate_anonymous_approval_reply(&req, &bytes),
            Err(_) => malo_core::ipc_proto::ApprovalResponse {
                version: req.version,
                id: req.id.clone(),
                nonce: req.nonce.clone(),
                decision: malo_core::ipc_proto::ApprovalDecision::Deny,
                human_reason: "interface de lecture indisponible ; refus sans autorisation".into(),
            },
        };
        request::complete(&req, &response, pending, &self.paths)
    }

    fn serve(&self, stream: &mut UnixStream) -> Result<()> {
        let peer = ipc_peer_creds(stream)?;
        if peer.pid.is_none()
            || [peer.uid, peer.gid]
                .iter()
                .any(|id| matches!(*id, 0 | u32::MAX))
        {
            return Err(protocol());
        }
        let data = receive(stream, TRANSFER, MAX_REQUEST)?;
        let (kind, name, reason) = parse(&data)?;
        match self.policy.evaluate_any_action(Path::new(name)) {
            PolicyDecision::Protected { .. } if kind == PROBE => {
                return respond(stream, PROTECTED, &[]);
            }
            PolicyDecision::Protected { .. } => (),
            PolicyDecision::Allow { .. } | PolicyDecision::Excluded { .. } => {
                return respond(stream, NO_RULE, &[]);
            }
            PolicyDecision::DenyError { .. } => return Err(protocol()),
        }
        match self.read(&peer, name, reason)? {
            Outcome::Read(bytes) => respond(stream, DATA, &bytes),
            Outcome::Denied(why) => respond(stream, DENIED, why.as_bytes()),
            Outcome::Blocked(_) => respond(stream, BLOCKED, &[]),
        }
    }
}

pub(super) fn start(ctx: &AppContext, policy: Arc<GuardPolicy>, exe: PathBuf) -> Result<()> {
    if !malo_os::linux::is_root() {
        return Err(protocol());
    }
    let service = Arc::new(Broker {
        paths: ctx.paths.clone(),
        policy,
        exe,
        timeout: ctx.config.guard.timeout_seconds,
    });
    let listener = UnixListener::bind_addr(&address()?).map_err(io)?;
    std::thread::Builder::new()
        .name("malo-read-broker".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };
                // This acceptor owns one Arc; it is the sole producer of workers.
                if Arc::strong_count(&service) > MAX_PENDING {
                    continue;
                }
                let broker = Arc::clone(&service);
                let _ = std::thread::Builder::new()
                    .name("malo-read-request".into())
                    .spawn(move || {
                        if broker.serve(&mut stream).is_err() {
                            let _ = respond(&mut stream, BLOCKED, &[]);
                        }
                    });
            }
        })
        .map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frames_are_bounded_and_cannot_grant_access() -> Result<()> {
        assert!(parse(b"\x01/report.txt\0\xff").is_err());
        assert_eq!(
            parse(b"\x01/report.txt\0motif")?,
            (READ, "/report.txt", "motif")
        );
        assert_eq!(parse(b"\x02/report.txt\0")?, (PROBE, "/report.txt", ""));
        for bad in [
            b"\x01relative\0motif".as_slice(),
            b"\x01/a\0",
            b"\x01/a\0ok\0",
            b"\x02/a\0motif",
            b"\x03/a\0allow",
            b"\x01/.env\0ok",
        ] {
            assert!(parse(bad).is_err());
        }
        assert!(unpack(&[0, 0, 0, 0, 1]).is_err());
        assert!(unpack(&[0, 0, 0, 0, 0, 1]).is_err());
        let (mut a, mut b) = UnixStream::pair().map_err(io)?;
        respond(&mut a, DATA, b"synthetic")?;
        let reply = receive(&mut b, TRANSFER, 32)?;
        assert_eq!(unpack(&reply)?, (DATA, b"synthetic".as_slice()));
        Ok(())
    }
}
