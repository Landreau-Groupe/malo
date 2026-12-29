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
    MAX_IPC_FRAME_BYTES, SecretPromptDecision, SecretPromptRequest, SecretPromptResponse,
    SshHostPromptDecision, SshHostPromptRequest, SshHostPromptResponse, decode_payload,
    encode_frame,
};
use zeroize::Zeroizing;

pub const MAX_CONCURRENT_CONNECTIONS: usize = 8;
pub const CONTROL_TIMEOUT_SECS: u64 = 5;

/// Writes a length-prefixed JSON frame to any stream.
///
/// # Errors
/// Returns an error if encoding fails or writing to the stream fails.
pub fn write_frame<W: Write>(writer: &mut W, msg: &IpcMessage) -> Result<()> {
    let frame = Zeroizing::new(encode_frame(msg)?);
    writer
        .write_all(&frame)
        .map_err(|err| MaloError::io("écriture trame IPC", err))?;
    writer
        .flush()
        .map_err(|err| MaloError::io("flush trame IPC", err))?;
    Ok(())
}

/// Reads and strictly validates a single length-prefixed JSON frame from any stream.
/// Zeroizes the raw payload buffer on drop.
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
    let mut payload = Zeroizing::new(vec![0_u8; payload_len]);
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
    if resp.decision == ApprovalDecision::RememberDev
        && malo_core::ipc_proto::validate_approval_request(request).is_err()
    {
        return deny("autorisation dev hors périmètre (fail-closed)");
    }
    if resp.decision == ApprovalDecision::AllowUntilReboot && !request.allow_until_reboot {
        return deny("autorisation jusqu'au redémarrage non demandée (fail-closed)");
    }
    if resp.decision == ApprovalDecision::AllowTtl && request.allow_ttl_seconds == 0 {
        return deny("autorisation temporaire interdite sur règle stricte (fail-closed)");
    }
    resp
}

/// Verifies a `SecretPromptResponse` received strictly on an anonymous inherited pipe.
/// Fails closed to `SecretPromptDecision::Deny` with empty secret on any mismatch, corruption,
/// trailing bytes, wrong message type, empty pasted secret, or disallowed `allow_save`/`allow_use_once` option.
#[must_use]
pub fn validate_anonymous_secret_prompt_reply(
    request: &SecretPromptRequest,
    raw_reply_bytes: &[u8],
) -> SecretPromptResponse {
    let deny = |reason: &str| SecretPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: request.id.clone(),
        nonce: request.nonce.clone(),
        decision: SecretPromptDecision::Deny,
        secret_value: String::new(),
        human_reason: reason.to_owned(),
    };

    let mut cursor = std::io::Cursor::new(raw_reply_bytes);
    let Ok(msg) = read_frame(&mut cursor) else {
        return deny("réponse pop-up secret absente ou corrompue (fail-closed)");
    };
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw_reply_bytes.len() {
        return deny("octets résiduels détectés après la trame pop-up secret (fail-closed)");
    }
    let IpcMessage::SecretPromptResponse(resp) = msg else {
        return deny("type de message pop-up secret invalide (fail-closed)");
    };
    if !resp.matches_request(request) {
        return deny("nonce/id/version de réponse secret invalide (fail-closed)");
    }
    match resp.decision {
        SecretPromptDecision::Deny => *resp,
        SecretPromptDecision::UseOnce if !request.allow_use_once => {
            deny("utilisation ponctuelle non autorisée pour cette demande (fail-closed)")
        }
        SecretPromptDecision::SaveAndUse if !request.allow_save => {
            deny("enregistrement dans le coffre non autorisé pour cette demande (fail-closed)")
        }
        SecretPromptDecision::UseOnce | SecretPromptDecision::SaveAndUse => {
            if malo_core::vault::validate_secret_value(&resp.secret_value).is_err() {
                deny("valeur de secret vide ou invalide refusée (fail-closed)")
            } else {
                *resp
            }
        }
    }
}

/// Verifies an `SshHostPromptResponse` received strictly on an anonymous inherited pipe.
/// Fails closed to `SshHostPromptDecision::Deny` with empty target on any mismatch, corruption,
/// trailing bytes, wrong message type, alias mismatch, or invalid SSH target.
#[must_use]
pub fn validate_anonymous_ssh_host_prompt_reply(
    request: &SshHostPromptRequest,
    raw_reply_bytes: &[u8],
) -> SshHostPromptResponse {
    let deny = |reason: &str| SshHostPromptResponse {
        version: IPC_PROTOCOL_VERSION,
        id: request.id.clone(),
        nonce: request.nonce.clone(),
        decision: SshHostPromptDecision::Deny,
        alias: request.alias.clone(),
        environment: request.suggested_env,
        target: String::new(),
        identity_file: None,
        ssh_password: String::new(),
        human_reason: reason.to_owned(),
    };

    let mut cursor = std::io::Cursor::new(raw_reply_bytes);
    let Ok(msg) = read_frame(&mut cursor) else {
        return deny("réponse pop-up hôte SSH absente ou corrompue (fail-closed)");
    };
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw_reply_bytes.len() {
        return deny("octets résiduels détectés après la trame pop-up hôte SSH (fail-closed)");
    }
    let IpcMessage::SshHostPromptResponse(resp) = msg else {
        return deny("type de message pop-up hôte SSH invalide (fail-closed)");
    };
    if !resp.matches_request(request) {
        return deny("nonce/id/version de réponse hôte SSH invalide (fail-closed)");
    }
    match resp.decision {
        SshHostPromptDecision::Deny => *resp,
        SshHostPromptDecision::SaveHost => {
            let id_ok = resp
                .identity_file
                .as_deref()
                .is_none_or(|p| malo_core::config::validate_ssh_identity_file(p).is_ok());
            let pw_ok = resp.ssh_password.is_empty()
                || malo_core::vault::validate_secret_value(&resp.ssh_password).is_ok();
            if resp.alias != request.alias
                || malo_core::config::validate_ssh_alias(&resp.alias).is_err()
                || malo_core::config::validate_ssh_target(&resp.target).is_err()
                || !id_ok
                || !pw_ok
            {
                deny("alias, cible, clé ou mot de passe SSH invalide refusé (fail-closed)")
            } else {
                *resp
            }
        }
    }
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

    let mut first_read = true;
    let mut len_buf = [0_u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline, &mut first_read)?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| MaloError::Ipc("longueur de trame invalide".to_owned()))?;
    if payload_len == 0 || payload_len > MAX_IPC_FRAME_BYTES {
        return Err(MaloError::Ipc(format!(
            "longueur de trame IPC refusée ({payload_len} octets, bornes 1..={MAX_IPC_FRAME_BYTES})"
        )));
    }
    let mut payload = Zeroizing::new(vec![0_u8; payload_len]);
    read_exact_deadline(stream, &mut payload, deadline, &mut first_read)?;
    decode_payload(&payload)
}

#[cfg(unix)]
fn read_exact_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    mut buf: &mut [u8],
    deadline: std::time::Instant,
    first_read: &mut bool,
) -> Result<()> {
    while !buf.is_empty() {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(MaloError::Ipc(
                "deadline de lecture IPC dépassée".to_owned(),
            ));
        }
        let remaining = deadline
            .saturating_duration_since(now)
            .max(Duration::from_millis(1));
        // The initial `SO_RCVTIMEO` is armed immediately after `connect()` / `accept()` (before
        // peer teardown). Re-arm on every subsequent read of the frame (header and payload); on
        // macOS XNU, `setsockopt(SO_RCVTIMEO)` returns `EINVAL` if the peer already closed after
        // writing a complete response into the receive buffer.
        if !*first_read
            && let Err(err) = stream.set_read_timeout(Some(remaining))
            && !(cfg!(target_os = "macos") && err.kind() == std::io::ErrorKind::InvalidInput)
        {
            return Err(MaloError::io("set_read_timeout IPC", err));
        }
        *first_read = false;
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

/// Validates a Unix socket node (not a symlink, is a socket, owned by euid or root, strict `0600`).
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
    if meta.mode() & 0o7177 != 0 {
        return Err(MaloError::Policy(format!(
            "permissions socket IPC trop larges (mode {:o}, 0600 strict requis)",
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
            .set_read_timeout(Some(timeout))
            .map_err(|err| MaloError::io("set_read_timeout IPC", err))?;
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
    // Arm both timeouts BEFORE sending the request so macOS XNU never sees `EINVAL` on a peer
    // that replies and closes immediately.
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| MaloError::io("set_read_timeout client IPC", err))?;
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

/// Three-state local IPC daemon probe distinguishing permission-restricted Level 3 sockets from
/// genuinely stopped daemons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonProbe {
    Running,
    Stopped,
    Inaccessible,
}

/// Probes a local IPC daemon without opening any TCP port.
#[cfg(any(unix, windows))]
#[must_use]
pub fn probe_daemon(socket_path: &Path) -> DaemonProbe {
    match send_control_request(
        socket_path,
        &IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        },
    ) {
        Ok(IpcMessage::Pong { .. }) => DaemonProbe::Running,
        Err(MaloError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            DaemonProbe::Inaccessible
        }
        _ => DaemonProbe::Stopped,
    }
}

/// High-level status of the optional OS-wide Level 3 (`SystemShield`) overlay that applies
/// above user-space Levels 1 & 2 directly at kernel/OS level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemShieldStatusKind {
    Inactive,
    Active,
    ConfiguredStopped,
    Restricted,
    Invalid,
}

impl SystemShieldStatusKind {
    #[must_use]
    pub const fn state_key(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Active => "active",
            Self::ConfiguredStopped => "stopped",
            Self::Restricted => "restricted",
            Self::Invalid => "invalid",
        }
    }

    #[must_use]
    pub const fn badge_fr(self) -> &'static str {
        match self {
            Self::Inactive => "Inactif",
            Self::Active => "Actif",
            Self::ConfiguredStopped => "Configuré",
            Self::Restricted => "Restreint",
            Self::Invalid => "Erreur",
        }
    }
}

/// Read-only snapshot of the independent OS-wide Level 3 shield overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemShieldOverview {
    pub kind: SystemShieldStatusKind,
    pub config_path: String,
    pub dirs_count: usize,
    pub files_count: usize,
    pub killswitch_label: String,
    pub summary: String,
    pub detail: String,
}

fn killswitch_summary_fr(ks: &malo_os::KillswitchStatus) -> String {
    match ks {
        malo_os::KillswitchStatus::Inactive => "inactif".to_owned(),
        malo_os::KillswitchStatus::Active { .. } => "ACTIF (protection suspendue)".to_owned(),
        malo_os::KillswitchStatus::Restricted { .. } => "réservé à root".to_owned(),
        malo_os::KillswitchStatus::TamperedOrInvalid { .. } => "suspect (ignoré)".to_owned(),
    }
}

fn make_shield_overview(
    kind: SystemShieldStatusKind,
    config_path: String,
    dirs_count: usize,
    files_count: usize,
    ks_label: String,
    summary: String,
    detail: String,
) -> SystemShieldOverview {
    SystemShieldOverview {
        kind,
        config_path,
        dirs_count,
        files_count,
        killswitch_label: ks_label,
        summary,
        detail,
    }
}

fn read_system_shield_config(
    cfg_file: &Path,
    cfg_path: &str,
    ks_label: &str,
) -> std::result::Result<malo_core::config::MaloConfig, SystemShieldOverview> {
    use malo_core::config::{MAX_CONFIG_FILE_BYTES, MaloConfig};
    use malo_core::sanitize::strip_unsafe_display_chars;

    let fail = |kind, summary: String, detail: String| {
        Err(make_shield_overview(
            kind,
            cfg_path.to_owned(),
            0,
            0,
            ks_label.to_owned(),
            summary,
            detail,
        ))
    };
    let meta = match std::fs::symlink_metadata(cfg_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return fail(
                SystemShieldStatusKind::Inactive,
                "Inactif — aucun bouclier système configuré".to_owned(),
                format!(
                    "S'applique au-dessus des Niveaux 1 et 2 directement sur le système ({cfg_path} absent). Générez le script via `malo level script --os linux`."
                ),
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return fail(
                SystemShieldStatusKind::Restricted,
                "Présent (accès réservé à l'administrateur)".to_owned(),
                format!(
                    "{cfg_path} est présent mais illisible sans droits root. Vos hôtes SSH et votre coffre restent dans votre espace utilisateur."
                ),
            );
        }
        Err(err) => {
            return fail(
                SystemShieldStatusKind::Invalid,
                "Erreur de lecture de la configuration système".to_owned(),
                format!(
                    "{cfg_path} : {}",
                    strip_unsafe_display_chars(&err.to_string())
                ),
            );
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return fail(
            SystemShieldStatusKind::Invalid,
            "Configuration système invalide (symlink ou non-régulier)".to_owned(),
            format!("{cfg_path} doit être un fichier régulier détenu par root."),
        );
    }
    if let Err(err) = malo_os::fs_safe::validate_secure_regular_file(cfg_file) {
        return fail(
            SystemShieldStatusKind::Invalid,
            "Permissions système invalides".to_owned(),
            format!(
                "{cfg_path} : {}",
                strip_unsafe_display_chars(&err.to_string())
            ),
        );
    }
    malo_os::fs_safe::read_regular_bounded(cfg_file, MAX_CONFIG_FILE_BYTES)
        .and_then(|raw| MaloConfig::from_toml_str(&raw))
        .map_err(|err| {
            make_shield_overview(
                SystemShieldStatusKind::Invalid,
                cfg_path.to_owned(),
                0,
                0,
                ks_label.to_owned(),
                "Configuration système illisible ou invalide".to_owned(),
                format!(
                    "{cfg_path} : {}",
                    strip_unsafe_display_chars(&err.to_string())
                ),
            )
        })
}

/// Probes the immutable Level 3 system deployment read-only without affecting user-space
/// Levels 1 & 2, personal SSH hosts, or the personal encrypted vault.
#[must_use]
pub fn inspect_system_shield() -> SystemShieldOverview {
    use malo_core::levels::SecurityLevel;
    use malo_core::sanitize::strip_unsafe_display_chars;

    let ks_label = killswitch_summary_fr(&malo_os::check_killswitch_level3());
    let Ok(sys_paths) = malo_os::resolve_level3_system_paths() else {
        return make_shield_overview(
            SystemShieldStatusKind::Inactive,
            String::new(),
            0,
            0,
            ks_label,
            "Non disponible sur cette plateforme".to_owned(),
            "Les Niveaux 1 et 2 fonctionnent normalement dans votre espace utilisateur.".to_owned(),
        );
    };
    let cfg_path = strip_unsafe_display_chars(&sys_paths.config_file.display().to_string());
    let cfg = match read_system_shield_config(&sys_paths.config_file, &cfg_path, &ks_label) {
        Ok(c) => c,
        Err(overview) => return overview,
    };
    if cfg.security_level != SecurityLevel::SystemShield {
        return make_shield_overview(
            SystemShieldStatusKind::Inactive,
            cfg_path.clone(),
            0,
            0,
            ks_label,
            "Inactif — security_level != 3 dans la config système".to_owned(),
            format!("{cfg_path} est présent mais n'active pas le Bouclier Système (Niveau 3)."),
        );
    }
    let dirs_count = cfg.guard.protected_dirs.len();
    let files_count = cfg.guard.protected_files.len();
    let (kind, summary, detail) = match probe_daemon(&sys_paths.socket_file) {
        DaemonProbe::Running => (
            SystemShieldStatusKind::Active,
            format!("Actif au-dessus de 1/2 — {dirs_count} dossier(s), {files_count} glob(s)"),
            format!(
                "Démon système actif ({cfg_path}, kill-switch : {ks_label}). S'applique directement sur l'OS ; vos hôtes SSH et votre coffre restent dans votre espace utilisateur."
            ),
        ),
        DaemonProbe::Inaccessible => (
            SystemShieldStatusKind::Active,
            format!("Actif (socket root) — {dirs_count} dossier(s), {files_count} glob(s)"),
            format!(
                "Configuré dans {cfg_path} (kill-switch : {ks_label}). Socket démon réservé à root ; s'applique directement sur l'OS au-dessus des Niveaux 1 et 2. Vos hôtes SSH et votre coffre restent accessibles."
            ),
        ),
        DaemonProbe::Stopped => (
            SystemShieldStatusKind::ConfiguredStopped,
            format!("Configuré mais démon arrêté — {dirs_count} dossier(s), {files_count} glob(s)"),
            format!(
                "{cfg_path} déclare le Niveau 3 (kill-switch : {ks_label}), mais le démon système n'est pas joignable (vérifiez `systemctl status malo-guard.service`)."
            ),
        ),
    };
    make_shield_overview(
        kind,
        cfg_path,
        dirs_count,
        files_count,
        ks_label,
        summary,
        detail,
    )
}

/// Checks if a local IPC daemon responds to `Ping` without opening any TCP port.
#[cfg(unix)]
#[must_use]
pub fn ping_daemon(socket_path: &Path) -> bool {
    probe_daemon(socket_path) == DaemonProbe::Running
}

/// Local Windows Named Pipe IPC server (`PIPE_REJECT_REMOTE_CLIENTS`,
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`, restricted SDDL DACL `SYSTEM + current user SID`,
/// `GetNamedPipeClientProcessId`, zero TCP ports).
#[cfg(windows)]
pub struct LocalIpcServer {
    pipe: malo_os::windows::WindowsNamedPipeServer,
}

#[cfg(windows)]
impl LocalIpcServer {
    /// Binds a local authenticated Windows Named Pipe server (never TCP).
    ///
    /// # Errors
    /// Returns an error if resolving the SID pipe name or creating the Named Pipe fails.
    pub fn bind(socket_path: &Path) -> Result<Self> {
        let pipe_name = malo_os::windows::resolve_named_pipe_path(socket_path)?;
        let pipe = malo_os::windows::WindowsNamedPipeServer::bind(&pipe_name)?;
        Ok(Self { pipe })
    }

    /// Accepts and handles a single authenticated control request over the Named Pipe.
    ///
    /// # Errors
    /// Returns an error if accept, client PID verification, framing, or handler writing fails.
    pub fn serve_one<F>(&self, handler: F) -> Result<()>
    where
        F: FnOnce(IpcMessage) -> IpcMessage,
    {
        self.pipe.accept_one(|conn, _client_pid| {
            let msg = read_frame(conn)?;
            if msg.is_forbidden_on_fs_socket() {
                let reject = IpcMessage::Ack {
                    version: IPC_PROTOCOL_VERSION,
                    ok: false,
                    message:
                        "les messages d'approbation sont interdits sur un Named Pipe persistant"
                            .to_owned(),
                };
                let _ = write_frame(conn, &reject);
                return Err(MaloError::Policy(
                    "tentative de transmission d'un message d'approbation sur Named Pipe bloquée"
                        .to_owned(),
                ));
            }
            let reply = handler(msg);
            if reply.is_forbidden_on_fs_socket() {
                return Err(MaloError::Policy(
                    "le serveur refuse d'émettre un message d'approbation sur Named Pipe"
                        .to_owned(),
                ));
            }
            write_frame(conn, &reply)
        })
    }
}

/// Sends a control request to the local Windows Named Pipe daemon (`SECURITY_IDENTIFICATION`, 0 TCP).
///
/// # Errors
/// Returns an error if the request is forbidden on persistent IPC, connecting fails, or framing fails.
#[cfg(windows)]
pub fn send_control_request(socket_path: &Path, request: &IpcMessage) -> Result<IpcMessage> {
    if request.is_forbidden_on_fs_socket() {
        return Err(MaloError::Policy(
            "refus d'envoyer un message d'approbation sur un Named Pipe persistant".to_owned(),
        ));
    }
    let pipe_name = malo_os::windows::resolve_named_pipe_path(socket_path)?;
    let mut client = malo_os::windows::connect_named_pipe_client(&pipe_name)?;
    write_frame(&mut client, request)?;
    let reply = read_frame(&mut client)?;
    if reply.is_forbidden_on_fs_socket() {
        return Err(MaloError::Policy(
            "réponse d'approbation inattendue sur Named Pipe persistant".to_owned(),
        ));
    }
    Ok(reply)
}

/// Checks if a local Windows Named Pipe IPC daemon responds to `Ping` without opening any TCP port.
#[cfg(windows)]
#[must_use]
pub fn ping_daemon(socket_path: &Path) -> bool {
    probe_daemon(socket_path) == DaemonProbe::Running
}

#[cfg(not(any(unix, windows)))]
#[must_use]
pub fn probe_daemon(_socket_path: &Path) -> DaemonProbe {
    DaemonProbe::Stopped
}

#[cfg(not(any(unix, windows)))]
#[must_use]
pub fn ping_daemon(_socket_path: &Path) -> bool {
    false
}

/// Non-Unix/non-Windows transport placeholder (strictly no TCP fallback).
///
/// # Errors
/// Always returns `MaloError::LevelUnavailable`.
#[cfg(not(any(unix, windows)))]
pub fn send_control_request(_socket_path: &Path, _request: &IpcMessage) -> Result<IpcMessage> {
    Err(MaloError::LevelUnavailable(
        "transport IPC local non disponible sur cette plateforme (aucun repli TCP)".to_owned(),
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
            dev_grant_cooldown_seconds: 0,
            allow_until_reboot: false,
            commands: Vec::new(),
        }
    }

    #[test]
    fn remember_requires_exact_dev_scope_and_valid_request() -> TestResult {
        let mut req = sample_req();
        let bytes =
            malo_core::ipc_proto::encode_frame(&IpcMessage::ApprovalResponse(ApprovalResponse {
                version: IPC_PROTOCOL_VERSION,
                id: req.id.clone(),
                nonce: req.nonce.clone(),
                decision: ApprovalDecision::RememberDev,
                human_reason: String::new(),
            }))?;
        let decision = |r: &ApprovalRequest| validate_anonymous_approval_reply(r, &bytes).decision;
        assert_eq!(decision(&req), ApprovalDecision::Deny);
        req.kind = ApprovalKind::DevSshRead;
        req.action = "ssh [dev]".into();
        req.target = "dev · dev.example.invalid".into();
        req.commands = vec!["uptime".into()];
        assert_eq!(decision(&req), ApprovalDecision::RememberDev);
        req.action = "ssh [prod]".into();
        assert_eq!(decision(&req), ApprovalDecision::Deny);
        req.action = "ssh [dev]".into();
        req.commands = vec!["mariadb -e 'SELECT 1'".into()];
        assert_eq!(decision(&req), ApprovalDecision::Deny);
        req.kind = ApprovalKind::DevSqlRead;
        req.timeout_seconds = 240;
        assert!(req.kind.is_critical());
        assert_eq!(decision(&req), ApprovalDecision::RememberDev);
        req.commands.push("pwd".into());
        assert_eq!(decision(&req), ApprovalDecision::Deny);
        req.commands.pop();
        req.allow_ttl_seconds = 60;
        assert_eq!(decision(&req), ApprovalDecision::Deny);
        req.allow_ttl_seconds = 0;
        for kind in [
            ApprovalKind::ProdSshExec,
            ApprovalKind::RawSshExec,
            ApprovalKind::SshOp,
            ApprovalKind::SudoExec,
            ApprovalKind::VaultExec,
            ApprovalKind::SshExec,
        ] {
            req.kind = kind;
            assert_eq!(decision(&req), ApprovalDecision::Deny);
        }
        Ok(())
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
        let forged_sec_req = IpcMessage::SecretPromptRequest(Box::new(sample_secret_req()));
        let forged_sec_resp = IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "s1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            decision: SecretPromptDecision::UseOnce,
            secret_value: "sk_test_123".to_owned(),
            human_reason: String::new(),
        }));
        assert!(send_control_request(&sock, &forged_resp).is_err());
        assert!(send_control_request(&sock, &forged_req).is_err());
        assert!(send_control_request(&sock, &forged_sec_req).is_err());
        assert!(send_control_request(&sock, &forged_sec_resp).is_err());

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

        // Socket with mode 0644 (world/group readable) must be rejected (strict 0600 required).
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o644))?;
            assert!(validate_socket_node(&sock).is_err());
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
            assert!(validate_socket_node(&sock).is_ok());
        }
        Ok(())
    }

    #[test]
    #[cfg(windows)]
    fn windows_named_pipe_ipc_authenticates_and_blocks_approval_messages() -> TestResult {
        let tmp = tempfile::tempdir()?;
        let hint = tmp.path().join("pipe-test.hint");
        let server = LocalIpcServer::bind(&hint)?;

        let hint_clone = hint.clone();
        let client_handle = std::thread::spawn(move || {
            send_control_request(
                &hint_clone,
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
            .map_err(|_| MaloError::Ipc("thread client Windows paniqué".to_owned()))??;
        assert!(matches!(reply, IpcMessage::Pong { .. }));

        let forged_resp = IpcMessage::ApprovalResponse(ApprovalResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "r1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            decision: ApprovalDecision::AllowOnce,
            human_reason: String::new(),
        });
        assert!(send_control_request(&hint, &forged_resp).is_err());
        Ok(())
    }

    fn sample_secret_req() -> SecretPromptRequest {
        SecretPromptRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "s1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            secret_name: "stripe-dev".to_owned(),
            kind: malo_core::SecretKind::ApiKey,
            env_var: "STRIPE_DEV".to_owned(),
            allow_save: true,
            allow_use_once: true,
            command_preview: "curl https://api.example.invalid".to_owned(),
            caller_pid: 100,
            caller_ppid: 1,
            caller_cmd_untrusted: "malo vault".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 30,
        }
    }

    #[test]
    fn anonymous_secret_prompt_reply_validates_nonce_options_secret_and_trailing_bytes()
    -> TestResult {
        let req = sample_secret_req();
        let ok_once = IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "s1".to_owned(),
            nonce: req.nonce.clone(),
            decision: SecretPromptDecision::UseOnce,
            secret_value: "sk_synth_secret_123".to_owned(),
            human_reason: String::new(),
        }));
        let ok_frame = encode_frame(&ok_once)?;
        let validated = validate_anonymous_secret_prompt_reply(&req, &ok_frame);
        assert_eq!(validated.decision, SecretPromptDecision::UseOnce);
        assert_eq!(validated.secret_value, "sk_synth_secret_123");

        // Trailing bytes must fail closed.
        let mut trailing = ok_frame.clone();
        trailing.push(b' ');
        let r_trail = validate_anonymous_secret_prompt_reply(&req, &trailing);
        assert_eq!(r_trail.decision, SecretPromptDecision::Deny);
        assert_eq!(r_trail.secret_value, "");

        // Disallowed UseOnce must fail closed.
        let mut no_once = req.clone();
        no_once.allow_use_once = false;
        assert_eq!(
            validate_anonymous_secret_prompt_reply(&no_once, &ok_frame).decision,
            SecretPromptDecision::Deny
        );

        // Disallowed SaveAndUse must fail closed.
        let save_msg = IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "s1".to_owned(),
            nonce: req.nonce.clone(),
            decision: SecretPromptDecision::SaveAndUse,
            secret_value: "sk_synth_secret_123".to_owned(),
            human_reason: String::new(),
        }));
        let save_frame = encode_frame(&save_msg)?;
        let mut no_save = req.clone();
        no_save.allow_save = false;
        assert_eq!(
            validate_anonymous_secret_prompt_reply(&no_save, &save_frame).decision,
            SecretPromptDecision::Deny
        );

        // Wrong nonce or wrong message type must fail closed.
        let wrong_nonce = IpcMessage::SecretPromptResponse(Box::new(SecretPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "s1".to_owned(),
            nonce: "fedcba9876543210fedcba9876543210".to_owned(),
            decision: SecretPromptDecision::SaveAndUse,
            secret_value: "sk_synth_secret_123".to_owned(),
            human_reason: String::new(),
        }));
        assert_eq!(
            validate_anonymous_secret_prompt_reply(&req, &encode_frame(&wrong_nonce)?).decision,
            SecretPromptDecision::Deny
        );
        let wrong_type = encode_frame(&IpcMessage::Ping {
            version: IPC_PROTOCOL_VERSION,
        })?;
        assert_eq!(
            validate_anonymous_secret_prompt_reply(&req, &wrong_type).decision,
            SecretPromptDecision::Deny
        );
        Ok(())
    }

    #[test]
    fn anonymous_ssh_host_prompt_reply_validates_nonce_alias_target_and_trailing() -> TestResult {
        let req = SshHostPromptRequest {
            version: IPC_PROTOCOL_VERSION,
            id: "h1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            alias: "dev-api".to_owned(),
            suggested_env: malo_core::Environment::Dev,
            suggested_target: String::new(),
            command_preview: "uptime".to_owned(),
            caller_pid: 42,
            caller_ppid: 1,
            caller_cmd_untrusted: "malo ssh exec".to_owned(),
            reason_unverified: "test".to_owned(),
            timeout_seconds: 60,
        };
        let ok = IpcMessage::SshHostPromptResponse(Box::new(SshHostPromptResponse {
            version: IPC_PROTOCOL_VERSION,
            id: "h1".to_owned(),
            nonce: req.nonce.clone(),
            decision: SshHostPromptDecision::SaveHost,
            alias: "dev-api".to_owned(),
            environment: malo_core::Environment::Staging,
            target: "alice@staging.example.invalid:2222".to_owned(),
            identity_file: None,
            ssh_password: String::new(),
            human_reason: String::new(),
        }));
        let ok_frame = encode_frame(&ok)?;
        let valid = validate_anonymous_ssh_host_prompt_reply(&req, &ok_frame);
        assert_eq!(valid.decision, SshHostPromptDecision::SaveHost);
        assert_eq!(valid.environment, malo_core::Environment::Staging);

        // Trailing byte must fail closed.
        let mut trailing = ok_frame;
        trailing.push(b'x');
        assert_eq!(
            validate_anonymous_ssh_host_prompt_reply(&req, &trailing).decision,
            SshHostPromptDecision::Deny
        );

        // Mismatched alias must fail closed.
        let wrong_alias = encode_frame(&IpcMessage::SshHostPromptResponse(Box::new(
            SshHostPromptResponse {
                version: IPC_PROTOCOL_VERSION,
                id: "h1".to_owned(),
                nonce: req.nonce.clone(),
                decision: SshHostPromptDecision::SaveHost,
                alias: "other-host".to_owned(),
                environment: malo_core::Environment::Dev,
                target: "alice@dev.example.invalid".to_owned(),
                identity_file: None,
                ssh_password: String::new(),
                human_reason: String::new(),
            },
        )))?;
        assert_eq!(
            validate_anonymous_ssh_host_prompt_reply(&req, &wrong_alias).decision,
            SshHostPromptDecision::Deny
        );
        Ok(())
    }
}
