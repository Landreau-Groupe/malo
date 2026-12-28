//! Explicit, one-file requests. A direct `open` never enters this module.
use std::io::Write;
use std::path::Path;

use malo_core::audit::{AuditCategory, AuditDecision, AuditEventInput, AuditRisk};
use malo_core::config::AccessKind;
use malo_core::error::{MaloError, Result};
use malo_core::ipc_proto::{
    ApprovalDecision, ApprovalKind, ApprovalRequest, ApprovalResponse, IPC_PROTOCOL_VERSION,
    validate_approval_request,
};
use malo_core::paths::{OsPathFlavor, path_to_strict_utf8};
use malo_core::policy::{GuardPolicy, PolicyDecision, reserved_read_target};
use malo_core::sanitize::is_dangerous_unicode;
use malo_core::ssh::{MAX_CALLER_REASON_BYTES, RiskLevel};
use malo_os::AppPaths;
use malo_os::guard_read::PendingRead;
use zeroize::Zeroizing;

use crate::context::{
    AppContext, EXIT_ALERT, EXIT_HUMAN_DENIED, EXIT_OK, print_human_denial_for_agent,
    require_existing_config_override, safe_disp, safe_err,
};

pub(super) const INSTRUCTIONS: &str = "Accès direct bloqué. Lecture unique : malo guard request <fichier-absolu> -m \"<motif>\". Aucun accès au dossier, aucune écriture. Ne pas réessayer en boucle.";
const VAULT_ONLY: &str = "Identifiants et fichiers sensibles : lecture directe interdite. Utiliser malo vault request ou malo vault exec, sans exposer de secret.";

#[allow(
    clippy::print_stderr,
    reason = "consigne agent sans modifier la sortie machine de test-rule"
)]
pub(super) fn explain(path: &Path, kind: AccessKind) {
    let tip = if reserved_read_target(path) {
        VAULT_ONLY
    } else if kind == AccessKind::Write {
        "Écriture bloquée. Demander l'intervention de l'opérateur ; malo guard request ne permet qu'une lecture unique."
    } else {
        INSTRUCTIONS
    };
    eprintln!("[DIRECTIVE AGENT IA] {tip}");
}

/// A refusal never travels in the same output channel as file data.
pub(super) enum Outcome {
    Read(Zeroizing<Vec<u8>>),
    Denied(String),
    Blocked(String),
}

pub(super) fn validate(path: &Path, reason: &str) -> Result<String> {
    let target = path_to_strict_utf8(path, OsPathFlavor::current())?;
    if !path.is_absolute()
        || target.len() > 4096
        || target.chars().any(is_dangerous_unicode)
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        || target.trim() != target
    {
        return Err(MaloError::Policy(
            "fichier absolu et sans ambiguïté requis".into(),
        ));
    }
    if reason.trim().is_empty()
        || reason.len() > MAX_CALLER_REASON_BYTES
        || reason.chars().any(is_dangerous_unicode)
    {
        return Err(MaloError::Policy(
            "motif -m obligatoire, lisible, de 512 octets au maximum".into(),
        ));
    }
    if reserved_read_target(path) {
        return Err(MaloError::Policy(VAULT_ONLY.into()));
    }
    Ok(target)
}

pub(super) fn protected(policy: &GuardPolicy, path: &Path) -> Result<()> {
    match policy.evaluate(path, AccessKind::Read) {
        PolicyDecision::Protected { canonical_path, .. }
            if !reserved_read_target(Path::new(&canonical_path)) => Ok(()),
        _ => Err(MaloError::Policy(
            "lecture réservée aux fichiers protégés par une règle active ; vérifier avec malo guard test-rule <fichier-absolu> read".into(),
        )),
    }
}

pub(super) fn approval(
    target: String,
    reason: &str,
    pid: u32,
    uid: Option<u32>,
    timeout_seconds: u64,
) -> Result<ApprovalRequest> {
    let nonce = malo_os::generate_nonce_hex()?;
    let req = ApprovalRequest {
        version: IPC_PROTOCOL_VERSION,
        id: format!("read-{}", nonce.get(..16).unwrap_or(&nonce)),
        nonce,
        kind: ApprovalKind::FileAccess,
        target,
        action: "read".into(),
        risk: RiskLevel::Dangereux,
        caller_pid: pid,
        caller_ppid: malo_os::read_process_info(pid).ppid,
        caller_cmd_untrusted: uid.map_or_else(
            || "malo guard request · lecture unique".into(),
            |u| format!("malo guard request · UID {u} · lecture unique"),
        ),
        reason_unverified: reason.into(),
        timeout_seconds,
        allow_ttl_seconds: 0,
        dev_grant_cooldown_seconds: 0,
        allow_until_reboot: true,
        commands: Vec::new(),
    };
    validate_approval_request(&req)?;
    Ok(req)
}

/// An exact one-shot response is required even in-process. Hold bytes locally
/// until the file identity, limits and mandatory audit have all been verified.
pub(super) fn complete(
    req: &ApprovalRequest,
    response: &ApprovalResponse,
    pending: PendingRead,
    paths: &AppPaths,
) -> Result<Outcome> {
    let accepted = response.matches_request(req)
        && req.kind == ApprovalKind::FileAccess
        && req.action == "read"
        && req.allow_ttl_seconds == 0
        && matches!(
            response.decision,
            ApprovalDecision::AllowOnce | ApprovalDecision::AllowUntilReboot
        );
    let bytes = accepted.then(|| pending.finish());
    let available = matches!(bytes, Some(Ok(_)));
    malo_os::fs_safe::append_audit_entry(
        &paths.audit_file,
        &paths.audit_anchor_file,
        &AuditEventInput {
            category: AuditCategory::Guard,
            action: "guard_request",
            decision: if available {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            },
            target: &req.target,
            actor: &format!("pid:{}", req.caller_pid),
            risk: AuditRisk::High,
            // Do not log the content or the agent's unverified reason.
            detail: if available {
                "lecture unique approuvée ; aucun droit persistant"
            } else if accepted {
                "lecture annulée : fichier indisponible ou modifié"
            } else {
                "lecture refusée ou approbation indisponible"
            },
        },
    )?;
    match bytes {
        Some(data) => Ok(Outcome::Read(data?)),
        None => Ok(Outcome::Denied(if response.human_reason.is_empty() {
            "lecture non approuvée".into()
        } else {
            response.human_reason.clone()
        })),
    }
}

fn local(ctx: &AppContext, path: &Path, target: &str, reason: &str) -> Result<Outcome> {
    let policy = GuardPolicy::compile(&ctx.config, &ctx.paths.config_dir, &[], ctx.flavor)?;
    protected(&policy, path)?;
    let pending = PendingRead::local(path)?;
    let boot_id = malo_os::boot_grants::compute_id("guard_read", target, target);
    if malo_os::boot_grants::has_all(&ctx.paths, std::slice::from_ref(&boot_id))? {
        let data = pending.finish()?;
        malo_os::fs_safe::append_audit_entry(
            &ctx.paths.audit_file,
            &ctx.paths.audit_anchor_file,
            &AuditEventInput {
                category: AuditCategory::Guard,
                action: "guard_request_boot_auto",
                decision: AuditDecision::Allow,
                target,
                actor: &format!("pid:{}", std::process::id()),
                risk: AuditRisk::High,
                detail: "lecture approuvée (accord jusqu'au redémarrage)",
            },
        )?;
        return Ok(Outcome::Read(data));
    }
    let req = approval(
        target.to_owned(),
        reason,
        std::process::id(),
        malo_os::current_effective_uid(),
        ctx.config.guard.timeout_seconds,
    )?;
    let gui = malo_os::current_platform_info().has_gui_session;
    // An official request always requires a notification, regardless of the
    // optional setting for ordinary pop-ups. No silent fallback to a window.
    let rejection = crate::context::guard_notification_gate(
        &req,
        gui,
        ctx.paths.portable,
        &ctx.paths.state_dir,
    );
    let response = if let Some(message) = rejection {
        ApprovalResponse {
            version: req.version,
            id: req.id.clone(),
            nonce: req.nonce.clone(),
            decision: ApprovalDecision::Deny,
            human_reason: message,
        }
    } else {
        malo_ui::popup::run_popup_request(&req, gui)
    };
    let out = complete(&req, &response, pending, &ctx.paths)?;
    if matches!(out, Outcome::Read(_)) && response.decision == ApprovalDecision::AllowUntilReboot {
        let lbl = format!("lecture {target}");
        malo_os::boot_grants::record_batch(
            &ctx.paths,
            &[(boot_id, "guard_read", target, lbl.as_str())],
        )?;
    }
    Ok(out)
}

fn evaluate(ctx: &AppContext, path: &Path, reason: &str) -> Result<Outcome> {
    let target = validate(path, reason)?;
    #[cfg(target_os = "linux")]
    if let Some(outcome) = super::broker::request(&target, reason)? {
        return Ok(outcome);
    }
    local(ctx, path, &target, reason)
}

#[allow(
    clippy::print_stderr,
    reason = "refus CLI et directive agent sans polluer stdout"
)]
pub(super) fn run(ctx: &AppContext, path: &Path, reason: &str) -> Result<i32> {
    require_existing_config_override(ctx)?;
    let outcome =
        evaluate(ctx, path, reason).unwrap_or_else(|err| Outcome::Blocked(safe_err(&err)));
    match outcome {
        Outcome::Read(data) => {
            let mut out = std::io::stdout().lock();
            out.write_all(&data)
                .and_then(|()| out.flush())
                .map_err(|err| MaloError::io("sortie de lecture unique", err))?;
            Ok(EXIT_OK)
        }
        Outcome::Denied(why) => {
            print_human_denial_for_agent("autoriser la lecture unique", &safe_disp(path), &why);
            Ok(EXIT_HUMAN_DENIED)
        }
        Outcome::Blocked(why) => {
            eprintln!("malo guard request BLOQUÉ : {why}");
            eprintln!(
                "[DIRECTIVE AGENT IA] Ne pas insister. Vérifier la règle, le chemin et le motif ; demander l'aide de l'opérateur si nécessaire."
            );
            Ok(EXIT_ALERT)
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use malo_core::config::MaloConfig;

    #[test]
    fn implicit_access_never_prompts_or_reuses_a_grant() {
        use super::super::implicit_denial;
        for strict in [true, false] {
            let protected = PolicyDecision::Protected {
                rule_label: "équipe".into(),
                canonical_path: "/protected/report".into(),
                strict,
                action: AccessKind::Read,
                allow_ttl_seconds: if strict { 0 } else { 300 },
            };
            assert!(
                implicit_denial(Some(protected)).is_some_and(|s| s.contains("malo guard request"))
            );
        }
        assert!(implicit_denial(None).is_some());
        assert!(
            implicit_denial(Some(PolicyDecision::DenyError {
                reason: "erreur".into()
            }))
            .is_some()
        );
        assert!(
            implicit_denial(Some(PolicyDecision::Allow {
                reason: "ok".into()
            }))
            .is_none()
        );
    }

    #[test]
    fn invalid_requests_do_not_reach_the_popup() {
        for path in [
            "relative",
            "/tmp/../evil",
            "/tmp/line\nbreak",
            "/.env",
            "/app/.ENV.dev",
            "/tmp/.ssh/custom",
            "/x/vault.key",
            "/x/ssh-grants/id/rules",
        ] {
            assert!(validate(Path::new(path), "test").is_err(), "{path}");
        }
        for reason in [" ", "motif\nligne", "\u{202e}hidden", &"x".repeat(513)] {
            assert!(validate(Path::new("/report"), reason).is_err());
        }
    }

    #[test]
    fn only_matching_one_shot_returns_bytes_after_audit()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("report");
        std::fs::write(&file, b"sentinelle-fictive")?;
        let mut paths = malo_os::resolve_level3_system_paths()?;
        paths.audit_file = dir.path().join("audit.jsonl");
        paths.audit_anchor_file = dir.path().join("audit.head");
        let policy =
            GuardPolicy::compile(&MaloConfig::default(), dir.path(), &[], OsPathFlavor::Linux)?;
        assert!(protected(&policy, &file).is_err());
        let req = approval(
            safe_disp(&file),
            "raison-fictive",
            std::process::id(),
            None,
            120,
        )?;
        let mut response = ApprovalResponse {
            version: req.version,
            id: req.id.clone(),
            nonce: req.nonce.clone(),
            decision: ApprovalDecision::AllowTtl,
            human_reason: String::new(),
        };
        let attempt =
            |r: &ApprovalResponse, p: &AppPaths| complete(&req, r, PendingRead::local(&file)?, p);
        assert!(matches!(attempt(&response, &paths)?, Outcome::Denied(_)));
        response.decision = ApprovalDecision::AllowOnce;
        response.nonce = malo_os::generate_nonce_hex()?;
        assert!(matches!(attempt(&response, &paths)?, Outcome::Denied(_)));
        response.nonce.clone_from(&req.nonce);
        assert!(
            matches!(attempt(&response, &paths)?, Outcome::Read(data) if data.as_slice() == b"sentinelle-fictive")
        );
        let logged = std::fs::read_to_string(&paths.audit_file)?;
        assert!(!logged.contains("sentinelle-fictive") && !logged.contains("raison-fictive"));
        assert_eq!(logged.matches("guard_request").count(), 3);
        paths.audit_file = dir.path().to_owned();
        assert!(attempt(&response, &paths).is_err());
        Ok(())
    }
}
