use serde::{Deserialize, Serialize};

use crate::error::{MaloError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum SecurityLevel {
    Portable = 1,
    Hardened = 2,
    SystemShield = 3,
}

impl SecurityLevel {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn label_fr(self) -> &'static str {
        match self {
            Self::Portable => "Portable",
            Self::Hardened => "Renforcé",
            Self::SystemShield => "Bouclier Système",
        }
    }

    #[must_use]
    pub const fn summary_fr(self) -> &'static str {
        match self {
            Self::Portable => "Zéro modification système, zéro privilège administrateur.",
            Self::Hardened => {
                "Démon utilisateur IPC local, pop-ups, audit chaîné continu et hooks Git."
            }
            Self::SystemShield => {
                "Protection temps réel lecture/écriture OS, règles lecture seule et kill-switch."
            }
        }
    }

    #[must_use]
    pub const fn requires_elevation(self) -> bool {
        matches!(self, Self::SystemShield)
    }

    /// Parses a numeric security level (`1`, `2`, or `3`).
    ///
    /// # Errors
    /// Returns `MaloError::Config` for any value outside `1..=3`.
    pub fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Portable),
            2 => Ok(Self::Hardened),
            3 => Ok(Self::SystemShield),
            other => Err(MaloError::Config(format!(
                "niveau de sécurité invalide ({other}) : attendu 1, 2 ou 3"
            ))),
        }
    }
}

impl From<SecurityLevel> for u8 {
    fn from(level: SecurityLevel) -> Self {
        level.as_u8()
    }
}

impl TryFrom<u8> for SecurityLevel {
    type Error = MaloError;

    fn try_from(value: u8) -> Result<Self> {
        Self::from_u8(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevelPreview {
    pub from: SecurityLevel,
    pub to: SecurityLevel,
    pub requires_elevation: bool,
    pub automatic_changes: Vec<String>,
    pub manual_steps: Vec<String>,
    pub warnings: Vec<String>,
}

#[must_use]
pub fn preview_transition(from: SecurityLevel, to: SecurityLevel) -> LevelPreview {
    let mut automatic_changes = Vec::new();
    let mut manual_steps = Vec::new();
    let mut warnings = Vec::new();

    match to {
        SecurityLevel::Portable => {
            automatic_changes.push("Met à jour security_level = 1 dans malo.toml.".to_owned());
            automatic_changes.push(
                "Aucune écriture hors du dossier portable ou standard OS utilisateur.".to_owned(),
            );
            if from != SecurityLevel::Portable {
                warnings.push(
                    "La protection temps réel et le démon IPC local ne seront plus actifs."
                        .to_owned(),
                );
            }
        }
        SecurityLevel::Hardened => {
            automatic_changes.push("Met à jour security_level = 2 dans malo.toml.".to_owned());
            automatic_changes.push(
                "Crée un canal IPC local réservé à l'utilisateur courant (0 port TCP).".to_owned(),
            );
            automatic_changes.push(
                "Propose le durcissement des permissions des dossiers protégés utilisateur (0700 Unix / ACL Windows)."
                    .to_owned(),
            );
            automatic_changes.push(
                "Active l'installation assistée du hook Git pre-commit (malo check --staged)."
                    .to_owned(),
            );
            warnings.push(
                "Limite connue Niveau 2 : un agent partageant le même compte utilisateur conserve les droits de ce compte."
                    .to_owned(),
            );
        }
        SecurityLevel::SystemShield => {
            manual_steps.push(
                "Générer et relire manuellement les scripts via `malo level script` (cf. docs/INSTALL_LEVEL3.md)."
                    .to_owned(),
            );
            manual_steps.push(
                "Linux/WSL2 : installer le service systemd confiné (CAP_SYS_ADMIN uniquement) pour fanotify FAN_OPEN_PERM."
                    .to_owned(),
            );
            manual_steps.push(
                "macOS : installer le LaunchDaemon/broker et le kill-switch /private/var/run/malo/disable."
                    .to_owned(),
            );
            manual_steps.push(
                "Windows : configurer la tâche/service broker ACL NTFS sans pilote noyau tiers."
                    .to_owned(),
            );
            manual_steps.push(
                "Placer les règles en lecture seule root/Administrateur (mode portable auto-détecté interdit)."
                    .to_owned(),
            );
            warnings.push(
                "malo n'exécute jamais sudo/élévation automatiquement ; sans backend OS actif, security_level = 3 refuse de démarrer (fail-closed)."
                    .to_owned(),
            );
            warnings.push(
                "Limite noyau fanotify : en cas de mort brutale (SIGKILL/OOM), Linux libère les événements en fail-open."
                    .to_owned(),
            );
        }
    }

    LevelPreview {
        from,
        to,
        requires_elevation: to.requires_elevation(),
        automatic_changes,
        manual_steps,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_level_numbers() {
        assert!(SecurityLevel::from_u8(0).is_err());
        assert!(SecurityLevel::from_u8(4).is_err());
        assert_eq!(
            SecurityLevel::from_u8(1).ok(),
            Some(SecurityLevel::Portable)
        );
        assert_eq!(
            SecurityLevel::from_u8(3).ok(),
            Some(SecurityLevel::SystemShield)
        );
    }

    #[test]
    fn level3_preview_warns_no_auto_elevation() {
        let preview = preview_transition(SecurityLevel::Portable, SecurityLevel::SystemShield);
        assert!(preview.requires_elevation);
        assert_eq!(preview.automatic_changes, Vec::<String>::new());
        assert_ne!(preview.manual_steps, Vec::<String>::new());
        assert!(preview.warnings.iter().any(|w| w.contains("fail-closed")));
    }
}
