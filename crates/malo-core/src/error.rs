use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, MaloError>;

#[derive(Debug, Error)]
pub enum MaloError {
    #[error("configuration invalide : {0}")]
    Config(String),

    #[error("chemin invalide ou refusé ({path}) : {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("lien symbolique refusé : {0}")]
    SymlinkRejected(PathBuf),

    #[error("politique d'accès refusée : {0}")]
    Policy(String),

    #[error("commande SSH refusée avant approbation : {0}")]
    SshRejected(String),

    #[error("balises de gouvernance corrompues dans {path} : {reason}")]
    MarkerCorrupted { path: String, reason: String },

    #[error("journal d'audit invalide ou altéré : {0}")]
    Audit(String),

    #[error("trame IPC invalide : {0}")]
    Ipc(String),

    #[error("erreur d'entrée/sortie ({context}) : {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("erreur de sérialisation ({context}) : {detail}")]
    Serialization { context: String, detail: String },

    #[error("niveau de sécurité non disponible : {0}")]
    LevelUnavailable(String),

    #[error("coffre à secrets : {0}")]
    Vault(String),
}

impl MaloError {
    #[must_use]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
