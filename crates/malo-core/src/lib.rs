#![forbid(unsafe_code)]

pub mod audit;
pub mod check;
pub mod config;
pub mod error;
pub mod hex;
pub mod init;
pub mod ipc_proto;
pub mod levels;
pub mod paths;
pub mod policy;
pub mod sanitize;
pub mod ssh;
pub mod ssh_grants;
pub mod ssh_ops;
pub mod sudo;
pub mod time;
pub mod vault;

pub use config::{
    AccessKind, DirRule, Environment, FileRule, GuardConfig, MaloConfig, SshConfig, SshHost,
    SudoConfig,
};
pub use error::{MaloError, Result};
pub use levels::{LevelPreview, SecurityLevel, preview_transition};
pub use policy::{GuardPolicy, PolicyDecision, TtlCache};
pub use vault::{SecretKind, SecretMetadata, VaultFile};
