#![deny(unsafe_code)]
//! Interface graphique native Slint (`MaloMainWindow`, `ApprovalPopupWindow` et `SecretPromptWindow`).
//! Compilée dans l'unique binaire `malo`, mais initialisée **paresseusement** uniquement par
//! `malo gui` et `malo popup` (les sous-commandes CLI n'ouvrent jamais de connexion display).
//!
//! Tout le code manuscrit (`controller`, `popup`, `secret_popup`, `run_gui`) porte explicitement
//! `#[forbid(unsafe_code)]`. Seul `mod generated` autorise `unsafe_code` car la macro
//! `ItemTreeVTable_static!` générée par `slint-build` émet `allow(unsafe_code)`.

#[allow(
    unsafe_code,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::allow_attributes_without_reason,
    reason = "code généré par slint-build (hors code manuscrit malo)"
)]
mod generated {
    slint::include_modules!();
}

pub use generated::{
    ApprovalPopupWindow, AuditRow, FindingRow, HostRow, MaloMainWindow, RuleRow,
    SecretPromptWindow, SecretRow, SshHostPromptWindow,
};

#[forbid(unsafe_code)]
pub mod controller;
#[forbid(unsafe_code)]
pub mod popup;
#[forbid(unsafe_code)]
pub mod secret_popup;
#[forbid(unsafe_code)]
pub mod ssh_host_popup;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod wayland_fallback;

pub(crate) fn ensure_gui_platform() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        wayland_fallback::ensure_linux_gui_platform()
    }
    #[cfg(not(target_os = "linux"))]
    {
        malo_os::check_gui_runtime_prereqs()
    }
}

use malo_core::error::{MaloError, Result};
use malo_os::AppPaths;
use slint::ComponentHandle;

/// Launches the full 7-view native `malo gui` dashboard (lazy Slint initialization).
///
/// # Errors
/// Returns an error if no interactive display session is available or Slint fails to initialize.
#[forbid(unsafe_code)]
pub fn run_gui(paths: &AppPaths) -> Result<()> {
    let platform = malo_os::current_platform_info();
    if !platform.has_gui_session {
        return Err(MaloError::LevelUnavailable(format!(
            "aucune session graphique interactive détectée sur {} (affichage requis pour `malo gui`)",
            platform.os_name
        )));
    }
    ensure_gui_platform()?;

    let ui = MaloMainWindow::new()
        .map_err(|err| MaloError::LevelUnavailable(format!("échec init Slint : {err}")))?;
    controller::wire_main_window(&ui, paths, &platform)?;
    let run_res = ui
        .run()
        .map_err(|err| MaloError::LevelUnavailable(format!("erreur boucle GUI Slint : {err}")));
    ui.set_new_secret_value("".into());
    run_res
}
