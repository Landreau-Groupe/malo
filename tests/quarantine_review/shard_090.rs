/// QUARANTINE: crates/malo-ui/src/scene_main.rs:3364 | Clicking btn_gov_apply ('Synchroniser') immediately runs apply_init on repo_path (default '.') without a confirmation modal, unlike RemoveRule/RemoveHost/RemoveSecret/ApplyLevel | Should 'Synchroniser' require a confirmation modal before writing governance files to repo_path?
#[test]
#[ignore = "QUARANTINE_PREPROD: btn_gov_apply writes governance files to repo_path (default '.') without a confirmation modal"]
fn gov_apply_writes_repo_files_without_confirmation_modal() {}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:3853 | Clicking sw_raw, sw_prod, or sw_sudo immediately persists allow_raw_approved, allow_prod_approved, or allow_sudo_approved without a confirmation modal, whereas ApplyLevel requires confirmation | Should enabling critical opt-ins (raw SSH, prod SSH, local sudo) in Settings require a confirmation modal?
#[test]
#[ignore = "QUARANTINE_PREPROD: sw_raw/sw_prod/sw_sudo enable critical opt-ins without a confirmation modal while ApplyLevel requires one"]
fn settings_critical_opt_ins_toggle_without_confirmation_modal() {}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:3769 | Clicking btn_apply_lvl when preview_level == 3 opens a confirmation modal saying the user level will be updated, then backend.apply_level(3) refuses it in favor of 'malo level script' | Should 'Activer Niveau 3' be disabled or show manual-elevation guidance instead of a confirmation modal that always fails?
#[test]
#[ignore = "QUARANTINE_PREPROD: btn_apply_lvl opens a confirmation modal for Level 3 even though backend.apply_level(3) always refuses"]
fn settings_apply_level_3_opens_misleading_modal_before_refusal() {}
