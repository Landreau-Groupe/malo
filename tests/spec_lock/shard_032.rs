use std::collections::{BTreeSet, HashSet};

use malo_core::error::MaloError;
use malo_core::levels::{LevelPreview, SecurityLevel, preview_transition};
use serde::{Deserialize, Serialize};

use crate::common::TestResult;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LevelWrapper {
    security_level: SecurityLevel,
}

#[test]
fn security_level_discriminants_ordering_and_hash() {
    let all = [
        SecurityLevel::Portable,
        SecurityLevel::Hardened,
        SecurityLevel::SystemShield,
    ];

    assert_eq!(SecurityLevel::Portable.as_u8(), 1);
    assert_eq!(SecurityLevel::Hardened.as_u8(), 2);
    assert_eq!(SecurityLevel::SystemShield.as_u8(), 3);

    assert_eq!(u8::from(SecurityLevel::Portable), 1);
    assert_eq!(u8::from(SecurityLevel::Hardened), 2);
    assert_eq!(u8::from(SecurityLevel::SystemShield), 3);

    assert!(SecurityLevel::Portable < SecurityLevel::Hardened);
    assert!(SecurityLevel::Hardened < SecurityLevel::SystemShield);

    let set: HashSet<SecurityLevel> = all.into_iter().collect();
    assert_eq!(set.len(), 3);

    let reexport_check: malo_core::SecurityLevel = SecurityLevel::Portable;
    assert_eq!(reexport_check, malo_core::SecurityLevel::Portable);
}

#[test]
fn security_level_labels_summaries_and_elevation() {
    assert_eq!(SecurityLevel::Portable.label_fr(), "Portable");
    assert_eq!(SecurityLevel::Hardened.label_fr(), "Renforcé");
    assert_eq!(SecurityLevel::SystemShield.label_fr(), "Bouclier Système");

    assert_eq!(
        SecurityLevel::Portable.summary_fr(),
        "Zéro modification système, zéro privilège administrateur."
    );
    assert_eq!(
        SecurityLevel::Hardened.summary_fr(),
        "Démon utilisateur IPC local, pop-ups, audit chaîné continu et hooks Git."
    );
    assert_eq!(
        SecurityLevel::SystemShield.summary_fr(),
        "Protection temps réel lecture/écriture OS, règles lecture seule et kill-switch."
    );

    assert!(!SecurityLevel::Portable.requires_elevation());
    assert!(!SecurityLevel::Hardened.requires_elevation());
    assert!(SecurityLevel::SystemShield.requires_elevation());
}

#[test]
fn security_level_from_u8_and_try_from_exhaustive() -> TestResult {
    for raw in 0u8..=u8::MAX {
        let from_res = SecurityLevel::from_u8(raw);
        let try_res = SecurityLevel::try_from(raw);
        match raw {
            1 => {
                assert_eq!(from_res.ok(), Some(SecurityLevel::Portable));
                assert_eq!(try_res.ok(), Some(SecurityLevel::Portable));
            }
            2 => {
                assert_eq!(from_res.ok(), Some(SecurityLevel::Hardened));
                assert_eq!(try_res.ok(), Some(SecurityLevel::Hardened));
            }
            3 => {
                assert_eq!(from_res.ok(), Some(SecurityLevel::SystemShield));
                assert_eq!(try_res.ok(), Some(SecurityLevel::SystemShield));
            }
            other => {
                let expected_inner =
                    format!("niveau de sécurité invalide ({other}) : attendu 1, 2 ou 3");
                let expected_display = format!("configuration invalide : {expected_inner}");

                let Err(MaloError::Config(msg)) = from_res else {
                    return Err(format!("expected MaloError::Config for {other}").into());
                };
                assert_eq!(msg, expected_inner);

                let Err(err @ MaloError::Config(_)) = try_res else {
                    return Err(format!("expected MaloError::Config for {other}").into());
                };
                assert_eq!(err.to_string(), expected_display);
            }
        }
    }
    Ok(())
}

#[test]
fn security_level_serde_json_and_toml_contract() -> TestResult {
    for (level, num) in [
        (SecurityLevel::Portable, "1"),
        (SecurityLevel::Hardened, "2"),
        (SecurityLevel::SystemShield, "3"),
    ] {
        assert_eq!(serde_json::to_string(&level)?, num);
        let decoded: SecurityLevel = serde_json::from_str(num)?;
        assert_eq!(decoded, level);

        let wrapper = LevelWrapper {
            security_level: level,
        };
        let toml_text = toml::to_string(&wrapper)?;
        assert_eq!(toml_text.trim(), format!("security_level = {num}"));
        let decoded_wrapper: LevelWrapper = toml::from_str(&toml_text)?;
        assert_eq!(decoded_wrapper, wrapper);
    }

    for invalid_json in [
        "0",
        "4",
        "255",
        "256",
        "-1",
        "\"1\"",
        "\"Portable\"",
        "1.0",
        "true",
        "null",
    ] {
        assert!(
            serde_json::from_str::<SecurityLevel>(invalid_json).is_err(),
            "expected JSON {invalid_json} to fail"
        );
    }

    for invalid_toml in [
        "security_level = 0",
        "security_level = 4",
        "security_level = 256",
        "security_level = -1",
        "security_level = \"2\"",
        "security_level = true",
        "security_level = 2.0",
    ] {
        assert!(
            toml::from_str::<LevelWrapper>(invalid_toml).is_err(),
            "expected TOML {invalid_toml} to fail"
        );
    }

    Ok(())
}

#[test]
fn preview_transition_matches_current_matrix() -> TestResult {
    let levels = [
        SecurityLevel::Portable,
        SecurityLevel::Hardened,
        SecurityLevel::SystemShield,
    ];

    for from in levels {
        let to_portable = preview_transition(from, SecurityLevel::Portable);
        assert_eq!(to_portable.from, from);
        assert_eq!(to_portable.to, SecurityLevel::Portable);
        assert!(!to_portable.requires_elevation);
        assert_eq!(
            to_portable.automatic_changes,
            vec![
                "Met à jour security_level = 1 dans malo.toml.".to_owned(),
                "Aucune écriture hors du dossier portable ou standard OS utilisateur.".to_owned(),
            ]
        );
        assert!(to_portable.manual_steps.is_empty());
        if from == SecurityLevel::Portable {
            assert!(to_portable.warnings.is_empty());
        } else {
            assert_eq!(
                to_portable.warnings,
                vec![
                    "La protection temps réel et le démon IPC local ne seront plus actifs."
                        .to_owned()
                ]
            );
        }

        let to_hardened = preview_transition(from, SecurityLevel::Hardened);
        assert_eq!(to_hardened.from, from);
        assert_eq!(to_hardened.to, SecurityLevel::Hardened);
        assert!(!to_hardened.requires_elevation);
        assert_eq!(
            to_hardened.automatic_changes,
            vec![
                "Met à jour security_level = 2 dans malo.toml.".to_owned(),
                "Crée un canal IPC local réservé à l'utilisateur courant (0 port TCP).".to_owned(),
                "Propose le durcissement des permissions des dossiers protégés utilisateur (0700 Unix / ACL Windows).".to_owned(),
                "Active l'installation assistée du hook Git pre-commit (malo check --staged).".to_owned(),
            ]
        );
        assert!(to_hardened.manual_steps.is_empty());
        assert_eq!(
            to_hardened.warnings,
            vec![
                "Limite connue Niveau 2 : un agent partageant le même compte utilisateur conserve les droits de ce compte.".to_owned()
            ]
        );

        let to_shield = preview_transition(from, SecurityLevel::SystemShield);
        assert_eq!(to_shield.from, from);
        assert_eq!(to_shield.to, SecurityLevel::SystemShield);
        assert!(to_shield.requires_elevation);
        assert!(to_shield.automatic_changes.is_empty());
        assert_eq!(
            to_shield.manual_steps,
            vec![
                "Générer et relire manuellement les scripts via `malo level script` (cf. docs/INSTALL_LEVEL3.md).".to_owned(),
                "Linux/WSL2 : installer le service systemd confiné (CAP_SYS_ADMIN uniquement) pour fanotify FAN_OPEN_PERM.".to_owned(),
                "macOS : installer le LaunchDaemon/broker et le kill-switch /private/var/run/malo/disable.".to_owned(),
                "Windows : configurer la tâche/service broker ACL NTFS sans pilote noyau tiers.".to_owned(),
                "Placer les règles en lecture seule root/Administrateur (mode portable auto-détecté interdit).".to_owned(),
            ]
        );
        assert_eq!(
            to_shield.warnings,
            vec![
                "malo n'exécute jamais sudo/élévation automatiquement ; sans backend OS actif, security_level = 3 refuse de démarrer (fail-closed).".to_owned(),
                "Limite noyau fanotify : en cas de mort brutale (SIGKILL/OOM), Linux libère les événements en fail-open.".to_owned(),
            ]
        );
    }

    let sample: LevelPreview =
        preview_transition(SecurityLevel::Portable, SecurityLevel::SystemShield);
    let value = serde_json::to_value(&sample)?;
    let obj = value
        .as_object()
        .ok_or("LevelPreview must serialize to a JSON object")?;
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected_keys: BTreeSet<&str> = [
        "from",
        "to",
        "requires_elevation",
        "automatic_changes",
        "manual_steps",
        "warnings",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected_keys);
    assert_eq!(obj.get("from").and_then(serde_json::Value::as_u64), Some(1));
    assert_eq!(obj.get("to").and_then(serde_json::Value::as_u64), Some(3));
    assert_eq!(
        obj.get("requires_elevation")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );

    Ok(())
}
