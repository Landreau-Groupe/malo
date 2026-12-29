use std::error::Error as StdError;
use std::io;
use std::path::PathBuf;

use malo_core::error::{MaloError, Result as CoreResult};
use malo_core::hex::{
    ct_eq_hex, decode_hex, encode_lower, is_valid_nonce_hex, is_valid_sha256_hex, sha256_hex,
    sha256_hex_pair,
};
use malo_core::time::{
    format_epoch_rfc3339, now_epoch_secs, now_epoch_secs_checked, now_rfc3339,
};
use malo_core::{
    AccessKind, DirRule, Environment, FileRule, GuardConfig, GuardPolicy, LevelPreview, MaloConfig,
    MaloError as ReexportedError, PolicyDecision, Result as ReexportedResult, SecretKind,
    SecretMetadata, SecurityLevel, SshConfig, SshHost, SudoConfig, TtlCache, VaultFile,
    preview_transition,
};

use crate::common::{TestResult, repo_root};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[test]
fn lib_forbids_unsafe_and_reexports_core_api() -> TestResult {
    let lib_src = std::fs::read_to_string(repo_root().join("crates/malo-core/src/lib.rs"))?;
    assert!(
        lib_src.contains("#![forbid(unsafe_code)]"),
        "malo-core lib.rs must forbid unsafe code"
    );

    let _: fn(SecurityLevel, SecurityLevel) -> LevelPreview = preview_transition;
    let _: CoreResult<()> = ReexportedResult::Ok(());
    let _: fn(String) -> MaloError = ReexportedError::Config;

    let type_names = [
        std::any::type_name::<AccessKind>(),
        std::any::type_name::<DirRule>(),
        std::any::type_name::<Environment>(),
        std::any::type_name::<FileRule>(),
        std::any::type_name::<GuardConfig>(),
        std::any::type_name::<MaloConfig>(),
        std::any::type_name::<SshConfig>(),
        std::any::type_name::<SshHost>(),
        std::any::type_name::<SudoConfig>(),
        std::any::type_name::<LevelPreview>(),
        std::any::type_name::<SecurityLevel>(),
        std::any::type_name::<GuardPolicy>(),
        std::any::type_name::<PolicyDecision>(),
        std::any::type_name::<TtlCache>(),
        std::any::type_name::<SecretKind>(),
        std::any::type_name::<SecretMetadata>(),
        std::any::type_name::<VaultFile>(),
    ];
    for name in type_names {
        assert!(!name.is_empty());
    }
    Ok(())
}

#[test]
fn malo_error_display_source_and_traits_match_contract() {
    assert_send_sync_static::<MaloError>();

    let cases = [
        (
            MaloError::Config("bad".to_owned()),
            "configuration invalide : bad",
        ),
        (
            MaloError::InvalidPath {
                path: "/tmp/x".to_owned(),
                reason: "refusé".to_owned(),
            },
            "chemin invalide ou refusé (/tmp/x) : refusé",
        ),
        (
            MaloError::SymlinkRejected(PathBuf::from("/tmp/link")),
            "lien symbolique refusé : /tmp/link",
        ),
        (
            MaloError::Policy("nope".to_owned()),
            "politique d'accès refusée : nope",
        ),
        (
            MaloError::SshRejected("denied".to_owned()),
            "commande SSH refusée avant approbation : denied",
        ),
        (
            MaloError::MarkerCorrupted {
                path: "AGENTS.md".to_owned(),
                reason: "missing end".to_owned(),
            },
            "balises de gouvernance corrompues dans AGENTS.md : missing end",
        ),
        (
            MaloError::Audit("broken".to_owned()),
            "journal d'audit invalide ou altéré : broken",
        ),
        (
            MaloError::Ipc("bad frame".to_owned()),
            "trame IPC invalide : bad frame",
        ),
        (
            MaloError::Serialization {
                context: "toml".to_owned(),
                detail: "syntax".to_owned(),
            },
            "erreur de sérialisation (toml) : syntax",
        ),
        (
            MaloError::LevelUnavailable("L3".to_owned()),
            "niveau de sécurité non disponible : L3",
        ),
        (
            MaloError::Vault("locked".to_owned()),
            "coffre à secrets : locked",
        ),
    ];

    for (err, expected) in cases {
        assert_eq!(err.to_string(), expected);
        assert!(err.source().is_none());
    }

    let io_err = MaloError::io(
        "lecture",
        io::Error::new(io::ErrorKind::NotFound, "absent"),
    );
    assert_eq!(
        io_err.to_string(),
        "erreur d'entrée/sortie (lecture) : absent"
    );
    assert!(matches!(io_err, MaloError::Io { .. }));
    let source = io_err.source();
    assert!(source.is_some());
    assert_eq!(source.map(ToString::to_string).as_deref(), Some("absent"));
}

#[test]
fn hex_encode_and_decode_roundtrip_and_reject_invalid_inputs() {
    assert_eq!(encode_lower(&[]), "");
    assert_eq!(encode_lower(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");

    let all_bytes: Vec<u8> = (0_u8..=u8::MAX).collect();
    let encoded = encode_lower(&all_bytes);
    assert_eq!(encoded.len(), 512);
    assert!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(decode_hex(&encoded), Some(all_bytes));

    assert_eq!(decode_hex(""), Some(Vec::new()));
    assert_eq!(decode_hex("00ff0aA5"), Some(vec![0x00, 0xff, 0x0a, 0xa5]));
    assert_eq!(decode_hex("ABCDEF"), Some(vec![0xab, 0xcd, 0xef]));

    for invalid in ["a", "abc", "zz", "0g", " 0", "0 ", "é", "００", "\0\0"] {
        assert_eq!(decode_hex(invalid), None, "expected None for {invalid:?}");
    }
}

#[test]
fn hex_sha256_and_pair_match_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex_pair(b"first", b"|", b"second"),
        "4a0800b41de2cd024dd2c161d2d155d84a3d4c1e65055630534dc079deb369d5"
    );
    assert_eq!(
        sha256_hex_pair(b"first", b"", b"second"),
        "da83f63e1a473003712c18f5afc5a79044221943d1083c7c5a7ac7236d85e8d2"
    );
    assert_eq!(sha256_hex_pair(b"", b"", b""), sha256_hex(b""));
    assert_ne!(
        sha256_hex_pair(b"a", b"|", b"bc"),
        sha256_hex_pair(b"ab", b"|", b"c")
    );
    assert_eq!(
        sha256_hex_pair(b"a", b"", b"bc"),
        sha256_hex_pair(b"ab", b"", b"c")
    );
}

#[test]
fn hex_validators_enforce_lowercase_and_exact_length_bounds() {
    let valid_sha = sha256_hex(b"malo-spec-lock");
    assert!(is_valid_sha256_hex(&valid_sha));
    assert!(is_valid_sha256_hex(&"0".repeat(64)));
    assert!(is_valid_sha256_hex(&"f".repeat(64)));
    assert!(!is_valid_sha256_hex(""));
    assert!(!is_valid_sha256_hex(&"a".repeat(63)));
    assert!(!is_valid_sha256_hex(&"a".repeat(65)));
    assert!(!is_valid_sha256_hex(&valid_sha.to_ascii_uppercase()));
    assert!(!is_valid_sha256_hex(&format!("{}g", "a".repeat(63))));
    assert!(!is_valid_sha256_hex(&format!("{} ", "a".repeat(63))));
    assert!(!is_valid_sha256_hex(&format!("{}\n", "a".repeat(63))));
    assert!(!is_valid_sha256_hex(&format!("{}é", "a".repeat(62))));

    for len in [32_usize, 34, 64, 128] {
        assert!(is_valid_nonce_hex(&"a".repeat(len)), "len {len}");
    }
    for len in [0_usize, 30, 31, 33, 127, 129, 130] {
        assert!(!is_valid_nonce_hex(&"a".repeat(len)), "len {len}");
    }
    assert!(!is_valid_nonce_hex(&"A".repeat(32)));
    assert!(!is_valid_nonce_hex(&format!("{}g", "a".repeat(31))));
    assert!(!is_valid_nonce_hex(&format!("{} ", "a".repeat(31))));
    assert!(!is_valid_nonce_hex(&format!("{}\n", "a".repeat(31))));
    assert!(!is_valid_nonce_hex(&format!("{}é", "a".repeat(30))));
}

#[test]
fn ct_eq_hex_compares_bytes_for_equality() {
    let h1 = sha256_hex(b"one");
    let h2 = sha256_hex(b"two");
    assert!(ct_eq_hex(&h1, &h1));
    assert!(!ct_eq_hex(&h1, &h2));
    assert!(ct_eq_hex("", ""));
    assert!(!ct_eq_hex("", "00"));
    assert!(!ct_eq_hex(&h1, "deadbeef"));
    assert!(!ct_eq_hex("ab", "AB"));
    assert!(ct_eq_hex("xyz", "xyz"));
    assert!(ct_eq_hex("é", "é"));
    assert!(!ct_eq_hex("é", "ab"));
}

#[test]
fn format_epoch_rfc3339_matches_calendar_and_extreme_values() {
    let cases = [
        (0_u64, "1970-01-01T00:00:00Z"),
        (86_399, "1970-01-01T23:59:59Z"),
        (86_400, "1970-01-02T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (951_868_800, "2000-03-01T00:00:00Z"),
        (1_704_067_200, "2024-01-01T00:00:00Z"),
        (1_709_164_799, "2024-02-28T23:59:59Z"),
        (1_709_251_199, "2024-02-29T23:59:59Z"),
        (1_735_689_599, "2024-12-31T23:59:59Z"),
        (1_735_689_600, "2025-01-01T00:00:00Z"),
        (4_107_542_399, "2100-02-28T23:59:59Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
        (13_574_563_200, "2400-02-29T00:00:00Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
        (253_402_300_800, "10000-01-01T00:00:00Z"),
        (u64::MAX, "584554051223-11-09T07:00:15Z"),
    ];
    for (epoch_secs, expected) in cases {
        assert_eq!(format_epoch_rfc3339(epoch_secs), expected);
    }
}

#[test]
fn now_helpers_return_consistent_rfc3339_utc_timestamp() -> TestResult {
    let checked = now_epoch_secs_checked().ok_or("system clock precedes Unix epoch")?;
    let unchecked = now_epoch_secs();
    assert!(checked > 0);
    assert!(unchecked.abs_diff(checked) <= 60);

    let rfc = now_rfc3339();
    let bytes = rfc.as_bytes();
    assert_eq!(bytes.len(), 20);
    assert_eq!(bytes.get(4).copied(), Some(b'-'));
    assert_eq!(bytes.get(7).copied(), Some(b'-'));
    assert_eq!(bytes.get(10).copied(), Some(b'T'));
    assert_eq!(bytes.get(13).copied(), Some(b':'));
    assert_eq!(bytes.get(16).copied(), Some(b':'));
    assert_eq!(bytes.get(19).copied(), Some(b'Z'));
    for idx in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        assert!(bytes.get(idx).is_some_and(u8::is_ascii_digit));
    }
    Ok(())
}
