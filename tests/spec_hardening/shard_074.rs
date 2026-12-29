// Panier 2 (spec_hardening) tests for shard_074 (crates/malo-ui/src/engine/mod.rs, lines 1..=430).

use malo_ui::engine::save_rgba_png;

use crate::common::TestResult;

/// HARDENING-ID: shard_074-H01 | RISK: IO | TARGET: crates/malo-ui/src/engine/mod.rs:410 save_rgba_png
#[test]
fn save_rgba_png_does_not_leave_corrupt_file_on_encode_error() -> TestResult {
    let dir = tempfile::tempdir()?;

    let zero_path = dir.path().join("zero.png");
    assert!(save_rgba_png(&zero_path, 0, 1, &[]).is_err());
    assert!(
        !zero_path.exists(),
        "save_rgba_png left behind an empty file after header encoding failed"
    );

    let short_path = dir.path().join("short.png");
    assert!(save_rgba_png(&short_path, 2, 2, &[0; 4]).is_err());
    assert!(
        !short_path.exists(),
        "save_rgba_png left behind a truncated PNG file after write_image_data failed"
    );

    Ok(())
}

/// HARDENING-ID: shard_074-H02 | RISK: IO | TARGET: crates/malo-ui/src/engine/mod.rs:410 save_rgba_png
#[test]
fn save_rgba_png_does_not_truncate_existing_file_on_encode_error() -> TestResult {
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("existing.png");
    let sentinel = b"existing-valid-content";
    std::fs::write(&target, sentinel)?;

    assert!(save_rgba_png(&target, 2, 2, &[0; 4]).is_err());
    assert_eq!(
        std::fs::read(&target)?,
        sentinel,
        "save_rgba_png truncated/overwrote an existing file before encoding succeeded"
    );

    Ok(())
}
