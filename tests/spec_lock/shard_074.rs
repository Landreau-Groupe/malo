// Panier 1 (spec_lock) tests for shard_074 (crates/malo-ui/src/engine/mod.rs, lines 1..=430).
// Note: `wgpu` is not a direct dependency of `tests/Cargo.toml`, so wgpu-typed APIs
// (`is_software_adapter`, `pick_window_alpha`, `negotiate_surface`, `SurfaceSetup`)
// are already covered by unit tests in `crates/malo-ui/src/engine/mod.rs:431-557`.

use malo_ui::engine::{
    SurfaceIntent, WindowAlpha, composite_over_rgba8, save_rgba_png, unpremultiply_rgba8,
};

use crate::common::TestResult;

#[test]
fn surface_intent_defaults_and_traits() {
    let intent = SurfaceIntent::default();
    assert!(!intent.transparent);
    assert!(!intent.wayland);
    assert_eq!(
        intent,
        SurfaceIntent {
            transparent: false,
            wayland: false,
        }
    );

    let copied = intent;
    assert_eq!(copied, intent);
    assert!(!format!("{intent:?}").is_empty());
}

#[test]
fn window_alpha_is_transparent_contract() {
    const {
        assert!(!WindowAlpha::Opaque.is_transparent());
        assert!(WindowAlpha::Premultiplied.is_transparent());
        assert!(WindowAlpha::Straight.is_transparent());
    }
    assert_eq!(WindowAlpha::Opaque, WindowAlpha::Opaque);
    assert_ne!(WindowAlpha::Premultiplied, WindowAlpha::Straight);
    assert_ne!(WindowAlpha::Opaque, WindowAlpha::Premultiplied);
}

#[test]
fn unpremultiply_rgba8_nominal_edge_and_clamp_behavior() {
    let mut px = [64_u8, 32, 0, 128, 255, 128, 1, 0, 10, 20, 30, 255];
    unpremultiply_rgba8(&mut px);
    assert_eq!(px, [128, 64, 0, 128, 0, 0, 0, 0, 10, 20, 30, 255]);

    for v in 0_u8..=255 {
        let mut opaque = [v, v, v, 255];
        unpremultiply_rgba8(&mut opaque);
        assert_eq!(opaque, [v, v, v, 255]);
    }

    let mut overflow = [200_u8, 100, 50, 10];
    unpremultiply_rgba8(&mut overflow);
    assert_eq!(overflow, [255, 255, 255, 10]);

    let mut low_alpha = [1_u8, 1, 1, 2, 1, 0, 0, 1];
    unpremultiply_rgba8(&mut low_alpha);
    assert_eq!(low_alpha, [128, 128, 128, 2, 255, 0, 0, 1]);

    let mut empty: [u8; 0] = [];
    unpremultiply_rgba8(&mut empty);
    assert!(empty.is_empty());

    let mut short = [9_u8, 8, 7];
    unpremultiply_rgba8(&mut short);
    assert_eq!(short, [9, 8, 7]);

    let mut remainder = [64_u8, 32, 0, 128, 7, 8, 9];
    unpremultiply_rgba8(&mut remainder);
    assert_eq!(remainder, [128, 64, 0, 128, 7, 8, 9]);
}

#[test]
fn composite_over_rgba8_nominal_edge_and_clamp_behavior() {
    let front = [0_u8, 0, 0, 0, 100, 50, 0, 255, 50, 50, 50, 127];
    let back = [200_u8, 210, 220, 0, 9, 9, 9, 0, 255, 255, 255, 0];
    let expected = [200_u8, 210, 220, 255, 100, 50, 0, 255, 178, 178, 178, 255];
    assert_eq!(composite_over_rgba8(&front, &back), expected);

    // Invalid premultiplied input (channel > alpha) clamps to u8::MAX.
    assert_eq!(
        composite_over_rgba8(&[255, 200, 100, 0], &[255, 255, 255, 255]),
        vec![255, 255, 255, 255]
    );

    assert!(composite_over_rgba8(&[], &[1, 2, 3, 4]).is_empty());
    assert!(composite_over_rgba8(&[1, 2, 3, 4], &[]).is_empty());

    // Mismatched lengths and partial trailing bytes truncate to whole paired pixels.
    assert_eq!(
        composite_over_rgba8(&[0, 0, 0, 0, 1, 2, 3], &[10, 20, 30, 40, 50, 60, 70, 80]),
        vec![10, 20, 30, 255]
    );
    assert_eq!(
        composite_over_rgba8(&[1, 2, 3, 255, 4, 5, 6, 255], &[9, 9, 9, 255, 8, 8, 8]),
        vec![1, 2, 3, 255]
    );
}

#[test]
fn save_rgba_png_creates_parent_dirs_and_writes_valid_rgba8_png() -> TestResult {
    let dir = tempfile::tempdir()?;
    let out = dir.path().join("nested").join("sub").join("frame.png");
    let rgba = [255_u8, 0, 0, 255, 0, 255, 0, 128];

    save_rgba_png(&out, 2, 1, &rgba).map_err(std::io::Error::other)?;
    let bytes = std::fs::read(&out)?;

    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(bytes.get(8..16), Some([0, 0, 0, 13, b'I', b'H', b'D', b'R'].as_slice()));
    assert_eq!(bytes.get(16..20), Some(2_u32.to_be_bytes().as_slice()));
    assert_eq!(bytes.get(20..24), Some(1_u32.to_be_bytes().as_slice()));
    assert_eq!(bytes.get(24), Some(&8));
    assert_eq!(bytes.get(25), Some(&6));
    assert!(bytes.ends_with(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]));
    Ok(())
}

#[test]
fn save_rgba_png_rejects_invalid_dimensions_buffer_size_and_directory_path() -> TestResult {
    let dir = tempfile::tempdir()?;

    let err_zero_w = save_rgba_png(&dir.path().join("zw.png"), 0, 1, &[])
        .err()
        .ok_or_else(|| std::io::Error::other("expected error for zero width"))?;
    assert!(err_zero_w.starts_with("png header:"), "got: {err_zero_w}");

    let err_zero_h = save_rgba_png(&dir.path().join("zh.png"), 1, 0, &[])
        .err()
        .ok_or_else(|| std::io::Error::other("expected error for zero height"))?;
    assert!(err_zero_h.starts_with("png header:"), "got: {err_zero_h}");

    let err_short = save_rgba_png(&dir.path().join("short.png"), 2, 2, &[0; 4])
        .err()
        .ok_or_else(|| std::io::Error::other("expected error for short buffer"))?;
    assert!(err_short.starts_with("png write:"), "got: {err_short}");

    let err_dir = save_rgba_png(dir.path(), 1, 1, &[0, 0, 0, 255])
        .err()
        .ok_or_else(|| std::io::Error::other("expected error for directory path"))?;
    assert!(err_dir.starts_with("create "), "got: {err_dir}");
    Ok(())
}
