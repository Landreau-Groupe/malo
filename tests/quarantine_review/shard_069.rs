use malo_ui::engine::math::{Mat4, Vec4, hex_linear, srgb_to_linear};

/// QUARANTINE: crates/malo-ui/src/engine/math.rs:392 | srgb_to_linear leaves inputs outside [0.0, 1.0] unclamped | Should srgb_to_linear clamp to [0.0, 1.0] (matching hud.wgsl) or preserve extended-range sRGB values?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous extended-range sRGB vs clamped [0.0, 1.0] contract"]
fn srgb_to_linear_out_of_range_clamping_policy() {
    assert!((srgb_to_linear(-0.1) - 0.0).abs() <= 1.0e-6);
    assert!((srgb_to_linear(1.5) - 1.0).abs() <= 1.0e-6);
}

/// QUARANTINE: crates/malo-ui/src/engine/math.rs:297 | Mat4::orthographic clamps reversed bounds (right < left or top < bottom) to 1e-4 instead of mirroring | Should reversed orthographic bounds stay clamped to 1e-4 or mirror the projection axis?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous clamp vs axis-mirror policy for reversed orthographic bounds"]
fn orthographic_reversed_bounds_policy() {
    let m = Mat4::orthographic(4.0, -4.0, -2.0, 2.0, 1.0, 11.0);
    assert!(m.cols[0][0] < 0.0);
}

/// QUARANTINE: crates/malo-ui/src/engine/math.rs:275 | Mat4::perspective silently clamps non-positive FOV/aspect via max(1e-4) and max(0.05) instead of validating domain bounds | Should perspective keep silent clamping for degenerate FOV/aspect or validate inputs?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous silent clamping vs input validation for perspective FOV/aspect"]
fn perspective_fov_and_aspect_clamping_policy() {
    let zero_fov = Mat4::perspective(0.0, 0.0, 0.1, 60.0);
    assert!(zero_fov.cols[1][1] < 1000.0);
}

/// QUARANTINE: crates/malo-ui/src/engine/math.rs:138 | Vec4::hex and hex_linear silently ignore bits 24..=31 of the u32 color value | Should upper bits continue to be masked out permanently or trigger validation/alpha parsing?
#[test]
#[ignore = "QUARANTINE_PREPROD: Ambiguous permanent 24-bit RGB masking vs rejecting hex > 0xFFFFFF"]
fn hex_color_upper_byte_masking_policy() {
    assert_eq!(Vec4::hex(0xAA_11_22_33, 1.0), Vec4::hex(0x00_11_22_33, 1.0));
    assert_eq!(hex_linear(0xAA_11_22_33), hex_linear(0x00_11_22_33));
}
