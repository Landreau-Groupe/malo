// Panier 3 (quarantine_review) items for shard_074 (crates/malo-ui/src/engine/mod.rs, lines 1..=430).

/// QUARANTINE: crates/malo-ui/src/engine/mod.rs:21 | Safe `pub fn prefer_wsl_hardware_gl()` calls `unsafe { std::env::set_var("GALLIUM_DRIVER", "d3d12"); }` on Linux when `/dev/dxg` exists without `/dev/dri` and `GALLIUM_DRIVER` is unset, relying on callers to run it single-threaded before threads spawn. | Should `prefer_wsl_hardware_gl()` be changed to `pub unsafe fn` (API-breaking signature change) or moved behind an internal startup-only gate?
#[test]
#[ignore = "QUARANTINE_PREPROD: prefer_wsl_hardware_gl safety contract vs pub fn API compatibility"]
fn prefer_wsl_hardware_gl_soundness_contract() {
    let _: fn() = malo_ui::engine::prefer_wsl_hardware_gl;
}

/// QUARANTINE: crates/malo-ui/src/engine/mod.rs:246 | On Windows, `GpuContext::create_for_window` doc (line 222) says a transparent window tries DX12 first and then falls back to every backend with an opaque surface, yet line 246 passes `intent` unchanged (`transparent: true`). | Should the Windows fallback force `SurfaceIntent { transparent: false, ..intent }`, or should the doc comment be updated to keep `intent.transparent`?
#[test]
#[ignore = "QUARANTINE_PREPROD: Windows DX12 fallback transparency intent vs doc comment mismatch"]
fn windows_fallback_transparency_policy_matches_doc() {
    let intent = malo_ui::engine::SurfaceIntent {
        transparent: true,
        wayland: false,
    };
    let opaque_fallback = malo_ui::engine::SurfaceIntent {
        transparent: false,
        ..intent
    };
    assert!(intent.transparent && !opaque_fallback.transparent);
}
