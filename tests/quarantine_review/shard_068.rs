/// QUARANTINE: crates/malo-ui/src/engine/ibl.rs:253 | `StudioMaps::new` creates a single shared `studio_sampler` with `address_mode_u: Repeat` and `address_mode_v: Repeat` used by both the tileable `grain_tex` and the equirectangular `studio_tex`, relying on `scene.wgsl` to clamp `uv.y` away from the poles so zenith and nadir do not bleed into each other | Should `StudioMaps` expose a dedicated sampler with `address_mode_v: ClampToEdge` for `studio_tex` instead of sharing the wrapping grain sampler?
#[test]
#[ignore = "QUARANTINE_PREPROD: API/rendering tradeoff on sharing a Repeat/Repeat sampler between equirectangular studio_tex and tileable grain_tex"]
fn quarantine_studio_maps_shared_repeat_v_sampler_for_equirectangular_env() {
    let entries = malo_ui::engine::ibl::StudioMaps::layout_entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[1].binding, 6);
}
