/// QUARANTINE: crates/malo-ui/src/engine/mesh/machined.rs:65 | `revolve`/`glass_crown` clamp `segs` at the lower bound (`6`/`48`) with no upper cap on tessellation count | Should `glass_crown` enforce a maximum `segs` cap (e.g. 512) to bound memory allocation on extreme inputs, or accept arbitrary caller-supplied segment counts?
#[test]
#[ignore = "QUARANTINE_PREPROD: segs has no upper cap in glass_crown/revolve; cap threshold is an API tradeoff"]
fn glass_crown_segs_upper_bound_policy() {
    let m = malo_ui::engine::mesh::glass_crown(1.0, 0.46, 0.055, 4096);
    assert!(m.vertices.len() <= 16 * 513);
}

/// QUARANTINE: crates/malo-ui/src/engine/mesh/machined.rs:201 | `glass_crown` accepts negative or zero `radius`/`height`/`wall` without returning `Option`/`Result` | Should invalid dimensions silently return an empty `MeshData`, clamp to valid defaults, or change the public signature to `Option<MeshData>`?
#[test]
#[ignore = "QUARANTINE_PREPROD: invalid glass_crown dimension contract (empty vs clamp vs Option) needs API decision"]
fn glass_crown_negative_wall_dimension_policy() {
    let m = malo_ui::engine::mesh::glass_crown(1.0, 0.46, -0.05, 48);
    assert!(m.vertices.is_empty());
}
