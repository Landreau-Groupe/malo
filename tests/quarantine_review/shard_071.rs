use malo_ui::engine::mesh::{regular_polygon, sphere};

/// QUARANTINE: crates/malo-ui/src/engine/mesh.rs:620 | Public mesh builders (sphere, arc_ribbon, arc_rail, bezier_tube, chamber_floor, chamber_oculus_disc, volumetric_light_cone, left_sweep_ribbon, left_sweep_rail, gauge_arc_ribbon) only clamp segment counts from below (.max(...)) with no upper cap | Should public mesh builders enforce an upper segment cap to bound memory allocation on arbitrary caller inputs?
#[test]
#[ignore = "QUARANTINE_PREPROD: segment count upper-bound policy for pub mesh builders requires design decision"]
fn quarantine_unbounded_mesh_segments_policy() {
    let m = sphere(1.0, 2048, 256);
    assert!(m.vertices.len() <= 65_536);
}

/// QUARANTINE: crates/malo-ui/src/engine/mesh.rs:575 | Public mesh builders (curved_rail_bar, sphere, arc_ribbon, arc_rail, bezier_tube, chamber_floor, chamber_oculus_disc, volumetric_light_cone, regular_polygon) accept negative or non-finite geometric dimensions without clamping or returning empty geometry | Should public mesh builders sanitize negative/non-finite dimensions, or leave input validation to callers?
#[test]
#[ignore = "QUARANTINE_PREPROD: negative/non-finite dimension handling policy for pub mesh builders is ambiguous"]
fn quarantine_negative_and_nonfinite_mesh_dimensions_policy() {
    let s = sphere(-0.5, 12, 8);
    assert!(s.vertices.is_empty());

    let poly = regular_polygon(-1.0, 6);
    assert!(poly.is_empty());
}
