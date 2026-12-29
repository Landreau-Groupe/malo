use std::f32::consts::PI;

use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::{
    MeshData, arc_rail, arc_ribbon, bezier_tube, gauge_arc_ribbon, regular_polygon,
};

fn vec3_from(a: [f32; 3]) -> Vec3 {
    Vec3::new(a[0], a[1], a[2])
}

fn assert_mesh_sound(m: &MeshData) {
    assert!(!m.indices.is_empty(), "mesh must contain indices");
    let (tris, rest) = m.indices.as_chunks::<3>();
    assert!(rest.is_empty(), "index count must be a multiple of 3");
    let mut inverted = 0_usize;
    let mut first_pos = None;
    for tri in tris {
        let (Some(a), Some(b), Some(c)) = (
            m.vertices.get(tri[0] as usize),
            m.vertices.get(tri[1] as usize),
            m.vertices.get(tri[2] as usize),
        ) else {
            panic!("triangle index out of bounds: {tri:?}");
        };
        let face = (vec3_from(b.pos) - vec3_from(a.pos)).cross(vec3_from(c.pos) - vec3_from(a.pos));
        if face.length() > 1.0e-7 {
            let shade = vec3_from(a.normal) + vec3_from(b.normal) + vec3_from(c.normal);
            if face.dot(shade) <= 0.0 {
                if first_pos.is_none() {
                    first_pos = Some(a.pos);
                }
                inverted += 1;
            }
        }
    }
    assert_eq!(
        inverted, 0,
        "mesh has {inverted} inverted triangle(s); first at {first_pos:?}"
    );
}

/// HARDENING-ID: shard_071-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh.rs:1100 regular_polygon
#[test]
fn regular_polygon_clamps_small_sides_without_nan_or_duplicates() {
    for sides in [0_usize, 1, 2] {
        let pts = regular_polygon(1.0, sides);
        assert_eq!(pts.len(), 3, "sides={sides} should clamp to a triangle");
        for &(x, y) in &pts {
            assert!(
                x.is_finite() && y.is_finite(),
                "sides={sides} produced non-finite vertex ({x}, {y})"
            );
            assert!(
                (x.hypot(y) - 1.0).abs() < 1.0e-5,
                "sides={sides} vertex ({x}, {y}) is not on radius 1.0"
            );
        }
        for i in 0..pts.len() {
            let j = (i + 1) % pts.len();
            if let (Some(&(x0, y0)), Some(&(x1, y1))) = (pts.get(i), pts.get(j)) {
                let dist = (x1 - x0).hypot(y1 - y0);
                assert!(
                    dist > 1.0,
                    "sides={sides} produced degenerate edge length {dist} between vertex {i} and {j}"
                );
            }
        }
    }
}

/// HARDENING-ID: shard_071-H02 | RISK: Geometry | TARGET: crates/malo-ui/src/engine/mesh.rs:1047 gauge_arc_ribbon
#[test]
fn gauge_arc_ribbon_has_sound_winding_and_simple_profile() {
    let m = gauge_arc_ribbon(1.0, 0.052, 0.026, 72);
    assert_mesh_sound(&m);
}

/// HARDENING-ID: shard_071-H03 | RISK: Geometry | TARGET: crates/malo-ui/src/engine/mesh.rs:662 arc_ribbon
#[test]
fn arc_ribbon_keeps_consistent_normals_on_semicircle() {
    let m = arc_ribbon(3.55, 0.34, PI, 72);
    assert_mesh_sound(&m);
}

/// HARDENING-ID: shard_071-H04 | RISK: Geometry | TARGET: crates/malo-ui/src/engine/mesh.rs:687 arc_rail
#[test]
fn arc_rail_keeps_consistent_normals_on_semicircle() {
    let m = arc_rail(3.55, 0.0065, PI, 72);
    assert_mesh_sound(&m);
}

/// HARDENING-ID: shard_071-H05 | RISK: Geometry | TARGET: crates/malo-ui/src/engine/mesh.rs:728 bezier_tube
#[test]
fn bezier_tube_avoids_discontinuous_frame_flip_near_vertical_tangent() {
    let from = Vec3::new(0.0, 0.10, 0.0);
    let to = Vec3::new(1.5, 0.10, 0.0);
    let rise = Vec3::new(0.0, 0.46, 0.14);
    let segs_u = 40_usize;
    let segs_v = 12_usize;
    let m = bezier_tube(from, from + rise, to + rise * 0.85, to, 0.085, segs_u, segs_v);

    let stride = segs_v + 1;
    let mut min_dot = f32::MAX;
    let mut worst_ring = 0_usize;
    for iu in 0..segs_u {
        for iv in 0..=segs_v {
            if let (Some(a), Some(b)) = (
                m.vertices.get(iu * stride + iv),
                m.vertices.get((iu + 1) * stride + iv),
            ) {
                let d = vec3_from(a.normal).dot(vec3_from(b.normal));
                if d < min_dot {
                    min_dot = d;
                    worst_ring = iu;
                }
            }
        }
    }
    assert!(
        min_dot > 0.5,
        "discontinuous frame twist at ring {worst_ring}->{}: min normal dot = {min_dot}",
        worst_ring + 1
    );
}
