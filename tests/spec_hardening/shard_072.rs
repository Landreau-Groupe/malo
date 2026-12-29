use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::glass_crown;

/// HARDENING-ID: shard_072-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh/machined.rs:201 glass_crown
#[test]
fn glass_crown_infinite_height_produces_only_finite_vertices() {
    // On BASE_SHA, Band::normal() computes `-inf / inf = NaN` (masked as Vec3::UP by normalize())
    // and revolve() emits 196 vertices with `pos[1]` equal to +/-INFINITY.
    let m = glass_crown(1.0, f32::INFINITY, 0.055, 48);
    assert!(
        m.vertices.iter().all(|v| {
            v.pos.iter().all(|c| c.is_finite())
                && v.normal.iter().all(|c| c.is_finite())
                && v.uv.iter().all(|c| c.is_finite())
                && v.ao.is_finite()
        }),
        "glass_crown emitted non-finite vertex attributes for infinite height"
    );
}

/// HARDENING-ID: shard_072-H02 | RISK: Bounds | TARGET: crates/malo-ui/src/engine/mesh/machined.rs:204 glass_crown
#[test]
fn glass_crown_wall_exceeding_radius_never_emits_inverted_triangles() {
    // When `wall > radius`, `inner = radius - wall` becomes negative, flipping the inner wall
    // across the axis so its triangle winding disagrees with its vertex normals (`face.dot(shade) < 0`).
    let m = glass_crown(0.05, 0.46, 0.10, 48);
    let (tris, rest) = m.indices.as_chunks::<3>();
    assert!(rest.is_empty());
    for tri in tris {
        let [a, b, c] = tri.map(|i| m.vertices[i as usize]);
        let vec = |p: [f32; 3]| Vec3::new(p[0], p[1], p[2]);
        let face = (vec(b.pos) - vec(a.pos)).cross(vec(c.pos) - vec(a.pos));
        if face.length() > 1.0e-7 {
            let shade = vec(a.normal) + vec(b.normal) + vec(c.normal);
            assert!(
                face.dot(shade) > 0.0,
                "inverted triangle for wall > radius at {:?}",
                a.pos
            );
        }
    }
}

/// HARDENING-ID: shard_072-H03 | RISK: Bounds | TARGET: crates/malo-ui/src/engine/mesh/machined.rs:216 glass_crown
#[test]
fn glass_crown_bevels_exceeding_height_keep_outer_wall_outward() {
    // When `0.72 * wall > height` (`b > hh`), the outer wall band (ao == 1.0) runs downward from
    // `b - hh` to `hh - b`, so its normals point radially inward (`pos.xz dot normal.xz < 0`).
    let m = glass_crown(1.0, 0.10, 0.20, 48);
    for v in m.vertices.iter().filter(|v| (v.ao - 1.0).abs() < 1.0e-4) {
        let radial_dot = v.pos[0] * v.normal[0] + v.pos[2] * v.normal[2];
        assert!(
            radial_dot > 0.0,
            "outer glass wall normal points inward (radial_dot = {radial_dot})"
        );
    }
}
