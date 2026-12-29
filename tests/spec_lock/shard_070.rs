use std::f32::consts::{FRAC_PI_2, TAU};

use malo_ui::engine::math::{Vec2, Vec3};
use malo_ui::engine::mesh::{
    MeshData, Vertex, curved_folder_plate, extruded_bevel, malo_shield_outline,
    prod_shield_outline, torus_arc,
};

fn assert_all_finite_and_indexed(mesh: &MeshData) {
    assert_eq!(mesh.indices.len() % 3, 0);
    for &idx in &mesh.indices {
        assert!((idx as usize) < mesh.vertices.len());
    }
    for v in &mesh.vertices {
        assert!(v.pos.iter().all(|c| c.is_finite()));
        assert!(v.normal.iter().all(|c| c.is_finite()));
        assert!(v.uv.iter().all(|c| c.is_finite()));
        assert!(v.ao.is_finite());
        assert!((0.05..=1.0).contains(&v.ao));
        let n_len = Vec3::new(v.normal[0], v.normal[1], v.normal[2]).length();
        assert!((n_len - 1.0).abs() < 1.0e-4);
    }
}

fn assert_winding_matches_normals(mesh: &MeshData) {
    assert!(!mesh.indices.is_empty());
    let (triangles, rest) = mesh.indices.as_chunks::<3>();
    assert!(rest.is_empty());
    for tri in triangles {
        let a = mesh.vertices[tri[0] as usize];
        let b = mesh.vertices[tri[1] as usize];
        let c = mesh.vertices[tri[2] as usize];
        let pa = Vec3::new(a.pos[0], a.pos[1], a.pos[2]);
        let pb = Vec3::new(b.pos[0], b.pos[1], b.pos[2]);
        let pc = Vec3::new(c.pos[0], c.pos[1], c.pos[2]);
        let face = (pb - pa).cross(pc - pa);
        if face.length() > 1.0e-7 {
            let shade = Vec3::new(a.normal[0], a.normal[1], a.normal[2])
                + Vec3::new(b.normal[0], b.normal[1], b.normal[2])
                + Vec3::new(c.normal[0], c.normal[1], c.normal[2]);
            assert!(face.dot(shade) > 0.0, "inverted triangle at {:?}", a.pos);
        }
    }
}

fn signed_area(outline: &[(f32, f32)]) -> f32 {
    let n = outline.len();
    let mut twice_area = 0.0_f32;
    for i in 0..n {
        let (x0, y0) = outline[i];
        let (x1, y1) = outline[(i + 1) % n];
        twice_area += x0 * y1 - x1 * y0;
    }
    twice_area * 0.5
}

#[test]
fn vertex_layout_and_normalization_contract() {
    assert_eq!(std::mem::size_of::<Vertex>(), 36);
    assert_eq!(std::mem::align_of::<Vertex>(), 4);

    let v = Vertex::new(
        Vec3::new(1.0, 2.0, 3.0),
        Vec3::new(3.0, 0.0, 4.0),
        Vec2::new(0.25, 0.75),
    );
    assert_eq!(v.pos, [1.0, 2.0, 3.0]);
    assert!((v.normal[0] - 0.6).abs() < 1.0e-5);
    assert!(v.normal[1].abs() < 1.0e-5);
    assert!((v.normal[2] - 0.8).abs() < 1.0e-5);
    assert_eq!(v.uv, [0.25, 0.75]);
    assert_eq!(v.ao, 1.0);

    let low = Vertex::with_ao(Vec3::ZERO, Vec3::ZERO, Vec2::new(0.0, 0.0), -2.0);
    assert_eq!(low.normal, [0.0, 1.0, 0.0]);
    assert_eq!(low.ao, 0.05);

    let high = Vertex::with_ao(Vec3::ZERO, Vec3::UP, Vec2::new(0.0, 0.0), 4.0);
    assert_eq!(high.ao, 1.0);
}

#[test]
fn shield_outlines_counts_and_ccw_winding() {
    let malo = malo_shield_outline();
    assert_eq!(malo.len(), 96);
    assert!((malo[0].0).abs() < 1.0e-6 && (malo[0].1 + 0.94).abs() < 1.0e-6);
    assert!(malo.iter().all(|&(x, y)| x.is_finite() && y.is_finite()));
    assert!(signed_area(&malo) > 0.0);

    let prod = prod_shield_outline();
    assert_eq!(prod.len(), 64);
    assert!((prod[0].0).abs() < 1.0e-6 && (prod[0].1 + 0.96).abs() < 1.0e-6);
    assert!(prod.iter().all(|&(x, y)| x.is_finite() && y.is_finite()));
    assert!(signed_area(&prod) > 0.0);
}

#[test]
fn extruded_bevel_empty_guard_counts_and_winding() {
    let empty = extruded_bevel(&[], 0.24, 0.055, 0.08);
    assert!(empty.vertices.is_empty() && empty.indices.is_empty());

    let line = extruded_bevel(&[(0.0, 0.0), (1.0, 0.0)], 0.24, 0.055, 0.08);
    assert!(line.vertices.is_empty() && line.indices.is_empty());

    let hex: Vec<(f32, f32)> = (0..6)
        .map(|i| {
            let a = FRAC_PI_2 + i as f32 / 6.0 * TAU;
            (a.cos(), a.sin())
        })
        .collect();
    let hex_mesh = extruded_bevel(&hex, 0.24, 0.055, 0.08);
    assert_eq!(hex_mesh.vertices.len(), 8 * 6 + 2);
    assert_eq!(hex_mesh.indices.len(), 36 * 6);
    assert_all_finite_and_indexed(&hex_mesh);
    assert_winding_matches_normals(&hex_mesh);

    let malo = malo_shield_outline();
    let shield = extruded_bevel(&malo, 0.24, 0.055, 0.08);
    let n = malo.len();
    assert_eq!(shield.vertices.len(), 8 * n + 2);
    assert_eq!(shield.indices.len(), 36 * n);
    assert_all_finite_and_indexed(&shield);

    let back_center = shield.vertices[6 * n];
    assert!((back_center.pos[2] + 0.12).abs() < 1.0e-6);
    assert_eq!(back_center.normal, [0.0, 0.0, -1.0]);

    let front_center = shield.vertices[7 * n + 1];
    assert!((front_center.pos[2] - 0.12).abs() < 1.0e-6);
    assert_eq!(front_center.normal, [0.0, 0.0, 1.0]);
}

#[test]
fn torus_arc_minimum_tessellation_and_winding() {
    let min_flat = torus_arc(1.0, 0.015, TAU, 0.0, 0, 0, 0.0);
    assert_eq!(min_flat.vertices.len(), 13 * 9);
    assert_eq!(min_flat.indices.len(), 12 * 8 * 6);
    assert_all_finite_and_indexed(&min_flat);
    assert!(min_flat.vertices.iter().all(|v| v.pos[2].abs() < 1.0e-6));

    let v0 = min_flat.vertices[0];
    assert!(v0.pos[0].abs() < 1.0e-5);
    assert!((v0.pos[1] - 1.015).abs() < 1.0e-5);
    assert!(v0.normal[0].abs() < 1.0e-5);
    assert!((v0.normal[1] - 1.0).abs() < 1.0e-5);
    assert_eq!(v0.uv, [0.0, 0.0]);

    let round = torus_arc(1.0, 0.015, TAU, 0.0, 12, 8, 1.0);
    assert_all_finite_and_indexed(&round);
    assert_winding_matches_normals(&round);
}

#[test]
fn curved_folder_plate_geometry_and_edge_uv_band() {
    let plate = curved_folder_plate(1.22, 0.88, 0.032, 0.14, 0.095);
    assert_eq!(plate.vertices.len(), 450);
    assert_eq!(plate.indices.len(), 2304);
    assert_all_finite_and_indexed(&plate);

    for v in &plate.vertices {
        assert!((0.0..=1.0).contains(&v.uv[0]));
        assert!((0.0..=1.0).contains(&v.uv[1]));
    }
    for v in &plate.vertices[..128] {
        assert!(v.uv[1] >= 0.945 - 1.0e-5 && v.uv[1] <= 1.0 + 1.0e-5);
    }

    let front_center = plate.vertices[128];
    assert!((front_center.pos[2] - 0.156).abs() < 1.0e-5);
    assert_eq!(front_center.normal, [0.0, 0.0, 1.0]);

    let back_center = plate.vertices[289];
    assert!((back_center.pos[2] - 0.124).abs() < 1.0e-5);
    assert_eq!(back_center.normal, [0.0, 0.0, -1.0]);
}

#[test]
fn extruded_bevel_zero_depth_negative_bevel_stays_finite() {
    let tri = [(1.0_f32, 0.0_f32), (0.0, 1.0), (-1.0, 0.0)];
    let mesh = extruded_bevel(&tri, 0.0, -1.0, 0.1);
    for (i, v) in mesh.vertices.iter().enumerate() {
        assert!(
            v.pos.iter().all(|c| c.is_finite())
                && v.normal.iter().all(|c| c.is_finite())
                && v.uv.iter().all(|c| c.is_finite())
                && v.ao.is_finite(),
            "non-finite vertex attribute at index {i}: {v:?}"
        );
    }
}
