use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::{
    MeshData, arc_rail, arc_ribbon, bezier_tube, chamber_floor, chamber_oculus_disc,
    chamber_rotunda, curved_rail_bar, gauge_arc_ribbon, left_sweep_rail, left_sweep_ribbon,
    regular_polygon, sphere, unit_quad, volumetric_light_cone,
};

fn vec3_from(a: [f32; 3]) -> Vec3 {
    Vec3::new(a[0], a[1], a[2])
}

fn assert_vertex_attribs_valid(m: &MeshData) {
    assert!(!m.vertices.is_empty(), "mesh must contain vertices");
    assert!(!m.indices.is_empty(), "mesh must contain indices");
    let (tris, rest) = m.indices.as_chunks::<3>();
    assert!(rest.is_empty(), "index count must be a multiple of 3");
    assert!(!tris.is_empty(), "mesh must contain triangles");
    for v in &m.vertices {
        assert!(v.pos.iter().all(|c| c.is_finite()), "non-finite pos: {:?}", v.pos);
        assert!(
            v.normal.iter().all(|c| c.is_finite()),
            "non-finite normal: {:?}",
            v.normal
        );
        let nlen = vec3_from(v.normal).length();
        assert!((0.99..=1.01).contains(&nlen), "non-unit normal length {nlen}");
        assert!(v.uv.iter().all(|c| c.is_finite()), "non-finite uv: {:?}", v.uv);
        assert!(v.ao.is_finite() && (0.05..=1.0).contains(&v.ao), "ao out of range: {}", v.ao);
    }
    for tri in tris {
        for &idx in tri {
            assert!(
                (idx as usize) < m.vertices.len(),
                "index {idx} out of bounds for {} vertices",
                m.vertices.len()
            );
        }
    }
}

fn assert_mesh_sound(m: &MeshData) {
    assert_vertex_attribs_valid(m);
    let (tris, _) = m.indices.as_chunks::<3>();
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
            assert!(
                face.dot(shade) > 0.0,
                "inverted triangle at {:?} (dot={})",
                a.pos,
                face.dot(shade)
            );
        }
    }
}

fn signed_polygon_area(pts: &[(f32, f32)]) -> f32 {
    let n = pts.len();
    let mut sum = 0.0_f32;
    for i in 0..n {
        if let (Some(&(x0, y0)), Some(&(x1, y1))) = (pts.get(i), pts.get((i + 1) % n)) {
            sum += x0 * y1 - x1 * y0;
        }
    }
    sum * 0.5
}

#[test]
fn curved_rail_bar_matches_dimensions_and_winding() {
    let m = curved_rail_bar(1.28, 0.032, 0.038, 0.145);
    assert_eq!(m.vertices.len(), 25 * 6);
    assert_eq!(m.indices.len(), 24 * 6 * 6);
    assert_mesh_sound(&m);

    let mut min_x = f32::MAX;
    let mut max_x = f32::MIN;
    let mut max_z = f32::MIN;
    for v in &m.vertices {
        min_x = min_x.min(v.pos[0]);
        max_x = max_x.max(v.pos[0]);
        max_z = max_z.max(v.pos[2]);
    }
    assert!((min_x + 0.64).abs() < 1.0e-5);
    assert!((max_x - 0.64).abs() < 1.0e-5);
    assert!((max_z - (0.145 + 0.019)).abs() < 1.0e-4);
}

#[test]
fn sphere_clamps_minimum_segments_and_preserves_radius() {
    let clamped = sphere(0.5, 4, 2);
    assert_eq!(clamped.vertices.len(), 13 * 9);
    assert_eq!(clamped.indices.len(), 12 * 8 * 6);
    assert_mesh_sound(&clamped);

    let hi = sphere(0.5, 36, 22);
    assert_eq!(hi.vertices.len(), 37 * 23);
    assert_eq!(hi.indices.len(), 36 * 22 * 6);
    assert_mesh_sound(&hi);
    for v in &hi.vertices {
        let r = vec3_from(v.pos).length();
        assert!((r - 0.5).abs() < 1.0e-5, "expected radius 0.5, got {r}");
    }
}

#[test]
fn arc_ribbon_and_arc_rail_match_nominal_counts_and_bounds() {
    let rib_min = arc_ribbon(3.55, 0.34, 1.48, 4);
    assert_eq!(rib_min.vertices.len(), 25 * 2);
    assert_eq!(rib_min.indices.len(), 24 * 6);
    assert_mesh_sound(&rib_min);

    let rib = arc_ribbon(3.55, 0.34, 1.48, 72);
    assert_eq!(rib.vertices.len(), 73 * 2);
    assert_eq!(rib.indices.len(), 72 * 6);
    assert_mesh_sound(&rib);
    for v in &rib.vertices {
        assert!((v.pos[1].abs() - 0.17).abs() < 1.0e-5);
    }

    let rail = arc_rail(3.55, 0.0065, 1.48, 4);
    assert_eq!(rail.vertices.len(), 25 * 9);
    assert_eq!(rail.indices.len(), 24 * 8 * 6);
    assert_mesh_sound(&rail);
    for v in &rail.vertices {
        assert!(v.pos[1].abs() <= 0.0066);
    }
}

#[test]
fn bezier_tube_gentle_arc_tapers_waist_and_handles_degenerate_curve() {
    let p0 = Vec3::new(-1.0, 0.0, 0.0);
    let p1 = Vec3::new(-0.5, 0.1, 0.3);
    let p2 = Vec3::new(0.5, 0.1, 0.3);
    let p3 = Vec3::new(1.0, 0.0, 0.0);
    let m = bezier_tube(p0, p1, p2, p3, 0.05, 2, 2);
    assert_eq!(m.vertices.len(), 13 * 7);
    assert_eq!(m.indices.len(), 12 * 6 * 6);
    assert_mesh_sound(&m);

    let end_v = m.vertices.first().map(|v| vec3_from(v.pos));
    let mid_v = m.vertices.get(6 * 7).map(|v| vec3_from(v.pos));
    let mid_center = Vec3::new(0.0, 0.075, 0.225);
    if let (Some(ev), Some(mv)) = (end_v, mid_v) {
        let r_end = (ev - p0).length();
        let r_mid = (mv - mid_center).length();
        assert!((r_end - 0.05 * 0.65).abs() < 1.0e-4, "r_end={r_end}");
        assert!((r_mid - 0.05).abs() < 1.0e-4, "r_mid={r_mid}");
    }

    let degen = bezier_tube(Vec3::ZERO, Vec3::ZERO, Vec3::ZERO, Vec3::ZERO, 0.05, 12, 6);
    assert_eq!(degen.vertices.len(), 13 * 7);
    assert_vertex_attribs_valid(&degen);
}

#[test]
fn chamber_rotunda_has_expected_topology_ao_and_inward_winding() {
    let m = chamber_rotunda();
    assert_eq!(m.vertices.len(), 31 * 97 * 2);
    assert_eq!(m.indices.len(), 31 * 96 * 6);
    assert_mesh_sound(&m);

    for v in &m.vertices {
        assert!((0.20..=1.0).contains(&v.ao), "rotunda ao out of range: {}", v.ao);
        assert!(
            (-1.81..=3.96).contains(&v.pos[1]),
            "rotunda y out of range: {}",
            v.pos[1]
        );
        let r = v.pos[0].hypot(v.pos[2]);
        assert!((3.29..=11.46).contains(&r), "rotunda radius out of range: {r}");
    }
}

#[test]
fn chamber_floor_and_oculus_disc_match_counts_normals_and_ao() {
    let floor_min = chamber_floor(13.5, 2, 4);
    assert_eq!(floor_min.vertices.len(), 1 + 8 * 49);
    assert_eq!(floor_min.indices.len(), 48 * 15 * 3);
    assert_mesh_sound(&floor_min);

    let floor = chamber_floor(13.5, 12, 56);
    assert_eq!(floor.vertices.len(), 1 + 12 * 57);
    assert_eq!(floor.indices.len(), 56 * 23 * 3);
    assert_mesh_sound(&floor);
    if let (Some(center), Some(outer)) = (floor.vertices.first(), floor.vertices.last()) {
        assert_eq!(center.pos, [0.0, 0.0, 0.0]);
        assert!((center.ao - 1.0).abs() < 1.0e-6);
        assert!((outer.ao - 0.52).abs() < 1.0e-5);
    }
    for v in &floor.vertices {
        assert_eq!(v.pos[1], 0.0);
        assert_eq!(v.normal, [0.0, 1.0, 0.0]);
    }

    let oculus_min = chamber_oculus_disc(3.25, 4);
    assert_eq!(oculus_min.vertices.len(), 42);
    assert_eq!(oculus_min.indices.len(), 120);
    assert_mesh_sound(&oculus_min);

    let oculus = chamber_oculus_disc(3.25, 56);
    assert_eq!(oculus.vertices.len(), 58);
    assert_eq!(oculus.indices.len(), 168);
    assert_mesh_sound(&oculus);
    for v in &oculus.vertices {
        assert_eq!(v.pos[1], 0.0);
        assert_eq!(v.normal, [0.0, -1.0, 0.0]);
    }
}

#[test]
fn volumetric_light_cone_matches_frustum_bounds_and_handles_zero_height() {
    let cone = volumetric_light_cone(2.65, 5.10, 5.20, 4);
    assert_eq!(cone.vertices.len(), 9 * 49);
    assert_eq!(cone.indices.len(), 8 * 48 * 6);
    assert_mesh_sound(&cone);

    if let (Some(top), Some(bot)) = (cone.vertices.first(), cone.vertices.last()) {
        assert!((top.pos[1] - 5.20).abs() < 1.0e-5);
        assert!((top.pos[0].hypot(top.pos[2]) - 2.65).abs() < 1.0e-5);
        assert!((bot.pos[1] - 0.0).abs() < 1.0e-5);
        assert!((bot.pos[0].hypot(bot.pos[2]) - 5.10).abs() < 1.0e-5);
    }

    let flat = volumetric_light_cone(1.0, 2.0, 0.0, 48);
    assert_vertex_attribs_valid(&flat);
}

#[test]
fn left_sweep_ribbon_and_rails_match_counts_and_vertical_ordering() {
    let rib_min = left_sweep_ribbon(4);
    assert_eq!(rib_min.vertices.len(), 41 * 2);
    assert_eq!(rib_min.indices.len(), 40 * 6);
    assert_mesh_sound(&rib_min);

    let rib = left_sweep_ribbon(48);
    assert_eq!(rib.vertices.len(), 49 * 2);
    assert_eq!(rib.indices.len(), 48 * 6);
    assert_mesh_sound(&rib);

    let rail_min = left_sweep_rail(1.0, 0.0060, 4);
    assert_eq!(rail_min.vertices.len(), 41 * 7);
    assert_eq!(rail_min.indices.len(), 40 * 36);
    assert_mesh_sound(&rail_min);

    let top = left_sweep_rail(1.0, 0.0060, 48);
    let bot = left_sweep_rail(-1.0, 0.0060, 48);
    assert_eq!(top.vertices.len(), 49 * 7);
    assert_eq!(top.indices.len(), 48 * 36);
    assert_mesh_sound(&top);
    assert_mesh_sound(&bot);
    for (tv, bv) in top.vertices.iter().zip(&bot.vertices) {
        assert!(tv.pos[1] > bv.pos[1], "top rail must sit above bottom rail");
    }
}

#[test]
fn gauge_arc_ribbon_matches_nominal_counts_and_envelope() {
    let min_segs = gauge_arc_ribbon(1.0, 0.052, 0.026, 4);
    assert_eq!(min_segs.vertices.len(), 65 * 6);
    assert_eq!(min_segs.indices.len(), 64 * 6 * 6);
    assert_vertex_attribs_valid(&min_segs);

    let m = gauge_arc_ribbon(1.0, 0.052, 0.026, 72);
    assert_eq!(m.vertices.len(), 73 * 6);
    assert_eq!(m.indices.len(), 72 * 6 * 6);
    assert_vertex_attribs_valid(&m);
    for v in &m.vertices {
        let r = v.pos[0].hypot(v.pos[1]);
        assert!((0.97..=1.03).contains(&r), "unexpected gauge radius {r}");
        assert!(v.pos[2].abs() <= 0.014, "unexpected gauge z {}", v.pos[2]);
    }
}

#[test]
fn unit_quad_and_regular_polygon_match_nominal_geometry() {
    let q = unit_quad();
    assert_eq!(q.vertices.len(), 4);
    assert_eq!(q.indices.len(), 6);
    assert_mesh_sound(&q);
    for v in &q.vertices {
        assert_eq!(v.pos[1], 0.0);
        assert_eq!(v.normal, [0.0, 1.0, 0.0]);
        assert!((-0.5..=0.5).contains(&v.pos[0]));
        assert!((-0.5..=0.5).contains(&v.pos[2]));
        assert!((0.0..=1.0).contains(&v.uv[0]));
        assert!((0.0..=1.0).contains(&v.uv[1]));
    }

    let hex = regular_polygon(1.0, 6);
    assert_eq!(hex.len(), 6);
    if let Some(&(x0, y0)) = hex.first() {
        assert!(x0.abs() < 1.0e-5);
        assert!((y0 - 1.0).abs() < 1.0e-5);
    }
    for &(x, y) in &hex {
        assert!((x.hypot(y) - 1.0).abs() < 1.0e-5);
    }
    assert!(signed_polygon_area(&hex) > 0.0);

    let tri = regular_polygon(2.5, 3);
    assert_eq!(tri.len(), 3);
    for &(x, y) in &tri {
        assert!((x.hypot(y) - 2.5).abs() < 1.0e-5);
    }
    assert!(signed_polygon_area(&tri) > 0.0);
}
