use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::{
    MeshData, clamp_arms, clamp_bolts, clamp_collars, clamp_inlays, clamp_rail, clamp_sleeves,
    clamp_status_rings, glass_crown,
};

fn assert_sound_and_normalized(name: &str, m: &MeshData) {
    assert!(!m.vertices.is_empty(), "{name}: empty vertices");
    assert!(!m.indices.is_empty(), "{name}: empty indices");
    let (tris, rest) = m.indices.as_chunks::<3>();
    assert!(rest.is_empty(), "{name}: index count not divisible by 3");

    for v in &m.vertices {
        assert!(
            v.pos.iter().all(|c| c.is_finite()),
            "{name}: non-finite pos {:?}",
            v.pos
        );
        assert!(
            v.normal.iter().all(|c| c.is_finite()),
            "{name}: non-finite normal {:?}",
            v.normal
        );
        assert!(
            v.uv.iter().all(|c| c.is_finite()),
            "{name}: non-finite uv {:?}",
            v.uv
        );
        assert!(
            v.ao.is_finite() && (0.05..=1.0).contains(&v.ao),
            "{name}: out-of-range ao {}",
            v.ao
        );
        let n_len = Vec3::new(v.normal[0], v.normal[1], v.normal[2]).length();
        assert!(
            (n_len - 1.0).abs() < 1.0e-4,
            "{name}: non-unit normal len {n_len}"
        );
    }

    for tri in tris {
        assert!(
            tri.iter().all(|&i| (i as usize) < m.vertices.len()),
            "{name}: out-of-bounds index {tri:?}"
        );
        let [a, b, c] = tri.map(|i| m.vertices[i as usize]);
        let vec = |p: [f32; 3]| Vec3::new(p[0], p[1], p[2]);
        let face = (vec(b.pos) - vec(a.pos)).cross(vec(c.pos) - vec(a.pos));
        if face.length() > 1.0e-7 {
            let shade = vec(a.normal) + vec(b.normal) + vec(c.normal);
            assert!(
                face.dot(shade) > 0.0,
                "{name}: inverted triangle at {:?}",
                a.pos
            );
        }
    }
}

fn points(m: &MeshData) -> impl Iterator<Item = Vec3> + '_ {
    m.vertices
        .iter()
        .map(|v| Vec3::new(v.pos[0], v.pos[1], v.pos[2]))
}

#[test]
fn all_machined_parts_are_sound_and_normalized() {
    for (name, mesh) in [
        ("glass_crown", glass_crown(1.0, 0.46, 0.055, 84)),
        ("clamp_rail", clamp_rail()),
        ("clamp_inlays", clamp_inlays()),
        ("clamp_sleeves", clamp_sleeves()),
        ("clamp_arms", clamp_arms()),
        ("clamp_collars", clamp_collars()),
        ("clamp_bolts", clamp_bolts()),
        ("clamp_status_rings", clamp_status_rings()),
    ] {
        assert_sound_and_normalized(name, &mesh);
    }
}

#[test]
fn machined_builders_preserve_exact_mesh_counts() {
    let cases = [
        (
            "glass_crown_84",
            glass_crown(1.0, 0.46, 0.055, 84),
            1360,
            4032,
        ),
        (
            "glass_crown_48",
            glass_crown(1.0, 0.46, 0.055, 48),
            784,
            2304,
        ),
        ("clamp_rail", clamp_rail(), 2330, 3528),
        ("clamp_inlays", clamp_inlays(), 4662, 7056),
        ("clamp_sleeves", clamp_sleeves(), 676, 1056),
        ("clamp_arms", clamp_arms(), 1152, 1728),
        ("clamp_collars", clamp_collars(), 2280, 6720),
        ("clamp_bolts", clamp_bolts(), 122, 180),
        ("clamp_status_rings", clamp_status_rings(), 164, 480),
    ];
    for (name, mesh, exp_verts, exp_indices) in cases {
        assert_eq!(mesh.vertices.len(), exp_verts, "{name}: vertex count");
        assert_eq!(mesh.indices.len(), exp_indices, "{name}: index count");
    }
}

#[test]
fn glass_crown_clamps_low_segs_and_maps_uv_and_ao() {
    let min_zero = glass_crown(1.0, 0.46, 0.055, 0);
    let min_twelve = glass_crown(1.0, 0.46, 0.055, 12);
    assert_eq!(min_zero.vertices.len(), 784);
    assert_eq!(min_zero.indices.len(), 2304);
    assert_eq!(min_twelve.vertices.len(), 784);
    assert_eq!(min_twelve.indices.len(), 2304);

    let zero_extent = glass_crown(1.0, 0.0, 0.0, 48);
    assert!(zero_extent.vertices.is_empty() && zero_extent.indices.is_empty());

    let nan_radius = glass_crown(f32::NAN, 0.46, 0.055, 48);
    assert!(nan_radius.vertices.is_empty() && nan_radius.indices.is_empty());

    let m = glass_crown(1.0, 0.46, 0.055, 48);
    let (mut outer_n, mut inner_n, mut lip_n) = (0usize, 0usize, 0usize);
    let wall_half = 0.46_f32 * 0.5 - 0.055_f32 * 0.36;
    for v in &m.vertices {
        let r = v.pos[0].hypot(v.pos[2]);
        let radial_dot = v.pos[0] * v.normal[0] + v.pos[2] * v.normal[2];
        if (v.ao - 1.0).abs() < 1.0e-4 {
            outer_n += 1;
            assert!((r - 1.0).abs() < 1.0e-5, "outer radius mismatch: {r}");
            assert!((radial_dot - 1.0).abs() < 1.0e-4);
            if v.uv[1].abs() < 1.0e-5 {
                assert!((v.pos[1] - wall_half).abs() < 1.0e-5);
            } else if (v.uv[1] - 1.0).abs() < 1.0e-5 {
                assert!((v.pos[1] + wall_half).abs() < 1.0e-5);
            }
        } else if (v.ao - 0.8).abs() < 1.0e-4 {
            inner_n += 1;
            assert!((r - 0.945).abs() < 1.0e-5, "inner radius mismatch: {r}");
            assert!((radial_dot + 0.945).abs() < 1.0e-4);
            if v.uv[1].abs() < 1.0e-5 {
                assert!((v.pos[1] - wall_half).abs() < 1.0e-5);
            } else if (v.uv[1] - 1.0).abs() < 1.0e-5 {
                assert!((v.pos[1] + wall_half).abs() < 1.0e-5);
            }
        } else {
            assert!((v.ao - 0.5).abs() < 1.0e-4, "unexpected ao {}", v.ao);
            lip_n += 1;
        }

        if (v.uv[0] - 0.5).abs() < 1.0e-5 {
            assert!(v.pos[0].abs() < 1.0e-5 && v.pos[2] > 0.9);
        } else if v.uv[0].abs() < 1.0e-5 {
            assert!(v.pos[0].abs() < 1.0e-5 && v.pos[2] < -0.9);
        }
    }
    assert_eq!((outer_n, inner_n, lip_n), (98, 98, 588));
}

#[test]
fn clamp_parts_are_symmetric_and_sleeves_enclose_both_ends() {
    let rail = clamp_rail();
    let inlays = clamp_inlays();
    let sleeves = clamp_sleeves();
    let arms = clamp_arms();
    let collars = clamp_collars();
    let bolts = clamp_bolts();
    let status = clamp_status_rings();

    for (name, m) in [
        ("rail", &rail),
        ("inlays", &inlays),
        ("sleeves", &sleeves),
        ("arms", &arms),
        ("collars", &collars),
        ("bolts", &bolts),
        ("status", &status),
    ] {
        let (min_y, max_y) = points(m).fold((f32::MAX, f32::MIN), |(lo, hi), p| {
            (lo.min(p.y), hi.max(p.y))
        });
        assert!(
            (min_y + max_y).abs() < 1.0e-4,
            "{name}: asymmetric y bounds ({min_y}, {max_y})"
        );
    }

    let reach = |m: &MeshData, pos_side: bool| {
        points(m)
            .filter(|p| {
                let a = p.y.atan2(p.x);
                if pos_side { a > 0.62 } else { a < -0.62 }
            })
            .map(|p| (p.x.hypot(p.y), p.z))
            .fold((f32::MAX, f32::MIN, f32::MIN), |acc, (r, z)| {
                (acc.0.min(r), acc.1.max(r), acc.2.max(z))
            })
    };

    for pos_side in [true, false] {
        let (in_s, out_s, top_s) = reach(&sleeves, pos_side);
        for part in [&rail, &inlays] {
            let (in_p, out_p, top_p) = reach(part, pos_side);
            assert!(in_s < in_p && out_p < out_s && top_p < top_s);
        }
    }
    assert!(points(&rail).all(|p| p.y.atan2(p.x).abs() < 0.725));
    assert!(points(&inlays).all(|p| p.y.atan2(p.x).abs() < 0.715));

    assert!(status.vertices.iter().all(|v| (v.ao - 1.0).abs() < 1.0e-4));
}

#[test]
fn clamp_arms_clear_glass_and_bolts_sit_in_front_of_seat() {
    let arms = clamp_arms();
    for p in points(&arms) {
        let r = p.x.hypot(p.y);
        if (0.90..1.02).contains(&r) {
            let glass_z = 0.51 * (1.0 - (r / 1.02).powi(2)).sqrt() - 0.0124;
            assert!(p.z > glass_z, "arm sinks into glass at r = {r}");
        }
    }
    let innermost = points(&arms)
        .map(|p| p.x.hypot(p.y))
        .fold(f32::MAX, f32::min);
    assert!((0.70..0.86).contains(&innermost));

    let bolts = clamp_bolts();
    assert!(points(&bolts).all(|p| p.x > 0.0 && p.z > 0.328));
}
