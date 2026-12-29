use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::{
    MeshData, bezel, brilliant_gem, crystal_block, engraved_chevron, halo_band, lens,
    lock_hinge_ring, malo_shield_outline, prod_shield_outline, server_disc, vault_petal,
    vault_petal_liner, vault_polar_cap,
};

fn assert_mesh_sound(name: &str, mesh: &MeshData) {
    assert!(!mesh.indices.is_empty(), "{name}: indices must be non-empty");
    let (triangles, rest) = mesh.indices.as_chunks::<3>();
    assert!(rest.is_empty(), "{name}: index count must be a multiple of 3");
    for (idx, v) in mesh.vertices.iter().enumerate() {
        assert!(
            v.pos.iter().all(|c| c.is_finite())
                && v.normal.iter().all(|c| c.is_finite())
                && v.uv.iter().all(|c| c.is_finite())
                && v.ao.is_finite(),
            "{name}: non-finite attribute at vertex {idx}"
        );
        assert!(
            (0.05..=1.0).contains(&v.ao),
            "{name}: ao {} out of [0.05, 1.0] at vertex {idx}",
            v.ao
        );
        let n_len = Vec3::new(v.normal[0], v.normal[1], v.normal[2]).length();
        assert!(
            (n_len - 1.0).abs() < 1.0e-3,
            "{name}: non-unit normal length {n_len} at vertex {idx}"
        );
    }
    for tri in triangles {
        assert!(
            tri.iter().all(|&i| (i as usize) < mesh.vertices.len()),
            "{name}: out-of-bounds index in {tri:?}"
        );
        let v0 = &mesh.vertices[tri[0] as usize];
        let v1 = &mesh.vertices[tri[1] as usize];
        let v2 = &mesh.vertices[tri[2] as usize];
        let p0 = Vec3::new(v0.pos[0], v0.pos[1], v0.pos[2]);
        let p1 = Vec3::new(v1.pos[0], v1.pos[1], v1.pos[2]);
        let p2 = Vec3::new(v2.pos[0], v2.pos[1], v2.pos[2]);
        let face = (p1 - p0).cross(p2 - p0);
        if face.length() > 1.0e-7 {
            let n0 = Vec3::new(v0.normal[0], v0.normal[1], v0.normal[2]);
            let n1 = Vec3::new(v1.normal[0], v1.normal[1], v1.normal[2]);
            let n2 = Vec3::new(v2.normal[0], v2.normal[1], v2.normal[2]);
            assert!(
                face.dot(n0 + n1 + n2) > 0.0,
                "{name}: inverted triangle at {:?}",
                v0.pos
            );
        }
    }
}

fn xz_radius(pos: [f32; 3]) -> f32 {
    pos[0].hypot(pos[2])
}

#[test]
fn sculpted_parts_have_sound_outward_meshes() {
    let cases = [
        (
            "crystal_block_malo",
            crystal_block(&malo_shield_outline(), 0.12, 0.115, 0.15),
        ),
        (
            "crystal_block_prod",
            crystal_block(&prod_shield_outline(), 0.11, 0.09, 0.20),
        ),
        ("bezel", bezel(&malo_shield_outline(), 0.036, 0.036)),
        ("engraved_chevron", engraved_chevron(0.10)),
        ("halo_band", halo_band(96)),
        ("vault_petal", vault_petal(0.78, 0.092, 0.496, 1.24)),
        ("vault_petal_liner", vault_petal_liner(0.684, 0.470, 1.19)),
        ("vault_polar_cap", vault_polar_cap(0.785, 0.078, 1.19)),
        ("lock_hinge_ring", lock_hinge_ring(0.24, 0.105, 0.095)),
        ("brilliant_gem", brilliant_gem(0.20, 0.54)),
        ("server_disc", server_disc(0.35, 0.21)),
        ("lens", lens(0.27, 0.014, 0.018)),
    ];
    for (name, mesh) in &cases {
        assert_mesh_sound(name, mesh);
    }
}

#[test]
fn crystal_block_is_z_symmetric_with_apex_bounding_box_uv() {
    let half = 0.12_f32;
    let dome = 0.15_f32;
    let mesh = crystal_block(&malo_shield_outline(), half, 0.115, dome);
    let (min_z, max_z) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), v| {
            (lo.min(v.pos[2]), hi.max(v.pos[2]))
        });
    assert!((max_z - (half + dome)).abs() < 1.0e-4);
    assert!((min_z + (half + dome)).abs() < 1.0e-4);

    let apexes: Vec<_> = mesh
        .vertices
        .iter()
        .filter(|v| v.pos[0].abs() < 1.0e-6 && v.pos[1].abs() < 1.0e-6)
        .collect();
    assert_eq!(apexes.len(), 2);
    for apex in apexes {
        assert!((apex.pos[2].abs() - (half + dome)).abs() < 1.0e-5);
        assert!(apex.uv[0] > 0.0 && apex.uv[0] < 1.0);
        assert!(apex.uv[1] > 0.0 && apex.uv[1] < 1.0);
    }
}

#[test]
fn bezel_empty_outline_and_ao_bounds() {
    let empty = bezel(&[], 0.036, 0.036);
    assert!(empty.vertices.is_empty());
    assert!(empty.indices.is_empty());

    let mesh = bezel(&malo_shield_outline(), 0.036, 0.036);
    let (min_z, max_z, min_ao, max_ao) = mesh.vertices.iter().fold(
        (f32::MAX, f32::MIN, f32::MAX, f32::MIN),
        |(lz, hz, la, ha), v| (lz.min(v.pos[2]), hz.max(v.pos[2]), la.min(v.ao), ha.max(v.ao)),
    );
    assert!((min_z + 0.036).abs() < 1.0e-4);
    assert!((max_z - 0.036).abs() < 1.0e-4);
    assert!((min_ao - 0.50).abs() < 1.0e-4);
    assert!((max_ao - 1.0).abs() < 1.0e-4);
}

#[test]
fn engraved_chevron_exact_topology_depth_and_ao() {
    let mesh = engraved_chevron(0.10);
    assert_eq!(mesh.vertices.len(), 46);
    assert_eq!(mesh.indices.len(), 66);
    let (min_z, max_z) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), v| {
            (lo.min(v.pos[2]), hi.max(v.pos[2]))
        });
    assert!((min_z + 0.10).abs() < 1.0e-5);
    assert!((max_z - 0.008).abs() < 1.0e-5);
    for expected_ao in [0.86_f32, 0.92, 0.96, 1.0] {
        assert!(
            mesh.vertices.iter().any(|v| (v.ao - expected_ao).abs() < 1.0e-5),
            "missing expected chevron AO {expected_ao}"
        );
    }
}

#[test]
fn halo_band_unit_cylinder_and_zero_segs() {
    let zero = halo_band(0);
    assert_eq!(zero.vertices.len(), 2);
    assert!(zero.indices.is_empty());

    let mesh = halo_band(96);
    assert_eq!(mesh.vertices.len(), 194);
    assert_eq!(mesh.indices.len(), 576);
    for v in &mesh.vertices {
        let r = v.pos[0].hypot(v.pos[1]);
        assert!((r - 1.0).abs() < 1.0e-5);
        assert!((v.pos[2].abs() - 0.5).abs() < 1.0e-5);
        assert!(v.uv[0] >= 0.0 && v.uv[0] <= 1.0);
        assert!(v.uv[1].abs() < 1.0e-6 || (v.uv[1] - 1.0).abs() < 1.0e-6);
        assert!((v.ao - 1.0).abs() < 1.0e-6);
    }
}

#[test]
fn vault_petal_and_liner_radial_and_ao_contracts() {
    let petal = vault_petal(0.78, 0.092, 0.496, 1.24);
    let (min_r, max_r, min_ao, max_ao) = petal.vertices.iter().fold(
        (f32::MAX, 0.0_f32, f32::MAX, f32::MIN),
        |(lr, hr, la, ha), v| {
            let r = Vec3::new(v.pos[0], v.pos[1], v.pos[2]).length();
            (lr.min(r), hr.max(r), la.min(v.ao), ha.max(v.ao))
        },
    );
    assert!(min_r >= 0.78 - 0.092 - 1.0e-3);
    assert!(max_r <= 0.78 + 1.0e-3);
    assert!((min_ao - 0.42).abs() < 1.0e-4);
    assert!((max_ao - 1.0).abs() < 1.0e-4);
    assert!(petal.vertices.iter().any(|v| (v.ao - 0.72).abs() < 1.0e-5));

    let liner = vault_petal_liner(0.684, 0.470, 1.19);
    let (min_r, max_r, min_ao, max_ao) = liner.vertices.iter().fold(
        (f32::MAX, 0.0_f32, f32::MAX, f32::MIN),
        |(lr, hr, la, ha), v| {
            let r = Vec3::new(v.pos[0], v.pos[1], v.pos[2]).length();
            (lr.min(r), hr.max(r), la.min(v.ao), ha.max(v.ao))
        },
    );
    assert!((max_r - 0.684).abs() < 1.0e-3);
    assert!((max_r - min_r - 0.036).abs() < 1.0e-3);
    assert!(min_ao >= 0.34 - 1.0e-4 && max_ao <= 0.92 + 1.0e-4);
}

#[test]
fn vault_polar_cap_exact_counts_and_bounds() {
    let outer_r = 0.785_f32;
    let thickness = 0.078_f32;
    let min_lat = 1.19_f32;
    let mesh = vault_polar_cap(outer_r, thickness, min_lat);
    assert_eq!(mesh.vertices.len(), 2646);
    assert_eq!(mesh.indices.len(), 7776);
    let (min_y, max_y) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), v| {
            (lo.min(v.pos[1]), hi.max(v.pos[1]))
        });
    assert!((max_y - (outer_r + 0.010)).abs() < 1.0e-4);
    assert!((min_y - min_lat.sin() * (outer_r - thickness)).abs() < 1.0e-4);
}

#[test]
fn lock_hinge_ring_exact_counts_and_z_axis_bounds() {
    let (outer_r, bore_r, depth) = (0.24_f32, 0.105_f32, 0.095_f32);
    let mesh = lock_hinge_ring(outer_r, bore_r, depth);
    assert_eq!(mesh.vertices.len(), 1964);
    assert_eq!(mesh.indices.len(), 5688);
    let (min_z, max_z) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN), |(lo, hi), v| {
            let xy_r = v.pos[0].hypot(v.pos[1]);
            assert!(xy_r >= bore_r - 1.0e-4 && xy_r <= outer_r + 1.0e-4);
            (lo.min(v.pos[2]), hi.max(v.pos[2]))
        });
    assert!((min_z + depth * 0.5).abs() < 1.0e-4);
    assert!((max_z - depth * 0.5).abs() < 1.0e-4);
}

#[test]
fn brilliant_gem_exact_counts_and_bounds() {
    let (radius, height) = (0.20_f32, 0.54_f32);
    let mesh = brilliant_gem(radius, height);
    assert_eq!(mesh.vertices.len(), 272);
    assert_eq!(mesh.indices.len(), 336);
    let (min_y, max_y, max_r) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN, 0.0_f32), |(lo, hi, mr), v| {
            assert!((v.ao - 1.0).abs() < 1.0e-6);
            (lo.min(v.pos[1]), hi.max(v.pos[1]), mr.max(xz_radius(v.pos)))
        });
    assert!((min_y + height * 0.5).abs() < 1.0e-5);
    assert!((max_y - height * 0.5).abs() < 1.0e-5);
    assert!((max_r - radius).abs() < 1.0e-5);
}

#[test]
fn server_disc_exact_counts_and_light_channel_ao() {
    let (radius, height) = (0.35_f32, 0.21_f32);
    let mesh = server_disc(radius, height);
    assert_eq!(mesh.vertices.len(), 1764);
    assert_eq!(mesh.indices.len(), 5184);
    let (min_y, max_y, max_r) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN, 0.0_f32), |(lo, hi, mr), v| {
            (lo.min(v.pos[1]), hi.max(v.pos[1]), mr.max(xz_radius(v.pos)))
        });
    assert!((min_y + height * 0.5).abs() < 1.0e-5);
    assert!((max_y - (height * 0.5 - 0.004)).abs() < 1.0e-5);
    assert!((max_r - radius).abs() < 1.0e-5);

    let channel_verts = mesh
        .vertices
        .iter()
        .filter(|v| (v.ao - 0.30).abs() < 1.0e-5)
        .collect::<Vec<_>>();
    assert!(!channel_verts.is_empty());
    for v in channel_verts {
        assert!((xz_radius(v.pos) - (radius - 0.024)).abs() < 1.0e-4);
        assert!(v.pos[1] >= -0.022 && v.pos[1] <= 0.004);
    }
}

#[test]
fn lens_exact_counts_and_bounds() {
    let (radius, edge, dome) = (0.27_f32, 0.014_f32, 0.018_f32);
    let mesh = lens(radius, edge, dome);
    assert_eq!(mesh.vertices.len(), 1372);
    assert_eq!(mesh.indices.len(), 4032);
    let (min_y, max_y, max_r) = mesh
        .vertices
        .iter()
        .fold((f32::MAX, f32::MIN, 0.0_f32), |(lo, hi, mr), v| {
            (lo.min(v.pos[1]), hi.max(v.pos[1]), mr.max(xz_radius(v.pos)))
        });
    assert!(min_y.abs() < 1.0e-5);
    assert!((max_y - (edge + dome)).abs() < 1.0e-5);
    assert!((max_r - radius).abs() < 1.0e-5);
}
