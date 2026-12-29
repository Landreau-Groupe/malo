use malo_ui::engine::mesh::curved_folder_plate;

/// HARDENING-ID: shard_070-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh.rs:496 curved_folder_plate
#[test]
fn shard_070_h02_curved_folder_plate_zero_width_or_height_no_nan_uv() {
    let zero_w = curved_folder_plate(0.0, 0.88, 0.032, 0.14, 0.095);
    for (i, v) in zero_w.vertices.iter().enumerate() {
        assert!(
            v.pos.iter().all(|c| c.is_finite())
                && v.normal.iter().all(|c| c.is_finite())
                && v.uv.iter().all(|c| c.is_finite())
                && v.ao.is_finite(),
            "non-finite vertex attribute for width=0 at index {i}: {v:?}"
        );
    }

    let zero_h = curved_folder_plate(1.22, 0.0, 0.032, 0.14, 0.095);
    for (i, v) in zero_h.vertices.iter().enumerate() {
        assert!(
            v.pos.iter().all(|c| c.is_finite())
                && v.normal.iter().all(|c| c.is_finite())
                && v.uv.iter().all(|c| c.is_finite())
                && v.ao.is_finite(),
            "non-finite vertex attribute for height=0 at index {i}: {v:?}"
        );
    }
}

/// HARDENING-ID: shard_070-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh.rs:494 curved_folder_plate
#[test]
fn shard_070_h03_curved_folder_plate_zero_thickness_side_normals() {
    let mesh = curved_folder_plate(1.22, 0.88, 0.0, 0.14, 0.095);
    if !mesh.vertices.is_empty() {
        assert!(
            mesh.vertices
                .iter()
                .take(128)
                .any(|v| v.normal != [0.0, 1.0, 0.0]),
            "all 128 perimeter edge normals collapsed to Vec3::UP due to 0.0 / 0.0 in dz / ht"
        );
    }
}
