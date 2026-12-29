use malo_ui::engine::mesh::{MeshData, crystal_block, engraved_chevron};

fn assert_all_vertices_finite(name: &str, mesh: &MeshData) {
    for (idx, v) in mesh.vertices.iter().enumerate() {
        assert!(
            v.pos.iter().all(|c| c.is_finite()),
            "{name}: non-finite pos {:?} at vertex {idx}",
            v.pos
        );
        assert!(
            v.normal.iter().all(|c| c.is_finite()),
            "{name}: non-finite normal {:?} at vertex {idx}",
            v.normal
        );
        assert!(
            v.uv.iter().all(|c| c.is_finite()),
            "{name}: non-finite uv {:?} at vertex {idx}",
            v.uv
        );
        assert!(
            v.ao.is_finite(),
            "{name}: non-finite ao {} at vertex {idx}",
            v.ao
        );
    }
    for &i in &mesh.indices {
        assert!(
            (i as usize) < mesh.vertices.len(),
            "{name}: out-of-bounds index {i}"
        );
    }
}

/// HARDENING-ID: shard_073-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh/sculpted.rs:219 crystal_block
#[test]
fn crystal_block_empty_outline_must_not_emit_infinite_uvs() {
    let mesh = crystal_block(&[], 0.12, 0.115, 0.15);
    assert_all_vertices_finite("crystal_block(&[])", &mesh);
}

/// HARDENING-ID: shard_073-H02 | RISK: Overflow | TARGET: crates/malo-ui/src/engine/mesh/sculpted.rs:157 MeshData::facet
#[test]
fn engraved_chevron_large_finite_depth_must_not_overflow_normals_to_nan() {
    let mesh = engraved_chevron(1.0e36);
    assert_all_vertices_finite("engraved_chevron(1e36)", &mesh);
}

/// HARDENING-ID: shard_073-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/mesh/sculpted.rs:225 crystal_block
#[test]
fn crystal_block_large_finite_outline_must_not_produce_nan_depth() {
    let outline = [(0.0, 0.0), (1.0e20, 0.0), (0.0, 1.0e20)];
    let mesh = crystal_block(&outline, 0.12, 0.115, 0.15);
    assert_all_vertices_finite("crystal_block(1e20)", &mesh);
}
