use malo_ui::engine::math::Vec3;
use malo_ui::engine::mesh::vault_petal;

/// QUARANTINE: crates/malo-ui/src/engine/mesh/sculpted.rs:408 | vault_petal (and server_disc at line 587) mix hardcoded physical feature constants (CHAMFER = 0.020, light channel offsets) with caller dimensions without rejecting or clamping undersized inputs, so thickness < 0.016 inverts vault_petal side walls | Should public mesh builders validate/clamp minimum dimensions or keep unvalidated internal-convention geometry?
#[test]
#[ignore = "QUARANTINE_PREPROD: minimum dimension validation vs internal constant convention on pub mesh builders"]
fn vault_petal_undersized_thickness_orientation_contract() {
    let mesh = vault_petal(0.78, 0.005, 0.496, 1.24);
    let (triangles, _) = mesh.indices.as_chunks::<3>();
    for tri in triangles {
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
            assert!(face.dot(n0 + n1 + n2) > 0.0);
        }
    }
}
