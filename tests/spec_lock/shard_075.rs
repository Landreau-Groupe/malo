use std::mem::{align_of, size_of};

use malo_ui::engine::math::{Mat4, Vec3};
use malo_ui::engine::mesh::MeshData;
use malo_ui::engine::renderer::{DrawCall, HudBatch, HudInstance, MeshId, SceneFrame};

fn assert_near(actual: f32, expected: f32) {
    assert!(
        (actual - expected).abs() < 1.0e-6,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn hud_instance_abi_layout_and_batch_shape() {
    assert_eq!(size_of::<HudInstance>(), 80);
    assert_eq!(align_of::<HudInstance>(), 4);

    let inst = HudInstance::default();
    assert_eq!(inst.rect, [0.0; 4]);
    assert_eq!(inst.uv_rect, [0.0; 4]);
    assert_eq!(inst.fill, [0.0; 4]);
    assert_eq!(inst.border, [0.0; 4]);
    assert_eq!(inst.params, [0.0; 4]);

    let batch = HudBatch {
        scissor: Some([10, 20, 300, 200]),
        instances: vec![inst],
    };
    assert_eq!(batch.scissor, Some([10, 20, 300, 200]));
    assert_eq!(batch.instances.len(), 1);
}

#[test]
fn mesh_id_all_38_variants_are_distinct() {
    let all = [
        MeshId::ChamberRotunda,
        MeshId::ChamberFloor,
        MeshId::ChamberOculus,
        MeshId::VolumetricCone,
        MeshId::ShieldFrame,
        MeshId::ShieldGlass,
        MeshId::ShieldChevron,
        MeshId::HaloBand,
        MeshId::TorusThin,
        MeshId::CountdownRing,
        MeshId::GaugeArcRibbon,
        MeshId::GlassMembrane,
        MeshId::MembraneClamp,
        MeshId::LeftSweepRibbon,
        MeshId::LeftSweepRailTop,
        MeshId::LeftSweepRailBot,
        MeshId::VaultPetal,
        MeshId::VaultPetalLiner,
        MeshId::VaultPolarCap,
        MeshId::VaultHingeRing,
        MeshId::SecretShard,
        MeshId::SshCapsule,
        MeshId::SshLid,
        MeshId::ProdShieldGlass,
        MeshId::HexPrism,
        MeshId::Sphere,
        MeshId::AuraSphere,
        MeshId::CapsuleCrown,
        MeshId::DecisionRibbon,
        MeshId::DecisionRibbonRail,
        MeshId::JawClampArc,
        MeshId::JawInlay,
        MeshId::JawShoulder,
        MeshId::JawStrut,
        MeshId::BoltSocket,
        MeshId::JawBolt,
        MeshId::JawStatusRing,
        MeshId::Quad,
    ];
    assert_eq!(all.len(), 38);
    for (i, &a) in all.iter().enumerate() {
        for (j, &b) in all.iter().enumerate() {
            assert_eq!(a == b, i == j, "MeshId equality mismatch at ({i}, {j})");
        }
    }
}

#[test]
fn draw_call_pbr_and_chamber_floor_defaults() {
    let pbr = DrawCall::pbr(MeshId::HexPrism, Mat4::IDENTITY, [0.2, 0.4, 0.6], 0.8, 0.3);
    assert_eq!(pbr.mesh, MeshId::HexPrism);
    assert_near(pbr.albedo.x, 0.2);
    assert_near(pbr.albedo.y, 0.4);
    assert_near(pbr.albedo.z, 0.6);
    assert_near(pbr.albedo.w, 1.0);
    assert_near(pbr.metallic, 0.8);
    assert_near(pbr.roughness, 0.3);
    assert_near(pbr.mat_kind, 0.0);
    assert_eq!(pbr.emissive, Vec3::ZERO);
    assert_near(pbr.emissive_strength, 0.0);
    assert_near(pbr.hover_or_ratio, 0.0);
    assert!(!pbr.transparent);
    assert!(!pbr.two_pass_glass);
    assert!(!pbr.additive);
    assert!(pbr.cast_shadow);
    assert_near(pbr.sort_depth, 0.0);
    assert!(pbr.point_light.is_none());

    let floor = DrawCall::chamber_floor(Mat4::IDENTITY, [0.1, 0.12, 0.15], 0.45);
    assert_eq!(floor.mesh, MeshId::ChamberFloor);
    assert_near(floor.albedo.w, 1.0);
    assert_near(floor.metallic, 0.14);
    assert_near(floor.roughness, 0.45);
    assert_near(floor.mat_kind, 7.0);
    assert!(!floor.transparent);
    assert!(!floor.two_pass_glass);
    assert!(!floor.additive);
    assert!(!floor.cast_shadow);
    assert_near(floor.sort_depth, 0.0);
}

#[test]
fn draw_call_volumetric_and_glass_variants() {
    let cone = DrawCall::volumetric_cone(Mat4::IDENTITY, [0.3, 0.5, 0.9], 1.4, 0.25);
    assert_eq!(cone.mesh, MeshId::VolumetricCone);
    assert_near(cone.albedo.w, 0.25);
    assert_near(cone.metallic, 0.0);
    assert_near(cone.roughness, 1.0);
    assert_near(cone.mat_kind, 8.0);
    assert_near(cone.emissive.z, 0.9);
    assert_near(cone.emissive_strength, 1.4);
    assert!(cone.transparent);
    assert!(!cone.two_pass_glass);
    assert!(cone.additive);
    assert!(!cone.cast_shadow);
    assert_near(cone.sort_depth, 12.0);

    let glass = DrawCall::glass(
        MeshId::ShieldGlass,
        Mat4::IDENTITY,
        [0.4, 0.6, 0.8],
        0.35,
        [0.9, 0.8, 0.7],
        0.6,
    );
    assert_eq!(glass.mesh, MeshId::ShieldGlass);
    assert_near(glass.metallic, 0.10);
    assert_near(glass.roughness, 0.10);
    assert_near(glass.mat_kind, 1.0);
    assert_near(glass.albedo.w, 0.35);
    assert_near(glass.emissive.x, 0.9);
    assert_near(glass.emissive_strength, 0.6);
    assert!(glass.transparent);
    assert!(!glass.two_pass_glass);
    assert!(!glass.additive);
    assert!(!glass.cast_shadow);

    let thick = DrawCall::thick_glass(
        MeshId::ProdShieldGlass,
        Mat4::IDENTITY,
        [0.1, 0.2, 0.3],
        0.5,
        [0.5, 0.6, 0.7],
        0.9,
    );
    assert!(thick.two_pass_glass);
    assert_near(thick.roughness, 0.07);
    assert_near(thick.mat_kind, 1.0);

    let bubble = DrawCall::blown_glass_bubble(
        MeshId::Sphere,
        Mat4::IDENTITY,
        [0.2, 0.4, 0.6],
        [0.8, 0.9, 1.0],
        0.7,
    );
    assert_near(bubble.albedo.w, 0.08);
    assert_near(bubble.metallic, 0.85);
    assert_near(bubble.roughness, 0.05);
    assert!(bubble.two_pass_glass);
    assert_near(bubble.mat_kind, 1.0);

    let diamond = DrawCall::diamond_crystal(
        MeshId::SecretShard,
        Mat4::IDENTITY,
        [0.1, 0.8, 0.9],
        [0.2, 0.9, 1.0],
        1.8,
    );
    assert_near(diamond.albedo.w, 0.56);
    assert_near(diamond.metallic, 0.0);
    assert_near(diamond.roughness, 0.04);
    assert_near(diamond.mat_kind, 6.0);
    assert!(diamond.transparent);
    assert!(diamond.two_pass_glass);
    assert!(!diamond.additive);
    assert!(!diamond.cast_shadow);

    let etched = DrawCall::etched_glass(
        MeshId::GlassMembrane,
        Mat4::IDENTITY,
        [0.3, 0.4, 0.5],
        0.4,
        [0.6, 0.7, 0.8],
        0.5,
    );
    assert_near(etched.metallic, 0.50);
    assert_near(etched.roughness, 0.12);
    assert!(!etched.two_pass_glass);
    assert_near(etched.mat_kind, 1.0);
}

#[test]
fn draw_call_emissive_streams_and_ribbons() {
    let e_trans = DrawCall::emissive(MeshId::Quad, Mat4::IDENTITY, [1.0, 0.5, 0.25], 2.0, 0.998);
    assert_near(e_trans.mat_kind, 2.0);
    assert_near(e_trans.roughness, 0.2);
    assert!(e_trans.transparent);
    assert!(!e_trans.additive);

    let e_opaque_edge =
        DrawCall::emissive(MeshId::Quad, Mat4::IDENTITY, [1.0, 0.5, 0.25], 2.0, 0.999);
    assert!(!e_opaque_edge.transparent);

    let add = DrawCall::additive_emissive(
        MeshId::Sphere,
        Mat4::IDENTITY,
        [0.1, 0.2, 0.3],
        1.5,
        1.0,
    );
    assert!(add.transparent);
    assert!(add.additive);
    assert_near(add.mat_kind, 2.0);

    let aura = DrawCall::soft_volumetric_aura(Mat4::IDENTITY, [0.2, 0.6, 0.8], 0.9, 0.3);
    assert_eq!(aura.mesh, MeshId::AuraSphere);
    assert!(aura.transparent);
    assert!(aura.additive);
    assert_near(aura.hover_or_ratio, -1.0);

    let fil = DrawCall::filament(MeshId::TorusThin, Mat4::IDENTITY, [0.3, 0.7, 1.0], 1.2, 1.0);
    assert_near(fil.metallic, 1.0);
    assert!(fil.transparent);
    assert!(fil.additive);

    let stream = DrawCall::light_stream(Mat4::IDENTITY, [0.3, 0.7, 1.0], 1.2, 0.5);
    assert_eq!(stream.mesh, MeshId::TorusThin);
    assert_near(stream.metallic, 1.0);
    assert_near(stream.hover_or_ratio, -1.0);
    assert!(stream.transparent);
    assert!(stream.additive);

    let ring = Mat4::translate(Vec3::new(1.0, 2.0, 3.0));
    let ribbon = DrawCall::optical_ribbon(ring, 0.25, [0.4, 0.5, 0.6], 0.8, 0.4);
    assert_eq!(ribbon.mesh, MeshId::HaloBand);
    assert_near(ribbon.model.cols[0][0], 1.0);
    assert_near(ribbon.model.cols[1][1], 1.0);
    assert_near(ribbon.model.cols[2][2], 0.25);
    assert_near(ribbon.model.cols[3][0], 1.0);
    assert_near(ribbon.model.cols[3][1], 2.0);
    assert_near(ribbon.model.cols[3][2], 3.0);
    assert_near(ribbon.hover_or_ratio, -0.25);
    assert!(ribbon.transparent);
    assert!(!ribbon.additive);
}

#[test]
fn draw_call_pools_shadows_and_clamped_gauges() {
    let pool = DrawCall::pool(Mat4::IDENTITY, [0.2, 0.8, 0.9], 0.7, 0.45);
    assert_eq!(pool.mesh, MeshId::Quad);
    assert_near(pool.mat_kind, 3.0);
    assert!(pool.transparent);
    assert!(pool.additive);
    assert_near(pool.sort_depth, 8.0);

    let sh_low = DrawCall::contact_shadow(Mat4::IDENTITY, -0.5);
    assert_eq!(sh_low.mesh, MeshId::Quad);
    assert_near(sh_low.mat_kind, 3.0);
    assert_near(sh_low.albedo.w, 0.0);
    assert_near(sh_low.emissive_strength, -1.0);
    assert!(sh_low.transparent);
    assert!(!sh_low.additive);
    assert_near(sh_low.sort_depth, 10.0);

    let sh_high = DrawCall::contact_shadow(Mat4::IDENTITY, 1.5);
    assert_near(sh_high.albedo.w, 0.9);

    let amb = DrawCall::ambient_shadow(Mat4::IDENTITY, 0.46);
    assert_near(amb.albedo.w, 0.46);
    assert_near(amb.emissive_strength, -2.0);
    assert_near(amb.sort_depth, 10.0);

    let ring_lo = DrawCall::countdown_ring(
        Mat4::IDENTITY,
        [0.1, 0.2, 0.3],
        [0.8, 0.9, 1.0],
        -0.25,
        1.1,
    );
    assert_eq!(ring_lo.mesh, MeshId::CountdownRing);
    assert_near(ring_lo.albedo.w, 0.95);
    assert_near(ring_lo.mat_kind, 4.0);
    assert_near(ring_lo.hover_or_ratio, 0.0);
    assert!(ring_lo.transparent);

    let gauge_hi = DrawCall::gauge_arc(
        Mat4::IDENTITY,
        [0.1, 0.2, 0.3],
        [0.8, 0.9, 1.0],
        1.75,
        1.1,
    );
    assert_eq!(gauge_hi.mesh, MeshId::GaugeArcRibbon);
    assert_near(gauge_hi.mat_kind, 4.0);
    assert_near(gauge_hi.hover_or_ratio, 1.0);

    let crown = DrawCall::crown(
        Mat4::IDENTITY,
        [0.1, 0.2, 0.3],
        [0.9, 0.4, 0.2],
        2.0,
        1.18,
    );
    assert_eq!(crown.mesh, MeshId::CapsuleCrown);
    assert_near(crown.albedo.w, 0.30);
    assert_near(crown.roughness, 0.12);
    assert_near(crown.mat_kind, 5.0);
    assert_near(crown.hover_or_ratio, 1.0);
    assert_near(crown.sort_depth, -1.5);
}

#[test]
fn draw_call_const_builders_and_scene_frame() {
    let dc = DrawCall::etched_glass(
        MeshId::LeftSweepRibbon,
        Mat4::IDENTITY,
        [0.2, 0.3, 0.4],
        0.5,
        [0.8, 0.8, 0.8],
        0.3,
    )
    .with_sort_bias(-3.25)
    .as_ribbon()
    .with_opacity(0.62)
    .with_hover(0.75)
    .with_cast_shadow(true)
    .with_emissive_tint([0.9, 0.2, 0.1], 1.7)
    .with_point_light([0.1, 0.8, 1.0], 2.5, 4.0);

    assert_near(dc.sort_depth, -3.25);
    assert_near(dc.metallic, 0.64);
    assert_near(dc.albedo.w, 0.62);
    assert_near(dc.hover_or_ratio, 0.75);
    assert!(dc.cast_shadow);
    assert_near(dc.emissive.x, 0.9);
    assert_near(dc.emissive_strength, 1.7);
    let (pl_col, pl_int, pl_rad) = dc.point_light.expect("point light should be set");
    assert_near(pl_col.y, 0.8);
    assert_near(pl_int, 2.5);
    assert_near(pl_rad, 4.0);

    let draws = [dc];
    let extras = [(MeshData::default(), dc)];
    let batches = [HudBatch {
        scissor: None,
        instances: Vec::new(),
    }];
    let frame = SceneFrame {
        width: 1280,
        height: 800,
        time_secs: 1.5,
        bg_mode: 0.0,
        floating: true,
        bg_yaw: 0.1,
        bg_pitch: -0.05,
        alert_mix: 0.25,
        cam_pos: Vec3::new(0.0, 1.0, 5.0),
        view_proj: Mat4::IDENTITY,
        draws: &draws,
        extra_meshes: &extras,
        hud_batches: &batches,
    };
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 800);
    assert!(frame.floating);
    assert_eq!(frame.draws.len(), 1);
    assert_eq!(frame.extra_meshes.len(), 1);
    assert_eq!(frame.hud_batches.len(), 1);
}
