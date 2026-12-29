use malo_ui::backend::{HostView, MaloBackend};
use malo_ui::engine::math::hex_linear;
use malo_ui::engine::renderer::{DrawCall, MeshId};
use malo_ui::scene_main::{Domain, MainScene};

fn assert_rgb_close(actual: [f32; 3], expected: [f32; 3], label: &str) {
    for (i, (a, e)) in actual.into_iter().zip(expected).enumerate() {
        assert!(
            (a - e).abs() < 1.0e-5,
            "{label} channel {i}: expected {e}, got {a}"
        );
    }
}

fn by_mesh(draws: &[DrawCall], mesh: MeshId) -> Vec<&DrawCall> {
    draws.iter().filter(|d| d.mesh == mesh).collect()
}

#[test]
fn chamber_and_alert_mode_tint_scene_consistently() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.snap.alert_mode = false;
    let (draws_ok, _, _) = scene.build_3d(1.0, 1280.0, 800.0);

    let floors = by_mesh(&draws_ok, MeshId::ChamberFloor);
    assert_eq!(floors.len(), 1);
    assert!((floors[0].mat_kind - 7.0).abs() < 1.0e-6);
    assert!(!floors[0].cast_shadow);
    assert!((floors[0].roughness - 0.22).abs() < 1.0e-6);
    assert_rgb_close(
        [floors[0].albedo.x, floors[0].albedo.y, floors[0].albedo.z],
        hex_linear(0x1D2C3D),
        "floor",
    );

    let oculi = by_mesh(&draws_ok, MeshId::ChamberOculus);
    assert_eq!(oculi.len(), 1);
    assert!(!oculi[0].cast_shadow);
    assert!((oculi[0].emissive_strength - 0.68).abs() < 1.0e-6);
    assert_rgb_close(
        [oculi[0].albedo.x, oculi[0].albedo.y, oculi[0].albedo.z],
        hex_linear(0x8EACC4),
        "oculus calm",
    );

    let coves_ok: Vec<&DrawCall> = draws_ok
        .iter()
        .filter(|d| d.mesh == MeshId::HaloBand && (d.sort_depth - 20.0).abs() < 1.0e-5)
        .collect();
    assert_eq!(coves_ok.len(), 2);
    assert!((coves_ok[0].emissive_strength - 0.34).abs() < 1.0e-6);
    assert!((coves_ok[1].emissive_strength - 0.26).abs() < 1.0e-6);
    assert_rgb_close(
        [
            coves_ok[0].albedo.x,
            coves_ok[0].albedo.y,
            coves_ok[0].albedo.z,
        ],
        hex_linear(0x8FC2E2),
        "cove calm",
    );

    let cones_ok = by_mesh(&draws_ok, MeshId::VolumetricCone);
    assert_eq!(cones_ok.len(), 2);
    assert!((cones_ok[0].emissive_strength - 0.40).abs() < 1.0e-6);
    assert!((cones_ok[0].albedo.w - 0.36).abs() < 1.0e-6);
    assert!((cones_ok[1].emissive_strength - 0.34).abs() < 1.0e-6);
    assert!((cones_ok[1].albedo.w - 0.30).abs() < 1.0e-6);
    assert_rgb_close(
        [
            cones_ok[0].albedo.x,
            cones_ok[0].albedo.y,
            cones_ok[0].albedo.z,
        ],
        hex_linear(0xB8E4FF),
        "cone calm",
    );

    let glass_ok = by_mesh(&draws_ok, MeshId::ShieldGlass);
    assert_eq!(glass_ok.len(), 1);
    assert!(glass_ok[0].two_pass_glass);
    assert_rgb_close(
        [
            glass_ok[0].albedo.x,
            glass_ok[0].albedo.y,
            glass_ok[0].albedo.z,
        ],
        hex_linear(0x21507A),
        "shield glass calm",
    );
    assert_rgb_close(
        glass_ok[0].emissive.to_array(),
        hex_linear(0xE2F7FF),
        "shield glass rim calm",
    );

    let chev_ok = by_mesh(&draws_ok, MeshId::ShieldChevron);
    assert_eq!(chev_ok.len(), 1);
    assert_rgb_close(
        [
            chev_ok[0].albedo.x,
            chev_ok[0].albedo.y,
            chev_ok[0].albedo.z,
        ],
        hex_linear(0x9FCBE6),
        "chevron calm",
    );
    assert_rgb_close(
        chev_ok[0].emissive.to_array(),
        hex_linear(0xE2F7FF),
        "chevron emissive calm",
    );

    scene.snap.alert_mode = true;
    let (draws_alert, _, _) = scene.build_3d(1.0, 1280.0, 800.0);

    let oculi_alert = by_mesh(&draws_alert, MeshId::ChamberOculus);
    assert_rgb_close(
        [
            oculi_alert[0].albedo.x,
            oculi_alert[0].albedo.y,
            oculi_alert[0].albedo.z,
        ],
        hex_linear(0xC69EA0),
        "oculus alert",
    );
    let coves_alert: Vec<&DrawCall> = draws_alert
        .iter()
        .filter(|d| d.mesh == MeshId::HaloBand && (d.sort_depth - 20.0).abs() < 1.0e-5)
        .collect();
    assert_rgb_close(
        [
            coves_alert[0].albedo.x,
            coves_alert[0].albedo.y,
            coves_alert[0].albedo.z,
        ],
        hex_linear(0xD98A84),
        "cove alert",
    );
    let cones_alert = by_mesh(&draws_alert, MeshId::VolumetricCone);
    assert_rgb_close(
        [
            cones_alert[0].albedo.x,
            cones_alert[0].albedo.y,
            cones_alert[0].albedo.z,
        ],
        hex_linear(0xFF9088),
        "cone alert",
    );
    let glass_alert = by_mesh(&draws_alert, MeshId::ShieldGlass);
    assert_rgb_close(
        [
            glass_alert[0].albedo.x,
            glass_alert[0].albedo.y,
            glass_alert[0].albedo.z,
        ],
        hex_linear(0x52202A),
        "shield glass alert",
    );
    assert_rgb_close(
        glass_alert[0].emissive.to_array(),
        hex_linear(0xE9695E),
        "shield glass rim alert",
    );
    let chev_alert = by_mesh(&draws_alert, MeshId::ShieldChevron);
    assert_rgb_close(
        [
            chev_alert[0].albedo.x,
            chev_alert[0].albedo.y,
            chev_alert[0].albedo.z,
        ],
        hex_linear(0xD79A96),
        "chevron alert",
    );
    assert_rgb_close(
        chev_alert[0].emissive.to_array(),
        hex_linear(0xE9695E),
        "chevron emissive alert",
    );

    scene.switch_domain(Domain::Gov);
    let (draws_gov, _, _) = scene.build_3d(1.0, 1280.0, 800.0);
    let cones_gov = by_mesh(&draws_gov, MeshId::VolumetricCone);
    assert_eq!(cones_gov.len(), 2);
    assert!((cones_gov[0].emissive_strength - 0.28).abs() < 1.0e-6);
    assert!((cones_gov[0].albedo.w - 0.24).abs() < 1.0e-6);
    assert!((cones_gov[1].emissive_strength - 0.20).abs() < 1.0e-6);
    assert!((cones_gov[1].albedo.w - 0.18).abs() < 1.0e-6);
}

#[test]
fn shield_protection_ribbons_reflect_security_level_and_system_shield() {
    let cases: [(u8, &'static str, [bool; 3]); 6] = [
        (0, "inactive", [true, false, false]),
        (1, "inactive", [true, false, false]),
        (2, "inactive", [true, true, false]),
        (3, "inactive", [true, true, true]),
        (255, "inactive", [true, true, true]),
        (1, "active", [true, false, true]),
    ];

    for (level, shield_state, expected_lit) in cases {
        let mut scene = MainScene::new(MaloBackend::synthetic_demo());
        scene.switch_domain(Domain::Settings);
        scene.snap.alert_mode = false;
        scene.snap.security_level = level;
        scene.snap.system_shield_state = shield_state;

        let (draws, _, _) = scene.build_3d(0.5, 1280.0, 800.0);
        let ribbons: Vec<&DrawCall> = draws
            .iter()
            .filter(|d| d.mesh == MeshId::HaloBand && d.sort_depth < 1.0)
            .collect();
        assert_eq!(ribbons.len(), 6, "level={level} state={shield_state}");

        let (pairs, rem) = ribbons.as_chunks::<2>();
        assert!(rem.is_empty());
        for (idx, (&[veil, core], &lit)) in pairs.iter().zip(&expected_lit).enumerate() {
            assert!((veil.emissive_strength - 0.62).abs() < 1.0e-6);
            assert!((core.emissive_strength - 0.95).abs() < 1.0e-6);
            let exp_veil_a = if lit { 0.36 } else { 0.18 };
            let exp_core_a = if lit { 0.62 } else { 0.16 };
            assert!(
                (veil.albedo.w - exp_veil_a).abs() < 1.0e-6,
                "level={level} state={shield_state} ribbon={idx}"
            );
            assert!(
                (core.albedo.w - exp_core_a).abs() < 1.0e-6,
                "level={level} state={shield_state} ribbon={idx}"
            );
            let exp_rgb = if lit {
                hex_linear(0x67D9F4)
            } else {
                hex_linear(0x3B5670)
            };
            assert_rgb_close(
                [veil.albedo.x, veil.albedo.y, veil.albedo.z],
                exp_rgb,
                "shield ribbon tint",
            );
        }

        let dust = by_mesh(&draws, MeshId::AuraSphere);
        assert_eq!(dust.len(), 20);
    }
}

#[test]
fn files_wing_visibility_and_home_sweep_ribbon() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let (home_draws, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    assert_eq!(by_mesh(&home_draws, MeshId::LeftSweepRibbon).len(), 1);
    assert_eq!(by_mesh(&home_draws, MeshId::LeftSweepRailTop).len(), 1);
    assert_eq!(by_mesh(&home_draws, MeshId::LeftSweepRailBot).len(), 1);
    assert_eq!(by_mesh(&home_draws, MeshId::MembraneClamp).len(), 1);
    let home_plates = by_mesh(&home_draws, MeshId::GlassMembrane);
    assert_eq!(home_plates.len(), 3);
    assert!((home_plates[0].roughness - 0.20).abs() < 1.0e-6);
    assert!((home_plates[1].roughness - 0.20).abs() < 1.0e-6);
    assert!((home_plates[2].roughness - 0.16).abs() < 1.0e-6);

    scene.switch_domain(Domain::Files);
    let (files_draws, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    assert_eq!(by_mesh(&files_draws, MeshId::LeftSweepRibbon).len(), 0);
    assert_eq!(by_mesh(&files_draws, MeshId::LeftSweepRailTop).len(), 0);
    assert_eq!(by_mesh(&files_draws, MeshId::LeftSweepRailBot).len(), 0);
    assert_eq!(by_mesh(&files_draws, MeshId::MembraneClamp).len(), 1);
    assert_eq!(by_mesh(&files_draws, MeshId::GlassMembrane).len(), 3);

    scene.switch_domain(Domain::Vault);
    let (vault_draws, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    assert_eq!(by_mesh(&vault_draws, MeshId::GlassMembrane).len(), 0);
    assert_eq!(by_mesh(&vault_draws, MeshId::MembraneClamp).len(), 0);
    assert_eq!(by_mesh(&vault_draws, MeshId::LeftSweepRibbon).len(), 0);
}

#[test]
fn vault_orb_caps_and_extra_shards_scale_bounded() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Vault);

    let (closed_draws, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    assert_eq!(by_mesh(&closed_draws, MeshId::VaultPetal).len(), 6);
    assert_eq!(by_mesh(&closed_draws, MeshId::VaultPetalLiner).len(), 6);
    assert_eq!(by_mesh(&closed_draws, MeshId::VaultHingeRing).len(), 2);
    assert_eq!(by_mesh(&closed_draws, MeshId::VaultPolarCap).len(), 2);

    for _ in 0..80 {
        scene.tick(0.05);
    }
    let (open_draws, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    assert_eq!(by_mesh(&open_draws, MeshId::VaultPetal).len(), 6);
    assert_eq!(by_mesh(&open_draws, MeshId::VaultPetalLiner).len(), 6);
    assert_eq!(by_mesh(&open_draws, MeshId::VaultHingeRing).len(), 2);
    assert_eq!(by_mesh(&open_draws, MeshId::VaultPolarCap).len(), 0);

    for (vault_count, expected_shards) in [(0, 1), (1, 1), (3, 3), (5, 5), (usize::MAX, 5)] {
        scene.snap.vault_count = vault_count;
        let (draws, _, _) = scene.build_3d(0.5, 1280.0, 800.0);
        let shards = by_mesh(&draws, MeshId::SecretShard);
        assert_eq!(shards.len(), expected_shards, "vault_count={vault_count}");
        assert!(shards[0].point_light.is_some());
        for extra in &shards[1..] {
            assert!(extra.point_light.is_none());
        }
    }
}

#[test]
fn ssh_constellation_node_cap_env_colors_and_selection() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    let (draws, extras, _) = scene.build_3d(0.5, 1280.0, 800.0);

    let capsules = by_mesh(&draws, MeshId::SshCapsule);
    let lids = by_mesh(&draws, MeshId::SshLid);
    let bubbles = by_mesh(&draws, MeshId::Sphere);
    assert_eq!(capsules.len(), 3);
    assert_eq!(lids.len(), 3);
    assert_eq!(bubbles.len(), 3);
    assert_eq!(by_mesh(&draws, MeshId::ProdShieldGlass).len(), 1);
    assert_eq!(extras.len(), 6);

    for cap in &capsules {
        assert!((cap.hover_or_ratio - 2.0).abs() < 1.0e-6);
    }
    assert_rgb_close(
        [
            capsules[0].albedo.x,
            capsules[0].albedo.y,
            capsules[0].albedo.z,
        ],
        hex_linear(0xDCE8F4),
        "dev capsule albedo",
    );
    assert_rgb_close(
        [
            capsules[2].albedo.x,
            capsules[2].albedo.y,
            capsules[2].albedo.z,
        ],
        hex_linear(0xA8969C),
        "prod capsule albedo",
    );
    assert_rgb_close(
        lids[0].emissive.to_array(),
        hex_linear(0x67D9F4),
        "dev lid color",
    );
    assert_rgb_close(
        lids[1].emissive.to_array(),
        hex_linear(0xF2B86B),
        "staging lid color",
    );
    assert_rgb_close(
        lids[2].emissive.to_array(),
        hex_linear(0xE9695E),
        "prod lid color",
    );
    assert!((lids[0].emissive_strength - 1.05).abs() < 1.0e-6);
    assert!((bubbles[0].emissive_strength - 0.42).abs() < 1.0e-6);

    scene.select_ssh_host_by_alias("dev");
    let (sel_draws, _, _) = scene.build_3d(0.5, 1280.0, 800.0);
    let sel_lids = by_mesh(&sel_draws, MeshId::SshLid);
    let sel_bubbles = by_mesh(&sel_draws, MeshId::Sphere);
    assert!((sel_lids[0].emissive_strength - 1.18).abs() < 1.0e-6);
    assert!((sel_bubbles[0].emissive_strength - 0.78).abs() < 1.0e-6);
    assert_rgb_close(
        sel_bubbles[0].emissive.to_array(),
        hex_linear(0xE2F7FF),
        "selected bubble rim",
    );

    scene.snap.hosts = (0..8_usize)
        .map(|i| HostView {
            index: i,
            alias: format!("host-{i}"),
            environment: "dev".to_owned(),
            ..HostView::default()
        })
        .collect();
    let (many_draws, many_extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
    assert_eq!(by_mesh(&many_draws, MeshId::SshCapsule).len(), 6);
    assert_eq!(many_extras.len(), 15);

    scene.snap.hosts.truncate(1);
    let (one_draws, one_extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
    assert_eq!(by_mesh(&one_draws, MeshId::SshCapsule).len(), 1);
    assert!(one_extras.is_empty());

    scene.snap.hosts.clear();
    let (empty_draws, empty_extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
    assert_eq!(by_mesh(&empty_draws, MeshId::SshCapsule).len(), 3);
    assert_eq!(by_mesh(&empty_draws, MeshId::ProdShieldGlass).len(), 1);
    assert_eq!(empty_extras.len(), 6);
}

#[test]
fn exploded_view_offsets_shield_frame_and_chevron() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    let (before, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    let frame_z_before = by_mesh(&before, MeshId::ShieldFrame)[0].model.cols[3][2];
    let glass_z_before = by_mesh(&before, MeshId::ShieldGlass)[0].model.cols[3][2];
    let chev_z_before = by_mesh(&before, MeshId::ShieldChevron)[0].model.cols[3][2];

    scene.exploded = true;
    for _ in 0..80 {
        scene.tick(0.05);
    }
    let (after, _, _) = scene.build_3d(0.0, 1280.0, 800.0);
    let frame_z_after = by_mesh(&after, MeshId::ShieldFrame)[0].model.cols[3][2];
    let glass_z_after = by_mesh(&after, MeshId::ShieldGlass)[0].model.cols[3][2];
    let chev_z_after = by_mesh(&after, MeshId::ShieldChevron)[0].model.cols[3][2];

    assert!(frame_z_after < frame_z_before - 0.40);
    assert!(chev_z_after > chev_z_before + 0.50);
    assert!((glass_z_after - glass_z_before).abs() < 1.0e-5);
}

#[test]
fn ssh_constellation_hidden_outside_home_ssh_grants() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    for dom in [
        Domain::Files,
        Domain::Vault,
        Domain::Gov,
        Domain::Audit,
        Domain::Settings,
    ] {
        scene.switch_domain(dom);
        let (draws, extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
        assert!(by_mesh(&draws, MeshId::SshCapsule).is_empty(), "{dom:?}");
        assert!(extras.is_empty(), "{dom:?}");
        scene.update_hover_3d(640.0, 400.0);
        assert!(scene.hover_ssh_alias.is_none());
    }

    scene.switch_domain(Domain::Grants);
    let (draws, extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
    assert_eq!(by_mesh(&draws, MeshId::SshCapsule).len(), 3);
    assert_eq!(extras.len(), 6);
}

#[test]
fn build_3d_handles_degenerate_viewport_dimensions_without_panic_or_nan() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    for dom in [Domain::Home, Domain::Ssh] {
        scene.switch_domain(dom);
        for (t, w, h) in [(0.0, 0.0, 0.0), (1.0, -100.0, -50.0), (1.0, 1.0, 1.0)] {
            let (draws, _, vp) = scene.build_3d(t, w, h);
            assert!(draws.len() < 768);
            for col in vp.cols {
                for v in col {
                    assert!(v.is_finite(), "non-finite vp entry for {dom:?} {w}x{h}");
                }
            }
            for d in &draws {
                for col in d.model.cols {
                    for v in col {
                        assert!(v.is_finite(), "non-finite model entry for {dom:?} {w}x{h}");
                    }
                }
            }
        }
    }
}
