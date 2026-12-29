use malo_ui::backend::{HostView, MaloBackend};
use malo_ui::engine::renderer::MeshId;
use malo_ui::scene_main::{Domain, MainScene};

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1168 | When snap.hosts is empty (unconfigured or filtered out by ssh_search), build_3d renders 3 placeholder SSH capsules ("dev", "staging", "prod") and registers clickable ssh_node_hits on Domain::Ssh and Domain::Grants | Should empty or filtered SSH host lists omit the 3 synthetic placeholder 3D nodes instead of exposing clickable phantom aliases?
#[test]
#[ignore = "QUARANTINE_PREPROD: empty or filtered snap.hosts still renders and registers clickable placeholder dev/staging/prod 3D SSH nodes"]
fn empty_or_filtered_hosts_omit_phantom_ssh_nodes() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    scene.snap.hosts.clear();

    let (draws, extras, _) = scene.build_3d(0.5, 1280.0, 800.0);
    let capsules = draws.iter().filter(|d| d.mesh == MeshId::SshCapsule).count();
    assert_eq!(capsules, 0);
    assert!(extras.is_empty());
}

/// QUARANTINE: crates/malo-ui/src/scene_main.rs:1179 | build_3d silently truncates snap.hosts with .take(6) so hosts beyond index 5 have no 3D capsule or clickable node | Should the 3D SSH constellation expose a visual overflow indicator or pagination when more than 6 hosts are configured?
#[test]
#[ignore = "QUARANTINE_PREPROD: SSH constellation silently caps rendered and clickable 3D nodes at 6 hosts"]
fn more_than_six_hosts_are_represented_in_3d_constellation() {
    let mut scene = MainScene::new(MaloBackend::synthetic_demo());
    scene.switch_domain(Domain::Ssh);
    scene.snap.hosts = (0..8_usize)
        .map(|i| HostView {
            index: i,
            alias: format!("host-{i}"),
            environment: "dev".to_owned(),
            ..HostView::default()
        })
        .collect();

    let (draws, _, _) = scene.build_3d(0.5, 1280.0, 800.0);
    let capsules = draws.iter().filter(|d| d.mesh == MeshId::SshCapsule).count();
    assert_eq!(capsules, 8);
}
