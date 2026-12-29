use malo_core::error::MaloError;
use malo_core::hex::sha256_hex;
use malo_core::init::{
    DetectedStack, HOOK_MARKER_BEGIN, HOOK_MARKER_END, HOOK_REL_PATH, InitProfile,
    MANIFEST_REL_PATH, MARKER_BEGIN, MARKER_END, RULES_REL_PATH, TargetKind, apply_init,
    apply_init_with, build_manifest_content, detect_stacks, ensure_no_symlinks_under, normalize_lf,
    plan_init, render_canonical_rules, render_pre_commit_hook, upsert_managed_block,
};

use crate::common::TestResult;

#[test]
fn target_kind_all_paths_labels_and_serde() -> TestResult {
    let all = TargetKind::all();
    assert_eq!(
        all,
        [
            TargetKind::Agents,
            TargetKind::Claude,
            TargetKind::Gemini,
            TargetKind::Cursor,
            TargetKind::Copilot,
        ]
    );
    assert_eq!(TargetKind::Agents.rel_path(), "AGENTS.md");
    assert_eq!(TargetKind::Claude.rel_path(), "CLAUDE.md");
    assert_eq!(TargetKind::Gemini.rel_path(), "GEMINI.md");
    assert_eq!(TargetKind::Cursor.rel_path(), ".cursor/rules/malo.mdc");
    assert_eq!(
        TargetKind::Copilot.rel_path(),
        ".github/copilot-instructions.md"
    );
    assert_eq!(
        TargetKind::Agents.label(),
        "AGENTS.md (standard ouvert / Antigravity / Codex)"
    );
    assert_eq!(TargetKind::Claude.label(), "CLAUDE.md (Claude Code)");
    assert_eq!(TargetKind::Gemini.label(), "GEMINI.md (Gemini CLI)");
    assert_eq!(TargetKind::Cursor.label(), ".cursor/rules/malo.mdc (Cursor)");
    assert_eq!(
        TargetKind::Copilot.label(),
        ".github/copilot-instructions.md (GitHub Copilot)"
    );

    assert_eq!(serde_json::to_string(&InitProfile::Standard)?, "\"standard\"");
    assert_eq!(serde_json::to_string(&InitProfile::Strict)?, "\"strict\"");
    assert_eq!(serde_json::to_string(&TargetKind::Agents)?, "\"agents\"");
    assert_eq!(serde_json::to_string(&TargetKind::Claude)?, "\"claude\"");
    assert_eq!(serde_json::to_string(&TargetKind::Gemini)?, "\"gemini\"");
    assert_eq!(serde_json::to_string(&TargetKind::Cursor)?, "\"cursor\"");
    assert_eq!(serde_json::to_string(&TargetKind::Copilot)?, "\"copilot\"");
    Ok(())
}

#[test]
fn detect_stacks_all_seven_and_negative_cases() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"demo\"\n")?;
    std::fs::write(tmp.path().join("package.json"), "{}\n")?;
    std::fs::write(tmp.path().join("pyproject.toml"), "[project]\nname = \"demo\"\n")?;
    std::fs::write(tmp.path().join("go.mod"), "module example.com/demo\n")?;
    std::fs::create_dir_all(tmp.path().join("subapp"))?;
    std::fs::write(tmp.path().join("subapp/hooks.py"), "app_name = 'subapp'\n")?;
    std::fs::write(tmp.path().join("docker-compose.override.YAML"), "services: {}\n")?;
    std::fs::create_dir_all(tmp.path().join(".github/workflows"))?;

    let stacks = detect_stacks(tmp.path());
    let summary: Vec<(&str, &str)> = stacks
        .iter()
        .map(|s| (s.name.as_str(), s.evidence.as_str()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("Rust / Cargo", "Cargo.toml"),
            ("Node.js / JavaScript", "package.json"),
            ("Python", "pyproject.toml"),
            ("Go", "go.mod"),
            ("Frappe / Bench", "hooks.py"),
            ("Docker Compose", "docker-compose*.yml"),
            ("GitHub Actions", ".github/workflows/"),
        ]
    );
    assert_eq!(
        stacks[0].verify_commands,
        vec![
            "cargo fmt --all -- --check",
            "cargo clippy --workspace --all-targets -- -D warnings",
            "cargo test --workspace",
        ]
    );

    let neg = tempfile::tempdir()?;
    std::fs::write(neg.path().join("docker-compose.yml.bak"), "services: {}\n")?;
    std::fs::write(neg.path().join("compose.yml"), "services: {}\n")?;
    std::fs::create_dir_all(neg.path().join("a/b"))?;
    std::fs::write(neg.path().join("a/b/hooks.py"), "# too deep\n")?;
    assert!(detect_stacks(neg.path()).is_empty());

    let root_hooks = tempfile::tempdir()?;
    std::fs::write(root_hooks.path().join("hooks.py"), "app_name = 'root'\n")?;
    assert_eq!(detect_stacks(root_hooks.path()).len(), 1);
    assert_eq!(detect_stacks(root_hooks.path())[0].name, "Frappe / Bench");
    Ok(())
}

#[test]
#[cfg(unix)]
fn detect_stacks_ignores_symlink_markers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let real_file = tmp.path().join("real.txt");
    std::fs::write(&real_file, "x")?;
    let real_dir = tmp.path().join("real_dir");
    std::fs::create_dir_all(&real_dir)?;
    std::fs::write(real_dir.join("hooks.py"), "app_name = 'x'\n")?;

    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join(".github"))?;
    std::os::unix::fs::symlink(&real_file, repo.join("Cargo.toml"))?;
    std::os::unix::fs::symlink(&real_dir, repo.join(".github/workflows"))?;
    std::os::unix::fs::symlink(&real_dir, repo.join("linked_app"))?;

    assert!(detect_stacks(&repo).is_empty());
    Ok(())
}

#[test]
fn normalize_lf_handles_crlf_cr_mixed_and_empty() {
    assert_eq!(normalize_lf(""), "");
    assert_eq!(normalize_lf("a\r\nb\rc\nd"), "a\nb\nc\nd");
    assert_eq!(normalize_lf("a\r\r\nb"), "a\n\nb");
    assert_eq!(normalize_lf("plain\n"), "plain\n");
}

#[test]
fn ensure_no_symlinks_under_validates_strict_relative_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    for bad in [
        "",
        "/etc/passwd",
        r"sub\file",
        "C:/foo",
        "a:b",
        "a\0b",
        "../escape",
        "a/../b",
    ] {
        let res = ensure_no_symlinks_under(tmp.path(), bad);
        assert!(
            matches!(res, Err(MaloError::InvalidPath { .. })),
            "expected InvalidPath for {bad:?}, got {res:?}"
        );
    }

    for ok in ["AGENTS.md", RULES_REL_PATH, "./AGENTS.md", "new/sub/file.md"] {
        ensure_no_symlinks_under(tmp.path(), ok)?;
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn ensure_no_symlinks_under_rejects_file_parent_and_broken_symlinks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let target = tmp.path().join("outside.txt");
    std::fs::write(&target, "data")?;
    let target_dir = tmp.path().join("outside_dir");
    std::fs::create_dir_all(&target_dir)?;

    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo)?;
    std::os::unix::fs::symlink(&target, repo.join("AGENTS.md"))?;
    std::os::unix::fs::symlink(&target_dir, repo.join(".malo"))?;
    std::os::unix::fs::symlink(tmp.path().join("missing"), repo.join("broken.md"))?;

    assert!(matches!(
        ensure_no_symlinks_under(&repo, "AGENTS.md"),
        Err(MaloError::SymlinkRejected(_))
    ));
    assert!(matches!(
        ensure_no_symlinks_under(&repo, RULES_REL_PATH),
        Err(MaloError::SymlinkRejected(_))
    ));
    assert!(matches!(
        ensure_no_symlinks_under(&repo, "broken.md"),
        Err(MaloError::SymlinkRejected(_))
    ));
    Ok(())
}

#[test]
fn upsert_managed_block_inserts_replaces_preserves_and_rejects_corrupted() -> TestResult {
    let from_empty = upsert_managed_block("", "  corps v1  \n", "AGENTS.md")?;
    assert_eq!(
        from_empty,
        format!("{MARKER_BEGIN}\ncorps v1\n{MARKER_END}\n")
    );

    let from_ws = upsert_managed_block("   \r\n\t ", "corps v1", "AGENTS.md")?;
    assert_eq!(from_ws, from_empty);

    let with_custom = upsert_managed_block("# Titre\r\nNote.\r\n\r\n", "v1", "AGENTS.md")?;
    assert_eq!(
        with_custom,
        format!("# Titre\nNote.\n\n{MARKER_BEGIN}\nv1\n{MARKER_END}\n")
    );

    let existing_wrapped = format!(
        "# Avant\r\n{MARKER_BEGIN}\r\nancien\r\n{MARKER_END}\r\n\r\n# Après"
    );
    let updated = upsert_managed_block(&existing_wrapped, "nouveau", "AGENTS.md")?;
    assert_eq!(
        updated,
        format!("# Avant\n{MARKER_BEGIN}\nnouveau\n{MARKER_END}\n\n# Après\n")
    );
    assert_eq!(
        upsert_managed_block(&updated, "nouveau", "AGENTS.md")?,
        updated
    );

    for bad in [
        format!("{MARKER_BEGIN}\nsans fin"),
        format!("sans début\n{MARKER_END}"),
        format!("{MARKER_BEGIN}\n{MARKER_BEGIN}\n{MARKER_END}"),
        format!("{MARKER_BEGIN}\n{MARKER_END}\n{MARKER_END}"),
        format!("{MARKER_END}\n{MARKER_BEGIN}"),
    ] {
        assert!(
            matches!(
                upsert_managed_block(&bad, "x", "AGENTS.md"),
                Err(MaloError::MarkerCorrupted { .. })
            ),
            "expected MarkerCorrupted for {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn render_canonical_rules_standard_vs_strict_and_stacks() {
    let std_empty = render_canonical_rules(InitProfile::Standard, &[]);
    assert!(std_empty.starts_with("# Règles de gouvernance déterministe — malo\n"));
    assert!(std_empty.contains("Profil actif : **standard**"));
    assert!(!std_empty.contains("Profil strict :"));
    assert!(std_empty.contains("- Aucune stack spécifique détectée automatiquement."));
    assert!(
        std_empty.ends_with("Source canonique : `.malo/rules.md` — vérifiable via `malo check`.")
    );
    assert!(!std_empty.ends_with('\n'));

    let stacks = vec![DetectedStack {
        name: "Rust / Cargo".to_owned(),
        evidence: "Cargo.toml".to_owned(),
        verify_commands: vec!["cargo test --workspace".to_owned()],
    }];
    let strict = render_canonical_rules(InitProfile::Strict, &stacks);
    assert!(strict.contains("Profil actif : **strict**"));
    assert!(strict.contains("Profil strict : toute modification de `malo.toml`"));
    assert!(strict.contains("Profil strict : exécuter `malo check --staged`"));
    assert!(strict.contains("- **Rust / Cargo** (`Cargo.toml`) :\n  - `cargo test --workspace`"));
}

#[test]
fn render_pre_commit_hook_creates_updates_and_rejects_early_exit() -> TestResult {
    let created = render_pre_commit_hook("")?;
    assert!(created.starts_with("#!/bin/sh\nset -e\n\n"));
    assert!(created.contains(HOOK_MARKER_BEGIN));
    assert!(created.contains(HOOK_MARKER_END));
    assert!(created.ends_with(&format!("{HOOK_MARKER_END}\n")));
    assert!(!created.contains("<!--"));
    assert!(!created.contains("-->"));
    assert_eq!(render_pre_commit_hook("  \r\n\t")?, created);
    assert_eq!(render_pre_commit_hook(&created)?, created);

    let with_custom = render_pre_commit_hook("#!/bin/sh\n# exit 0\necho ok\n")?;
    assert!(with_custom.starts_with(&format!("#!/bin/sh\n# exit 0\necho ok\n\n{HOOK_MARKER_BEGIN}\n")));

    for bad_exit in [
        "#!/bin/sh\nexit\n",
        "#!/bin/sh\nexit 0\n",
        "#!/bin/sh\nexit\t1\n",
        "#!/bin/sh\nexit; echo hi\n",
        "#!/bin/sh\ntrue && exit 0\n",
        "#!/bin/sh\nfalse || exit 1\n",
        "#!/bin/sh\nexec /bin/true\n",
        "#!/bin/sh\ntrue && exec /bin/true\n",
        "#!/bin/sh\necho hi; exec /bin/true\n",
    ] {
        assert!(
            matches!(render_pre_commit_hook(bad_exit), Err(MaloError::Config(_))),
            "expected Config error for {bad_exit:?}"
        );
    }

    assert!(matches!(
        render_pre_commit_hook("# malo:begin\nunclosed"),
        Err(MaloError::MarkerCorrupted { .. })
    ));
    assert!(matches!(
        render_pre_commit_hook("# malo:end\n# malo:begin"),
        Err(MaloError::MarkerCorrupted { .. })
    ));
    Ok(())
}

#[test]
fn build_manifest_content_sorts_normalizes_and_rejects_invalid_entries() -> TestResult {
    assert_eq!(build_manifest_content(&[])?, "");

    let entries = vec![
        ("b.md".to_owned(), "ligne1\r\nligne2\r".to_owned()),
        ("a.md".to_owned(), "ligne1\nligne2\n".to_owned()),
    ];
    let manifest = build_manifest_content(&entries)?;
    let expected_hash = sha256_hex(b"ligne1\nligne2\n");
    assert_eq!(
        manifest,
        format!("{expected_hash}  a.md\n{expected_hash}  b.md\n")
    );

    assert!(matches!(
        build_manifest_content(&[
            ("a.md".to_owned(), "1".to_owned()),
            ("a.md".to_owned(), "2".to_owned()),
        ]),
        Err(MaloError::Config(_))
    ));
    for bad_path in ["a\rb", "a\nb", "a  b", r"a\b"] {
        assert!(
            matches!(
                build_manifest_content(&[(bad_path.to_owned(), "x".to_owned())]),
                Err(MaloError::InvalidPath { .. })
            ),
            "expected InvalidPath for {bad_path:?}"
        );
    }
    Ok(())
}

#[test]
fn plan_init_cursor_frontmatter_and_malo_toml_sealing_excludes_hook() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"demo\"\n")?;
    std::fs::write(tmp.path().join("malo.toml"), "[guard]\n")?;
    std::fs::create_dir_all(tmp.path().join(".git/hooks"))?;

    let plan = plan_init(
        tmp.path(),
        &[TargetKind::Cursor, TargetKind::Agents],
        InitProfile::Standard,
        true,
    )?;
    assert_eq!(plan.repo_root, tmp.path());
    assert_eq!(plan.profile, InitProfile::Standard);
    assert!(plan.install_hook);
    assert_eq!(plan.manifest_entries, 4);

    let paths: Vec<&str> = plan.writes.iter().map(|w| w.rel_path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            RULES_REL_PATH,
            ".cursor/rules/malo.mdc",
            "AGENTS.md",
            HOOK_REL_PATH,
            MANIFEST_REL_PATH,
        ]
    );
    assert!(plan.writes.iter().all(|w| w.action == "create"));
    assert!(plan.writes[1].content.starts_with(
        "---\ndescription: Gouvernance déterministe malo\nalwaysApply: true\n---\n\n"
    ));

    let manifest = &plan.writes[4].content;
    assert!(manifest.contains("  malo.toml\n"));
    assert!(!manifest.contains(HOOK_REL_PATH));
    assert!(manifest.contains(&format!("{}  malo.toml\n", sha256_hex(b"[guard]\n"))));

    apply_init(&plan)?;
    let plan2 = plan_init(
        tmp.path(),
        &[TargetKind::Cursor, TargetKind::Agents],
        InitProfile::Standard,
        true,
    )?;
    assert!(plan2.writes.iter().all(|w| w.action == "update"));

    // Existing non-empty Cursor file without frontmatter does not get frontmatter prepended.
    let cursor_plain = tmp.path().join(".cursor/rules/malo.mdc");
    std::fs::write(&cursor_plain, "# Custom Cursor rules\n")?;
    let plan3 = plan_init(tmp.path(), &[TargetKind::Cursor], InitProfile::Standard, false)?;
    assert!(plan3.writes[1].content.starts_with("# Custom Cursor rules\n\n"));
    Ok(())
}

#[test]
fn plan_init_empty_targets_and_worktree_git_file() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::write(tmp.path().join(".git"), "gitdir: ../real/.git/worktrees/w\n")?;

    let plan = plan_init(tmp.path(), &[], InitProfile::Standard, true)?;
    assert!(plan.install_hook);
    assert_eq!(plan.manifest_entries, 1);
    let paths: Vec<&str> = plan.writes.iter().map(|w| w.rel_path.as_str()).collect();
    assert_eq!(paths, vec![RULES_REL_PATH, MANIFEST_REL_PATH]);
    Ok(())
}

#[test]
fn plan_init_rejects_missing_root_blocked_parents_oversized_and_bad_utf8() -> TestResult {
    let tmp = tempfile::tempdir()?;
    assert!(matches!(
        plan_init(
            &tmp.path().join("missing"),
            &[TargetKind::Agents],
            InitProfile::Standard,
            false
        ),
        Err(MaloError::InvalidPath { .. })
    ));

    let file_root = tmp.path().join("not_a_dir");
    std::fs::write(&file_root, "x")?;
    assert!(matches!(
        plan_init(&file_root, &[TargetKind::Agents], InitProfile::Standard, false),
        Err(MaloError::InvalidPath { .. })
    ));

    for (blocker, targets) in [
        (".malo", vec![TargetKind::Agents]),
        (".cursor", vec![TargetKind::Cursor]),
        (".github", vec![TargetKind::Copilot]),
    ] {
        let r = tempfile::tempdir()?;
        std::fs::write(r.path().join(blocker), "block")?;
        assert!(
            matches!(
                plan_init(r.path(), &targets, InitProfile::Standard, false),
                Err(MaloError::InvalidPath { .. })
            ),
            "expected InvalidPath when {blocker} is a file"
        );
    }

    let big = tempfile::tempdir()?;
    std::fs::write(big.path().join("AGENTS.md"), vec![b'a'; 1_048_577])?;
    assert!(matches!(
        plan_init(big.path(), &[TargetKind::Agents], InitProfile::Standard, false),
        Err(MaloError::InvalidPath { .. })
    ));

    let dir_target = tempfile::tempdir()?;
    std::fs::create_dir_all(dir_target.path().join("AGENTS.md"))?;
    assert!(matches!(
        plan_init(
            dir_target.path(),
            &[TargetKind::Agents],
            InitProfile::Standard,
            false
        ),
        Err(MaloError::InvalidPath { .. })
    ));

    let bad_utf8 = tempfile::tempdir()?;
    std::fs::write(bad_utf8.path().join("AGENTS.md"), [0xff_u8, 0xfe_u8])?;
    assert!(matches!(
        plan_init(
            bad_utf8.path(),
            &[TargetKind::Agents],
            InitProfile::Standard,
            false
        ),
        Err(MaloError::Io { .. })
    ));

    let big_cfg = tempfile::tempdir()?;
    std::fs::write(big_cfg.path().join("malo.toml"), vec![b'#'; 1_048_577])?;
    assert!(matches!(
        plan_init(big_cfg.path(), &[], InitProfile::Standard, false),
        Err(MaloError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn plan_init_symlink_edge_cases_for_malo_toml_and_git() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // Broken symlink malo.toml is rejected.
    let r1 = tmp.path().join("r1");
    std::fs::create_dir_all(&r1)?;
    std::os::unix::fs::symlink(tmp.path().join("nope"), r1.join("malo.toml"))?;
    assert!(matches!(
        plan_init(&r1, &[], InitProfile::Standard, false),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Symlink .git/hooks is rejected when install_hook is true.
    let outside_hooks = tmp.path().join("outside_hooks");
    std::fs::create_dir_all(&outside_hooks)?;
    let r2 = tmp.path().join("r2");
    std::fs::create_dir_all(r2.join(".git"))?;
    std::os::unix::fs::symlink(&outside_hooks, r2.join(".git/hooks"))?;
    assert!(matches!(
        plan_init(&r2, &[], InitProfile::Standard, true),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Symlink .git/hooks/pre-commit is rejected when install_hook is true.
    let outside_hook = tmp.path().join("outside_pre_commit");
    std::fs::write(&outside_hook, "#!/bin/sh\n")?;
    let r3 = tmp.path().join("r3");
    std::fs::create_dir_all(r3.join(".git/hooks"))?;
    std::os::unix::fs::symlink(&outside_hook, r3.join(".git/hooks/pre-commit"))?;
    assert!(matches!(
        plan_init(&r3, &[], InitProfile::Standard, true),
        Err(MaloError::SymlinkRejected(_))
    ));

    // Symlink .git itself is silently skipped (current behavior).
    let real_git = tmp.path().join("real_git");
    std::fs::create_dir_all(&real_git)?;
    let r4 = tmp.path().join("r4");
    std::fs::create_dir_all(&r4)?;
    std::os::unix::fs::symlink(&real_git, r4.join(".git"))?;
    let plan = plan_init(&r4, &[], InitProfile::Standard, true)?;
    assert!(plan.install_hook);
    assert!(!plan.writes.iter().any(|w| w.rel_path == HOOK_REL_PATH));
    Ok(())
}

#[test]
#[cfg(unix)]
fn apply_init_sets_private_modes_and_leaves_no_tmp_files() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    std::fs::create_dir_all(tmp.path().join(".git/hooks"))?;
    let plan = plan_init(tmp.path(), &[TargetKind::Agents], InitProfile::Standard, true)?;
    apply_init(&plan)?;

    for rel in [RULES_REL_PATH, "AGENTS.md", MANIFEST_REL_PATH] {
        let mode = std::fs::symlink_metadata(tmp.path().join(rel))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "unexpected mode for {rel}: {mode:o}");
    }
    let hook_mode = std::fs::symlink_metadata(tmp.path().join(HOOK_REL_PATH))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(hook_mode, 0o700);

    for dir in [
        tmp.path().to_path_buf(),
        tmp.path().join(".malo"),
        tmp.path().join(".git/hooks"),
    ] {
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "leftover tmp file: {name}");
        }
    }
    Ok(())
}

#[test]
fn apply_init_with_sets_executable_only_for_hook_and_stops_on_error() -> TestResult {
    let tmp = tempfile::tempdir()?;
    std::fs::create_dir_all(tmp.path().join(".git/hooks"))?;
    let plan = plan_init(tmp.path(), &[TargetKind::Agents], InitProfile::Standard, true)?;

    let mut calls = Vec::new();
    apply_init_with(&plan, |path, _content, executable| {
        calls.push((path.to_path_buf(), executable));
        Ok(())
    })?;
    let expected: Vec<(std::path::PathBuf, bool)> = vec![
        (tmp.path().join(RULES_REL_PATH), false),
        (tmp.path().join("AGENTS.md"), false),
        (tmp.path().join(HOOK_REL_PATH), true),
        (tmp.path().join(MANIFEST_REL_PATH), false),
    ];
    assert_eq!(calls, expected);

    let mut count = 0usize;
    let res = apply_init_with(&plan, |_path, _content, _executable| {
        count += 1;
        if count == 2 {
            return Err(MaloError::Config("simulated failure".to_owned()));
        }
        Ok(())
    });
    assert!(res.is_err());
    assert_eq!(count, 2);
    Ok(())
}
