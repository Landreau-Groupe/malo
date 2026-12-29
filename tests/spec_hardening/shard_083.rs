use malo_ui::engine::text::{FontStyle, TextEngine};

/// HARDENING-ID: shard_083-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/text.rs:206 TextEngine::line_metrics
#[test]
fn line_metrics_nan_px_size_must_return_finite_metrics() {
    let text = TextEngine::new();
    let metrics = text.line_metrics(FontStyle::Regular, f32::NAN);
    assert!(
        metrics.ascent.is_finite(),
        "line_metrics ascent propagated NaN: {}",
        metrics.ascent
    );
    assert!(
        metrics.cap_height.is_finite(),
        "line_metrics cap_height propagated NaN: {}",
        metrics.cap_height
    );
}

/// HARDENING-ID: shard_083-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/text.rs:220 TextEngine::glyph
#[test]
fn glyph_and_measure_nan_px_size_must_not_propagate_nan_or_force_full_atlas_dirty() {
    let mut text = TextEngine::new();
    let g = text.glyph(FontStyle::Regular, 'A', f32::NAN);
    assert!(
        g.advance.is_finite(),
        "glyph advance propagated NaN: {}",
        g.advance
    );
    assert!(
        g.offset_x.is_finite()
            && g.offset_y.is_finite()
            && g.width.is_finite()
            && g.height.is_finite()
            && g.uv.iter().all(|v| v.is_finite()),
        "glyph metrics propagated NaN: {g:?}"
    );
    let dirty = text.take_dirty_rows();
    assert_ne!(
        dirty,
        Some((0, text.atlas_size)),
        "single glyph('A', NaN) corrupted dirty bounds to trigger a full atlas upload"
    );
    let measured = text.measure("A", FontStyle::Regular, f32::NAN);
    assert!(
        measured.is_finite(),
        "measure propagated NaN: {measured}"
    );
}

/// HARDENING-ID: shard_083-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/text.rs:337 TextEngine::line_height
#[test]
fn line_height_non_finite_px_size_must_return_finite_value() {
    let text = TextEngine::new();
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let h = text.line_height(bad);
        assert!(
            h.is_finite(),
            "line_height({bad}) returned non-finite value {h}"
        );
    }
}

/// HARDENING-ID: shard_083-H04 | RISK: NaN | TARGET: crates/malo-ui/src/engine/text.rs:403 TextEngine::elide
#[test]
fn elide_nan_px_size_must_truncate_instead_of_appending_ellipsis_to_full_text() {
    let mut text = TextEngine::new();
    let input = "hello world";
    let out = text.elide(input, FontStyle::Regular, f32::NAN, 0.0);
    assert!(
        out.chars().count() < input.chars().count(),
        "elide with NaN px_size and max_width=0.0 failed to truncate: {out:?}"
    );
}

/// HARDENING-ID: shard_083-H05 | RISK: Overflow | TARGET: crates/malo-ui/src/engine/text.rs:349 TextEngine::wrap
#[test]
fn wrap_infinite_px_size_must_clamp_before_computing_min_wrap_width() {
    let mut text = TextEngine::new();
    let lines = text.wrap(
        "abcdefghij klmnopqrst uvwxyz0123",
        FontStyle::Regular,
        f32::INFINITY,
        50.0,
    );
    assert!(
        lines.len() > 1,
        "wrap with INFINITY px_size computed max_w=INFINITY and disabled wrapping: {lines:?}"
    );
}
