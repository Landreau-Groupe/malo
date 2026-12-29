use malo_ui::engine::text::{FontStyle, TextEngine};

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:395 | Whitespace-only paragraphs (e.g. "a\n \nb") are dropped completely by wrap() while empty paragraphs ("a\n\nb") are preserved as "" | Should wrap() preserve whitespace-only lines as empty strings?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether wrap() should preserve or drop whitespace-only paragraphs"]
fn q01_whitespace_only_paragraph_dropped_by_wrap() {
    let mut text = TextEngine::new();
    let lines = text.wrap("a\n \nb", FontStyle::Regular, 14.0, 200.0);
    assert_eq!(lines, vec!["a", "", "b"]);
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:351 | wrap() splits only on '\n', leaving trailing '\r' from CRLF input inside line strings | Should wrap() normalize "\r\n" to "\n" or leave line-ending normalization to callers?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm CRLF normalization responsibility for TextEngine::wrap"]
fn q02_crlf_carriage_return_preserved_by_wrap() {
    let mut text = TextEngine::new();
    let lines = text.wrap("a\r\nb", FontStyle::Regular, 14.0, 200.0);
    assert!(!lines[0].contains('\r'));
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:97 | TextEngine::atlas_size is a public mutable field even though the backing atlas Vec is fixed at 2048x2048 | Should atlas_size be encapsulated behind a getter to prevent invariant desync?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether public mutability of TextEngine::atlas_size is intentional"]
fn q03_atlas_size_field_is_publicly_mutable() {
    let mut text = TextEngine::new();
    let orig = text.atlas_size;
    text.atlas_size = orig;
    assert_eq!(text.atlas_bytes().len(), (orig * orig) as usize);
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:282 | When the 2048x2048 atlas fills up mid-frame, atlas.fill(0) and cache.clear() overwrite glyphs whose UVs may already be emitted for the current frame | Should mid-frame atlas overflow defer reset or grow instead of clearing in place?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm mid-frame glyph atlas eviction policy vs deferring/growing"]
fn q04_mid_frame_atlas_reset_invalidates_prior_uvs() {
    let mut text = TextEngine::new();
    let first = text.glyph(FontStyle::Regular, 'A', 96.0);
    if first.width == 0.0 {
        return;
    }
    let snapshot = text.atlas_bytes().to_vec();
    for style in [FontStyle::Regular, FontStyle::Bold, FontStyle::Mono] {
        for ch in '!'..='~' {
            let _ = text.glyph(style, ch, 96.0);
        }
    }
    let size = text.atlas_size as usize;
    let x0 = (first.uv[0] * size as f32).round() as usize;
    let y0 = (first.uv[1] * size as f32).round() as usize;
    let x1 = (first.uv[2] * size as f32).round() as usize;
    let y1 = (first.uv[3] * size as f32).round() as usize;
    for y in y0..y1 {
        let row = y * size;
        assert_eq!(
            &text.atlas_bytes()[row + x0..row + x1],
            &snapshot[row + x0..row + x1]
        );
    }
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:250 | Non-outlined glyphs are cached in self.cache without consuming atlas space and therefore bypass the atlas-full cache eviction | Should TextEngine::cache enforce an explicit entry cap?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether non-outlined glyph cache entries need an explicit cap"]
fn q05_non_outlined_glyphs_bypass_atlas_cache_eviction() {
    let mut text = TextEngine::new();
    let space = text.glyph(FontStyle::Regular, ' ', 14.0);
    assert_eq!(space.width.to_bits(), 0.0_f32.to_bits());
    assert_eq!(text.take_dirty_rows(), None);
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:128 | TextEngine::new() probes only hardcoded OS font paths and silently falls back to geometric metrics when none are present | Is silent fallback without fontconfig or env override the intended contract?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether fontless fallback vs fontconfig discovery is intended"]
fn q06_hardcoded_os_font_paths_with_geometric_fallback() {
    let mut text = TextEngine::new();
    let g = text.glyph(FontStyle::Regular, 'A', 14.0);
    assert!(g.width > 0.0 && g.height > 0.0);
}

/// QUARANTINE: crates/malo-ui/src/engine/text.rs:338 | line_height() multiplies finite px_size by 1.32 without clamping to [MIN_PX, MAX_PX], unlike line_metrics() and glyph() | Should finite px_size outside [8.0, 96.0] also be clamped in line_height()?
#[test]
#[ignore = "QUARANTINE_PREPROD: confirm whether line_height() should clamp finite px_size like line_metrics() and glyph()"]
fn q07_line_height_does_not_clamp_finite_sizes() {
    let text = TextEngine::new();
    assert!((text.line_height(4.0) - 8.0 * 1.32).abs() < 1.0e-5);
}
