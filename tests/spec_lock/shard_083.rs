use malo_ui::engine::text::{FontStyle, TextEngine};

const STYLES: [FontStyle; 3] = [FontStyle::Regular, FontStyle::Bold, FontStyle::Mono];

#[test]
fn default_and_new_initialize_clean_2048_atlas() {
    let mut from_default = TextEngine::default();
    assert_eq!(from_default.atlas_size, 2048);
    assert_eq!(from_default.atlas_bytes().len(), 2048 * 2048);
    assert!(from_default.atlas_bytes().iter().all(|&b| b == 0));
    assert!(!from_default.dirty);
    assert_eq!(from_default.take_dirty_rows(), None);

    let mut from_new = TextEngine::new();
    assert_eq!(from_new.atlas_size, 2048);
    assert_eq!(from_new.atlas_bytes().len(), 2048 * 2048);
    assert!(!from_new.dirty);
    assert_eq!(from_new.take_dirty_rows(), None);
}

#[test]
fn take_dirty_rows_manual_flag_falls_back_to_full_atlas_and_resets() {
    let mut text = TextEngine::new();
    assert_eq!(text.take_dirty_rows(), None);

    text.dirty = true;
    let atlas_size = text.atlas_size;
    assert_eq!(text.take_dirty_rows(), Some((0, atlas_size)));
    assert!(!text.dirty);
    assert_eq!(text.take_dirty_rows(), None);
}

#[test]
fn line_metrics_clamps_finite_and_infinite_sizes_to_8_and_96() {
    let text = TextEngine::new();
    for style in STYLES {
        let low = text.line_metrics(style, 1.0);
        let min = text.line_metrics(style, 8.0);
        let neg_inf = text.line_metrics(style, f32::NEG_INFINITY);
        assert_eq!(low.ascent.to_bits(), min.ascent.to_bits());
        assert_eq!(low.cap_height.to_bits(), min.cap_height.to_bits());
        assert_eq!(neg_inf.ascent.to_bits(), min.ascent.to_bits());
        assert_eq!(neg_inf.cap_height.to_bits(), min.cap_height.to_bits());

        let high = text.line_metrics(style, 200.0);
        let max = text.line_metrics(style, 96.0);
        let pos_inf = text.line_metrics(style, f32::INFINITY);
        assert_eq!(high.ascent.to_bits(), max.ascent.to_bits());
        assert_eq!(high.cap_height.to_bits(), max.cap_height.to_bits());
        assert_eq!(pos_inf.ascent.to_bits(), max.ascent.to_bits());
        assert_eq!(pos_inf.cap_height.to_bits(), max.cap_height.to_bits());

        assert!(min.ascent > 0.0);
        assert!(min.cap_height >= 0.0);
        assert!(max.ascent > min.ascent);
    }
}

#[test]
fn line_height_multiplies_px_size_by_1_32() {
    let text = TextEngine::new();
    for px in [0.0_f32, 8.0, 12.0, 14.0, 96.0, 120.0] {
        assert!((text.line_height(px) - px * 1.32).abs() < 1.0e-5);
    }
}

#[test]
fn glyph_clamps_sizes_quantizes_tenths_and_caches_without_redirtying() {
    let mut text = TextEngine::new();
    for style in STYLES {
        let g_low = text.glyph(style, 'A', 2.0);
        let _ = text.take_dirty_rows();
        let g_min = text.glyph(style, 'A', 8.0);
        assert_eq!(text.take_dirty_rows(), None);
        assert_eq!(g_low.uv.map(f32::to_bits), g_min.uv.map(f32::to_bits));
        assert_eq!(g_low.offset_x.to_bits(), g_min.offset_x.to_bits());
        assert_eq!(g_low.offset_y.to_bits(), g_min.offset_y.to_bits());
        assert_eq!(g_low.width.to_bits(), g_min.width.to_bits());
        assert_eq!(g_low.height.to_bits(), g_min.height.to_bits());
        assert_eq!(g_low.advance.to_bits(), g_min.advance.to_bits());
        assert!(g_min.advance > 0.0);

        let g_high = text.glyph(style, 'A', 150.0);
        let _ = text.take_dirty_rows();
        let g_max = text.glyph(style, 'A', 96.0);
        assert_eq!(text.take_dirty_rows(), None);
        assert_eq!(g_high.uv.map(f32::to_bits), g_max.uv.map(f32::to_bits));
        assert_eq!(g_high.advance.to_bits(), g_max.advance.to_bits());

        // 12.01 and 12.04 both round to 120 tenths.
        let g_q1 = text.glyph(style, 'B', 12.01);
        let _ = text.take_dirty_rows();
        let g_q2 = text.glyph(style, 'B', 12.04);
        assert_eq!(text.take_dirty_rows(), None);
        assert_eq!(g_q1.uv.map(f32::to_bits), g_q2.uv.map(f32::to_bits));
        assert_eq!(g_q1.advance.to_bits(), g_q2.advance.to_bits());

        let space = text.glyph(style, ' ', 14.0);
        assert_eq!(space.uv.map(f32::to_bits), [0.0_f32; 4].map(f32::to_bits));
        assert_eq!(space.width.to_bits(), 0.0_f32.to_bits());
        assert_eq!(space.height.to_bits(), 0.0_f32.to_bits());
        assert!(space.advance > 0.0);
    }
}

#[test]
fn glyph_rasterization_keeps_valid_uvs_and_bounded_dirty_rows_across_large_batch() {
    let mut text = TextEngine::new();
    for style in STYLES {
        for ch in '!'..='~' {
            let g = text.glyph(style, ch, 96.0);
            assert!(g.advance > 0.0);
            assert!(g.uv.iter().all(|&v| (0.0..=1.0).contains(&v)));
            if g.width > 0.0 && g.height > 0.0 {
                assert!(g.uv[0] < g.uv[2]);
                assert!(g.uv[1] < g.uv[3]);
                for metric in [g.offset_x, g.offset_y, g.width, g.height] {
                    assert!(metric.fract().abs() < 1.0e-4);
                }
            }
        }
        if let Some((y0, y1)) = text.take_dirty_rows() {
            assert!(y0 < y1);
            assert!(y1 <= text.atlas_size);
        }
    }
}

#[test]
fn measure_returns_zero_for_empty_and_sums_glyph_advances() {
    let mut text = TextEngine::new();
    assert_eq!(text.measure("", FontStyle::Regular, 14.0).to_bits(), 0.0_f32.to_bits());

    let sample = "Malo éàçœ…🔒";
    let expected: f32 = sample
        .chars()
        .map(|ch| text.glyph(FontStyle::Regular, ch, 14.0).advance)
        .sum();
    let actual = text.measure(sample, FontStyle::Regular, 14.0);
    assert!(actual > 0.0);
    assert!((actual - expected).abs() < 1.0e-4);
}

#[test]
fn wrap_preserves_explicit_newlines_and_breaks_words_and_long_utf8_tokens() {
    let mut text = TextEngine::new();
    assert_eq!(text.wrap("", FontStyle::Regular, 14.0, 200.0), vec![""]);
    assert_eq!(
        text.wrap("\n", FontStyle::Regular, 14.0, 200.0),
        vec!["", ""]
    );
    assert_eq!(
        text.wrap("a\n\nb", FontStyle::Regular, 14.0, 200.0),
        vec!["a", "", "b"]
    );

    let phrase = "one two three four five six";
    let wrapped = text.wrap(phrase, FontStyle::Regular, 14.0, 80.0);
    assert!(wrapped.len() > 1);
    assert_eq!(wrapped.join(" "), phrase);
    for line in &wrapped {
        assert!(text.measure(line, FontStyle::Regular, 14.0) <= 80.0 + 1.0e-3);
    }

    let token = "héllo_wörld_chemin_très_long_sans_espaces_0123456789";
    let broken = text.wrap(token, FontStyle::Mono, 14.0, 60.0);
    assert!(broken.len() > 1);
    assert!(broken.iter().all(|l| !l.is_empty()));
    assert_eq!(broken.concat(), token);

    // max_width floor is px_size * 2.0 (32.0 here), so multiple characters fit per line.
    let floored = text.wrap("abcdefghij", FontStyle::Regular, 16.0, 0.0);
    assert!(floored.len() > 1 && floored.len() < 10);
    assert_eq!(floored.concat(), "abcdefghij");
}

#[test]
fn elide_keeps_fitting_lines_and_truncates_with_ellipsis_on_char_boundaries() {
    let mut text = TextEngine::new();
    assert_eq!(text.elide("", FontStyle::Regular, 14.0, 0.0), "");
    assert_eq!(text.elide("abc", FontStyle::Regular, 14.0, 0.0), "…");

    let short = "ok";
    let fit_w = text.measure(short, FontStyle::Regular, 14.0);
    assert_eq!(text.elide(short, FontStyle::Regular, 14.0, fit_w), short);
    assert_eq!(
        text.elide(short, FontStyle::Regular, 14.0, fit_w + 10.0),
        short
    );

    let long = "Autorisation requise — étape finale 🔒";
    let target_w = 80.0_f32;
    let elided = text.elide(long, FontStyle::Regular, 14.0, target_w);
    assert!(elided.ends_with('…'));
    assert!(elided.chars().count() < long.chars().count());
    let prefix = elided.strip_suffix('…').unwrap_or("");
    assert!(long.starts_with(prefix));
    assert!(text.measure(&elided, FontStyle::Regular, 14.0) <= target_w + 1.0e-3);
}
