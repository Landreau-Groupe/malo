//! Cross-platform crisp glyph atlas & text layout powered by `ab_glyph`.
//! Loads system Sans Regular, Sans Bold, and Mono fonts lazily (zero embedded blob bloat),
//! rasterizes French accents & UI symbols at twice their physical size into an R8 GPU texture.
//! Drawn at half that size, from a baseline sitting on a whole pixel, every pixel of the screen
//! averages exactly 2 × 2 texels: letters keep clean edges at 10–14 px.

use std::collections::HashMap;
use std::path::Path;

use ab_glyph::{Font, FontArc, PxScale, ScaleFont};

/// Texels per screen pixel, along each axis.
const OVERSAMPLE: f32 = 2.0;
/// Sizes of glyphs, in physical pixels.
const MIN_PX: f32 = 8.0;
const MAX_PX: f32 = 96.0;
/// Limits of the vertical stretch that puts lowercase letters on whole pixels.
const MIN_FIT: f32 = 0.90;
const MAX_FIT: f32 = 1.11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontStyle {
    Regular,
    Bold,
    Mono,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct GlyphKey {
    style: FontStyle,
    ch: char,
    px_tenths: u16,
}

/// A rasterized glyph, in physical pixels. Offsets are whole and run from the pen, which stands on
/// the baseline.
#[derive(Clone, Copy, Debug)]
pub struct GlyphInfo {
    pub uv: [f32; 4],
    pub offset_x: f32,
    pub offset_y: f32,
    pub width: f32,
    pub height: f32,
    pub advance: f32,
}

/// Vertical place of a line of text, in physical pixels.
#[derive(Clone, Copy, Debug)]
pub struct LineMetrics {
    /// From the top of the line down to its baseline.
    pub ascent: f32,
    /// Height of a capital letter.
    pub cap_height: f32,
}

/// A font, with the heights of a lowercase x and of a capital as shares of its size.
#[derive(Clone)]
struct Face {
    font: FontArc,
    x_height: f32,
    cap_height: f32,
}

impl Face {
    fn new(font: FontArc) -> Self {
        let height_of = |ch: char| {
            const PROBE: f32 = 1000.0;
            let glyph = font
                .glyph_id(ch)
                .with_scale_and_position(PxScale::from(PROBE), ab_glyph::point(0.0, 0.0));
            font.outline_glyph(glyph)
                .map_or(0.0, |o| -o.px_bounds().min.y / PROBE)
        };
        let (x_height, cap_height) = (height_of('x'), height_of('H'));
        Self {
            font,
            x_height,
            cap_height,
        }
    }

    /// Slight vertical stretch that brings the top of lowercase letters onto a whole pixel. The
    /// baseline being on one too, both edges of a line of text come out sharp.
    fn pixel_fit(&self, px_size: f32) -> f32 {
        let height = self.x_height * px_size;
        if height < 3.0 {
            return 1.0;
        }
        (height.round() / height).clamp(MIN_FIT, MAX_FIT)
    }
}

pub struct TextEngine {
    regular: Option<Face>,
    bold: Option<Face>,
    mono: Option<Face>,
    atlas: Vec<u8>,
    pub atlas_size: u32,
    cursor_x: u32,
    cursor_y: u32,
    row_h: u32,
    cache: HashMap<GlyphKey, GlyphInfo>,
    pub dirty: bool,
    dirty_y_min: u32,
    dirty_y_max: u32,
}

fn load_first_existing(candidates: &[&str]) -> Option<Face> {
    for path in candidates {
        let p = Path::new(path);
        if let Ok(bytes) = std::fs::read(p)
            && let Ok(font) = FontArc::try_from_vec(bytes)
        {
            return Some(Face::new(font));
        }
    }
    None
}

impl Default for TextEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TextEngine {
    #[must_use]
    pub fn new() -> Self {
        let regular = load_first_existing(&[
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/SFNS.ttf",
            "C:\\Windows\\Fonts\\segoeui.ttf",
            "C:\\Windows\\Fonts\\arial.ttf",
        ]);
        let bold = load_first_existing(&[
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "C:\\Windows\\Fonts\\segoeuib.ttf",
            "C:\\Windows\\Fonts\\arialbd.ttf",
        ])
        .or_else(|| regular.clone());
        let mono = load_first_existing(&[
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
            "/System/Library/Fonts/Menlo.ttc",
            "C:\\Windows\\Fonts\\consola.ttf",
        ])
        .or_else(|| regular.clone());

        let atlas_size = 2048_u32;
        Self {
            regular,
            bold,
            mono,
            atlas: vec![0_u8; (atlas_size * atlas_size) as usize],
            atlas_size,
            cursor_x: 1,
            cursor_y: 1,
            row_h: 0,
            cache: HashMap::new(),
            dirty: false,
            dirty_y_min: u32::MAX,
            dirty_y_max: 0,
        }
    }

    #[must_use]
    pub fn atlas_bytes(&self) -> &[u8] {
        &self.atlas
    }

    /// Returns the modified vertical atlas row range `[y_min, y_max)` since the last upload and
    /// resets the dirty tracker so unchanged frames upload zero bytes.
    pub fn take_dirty_rows(&mut self) -> Option<(u32, u32)> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        let y_min = self.dirty_y_min;
        let y_max = self.dirty_y_max.min(self.atlas_size);
        self.dirty_y_min = u32::MAX;
        self.dirty_y_max = 0;
        if y_min < y_max {
            Some((y_min, y_max))
        } else {
            Some((0, self.atlas_size))
        }
    }

    fn face(&self, style: FontStyle) -> Option<&Face> {
        match style {
            FontStyle::Regular => self.regular.as_ref(),
            FontStyle::Bold => self.bold.as_ref().or(self.regular.as_ref()),
            FontStyle::Mono => self.mono.as_ref().or(self.regular.as_ref()),
        }
    }

    /// Where the baseline and the top of capitals stand, for text of `px_size` physical pixels.
    #[must_use]
    pub fn line_metrics(&self, style: FontStyle, px_size: f32) -> LineMetrics {
        let px = px_size.clamp(MIN_PX, MAX_PX);
        self.face(style).map_or(
            LineMetrics {
                ascent: px * 0.81,
                cap_height: px * 0.62,
            },
            |face| LineMetrics {
                ascent: face.font.as_scaled(PxScale::from(px)).ascent(),
                cap_height: face.cap_height * px * face.pixel_fit(px),
            },
        )
    }

    pub fn glyph(&mut self, style: FontStyle, ch: char, px_size: f32) -> GlyphInfo {
        let clamped_px = if px_size.is_nan() {
            MIN_PX
        } else {
            px_size.clamp(MIN_PX, MAX_PX)
        };
        let px_tenths = (clamped_px * 10.0).round() as u16;
        let key = GlyphKey {
            style,
            ch,
            px_tenths,
        };
        if let Some(&info) = self.cache.get(&key) {
            return info;
        }
        let Some(face) = self.face(style).cloned() else {
            return GlyphInfo {
                uv: [0.0; 4],
                offset_x: 0.0,
                offset_y: 0.0,
                width: 0.0,
                height: 0.0,
                advance: clamped_px * 0.5,
            };
        };

        let glyph_id = face.font.glyph_id(ch);
        let advance = face
            .font
            .as_scaled(PxScale::from(clamped_px))
            .h_advance(glyph_id);
        let raster = PxScale {
            x: clamped_px * OVERSAMPLE,
            y: clamped_px * OVERSAMPLE * face.pixel_fit(clamped_px),
        };
        let glyph = glyph_id.with_scale_and_position(raster, ab_glyph::point(0.0, 0.0));
        let Some(outlined) = face.font.outline_glyph(glyph) else {
            let info = GlyphInfo {
                uv: [0.0; 4],
                offset_x: 0.0,
                offset_y: 0.0,
                width: 0.0,
                height: 0.0,
                advance,
            };
            self.cache.insert(key, info);
            return info;
        };
        // The bitmap starts on a whole screen pixel and keeps an empty one all around the letter,
        // for the half-pixel steps and the slight lean of curved labels.
        let bounds = outlined.px_bounds();
        let left = (bounds.min.x / OVERSAMPLE).floor() - 1.0;
        let top = (bounds.min.y / OVERSAMPLE).floor() - 1.0;
        let width = (bounds.max.x / OVERSAMPLE).ceil() + 1.0 - left;
        let height = (bounds.max.y / OVERSAMPLE).ceil() + 1.0 - top;
        let inset_x = (bounds.min.x - left * OVERSAMPLE) as u32;
        let inset_y = (bounds.min.y - top * OVERSAMPLE) as u32;
        let gw = (width * OVERSAMPLE) as u32;
        let gh = (height * OVERSAMPLE) as u32;

        // Allocate rectangle in atlas (reset cache cleanly if ever filled)
        if self.cursor_x + gw + 2 >= self.atlas_size {
            self.cursor_x = 1;
            self.cursor_y += self.row_h + 2;
            self.row_h = 0;
        }
        if self.cursor_y + gh + 2 >= self.atlas_size {
            self.atlas.fill(0);
            self.cache.clear();
            self.cursor_x = 1;
            self.cursor_y = 1;
            self.row_h = 0;
            self.dirty_y_min = 0;
            self.dirty_y_max = self.atlas_size;
        }

        let ox = self.cursor_x;
        let oy = self.cursor_y;
        let stride = self.atlas_size as usize;
        outlined.draw(|x, y, cov| {
            let px = (ox + inset_x + x) as usize;
            let py = (oy + inset_y + y) as usize;
            let idx = py.saturating_mul(stride).saturating_add(px);
            if let Some(slot) = self.atlas.get_mut(idx) {
                *slot = (cov.clamp(0.0, 1.0) * 255.0).round() as u8;
            }
        });
        self.cursor_x += gw + 2;
        self.row_h = self.row_h.max(gh);
        let y_end = oy.saturating_add(gh).min(self.atlas_size);
        self.dirty_y_min = self.dirty_y_min.min(oy);
        self.dirty_y_max = self.dirty_y_max.max(y_end);
        self.dirty = true;

        let inv = 1.0 / self.atlas_size as f32;
        let info = GlyphInfo {
            uv: [
                ox as f32 * inv,
                oy as f32 * inv,
                (ox + gw) as f32 * inv,
                (oy + gh) as f32 * inv,
            ],
            offset_x: left,
            offset_y: top,
            width,
            height,
            advance,
        };
        self.cache.insert(key, info);
        info
    }

    pub fn measure(&mut self, text: &str, style: FontStyle, px_size: f32) -> f32 {
        let mut w = 0.0_f32;
        for ch in text.chars() {
            w += self.glyph(style, ch, px_size).advance;
        }
        w
    }

    #[must_use]
    pub fn line_height(&self, px_size: f32) -> f32 {
        px_size * 1.32
    }

    /// Wraps text to fit `max_width` physical pixels, preserving explicit newlines.
    pub fn wrap(
        &mut self,
        text: &str,
        style: FontStyle,
        px_size: f32,
        max_width: f32,
    ) -> Vec<String> {
        let max_w = max_width.max(px_size * 2.0);
        let mut lines = Vec::new();
        for paragraph in text.split('\n') {
            if paragraph.is_empty() {
                lines.push(String::new());
                continue;
            }
            let mut cur = String::new();
            let mut cur_w = 0.0_f32;
            let space_w = self.glyph(style, ' ', px_size).advance;
            for word in paragraph.split(' ') {
                let word_w = self.measure(word, style, px_size);
                let needed = if cur.is_empty() {
                    word_w
                } else {
                    cur_w + space_w + word_w
                };
                if needed <= max_w {
                    if !cur.is_empty() {
                        cur.push(' ');
                        cur_w += space_w;
                    }
                    cur.push_str(word);
                    cur_w += word_w;
                } else {
                    if !cur.is_empty() {
                        lines.push(std::mem::take(&mut cur));
                        cur_w = 0.0;
                    }
                    // Break long single token/path by characters if wider than max_w
                    if word_w > max_w {
                        for ch in word.chars() {
                            let cw = self.glyph(style, ch, px_size).advance;
                            if cur_w + cw > max_w && !cur.is_empty() {
                                lines.push(std::mem::take(&mut cur));
                                cur_w = 0.0;
                            }
                            cur.push(ch);
                            cur_w += cw;
                        }
                    } else {
                        cur.push_str(word);
                        cur_w = word_w;
                    }
                }
            }
            if !cur.is_empty() {
                lines.push(cur);
            }
        }
        lines
    }

    /// Elides a single line with `…` if wider than `max_width`.
    pub fn elide(&mut self, text: &str, style: FontStyle, px_size: f32, max_width: f32) -> String {
        let px_size = if px_size.is_nan() { MIN_PX } else { px_size };
        if self.measure(text, style, px_size) <= max_width {
            return text.to_owned();
        }
        let ell_w = self.glyph(style, '…', px_size).advance;
        let limit = (max_width - ell_w).max(0.0);
        let mut out = String::new();
        let mut w = 0.0_f32;
        for ch in text.chars() {
            let cw = self.glyph(style, ch, px_size).advance;
            if w + cw > limit {
                break;
            }
            out.push(ch);
            w += cw;
        }
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STYLES: [FontStyle; 3] = [FontStyle::Regular, FontStyle::Bold, FontStyle::Mono];

    #[test]
    fn glyphs_cover_whole_pixels_and_keep_a_clear_margin() {
        let mut text = TextEngine::new();
        if text.regular.is_none() {
            return;
        }
        let size = text.atlas_size as f32;
        for style in STYLES {
            for px in [10.2_f32, 11.8, 13.0, 18.0, 28.0] {
                for ch in "xHgÉœ…".chars() {
                    let g = text.glyph(style, ch, px);
                    for v in [g.offset_x, g.offset_y, g.width, g.height] {
                        assert!(v.fract().abs() < 1.0e-4, "{ch} at {px} px is off the grid");
                    }
                    let [u0, v0, u1, v1] = g.uv;
                    assert!(((u1 - u0) * size - g.width * OVERSAMPLE).abs() < 1.0e-2);
                    assert!(((v1 - v0) * size - g.height * OVERSAMPLE).abs() < 1.0e-2);
                    let (x0, x1) = ((u0 * size).round() as usize, (u1 * size).round() as usize);
                    let (y0, y1) = ((v0 * size).round() as usize, (v1 * size).round() as usize);
                    let stride = text.atlas_size as usize;
                    let ink = |x: usize, y: usize| text.atlas.get(y * stride + x).copied();
                    for x in x0..x1 {
                        assert_eq!(ink(x, y0), Some(0), "{ch} touches the top of its bitmap");
                        assert_eq!(ink(x, y1 - 1), Some(0), "{ch} touches the bottom");
                    }
                    for y in y0..y1 {
                        assert_eq!(ink(x0, y), Some(0), "{ch} touches the left side");
                        assert_eq!(ink(x1 - 1, y), Some(0), "{ch} touches the right side");
                    }
                }
            }
        }
    }

    #[test]
    fn lowercase_letters_stand_on_whole_pixels() {
        let text = TextEngine::new();
        for face in STYLES.into_iter().filter_map(|style| text.face(style)) {
            assert!(face.x_height > 0.3 && face.cap_height > face.x_height);
            for px in [
                10.2_f32, 11.0, 11.8, 12.2, 12.8, 13.0, 13.5, 15.0, 18.0, 28.0,
            ] {
                let fit = face.pixel_fit(px);
                let height = face.x_height * px * fit;
                let at_limit = fit <= MIN_FIT || fit >= MAX_FIT;
                assert!((MIN_FIT..=MAX_FIT).contains(&fit));
                assert!(
                    at_limit || (height - height.round()).abs() < 1.0e-3,
                    "{px} px: {height}"
                );
            }
        }
    }

    #[test]
    fn dirty_rows_track_modified_atlas_bands() {
        let mut text = TextEngine::new();
        assert_eq!(text.take_dirty_rows(), None);
        if text.regular.is_none() {
            return;
        }
        let _ = text.glyph(FontStyle::Regular, 'A', 14.0);
        let first = text.take_dirty_rows();
        assert!(matches!(first, Some((y0, y1)) if y0 < y1 && y1 < text.atlas_size));
        assert!(!text.dirty);
        // Cache hit does not mark atlas dirty again.
        let _ = text.glyph(FontStyle::Regular, 'A', 14.0);
        assert_eq!(text.take_dirty_rows(), None);
        // Manual dirty flag falls back to full atlas range.
        text.dirty = true;
        assert_eq!(text.take_dirty_rows(), Some((0, text.atlas_size)));
    }
}
