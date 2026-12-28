//! Cross-platform crisp glyph atlas & text layout powered by `ab_glyph`.
//! Loads system Sans Regular, Sans Bold, and Mono fonts lazily (zero embedded blob bloat),
//! rasterizes French accents & UI symbols at exact physical pixel sizes into an R8 GPU texture.

use std::collections::HashMap;
use std::path::Path;

use ab_glyph::{Font, FontArc, PxScale, ScaleFont};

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

#[derive(Clone, Copy, Debug)]
pub struct GlyphInfo {
    pub uv: [f32; 4],
    pub offset_x: f32,
    pub offset_y: f32,
    pub width: f32,
    pub height: f32,
    pub advance: f32,
}

pub struct TextEngine {
    regular: Option<FontArc>,
    bold: Option<FontArc>,
    mono: Option<FontArc>,
    atlas: Vec<u8>,
    pub atlas_size: u32,
    cursor_x: u32,
    cursor_y: u32,
    row_h: u32,
    cache: HashMap<GlyphKey, GlyphInfo>,
    pub dirty: bool,
}

fn load_first_existing(candidates: &[&str]) -> Option<FontArc> {
    for path in candidates {
        let p = Path::new(path);
        if let Ok(bytes) = std::fs::read(p)
            && let Ok(font) = FontArc::try_from_vec(bytes)
        {
            return Some(font);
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

        let atlas_size = 1024_u32;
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
            dirty: true,
        }
    }

    #[must_use]
    pub fn atlas_bytes(&self) -> &[u8] {
        &self.atlas
    }

    fn font_for(&self, style: FontStyle) -> Option<&FontArc> {
        match style {
            FontStyle::Regular => self.regular.as_ref(),
            FontStyle::Bold => self.bold.as_ref().or(self.regular.as_ref()),
            FontStyle::Mono => self.mono.as_ref().or(self.regular.as_ref()),
        }
    }

    pub fn glyph(&mut self, style: FontStyle, ch: char, px_size: f32) -> GlyphInfo {
        let clamped_px = px_size.clamp(8.0, 96.0);
        let px_tenths = (clamped_px * 10.0).round() as u16;
        let key = GlyphKey {
            style,
            ch,
            px_tenths,
        };
        if let Some(&info) = self.cache.get(&key) {
            return info;
        }
        let Some(font) = self.font_for(style).cloned() else {
            return GlyphInfo {
                uv: [0.0; 4],
                offset_x: 0.0,
                offset_y: 0.0,
                width: 0.0,
                height: 0.0,
                advance: clamped_px * 0.5,
            };
        };

        let scale = PxScale::from(clamped_px);
        let scaled = font.as_scaled(scale);
        let glyph_id = font.glyph_id(ch);
        let advance = scaled.h_advance(glyph_id);
        let glyph = glyph_id.with_scale_and_position(scale, ab_glyph::point(0.0, scaled.ascent()));
        let Some(outlined) = font.outline_glyph(glyph) else {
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
        let bounds = outlined.px_bounds();
        let gw = (bounds.width().ceil().max(1.0)) as u32;
        let gh = (bounds.height().ceil().max(1.0)) as u32;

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
        }

        let ox = self.cursor_x;
        let oy = self.cursor_y;
        let stride = self.atlas_size as usize;
        outlined.draw(|x, y, cov| {
            let px = (ox + x) as usize;
            let py = (oy + y) as usize;
            let idx = py.saturating_mul(stride).saturating_add(px);
            if let Some(slot) = self.atlas.get_mut(idx) {
                // Slight gamma lift keeps light text on dark glass crisp and readable
                let lifted = cov.powf(0.86);
                *slot = (lifted.clamp(0.0, 1.0) * 255.0).round() as u8;
            }
        });
        self.cursor_x += gw + 2;
        self.row_h = self.row_h.max(gh);
        self.dirty = true;

        let inv = 1.0 / self.atlas_size as f32;
        let info = GlyphInfo {
            uv: [
                ox as f32 * inv,
                oy as f32 * inv,
                (ox + gw) as f32 * inv,
                (oy + gh) as f32 * inv,
            ],
            offset_x: bounds.min.x,
            offset_y: bounds.min.y,
            width: gw as f32,
            height: gh as f32,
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
