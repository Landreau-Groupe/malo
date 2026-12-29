//! Immediate-mode spatial optical-glass UI kit for Malo Direction C « Chambre Holographique ».
//! Renders true visionOS frosted-glass panes (sampling the Dual-Kawase blurred 3D backdrop),
//! recessed glass troughs, sculpted 3D bevelled physical buttons, specular metallic-knob switches,
//! full cursor/selection/scrolling text inputs, thin scrollbars, and razor-sharp French text.

use super::engine::renderer::{HudBatch, HudInstance};
use super::engine::text::{FontStyle, TextEngine};

/// Cohesive Direction C « Chambre Holographique » color palette (sRGB hex).
pub mod palette {
    pub const TEXT_PRIMARY: u32 = 0xF1F7FF;
    pub const TEXT_SECONDARY: u32 = 0xBED2E6;
    pub const TEXT_MUTED: u32 = 0x8FA8C0;
    pub const GLACIER: u32 = 0xCCF2FF;
    pub const CYAN: u32 = 0x67D9F4;
    pub const CYAN_SOFT: u32 = 0x3998BC;
    pub const GLASS_FILL: u32 = 0x101C2E;
    pub const GLASS_DEEP: u32 = 0x0A1220;
    pub const GLASS_RIM: u32 = 0x90C9EB;
    pub const AMBER: u32 = 0xF2B86B;
    pub const AMBER_BG: u32 = 0x3C2A17;
    pub const CORAL: u32 = 0xE9695E;
    pub const CORAL_DARK: u32 = 0xA83933;
    pub const CORAL_BG: u32 = 0x3E1B1E;
    pub const OK: u32 = 0x5EE2BA;
    pub const OK_BG: u32 = 0x14332C;
    pub const FOCUS_RING: u32 = 0xAAE9FF;
}

#[must_use]
pub const fn rgba_hex(hex: u32, a: f32) -> [f32; 4] {
    [
        ((hex >> 16) & 0xFF) as f32 / 255.0,
        ((hex >> 8) & 0xFF) as f32 / 255.0,
        (hex & 0xFF) as f32 / 255.0,
        a,
    ]
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    #[must_use]
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    #[must_use]
    pub fn contains(self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
    #[must_use]
    pub fn inset(self, pad: f32) -> Self {
        Self {
            x: self.x + pad,
            y: self.y + pad,
            w: (self.w - pad * 2.0).max(0.0),
            h: (self.h - pad * 2.0).max(0.0),
        }
    }
}

/// Centre line of a curved pill: how far it rises at `x` from its middle, and its slope there.
/// `bend` is the rise of the outer end, its sign telling which end that is: a pill curled to the
/// left and its neighbour curled to the right draw one single arc. Twin of `arc_rise` in `hud.wgsl`.
fn arc_rise(x: f32, half_w: f32, bend: f32) -> (f32, f32) {
    let k = bend.abs() / (3.16 * half_w * half_w).max(1.0);
    let lead = 2.16 * half_w * bend.signum();
    (k * x * (x + lead), k * (2.0 * x + lead))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconKind {
    Home,
    Files,
    Ssh,
    Vault,
    Git,
    Audit,
    Settings,
    Lock,
    Alert,
    Close,
    Minimize,
}

#[derive(Clone, Debug)]
pub struct HitTarget {
    pub id: &'static str,
    pub rect: Rect,
    pub is_text_input: bool,
    pub disabled: bool,
}

pub struct UiInput {
    pub mouse_x: f32,
    pub mouse_y: f32,
    pub mouse_down: bool,
    pub mouse_clicked: bool,
    pub scroll_y: f32,
    pub scale: f32,
    pub focused_id: Option<&'static str>,
    pub cursor_char: usize,
    pub select_all: bool,
    pub time_secs: f32,
}

pub struct UiFrame<'a> {
    pub text: &'a mut TextEngine,
    pub scale: f32,
    pub input: &'a UiInput,
    pub batches: Vec<HudBatch>,
    pub hits: Vec<HitTarget>,
    pub tab_order: Vec<&'static str>,
    pub clicked_id: Option<&'static str>,
    pub clicked_text_cursor: Option<usize>,
    pub any_hovered: bool,
    /// Curves the pills drawn next, with their label: rise of their left end (negative) or of
    /// their right end (positive), in logical pixels. Zero keeps everything straight.
    pub bend: f32,
    scissor_stack: Vec<Option<[u32; 4]>>,
}

impl<'a> UiFrame<'a> {
    pub fn new(text: &'a mut TextEngine, input: &'a UiInput) -> Self {
        Self {
            text,
            scale: input.scale.max(0.75),
            input,
            batches: vec![HudBatch {
                scissor: None,
                instances: Vec::with_capacity(256),
            }],
            hits: Vec::with_capacity(48),
            tab_order: Vec::with_capacity(32),
            clicked_id: None,
            clicked_text_cursor: None,
            any_hovered: false,
            bend: 0.0,
            scissor_stack: vec![None],
        }
    }

    fn px(&self, logical: f32) -> f32 {
        logical * self.scale
    }

    /// Rounds a logical length to a whole number of physical pixels.
    #[must_use]
    pub fn whole(&self, logical: f32) -> f32 {
        (logical * self.scale).round() / self.scale
    }

    /// Moves the edges of panels onto whole pixels, and snaps small icon strokes (`>= 1.5 px`)
    /// to pixel-aligned origins with uniform whole-pixel thickness so thin strokes stay crisp
    /// without vanishing or jittering in weight.
    fn snapped(&self, r: Rect) -> Rect {
        let min_dim = r.w.min(r.h);
        if min_dim < 1.5 {
            return r;
        }
        let (x, y) = (self.whole(r.x), self.whole(r.y));
        let min_px = 1.0 / self.scale;
        if min_dim < 14.0 {
            if (r.w - r.h).abs() < 0.01 {
                let side = self.whole(r.w).max(min_px);
                return Rect::new(x, y, side, side);
            }
            return Rect::new(
                x,
                y,
                self.whole(r.w).max(min_px),
                self.whole(r.h).max(min_px),
            );
        }
        if (r.w - r.h).abs() < 0.01 {
            let side = self.whole(r.w);
            return Rect::new(x, y, side, side);
        }
        Rect::new(x, y, self.whole(r.x + r.w) - x, self.whole(r.y + r.h) - y)
    }

    /// Physical rectangle of a panel.
    fn place(&self, r: Rect) -> [f32; 4] {
        let r = self.snapped(r);
        [self.px(r.x), self.px(r.y), self.px(r.w), self.px(r.h)]
    }

    fn push_inst(&mut self, inst: HudInstance) {
        let cur = self.scissor_stack.last().copied().flatten();
        let need_new = self.batches.last().is_none_or(|b| b.scissor != cur);
        if need_new {
            self.batches.push(HudBatch {
                scissor: cur,
                instances: Vec::with_capacity(64),
            });
        }
        if let Some(batch) = self.batches.last_mut() {
            batch.instances.push(inst);
        }
    }

    pub fn push_clip(&mut self, r: Rect) {
        let sc = [
            (r.x * self.scale).max(0.0) as u32,
            (r.y * self.scale).max(0.0) as u32,
            (r.w * self.scale).max(0.0) as u32,
            (r.h * self.scale).max(0.0) as u32,
        ];
        let merged = if let Some(Some(prev)) = self.scissor_stack.last() {
            let x0 = prev[0].max(sc[0]);
            let y0 = prev[1].max(sc[1]);
            let x1 = (prev[0] + prev[2]).min(sc[0] + sc[2]);
            let y1 = (prev[1] + prev[3]).min(sc[1] + sc[3]);
            [x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0)]
        } else {
            sc
        };
        self.scissor_stack.push(Some(merged));
    }

    pub fn pop_clip(&mut self) {
        if self.scissor_stack.len() > 1 {
            self.scissor_stack.pop();
        }
    }

    fn register_interactive(
        &mut self,
        id: &'static str,
        rect: Rect,
        disabled: bool,
        is_text_input: bool,
    ) -> (bool, bool, bool) {
        self.hits.push(HitTarget {
            id,
            rect,
            is_text_input,
            disabled,
        });
        if !disabled {
            self.tab_order.push(id);
        }
        let hovered = !disabled && rect.contains(self.input.mouse_x, self.input.mouse_y);
        if hovered {
            self.any_hovered = true;
        }
        let pressed = hovered && self.input.mouse_down;
        let focused = !disabled && self.input.focused_id == Some(id);
        if hovered && self.input.mouse_clicked {
            self.clicked_id = Some(id);
        }
        (hovered, pressed, focused)
    }

    pub fn shadow(&mut self, r: Rect, radius: f32, blur: f32, color: [f32; 4]) {
        self.push_inst(HudInstance {
            rect: self.place(r),
            uv_rect: [0.0, 0.0, self.px(self.bend), 0.0],
            fill: color,
            border: [0.0; 4],
            params: [self.px(radius), 0.0, 2.0, self.px(blur)],
        });
    }

    /// Dark shadow lifting a floating panel off a bright desktop. It stays within the 24 px kept
    /// free around prompt cards, so the border of the window never cuts it.
    pub fn drop_shadow(&mut self, r: Rect, radius: f32) {
        let below = Rect::new(r.x, r.y + 5.0, r.w, r.h);
        self.shadow(below, radius, 22.0, rgba_hex(0x02060C, 0.62));
    }

    /// True Apple visionOS frosted glass panel sampling the real Dual-Kawase blurred 3D scene
    /// with subtle curved bezel edge refraction and ultra-fine optical micro-grain.
    /// Use on outer spatial decks, floating nav bars, pills, and capsules (not nested inner rows).
    pub fn frosted_panel(
        &mut self,
        r: Rect,
        radius: f32,
        tint: [f32; 4],
        border: [f32; 4],
        border_w: f32,
        sheen: f32,
        frost_opacity: f32,
        refract: f32,
    ) {
        let safe_frost = if frost_opacity.is_nan() {
            0.05
        } else {
            frost_opacity.clamp(0.05, 1.0)
        };
        self.push_inst(HudInstance {
            rect: self.place(r),
            uv_rect: [safe_frost, refract, self.px(self.bend), 0.0],
            fill: tint,
            border,
            params: [self.px(radius), self.px(border_w), 0.0, sheen],
        });
    }

    /// Radial-feathered borderless frosted optical core (for seamless spherical 3D capsule fusion!).
    /// Fades smoothly to transparent before the outer 3D bolt sockets so metal stays razor-sharp.
    pub fn feathered_frosted_disc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        tint: [f32; 4],
        frost_opacity: f32,
    ) {
        let safe_frost = if frost_opacity.is_nan() {
            0.05
        } else {
            frost_opacity.clamp(0.05, 1.0)
        };
        let d = radius * 2.0;
        self.push_inst(HudInstance {
            rect: [
                self.px(cx - radius),
                self.px(cy - radius),
                self.px(d),
                self.px(d),
            ],
            uv_rect: [safe_frost, 0.45, 0.0, -1.0],
            fill: tint,
            border: [0.0; 4],
            params: [self.px(radius), 0.0, 0.0, 0.14],
        });
    }

    /// Standard translucent glass panel (for nested sub-cards, badges, list rows, overlays).
    pub fn glass_panel(
        &mut self,
        r: Rect,
        radius: f32,
        fill: [f32; 4],
        border: [f32; 4],
        border_w: f32,
        sheen: f32,
    ) {
        self.push_inst(HudInstance {
            rect: self.place(r),
            uv_rect: [0.0, 0.0, self.px(self.bend), 0.0],
            fill,
            border,
            params: [self.px(radius), self.px(border_w), 0.0, sheen],
        });
    }

    /// Carved recessed glass trough (command chamber, tactile switch track, sunken inputs).
    pub fn recessed_panel(
        &mut self,
        r: Rect,
        radius: f32,
        fill: [f32; 4],
        border: [f32; 4],
        border_w: f32,
        recess_depth: f32,
    ) {
        self.push_inst(HudInstance {
            rect: self.place(r),
            uv_rect: [0.0, 0.0, 0.0, recess_depth],
            fill,
            border,
            params: [self.px(radius), self.px(border_w), 0.0, 0.12],
        });
    }

    /// Spherical optical glass front-dome overlay (drawn ON TOP of capsule interior HUD!).
    /// Projects zenithal skylight crescent, left/right internal coral wall refraction,
    /// double glass wall rim, and subtle edge depth curvature for seamless 3D+HUD fusion.
    /// `bolt_shift` moves the notches left for the bolts outwards with the jaws, in radii.
    pub fn optical_lens_overlay(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        bolt_shift: f32,
        zenith_str: f32,
        flank_str: f32,
        rim_str: f32,
        vig_str: f32,
        flank_col: [f32; 4],
        glacier_col: [f32; 4],
    ) {
        let d = radius * 2.0;
        self.push_inst(HudInstance {
            rect: [
                self.px(cx - radius),
                self.px(cy - radius),
                self.px(d),
                self.px(d),
            ],
            uv_rect: [zenith_str, flank_str, rim_str, vig_str],
            fill: flank_col,
            border: glacier_col,
            params: [self.px(radius), bolt_shift, 5.0, 0.0],
        });
    }

    /// Subtle layered inner spatial stratum grouping related controls inside a frosted pane.
    pub fn section_deck(&mut self, r: Rect, accent_hex: u32) {
        self.glass_panel(
            r,
            16.0,
            rgba_hex(0x0B1525, 0.60),
            rgba_hex(accent_hex, 0.24),
            0.95,
            0.34,
        );
    }

    pub fn bevel_pill(
        &mut self,
        r: Rect,
        radius: f32,
        top_col: [f32; 4],
        bot_col: [f32; 4],
        border_w: f32,
        gloss: f32,
    ) {
        self.push_inst(HudInstance {
            rect: self.place(r),
            uv_rect: [0.0, 0.0, self.px(self.bend), 0.0],
            fill: top_col,
            border: bot_col,
            params: [self.px(radius), self.px(border_w), 3.0, gloss],
        });
    }

    pub fn arc_ring(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        stroke: f32,
        ratio: f32,
        active: [f32; 4],
        track: [f32; 4],
    ) {
        let safe_ratio = if ratio.is_nan() {
            0.0
        } else {
            ratio.clamp(0.0, 1.0)
        };
        let d = radius * 2.0;
        self.push_inst(HudInstance {
            rect: [
                self.px(cx - radius),
                self.px(cy - radius),
                self.px(d),
                self.px(d),
            ],
            uv_rect: [0.0; 4],
            fill: active,
            border: track,
            params: [0.0, self.px(stroke), 4.0, safe_ratio],
        });
    }

    /// Whisper-thin optical glass scrollbar when content overflows a clipped scroll chamber.
    pub fn scrollbar(&mut self, list_r: Rect, scroll_y: f32, content_h: f32) {
        if content_h <= list_r.h + 2.0 || list_r.h < 24.0 {
            return;
        }
        let track_w = 4.0;
        let tx = list_r.x + list_r.w - track_w - 2.0;
        let ty = list_r.y + 4.0;
        let th = list_r.h - 8.0;
        self.glass_panel(
            Rect::new(tx, ty, track_w, th),
            2.0,
            rgba_hex(0x0A1322, 0.45),
            rgba_hex(0, 0.0),
            0.0,
            0.0,
        );
        let frac_vis = (list_r.h / content_h).clamp(0.12, 1.0);
        let thumb_h = (th * frac_vis).max(20.0);
        let max_scroll = (content_h - list_r.h).max(1.0);
        let scroll_t = (scroll_y / max_scroll).clamp(0.0, 1.0);
        let thumb_y = ty + (th - thumb_h) * scroll_t;
        self.glass_panel(
            Rect::new(tx, thumb_y, track_w, thumb_h),
            2.0,
            rgba_hex(palette::CYAN, 0.62),
            rgba_hex(palette::GLACIER, 0.35),
            0.5,
            0.3,
        );
    }

    pub fn text_raw(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        style: FontStyle,
        size: f32,
        color: [f32; 4],
    ) {
        self.glyph_run(x, y, text, style, size, color, 0.0, None);
    }

    /// Lays one line of glyphs on a baseline standing on a whole pixel. `tracking` spaces letters
    /// out, as a share of the size. With `pill`, the line follows the curve that `bend` gives to
    /// that pill.
    fn glyph_run(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        style: FontStyle,
        size: f32,
        color: [f32; 4],
        tracking: f32,
        pill: Option<Rect>,
    ) {
        let px_size = self.px(size);
        let baseline = (self.px(y) + self.text.line_metrics(style, px_size).ascent).round();
        let mut pen = self.px(x);
        for ch in text.chars() {
            let g = self.text.glyph(style, ch, px_size);
            if g.width > 0.0 && g.height > 0.0 {
                // Half-pixel steps: a screen pixel still averages whole texels of the atlas
                let left = ((pen + g.offset_x) * 2.0).round() * 0.5;
                let (rise, slope) = pill.map_or((0.0, 0.0), |p| {
                    let from_middle = left + g.width * 0.5 - self.px(p.x + p.w * 0.5);
                    arc_rise(from_middle, self.px(p.w * 0.5), self.px(self.bend))
                });
                self.push_inst(HudInstance {
                    rect: [left, baseline + g.offset_y - rise, g.width, g.height],
                    uv_rect: g.uv,
                    fill: color,
                    border: [0.0; 4],
                    params: [slope, 0.0, 1.0, 0.0],
                });
            }
            pen += g.advance + tracking * px_size;
        }
    }

    /// Distance from the top of a line of text to its baseline, to line up different fonts.
    #[must_use]
    pub fn ascent(&self, style: FontStyle, size: f32) -> f32 {
        self.text.line_metrics(style, self.px(size)).ascent / self.scale
    }

    /// Top of a line of text whose capitals stand in the middle of `r`.
    fn centered_top(&self, r: Rect, style: FontStyle, size: f32) -> f32 {
        let line = self.text.line_metrics(style, self.px(size));
        r.y + r.h * 0.5 + (line.cap_height * 0.5 - line.ascent) / self.scale
    }

    /// Centres one line in `r` by its capitals, which is what the eye compares with the edges.
    pub fn text_centered(
        &mut self,
        r: Rect,
        text: &str,
        style: FontStyle,
        size: f32,
        color: [f32; 4],
    ) {
        let w = self.text.measure(text, style, self.px(size)) / self.scale;
        let x = r.x + (r.w - w) * 0.5;
        let y = self.centered_top(r, style, size);
        let pill = (self.bend.abs() > 0.01).then_some(r);
        self.glyph_run(x, y, text, style, size, color, 0.0, pill);
    }

    /// Width of one line of text, in logical pixels.
    pub fn text_width(&mut self, text: &str, style: FontStyle, size: f32) -> f32 {
        self.text.measure(text, style, self.px(size)) / self.scale
    }

    /// One line from the left of `r`, its capitals in the middle of the height, cut with an
    /// ellipsis when it is too long.
    pub fn text_left(&mut self, r: Rect, text: &str, style: FontStyle, size: f32, color: [f32; 4]) {
        let y = self.centered_top(r, style, size);
        self.text_elided(r.x, y, r.w, text, style, size, color);
    }

    /// Column heads: small spaced capitals.
    pub fn overline(&mut self, r: Rect, label: &str, color: [f32; 4]) {
        const SIZE: f32 = 11.8;
        let [rc, gc, bc, ac] = color;
        let max_c = rc.max(gc).max(bc);
        let min_c = rc.min(gc).min(bc);
        let col = if (max_c - min_c) < 0.24 && gc < 0.78 {
            rgba_hex(palette::TEXT_SECONDARY, ac.max(0.88))
        } else {
            [rc, gc, bc, ac.max(0.88)]
        };
        let y = self.centered_top(r, FontStyle::Bold, SIZE);
        self.glyph_run(r.x, y, label, FontStyle::Bold, SIZE, col, 0.06, None);
    }

    /// Small status tag sized to its label and centred on `middle_y`.
    pub fn tag(&mut self, x: f32, middle_y: f32, label: &str, hex: u32) {
        const SIZE: f32 = 11.8;
        let w = self.text_width(label, FontStyle::Bold, SIZE) + 18.0;
        let r = Rect::new(x, middle_y - 10.0, w, 20.0);
        self.glass_panel(r, 10.0, rgba_hex(hex, 0.18), rgba_hex(hex, 0.50), 1.0, 0.0);
        self.text_centered(r, label, FontStyle::Bold, SIZE, rgba_hex(hex, 1.0));
    }

    /// Centres a text in `r`, on `max_lines` lines at most. Whatever is cut ends with an ellipsis:
    /// nothing is hidden silently.
    pub fn text_block(
        &mut self,
        r: Rect,
        text: &str,
        style: FontStyle,
        size: f32,
        max_lines: usize,
        color: [f32; 4],
    ) {
        let (px_size, max_w) = (self.px(size), self.px(r.w));
        let mut lines = self.text.wrap(text, style, px_size, max_w);
        if lines.len() > max_lines {
            lines.truncate(max_lines);
            if let Some(last) = lines.last_mut() {
                let cut = format!("{last} …");
                *last = self.text.elide(&cut, style, px_size, max_w);
            }
        }
        let lh = self.whole(size * 1.36);
        let mut y = r.y + (r.h - lh * lines.len() as f32) * 0.5;
        for line in &lines {
            self.text_centered(Rect::new(r.x, y, r.w, lh), line, style, size, color);
            y += lh;
        }
    }

    /// Height that [`Self::text_wrapped`] takes for the same text.
    pub fn wrapped_height(&mut self, max_w: f32, text: &str, style: FontStyle, size: f32) -> f32 {
        let lines = self.text.wrap(text, style, self.px(size), self.px(max_w));
        self.whole(size * 1.32) * lines.len() as f32
    }

    pub fn text_elided(
        &mut self,
        x: f32,
        y: f32,
        max_w: f32,
        text: &str,
        style: FontStyle,
        size: f32,
        color: [f32; 4],
    ) {
        let elided = self.text.elide(text, style, self.px(size), self.px(max_w));
        self.text_raw(x, y, &elided, style, size, color);
    }

    pub fn text_wrapped(
        &mut self,
        x: f32,
        y: f32,
        max_w: f32,
        text: &str,
        style: FontStyle,
        size: f32,
        color: [f32; 4],
    ) -> f32 {
        let lines = self.text.wrap(text, style, self.px(size), self.px(max_w));
        let lh = self.whole(size * 1.32);
        let mut cy = y;
        for line in &lines {
            self.text_raw(x, cy, line, style, size, color);
            cy += lh;
        }
        cy
    }

    /// Unsnapped anti-aliased SDF circular dot for diagonal icon strokes and radial gear teeth.
    fn icon_dot(&mut self, x: f32, y: f32, d: f32, color: [f32; 4]) {
        let half = d * 0.5;
        self.push_inst(HudInstance {
            rect: [self.px(x - half), self.px(y - half), self.px(d), self.px(d)],
            uv_rect: [0.0; 4],
            fill: color,
            border: [0.0; 4],
            params: [self.px(half), 0.0, 0.0, 0.0],
        });
    }

    /// Rounded vector stroke segment from `(x0, y0)` to `(x1, y1)` of width `thick`.
    /// Axis-aligned strokes emit one snapped pill; diagonal strokes emit a dense chain of
    /// anti-aliased SDF capsules so pitched roofs, chevrons, hexagons, and gear teeth stay crisp.
    fn icon_stroke_seg(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thick: f32, color: [f32; 4]) {
        let dx = x1 - x0;
        let dy = y1 - y0;
        let len = dx.hypot(dy);
        if len < 0.05 {
            self.icon_dot(x0, y0, thick, color);
            return;
        }
        let half = thick * 0.5;
        if dy.abs() < 0.05 {
            let x = x0.min(x1) - half;
            self.glass_panel(
                Rect::new(x, y0 - half, len + thick, thick),
                half,
                color,
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            return;
        }
        if dx.abs() < 0.05 {
            let y = y0.min(y1) - half;
            self.glass_panel(
                Rect::new(x0 - half, y, thick, len + thick),
                half,
                color,
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
            return;
        }
        let step = (thick * 0.34).max(0.55);
        let steps = (len / step).ceil().clamp(2.0, 32.0) as u32;
        let [rc, gc, bc, ac] = color;
        let dot_a = if ac >= 0.98 {
            ac
        } else {
            1.0 - (1.0 - ac.clamp(0.0, 1.0)).powf(0.42)
        };
        let dot_col = [rc, gc, bc, dot_a];
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            self.icon_dot(x0 + dx * t, y0 + dy * t, thick, dot_col);
        }
    }

    /// Minimal crisp vector glyph crafted from rounded SDF segments (no emoji/font dependency).
    pub fn icon(&mut self, kind: IconKind, cx: f32, cy: f32, size: f32, color: [f32; 4]) {
        let cx = self.whole(cx);
        let cy = self.whole(cy);
        let s = size * 0.5;
        let stroke = (size * 0.105).max(1.8);
        match kind {
            IconKind::Home => {
                // Crisp pitched gable roof + house walls + centered doorway
                let apex = (cx, cy - s * 0.80);
                let eave_l = (cx - s * 0.86, cy - s * 0.06);
                let eave_r = (cx + s * 0.86, cy - s * 0.06);
                self.icon_stroke_seg(apex.0, apex.1, eave_l.0, eave_l.1, stroke, color);
                self.icon_stroke_seg(apex.0, apex.1, eave_r.0, eave_r.1, stroke, color);
                let wall_x = s * 0.62;
                let wall_top = cy - s * 0.22;
                let floor_y = cy + s * 0.78;
                self.icon_stroke_seg(cx - wall_x, wall_top, cx - wall_x, floor_y, stroke, color);
                self.icon_stroke_seg(cx + wall_x, wall_top, cx + wall_x, floor_y, stroke, color);
                self.icon_stroke_seg(cx - wall_x, floor_y, cx + wall_x, floor_y, stroke, color);
                let door_x = s * 0.22;
                let door_top = cy + s * 0.20;
                let door_st = (stroke * 0.90).max(1.6);
                self.icon_stroke_seg(cx - door_x, door_top, cx - door_x, floor_y, door_st, color);
                self.icon_stroke_seg(cx + door_x, door_top, cx + door_x, floor_y, door_st, color);
                self.icon_stroke_seg(cx - door_x, door_top, cx + door_x, door_top, door_st, color);
            }
            IconKind::Files => {
                // Distinct raised top-left folder tab + crisp front body + inner document bar
                self.glass_panel(
                    Rect::new(cx - s * 0.84, cy - s * 0.72, s * 0.78, s * 0.44),
                    s * 0.18,
                    rgba_hex(palette::GLASS_DEEP, 0.45),
                    color,
                    (stroke * 0.92).max(1.6),
                    0.0,
                );
                self.glass_panel(
                    Rect::new(cx - s * 0.84, cy - s * 0.34, s * 1.68, s * 1.08),
                    s * 0.22,
                    rgba_hex(palette::GLASS_DEEP, 0.86),
                    color,
                    stroke,
                    0.0,
                );
                let [rc, gc, bc, ac] = color;
                let doc_col = [rc, gc, bc, ac * 0.88];
                self.icon_stroke_seg(
                    cx - s * 0.44,
                    cy + s * 0.18,
                    cx + s * 0.44,
                    cy + s * 0.18,
                    (stroke * 0.88).max(1.6),
                    doc_col,
                );
            }
            IconKind::Ssh => {
                // Terminal window frame + bold `>` chevron + `_` cursor bar
                self.glass_panel(
                    Rect::new(cx - s * 0.88, cy - s * 0.68, s * 1.76, s * 1.36),
                    s * 0.26,
                    rgba_hex(palette::GLASS_DEEP, 0.50),
                    color,
                    stroke,
                    0.0,
                );
                let sym_st = (stroke * 0.96).max(1.7);
                self.icon_stroke_seg(
                    cx - s * 0.46,
                    cy - s * 0.28,
                    cx - s * 0.08,
                    cy + s * 0.02,
                    sym_st,
                    color,
                );
                self.icon_stroke_seg(
                    cx - s * 0.46,
                    cy + s * 0.32,
                    cx - s * 0.08,
                    cy + s * 0.02,
                    sym_st,
                    color,
                );
                self.icon_stroke_seg(
                    cx + s * 0.14,
                    cy + s * 0.28,
                    cx + s * 0.52,
                    cy + s * 0.28,
                    sym_st,
                    color,
                );
            }
            IconKind::Vault => {
                // Hexagonal safe bezel + inner crystal diamond + bright central facet core
                let r_hex = s * 0.84;
                let hx = r_hex * 0.866_025_4;
                let hy = r_hex * 0.5;
                let hex = [
                    (cx, cy - r_hex),
                    (cx + hx, cy - hy),
                    (cx + hx, cy + hy),
                    (cx, cy + r_hex),
                    (cx - hx, cy + hy),
                    (cx - hx, cy - hy),
                ];
                let hex_st = (stroke * 0.94).max(1.7);
                for (i, &(x0, y0)) in hex.iter().enumerate() {
                    if let Some(&(x1, y1)) = hex.get((i + 1) % hex.len()) {
                        self.icon_stroke_seg(x0, y0, x1, y1, hex_st, color);
                    }
                }
                let rx = s * 0.34;
                let ry = s * 0.42;
                let dia = [(cx, cy - ry), (cx + rx, cy), (cx, cy + ry), (cx - rx, cy)];
                let dia_st = (stroke * 0.82).max(1.5);
                for (i, &(x0, y0)) in dia.iter().enumerate() {
                    if let Some(&(x1, y1)) = dia.get((i + 1) % dia.len()) {
                        self.icon_stroke_seg(x0, y0, x1, y1, dia_st, color);
                    }
                }
                self.icon_dot(cx, cy, (stroke * 1.15).max(2.0), color);
            }
            IconKind::Git => {
                // Clear vertical trunk + branch elbow + 3 unmistakably open commit rings
                let ring_r = (s * 0.27).max(2.45);
                let ring_st = (size * 0.068).clamp(1.10, 1.38);
                let line_st = (stroke * 0.84).max(1.55);
                let tx = cx - s * 0.44;
                let ty = cy - s * 0.56;
                let by = cy + s * 0.56;
                let rx = cx + s * 0.48;
                let ry = cy - s * 0.22;
                self.icon_stroke_seg(tx, ty + ring_r, tx, by - ring_r, line_st, color);
                let elbow_x = cx + s * 0.22;
                let elbow_y = cy + s * 0.16;
                self.icon_stroke_seg(tx, cy + s * 0.24, elbow_x, elbow_y, line_st, color);
                self.icon_stroke_seg(elbow_x, elbow_y, rx, ry + ring_r, line_st, color);
                for (nx, ny) in [(tx, ty), (tx, by), (rx, ry)] {
                    self.arc_ring(nx, ny, ring_r, ring_st, 1.0, color, color);
                }
            }
            IconKind::Audit => {
                // Clean document/ledger outline with 3 crisp entry rows + status dots
                self.glass_panel(
                    Rect::new(cx - s * 0.74, cy - s * 0.84, s * 1.48, s * 1.68),
                    s * 0.24,
                    rgba_hex(palette::GLASS_DEEP, 0.45),
                    color,
                    (stroke * 0.94).max(1.7),
                    0.0,
                );
                let bar_st = (stroke * 0.84).max(1.6);
                let dot_d = (stroke * 1.05).max(1.8);
                for (off, bar_w) in [(-0.38_f32, 0.56_f32), (0.0, 0.48), (0.38, 0.40)] {
                    let ry = cy + s * off;
                    self.icon_dot(cx - s * 0.36, ry, dot_d, color);
                    self.icon_stroke_seg(
                        cx - s * 0.10,
                        ry,
                        cx - s * 0.10 + s * bar_w,
                        ry,
                        bar_st,
                        color,
                    );
                }
            }
            IconKind::Settings => {
                // Unmistakable gear: central hollow ring + 8 evenly-spaced outer teeth
                let ring_r = s * 0.56;
                let ring_st = (stroke * 1.08).max(1.9);
                self.arc_ring(cx, cy, ring_r, ring_st, 1.0, color, color);
                let r0 = s * 0.52;
                let r1 = s * 0.84;
                let tooth_w = (stroke * 1.12).max(2.0);
                for k in 0..8_u32 {
                    let angle = k as f32 * std::f32::consts::FRAC_PI_4;
                    let (sa, ca) = angle.sin_cos();
                    self.icon_stroke_seg(
                        cx + ca * r0,
                        cy + sa * r0,
                        cx + ca * r1,
                        cy + sa * r1,
                        tooth_w,
                        color,
                    );
                }
            }
            IconKind::Lock => {
                self.arc_ring(
                    cx,
                    cy - s * 0.22,
                    s * 0.38,
                    (stroke * 0.95).max(1.7),
                    0.52,
                    color,
                    rgba_hex(0, 0.0),
                );
                self.glass_panel(
                    Rect::new(cx - s * 0.58, cy - s * 0.12, s * 1.16, s * 0.86),
                    s * 0.24,
                    rgba_hex(palette::GLASS_DEEP, 0.45),
                    color,
                    stroke,
                    0.0,
                );
                self.icon_dot(cx, cy + s * 0.30, (stroke * 1.1).max(2.0), color);
            }
            IconKind::Alert => {
                self.arc_ring(cx, cy, s * 0.78, stroke, 1.0, color, color);
                self.icon_stroke_seg(cx, cy - s * 0.36, cx, cy + s * 0.06, stroke, color);
                self.icon_dot(cx, cy + s * 0.34, (stroke * 1.2).max(2.0), color);
            }
            IconKind::Close => {
                let d = s * 0.54;
                self.icon_stroke_seg(cx - d, cy - d, cx + d, cy + d, stroke, color);
                self.icon_stroke_seg(cx + d, cy - d, cx - d, cy + d, stroke, color);
            }
            IconKind::Minimize => {
                self.icon_stroke_seg(
                    cx - s * 0.52,
                    cy + s * 0.14,
                    cx + s * 0.52,
                    cy + s * 0.14,
                    stroke,
                    color,
                );
            }
        }
    }

    pub fn hitbox(&mut self, id: &'static str, r: Rect) -> (bool, bool, bool) {
        self.register_interactive(id, r, false, false)
    }

    pub fn pill_badge(&mut self, r: Rect, label: &str, fg_hex: u32, bg_hex: u32, rim_hex: u32) {
        self.glass_panel(
            r,
            r.h * 0.5,
            rgba_hex(bg_hex, 0.84),
            rgba_hex(rim_hex, 0.76),
            1.1,
            0.48,
        );
        self.text_centered(r, label, FontStyle::Bold, 12.0, rgba_hex(fg_hex, 1.0));
    }

    /// Clickable frosted floating pill (for Audit Ribbon capsules & 3D SSH node pills!).
    pub fn frosted_pill_button(
        &mut self,
        id: &'static str,
        r: Rect,
        label: &str,
        fg_hex: u32,
        bg_hex: u32,
        rim_hex: u32,
        selected: bool,
    ) -> bool {
        let (hovered, pressed, focused) = self.register_interactive(id, r, false, false);
        let br = Rect::new(
            r.x,
            r.y + if pressed {
                1.5
            } else if hovered {
                -1.0
            } else {
                0.0
            },
            r.w,
            r.h,
        );
        if selected || hovered {
            self.shadow(br, br.h * 0.5, 10.0, rgba_hex(rim_hex, 0.30));
        }
        self.frosted_panel(
            br,
            br.h * 0.5,
            rgba_hex(bg_hex, if hovered || selected { 0.72 } else { 0.58 }),
            rgba_hex(
                if focused {
                    palette::FOCUS_RING
                } else {
                    rim_hex
                },
                if hovered || selected || focused {
                    0.92
                } else {
                    0.65
                },
            ),
            if selected || focused { 1.5 } else { 1.1 },
            0.75,
            0.96,
            0.35,
        );
        self.text_centered(
            br,
            label,
            FontStyle::Bold,
            12.0,
            rgba_hex(
                if hovered || selected {
                    palette::TEXT_PRIMARY
                } else {
                    fg_hex
                },
                1.0,
            ),
        );
        self.clicked_id == Some(id)
    }

    /// Sculpted tactile 3D glass/ceramic push button with press travel, lift shadow & focus ring.
    pub fn button_primary(
        &mut self,
        id: &'static str,
        r: Rect,
        label: &str,
        disabled: bool,
        coral: bool,
    ) -> bool {
        let (hovered, pressed, focused) = self.register_interactive(id, r, disabled, false);
        let travel = if pressed {
            2.0
        } else if hovered {
            -1.0
        } else {
            0.0
        };
        let br = Rect::new(r.x, r.y + travel, r.w, r.h);

        let (top, bot, txt, glow_col) = if disabled {
            (
                rgba_hex(0x233144, 0.86),
                rgba_hex(0x182332, 0.88),
                rgba_hex(0xB4C6D8, 0.88),
                rgba_hex(0, 0.0),
            )
        } else if coral {
            (
                rgba_hex(if hovered { 0xD84C45 } else { 0xC9413B }, 0.98),
                rgba_hex(if hovered { 0x9E302B } else { 0x8F2925 }, 0.99),
                rgba_hex(0xFFF6F5, 1.0),
                rgba_hex(0xC9413B, if hovered { 0.52 } else { 0.34 }),
            )
        } else {
            (
                rgba_hex(if hovered { 0x87E5FD } else { palette::CYAN }, 0.95),
                rgba_hex(palette::CYAN_SOFT, 0.97),
                rgba_hex(0x061522, 1.0),
                rgba_hex(palette::CYAN, if hovered { 0.44 } else { 0.24 }),
            )
        };

        if glow_col[3] > 0.0 {
            self.shadow(br.inset(1.0), br.h * 0.5, 16.0, glow_col);
        }
        if focused {
            self.glass_panel(
                Rect::new(br.x - 3.0, br.y - 3.0, br.w + 6.0, br.h + 6.0),
                br.h * 0.5 + 3.0,
                rgba_hex(0, 0.0),
                rgba_hex(palette::FOCUS_RING, 0.95),
                1.8,
                0.0,
            );
        }
        self.bevel_pill(
            br,
            br.h * 0.5,
            top,
            bot,
            1.6,
            if hovered { 1.0 } else { 0.55 },
        );
        self.text_centered(br, label, FontStyle::Bold, 13.0, txt);
        self.clicked_id == Some(id)
    }

    /// Thick smoked optical glass pill button (used for secondary capsule actions like `Autoriser une fois`).
    pub fn button_smoked_glass(
        &mut self,
        id: &'static str,
        r: Rect,
        label: &str,
        disabled: bool,
    ) -> bool {
        let (hovered, pressed, focused) = self.register_interactive(id, r, disabled, false);
        let travel = if pressed {
            1.5
        } else if hovered {
            -0.5
        } else {
            0.0
        };
        let br = Rect::new(r.x, r.y + travel, r.w, r.h);

        self.shadow(
            Rect::new(br.x, br.y + 3.0, br.w, br.h),
            br.h * 0.5,
            14.0,
            rgba_hex(0x02060D, 0.55),
        );
        let tint = if disabled {
            rgba_hex(0x1B2738, 0.68)
        } else if hovered {
            rgba_hex(0x283C54, 0.76)
        } else {
            rgba_hex(0x1E2D42, 0.72)
        };
        let rim = if focused {
            rgba_hex(palette::FOCUS_RING, 0.95)
        } else if disabled {
            rgba_hex(palette::GLACIER, 0.36)
        } else if hovered {
            rgba_hex(palette::GLACIER, 0.80)
        } else {
            rgba_hex(palette::GLACIER, 0.52)
        };
        let txt_col = if disabled {
            rgba_hex(0xB2C4D8, 0.88)
        } else {
            rgba_hex(palette::TEXT_PRIMARY, 1.0)
        };
        self.frosted_panel(
            br,
            br.h * 0.5,
            tint,
            rim,
            if focused { 1.8 } else { 1.25 },
            0.92,
            0.98,
            0.48,
        );
        self.text_centered(br, label, FontStyle::Regular, 12.8, txt_col);
        self.clicked_id == Some(id)
    }

    /// Sculpted optical glass secondary pill button (with real frosted depth when floating).
    pub fn button_glass(
        &mut self,
        id: &'static str,
        r: Rect,
        label: &str,
        disabled: bool,
        active: bool,
    ) -> bool {
        let (hovered, pressed, focused) = self.register_interactive(id, r, disabled, false);
        let travel = if pressed {
            1.5
        } else if hovered {
            -0.5
        } else {
            0.0
        };
        let br = Rect::new(r.x, r.y + travel, r.w, r.h);

        if active {
            self.shadow(br, br.h * 0.5, 10.0, rgba_hex(palette::CYAN, 0.24));
        }
        let fill = if disabled {
            rgba_hex(0x162233, 0.80)
        } else if active {
            rgba_hex(0x285571, 0.86)
        } else if hovered {
            rgba_hex(0x263E5B, 0.88)
        } else {
            rgba_hex(0x1B2B41, 0.78)
        };
        let border = if focused {
            rgba_hex(palette::FOCUS_RING, 0.95)
        } else if disabled {
            rgba_hex(palette::GLASS_RIM, 0.34)
        } else if active {
            rgba_hex(palette::CYAN, 0.90)
        } else if hovered {
            rgba_hex(palette::GLACIER, 0.74)
        } else {
            rgba_hex(palette::GLASS_RIM, 0.44)
        };
        let txt_col = if disabled {
            rgba_hex(0xB4C8DC, 0.90)
        } else if active || hovered {
            rgba_hex(palette::TEXT_PRIMARY, 1.0)
        } else {
            rgba_hex(palette::TEXT_SECONDARY, 1.0)
        };
        self.glass_panel(
            br,
            br.h * 0.5,
            fill,
            border,
            if focused { 1.8 } else { 1.15 },
            0.88,
        );
        self.text_centered(br, label, FontStyle::Regular, 12.5, txt_col);
        self.clicked_id == Some(id)
    }

    /// Physical visionOS sliding detent switch: carved frosted glass slot + specular metallic knob.
    pub fn tactile_switch(
        &mut self,
        id: &'static str,
        r: Rect,
        label: &str,
        checked: bool,
        danger_accent: bool,
    ) -> bool {
        let (hovered, _pressed, focused) = self.register_interactive(id, r, false, false);
        let accent = if danger_accent {
            palette::CORAL
        } else {
            palette::CYAN
        };
        let bg = if checked {
            rgba_hex(if danger_accent { 0x4E2226 } else { 0x17445B }, 0.90)
        } else if hovered {
            rgba_hex(0x1F3248, 0.88)
        } else {
            rgba_hex(0x142234, 0.84)
        };
        let rim = if focused {
            rgba_hex(palette::FOCUS_RING, 0.95)
        } else if checked {
            rgba_hex(accent, 0.90)
        } else if hovered {
            rgba_hex(palette::GLACIER, 0.68)
        } else {
            rgba_hex(palette::GLACIER, 0.44)
        };
        self.glass_panel(
            r,
            r.h * 0.5,
            bg,
            rim,
            if focused { 1.8 } else { 1.15 },
            0.84,
        );

        // Recessed carved glass pill track + specular brushed-chrome watch-crown sphere knob
        let tw = 46.0_f32;
        let th = (r.h - 8.0).clamp(20.0, 26.0);
        let tx = r.x + 7.0;
        let ty = r.y + (r.h - th) * 0.5;
        let track_col = if checked {
            rgba_hex(accent, 0.72)
        } else {
            rgba_hex(0x0D1726, 0.86)
        };
        let track = self.snapped(Rect::new(tx, ty, tw, th));
        self.recessed_panel(
            track,
            track.h * 0.5,
            track_col,
            rgba_hex(palette::GLACIER, if checked { 0.62 } else { 0.40 }),
            1.05,
            0.95,
        );
        // The same whole number of pixels all around the knob
        let gap = self.whole(2.0);
        let knob_d = track.h - gap * 2.0;
        let kx = if checked {
            track.x + track.w - knob_d - gap
        } else {
            track.x + gap
        };
        let ky = track.y + gap;
        // Crisp contact drop shadow beneath the machined chrome steel ball
        self.shadow(
            Rect::new(kx, ky + 1.5, knob_d, knob_d),
            knob_d * 0.5,
            6.5,
            rgba_hex(0x000000, 0.68),
        );
        self.bevel_pill(
            Rect::new(kx, ky, knob_d, knob_d),
            knob_d * 0.5,
            rgba_hex(0xF8FCFF, 1.0),
            rgba_hex(0x8AA4C2, 1.0),
            1.1,
            1.0,
        );

        let text_x = tx + tw + 11.0;
        let text_w = (r.x + r.w - text_x - 12.0).max(20.0);
        let text_col = if checked {
            rgba_hex(palette::TEXT_PRIMARY, 1.0)
        } else {
            rgba_hex(palette::TEXT_SECONDARY, 0.98)
        };
        let style = if checked {
            FontStyle::Bold
        } else {
            FontStyle::Regular
        };
        let ly = self.centered_top(r, style, 12.2);
        self.text_elided(text_x, ly, text_w, label, style, 12.2, text_col);
        self.clicked_id == Some(id)
    }

    /// Dynamic-row action button that supports arbitrary list lengths (no static ID cap).
    pub fn button_row(&mut self, r: Rect, label: &str) -> bool {
        let hovered = r.contains(self.input.mouse_x, self.input.mouse_y);
        if hovered {
            self.any_hovered = true;
        }
        let pressed = hovered && self.input.mouse_down;
        let br = Rect::new(r.x, r.y + if pressed { 1.5 } else { 0.0 }, r.w, r.h);
        self.glass_panel(
            br,
            br.h * 0.5,
            rgba_hex(if hovered { 0x26405D } else { 0x16253A }, 0.82),
            rgba_hex(
                if hovered {
                    palette::GLACIER
                } else {
                    palette::GLASS_RIM
                },
                if hovered { 0.74 } else { 0.36 },
            ),
            1.0,
            0.7,
        );
        self.text_centered(
            br,
            label,
            FontStyle::Regular,
            12.0,
            rgba_hex(
                if hovered {
                    palette::TEXT_PRIMARY
                } else {
                    palette::TEXT_SECONDARY
                },
                1.0,
            ),
        );
        hovered && self.input.mouse_clicked
    }

    /// Sleek carved frosted glass text input with cursor navigation, Ctrl+A highlight,
    /// click-to-place-cursor, horizontal auto-scroll, and masked password rendering.
    pub fn text_input(
        &mut self,
        id: &'static str,
        r: Rect,
        value: &str,
        placeholder: &str,
        masked: bool,
        hint: Option<&str>,
    ) -> bool {
        let (hovered, _pressed, focused) = self.register_interactive(id, r, false, true);
        let fill = rgba_hex(0x08101D, if focused { 0.94 } else { 0.88 });
        let rim = if focused {
            rgba_hex(palette::CYAN, 0.94)
        } else if hovered {
            rgba_hex(palette::GLASS_RIM, 0.68)
        } else {
            rgba_hex(palette::GLASS_RIM, 0.40)
        };
        self.recessed_panel(r, 11.0, fill, rim, if focused { 1.5 } else { 1.05 }, 0.65);

        let pad_l = 12.0;
        let hint_w = hint.map_or(0.0, |h| (h.len() as f32 * 8.2 + 20.0).max(44.0));
        let inner_w = (r.w - pad_l * 2.0 - hint_w).max(20.0);
        let font_sz = 12.2_f32;
        let ty = self.centered_top(r, FontStyle::Regular, font_sz);

        let char_count = value.chars().count();
        let display = if value.is_empty() {
            placeholder.to_owned()
        } else if masked {
            "•".repeat(char_count)
        } else {
            value.to_owned()
        };
        let col = if value.is_empty() {
            rgba_hex(0xB2C5D8, 0.90)
        } else {
            rgba_hex(palette::TEXT_PRIMARY, 1.0)
        };

        // Measure prefix up to cursor for horizontal scrolling & exact caret placement
        let cursor_idx = if focused {
            self.input.cursor_char.min(char_count)
        } else {
            char_count
        };
        let cursor_px = if value.is_empty() || cursor_idx == 0 {
            0.0
        } else {
            let prefix: String = display.chars().take(cursor_idx).collect();
            self.text
                .measure(&prefix, FontStyle::Regular, self.px(font_sz))
                / self.scale
        };
        let total_px = if value.is_empty() {
            0.0
        } else {
            self.text
                .measure(&display, FontStyle::Regular, self.px(font_sz))
                / self.scale
        };
        let scroll_x = if focused && cursor_px > inner_w - 6.0 {
            (cursor_px - (inner_w - 6.0)).max(0.0)
        } else {
            0.0
        };

        // Click-to-place-cursor calculation
        if hovered && self.input.mouse_clicked {
            if value.is_empty() {
                self.clicked_text_cursor = Some(0);
            } else {
                let rel_x = (self.input.mouse_x - (r.x + pad_l) + scroll_x).max(0.0);
                let mut acc = 0.0_f32;
                let mut best = char_count;
                for (i, ch) in display.chars().enumerate() {
                    let adv = self
                        .text
                        .glyph(FontStyle::Regular, ch, self.px(font_sz))
                        .advance
                        / self.scale;
                    if rel_x < acc + adv * 0.5 {
                        best = i;
                        break;
                    }
                    acc += adv;
                }
                self.clicked_text_cursor = Some(best);
            }
        }

        self.push_clip(Rect::new(
            r.x + 8.0,
            r.y + 2.0,
            (r.w - hint_w - 14.0).max(8.0),
            (r.h - 4.0).max(8.0),
        ));

        // Visual selection highlight when Ctrl+A is active
        if focused && self.input.select_all && !value.is_empty() {
            let sel_w = total_px.min(inner_w);
            self.glass_panel(
                Rect::new(r.x + pad_l - scroll_x, r.y + 5.0, sel_w, r.h - 10.0),
                4.0,
                rgba_hex(palette::CYAN, 0.30),
                rgba_hex(palette::CYAN, 0.50),
                0.8,
                0.0,
            );
        }

        self.text_raw(
            r.x + pad_l - scroll_x,
            ty,
            &display,
            FontStyle::Regular,
            font_sz,
            col,
        );

        if focused && ((self.input.time_secs * 2.0) as u32).is_multiple_of(2) {
            let cx = (r.x + pad_l + cursor_px - scroll_x).clamp(r.x + 9.0, r.x + pad_l + inner_w);
            self.glass_panel(
                Rect::new(cx, r.y + 6.0, 1.6, (r.h - 12.0).max(8.0)),
                0.8,
                rgba_hex(palette::CYAN, 0.96),
                rgba_hex(0, 0.0),
                0.0,
                0.0,
            );
        }
        self.pop_clip();

        if let Some(h_txt) = hint {
            let hh = (r.h - 8.0).clamp(20.0, 24.0);
            let hr = Rect::new(
                r.x + r.w - hint_w + 4.0,
                r.y + (r.h - hh) * 0.5,
                hint_w - 10.0,
                hh,
            );
            self.glass_panel(
                hr,
                6.0,
                rgba_hex(0x1E3048, 0.92),
                rgba_hex(palette::GLASS_RIM, 0.58),
                1.05,
                0.24,
            );
            self.text_centered(
                hr,
                h_txt,
                FontStyle::Bold,
                11.8,
                rgba_hex(palette::TEXT_PRIMARY, 0.96),
            );
        }

        self.clicked_id == Some(id)
    }

    pub fn segmented_3(
        &mut self,
        ids: [&'static str; 3],
        r: Rect,
        labels: [&str; 3],
        current: usize,
    ) -> Option<usize> {
        self.recessed_panel(
            r,
            r.h * 0.5,
            rgba_hex(0x0A1322, 0.78),
            rgba_hex(palette::GLASS_RIM, 0.32),
            1.0,
            0.55,
        );
        let seg_w = (r.w - 6.0) / 3.0;
        let mut chosen = None;
        for i in 0..3 {
            let sr = Rect::new(r.x + 3.0 + seg_w * i as f32, r.y + 3.0, seg_w, r.h - 6.0);
            let is_sel = current == i;
            let label = labels.get(i).copied().unwrap_or("");
            let id = ids.get(i).copied().unwrap_or("");
            let (hovered, _, focused) = self.register_interactive(id, sr, false, false);
            if is_sel {
                let fill = if i == 2 && label.eq_ignore_ascii_case("prod") {
                    rgba_hex(palette::CORAL_DARK, 0.92)
                } else {
                    rgba_hex(0x275B78, 0.94)
                };
                let rim = if i == 2 && label.eq_ignore_ascii_case("prod") {
                    rgba_hex(palette::CORAL, 0.88)
                } else {
                    rgba_hex(palette::CYAN, 0.88)
                };
                self.glass_panel(sr, sr.h * 0.5, fill, rim, 1.1, 0.72);
            } else if hovered || focused {
                self.glass_panel(
                    sr,
                    sr.h * 0.5,
                    rgba_hex(0x20324A, 0.55),
                    rgba_hex(
                        if focused {
                            palette::FOCUS_RING
                        } else {
                            palette::GLASS_RIM
                        },
                        0.45,
                    ),
                    1.0,
                    0.2,
                );
            }
            self.text_centered(
                sr,
                label,
                if is_sel {
                    FontStyle::Bold
                } else {
                    FontStyle::Regular
                },
                12.2,
                rgba_hex(
                    if is_sel {
                        palette::TEXT_PRIMARY
                    } else {
                        palette::TEXT_SECONDARY
                    },
                    1.0,
                ),
            );
            if self.clicked_id == Some(id) {
                chosen = Some(i);
            }
        }
        chosen
    }
}
