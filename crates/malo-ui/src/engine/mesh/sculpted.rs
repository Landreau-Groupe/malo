//! Sculpted parts: moulded crystal blocks, the engraved chevron, the ribbed petals of the vault, the
//! brilliant-cut gem and the server discs. Normals are those of the real surface: flat facets stay
//! flat, curves stay smooth and every bevel draws its own line of light.

use std::f32::consts::{FRAC_PI_2, FRAC_PI_4, TAU};

use super::MeshData;
use super::machined::turned_part;
use crate::engine::math::{Mat4, Vec2, Vec3};

/// Two faces whose normals are closer than this (cosine of about 25°) read as one curved surface.
const SMOOTH: f32 = 0.90;

/// Closed ring of points, each with its ambient occlusion.
type Ring = Vec<(Vec3, f32)>;

fn cross(a: Vec2, b: Vec2) -> f32 {
    a.x * b.y - a.y * b.x
}

fn mix(a: Vec2, b: Vec2, t: f32) -> Vec2 {
    Vec2::new(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t)
}

fn distance_to_segment(p: Vec2, a: Vec2, b: Vec2) -> f32 {
    let (ex, ey) = (b.x - a.x, b.y - a.y);
    let along = (p.x - a.x) * ex + (p.y - a.y) * ey;
    let t = (along / (ex * ex + ey * ey).max(1.0e-9)).clamp(0.0, 1.0);
    let nearest = mix(a, b, t);
    (p.x - nearest.x).hypot(p.y - nearest.y)
}

/// Counter-clockwise outline moved inwards by `depth`, point for point. Near a corner, the points
/// that would cross its other side are laid out along the two edges leading to the new corner.
fn inset(outline: &[(f32, f32)], depth: f32) -> Vec<Vec2> {
    let n = outline.len().max(1);
    let at = |i: usize| {
        let (x, y) = outline.get(i % n).copied().unwrap_or_default();
        Vec2::new(x, y)
    };
    // Direction of the edge leaving a point
    let heading = |i: usize| {
        let (a, b) = (at(i), at(i + 1));
        let (dx, dy) = (b.x - a.x, b.y - a.y);
        let len = dx.hypot(dy).max(1.0e-6);
        Vec2::new(dx / len, dy / len)
    };
    // Moved point, whether it kept its distance to the whole outline, and how straight it was
    let moved: Vec<(Vec2, bool, f32)> = (0..n)
        .map(|i| {
            let (u, w) = (heading(i + n - 1), heading(i));
            let straight = u.x * w.x + u.y * w.y;
            let reach = depth / (1.0 + straight).max(0.3);
            let c = at(i);
            let p = Vec2::new(c.x - (u.y + w.y) * reach, c.y + (u.x + w.x) * reach);
            let clear = (0..n).all(|k| distance_to_segment(p, at(k), at(k + 1)) > depth * 0.999);
            (p, depth <= 0.0 || clear, straight)
        })
        .collect();
    let kept = |i: usize| moved.get(i % n).filter(|m| m.1).map(|m| m.0);
    (0..n)
        .map(|i| {
            if let Some(p) = kept(i) {
                return p;
            }
            let before = (1..n).find_map(|k| kept(i + n - k).map(|p| (k, p)));
            let after = (1..n).find_map(|k| kept(i + k).map(|p| (k, p)));
            let (Some((back, p)), Some((ahead, q))) = (before, after) else {
                return at(i);
            };
            // New corner: where the edges leaving the two kept points meet
            let first = i + n - back;
            let (u, w) = (heading(first), heading(i + ahead + n - 1));
            let gap = Vec2::new(q.x - p.x, q.y - p.y);
            let turn = cross(u, w);
            let (from_p, from_q) = (cross(gap, w), cross(u, gap));
            let tip = if turn > 0.05 && from_p > 0.0 && from_q > 0.0 {
                Vec2::new(p.x + u.x * from_p / turn, p.y + u.y * from_p / turn)
            } else {
                mix(p, q, 0.5)
            };
            // It belongs to the sharpest point between them
            let count = back + ahead;
            let bend = |k: usize| moved.get((first + k) % n).map_or(1.0, |m| m.2);
            let sharpest = (1..count)
                .min_by(|a, b| bend(*a).total_cmp(&bend(*b)))
                .unwrap_or(1);
            if back <= sharpest {
                mix(p, tip, back as f32 / sharpest as f32)
            } else {
                mix(tip, q, (back - sharpest) as f32 / (count - sharpest) as f32)
            }
        })
        .collect()
}

/// Outline at a given inset, depth and ambient occlusion.
fn ring_at(outline: &[(f32, f32)], (depth, z, ao): (f32, f32, f32)) -> Ring {
    inset(outline, depth)
        .into_iter()
        .map(|p| (Vec3::new(p.x, p.y, z), ao))
        .collect()
}

impl MeshData {
    /// Joins closed rings, listed from the back, around the outside, to the front. Faces share their
    /// normals where the surface curves, and keep their own along a real edge.
    fn loft(&mut self, rings: &[Ring]) {
        let n = rings.first().map_or(0, Vec::len).max(1);
        let spans = rings.len().saturating_sub(1);
        let at = |k: usize, i: usize| {
            let point = rings.get(k).and_then(|ring| ring.get(i % n));
            point.copied().unwrap_or((Vec3::ZERO, 1.0))
        };
        // Normal of a face, scaled by its area: large faces lead where several meet
        let face = |k: usize, i: usize| {
            let (up, across) = (
                at(k + 1, i + 1).0 - at(k, i).0,
                at(k + 1, i).0 - at(k, i + 1).0,
            );
            up.cross(across)
        };
        for k in 0..spans {
            for i in 0..n {
                let own = face(k, i);
                if own.length() < 1.0e-8 {
                    continue;
                }
                let mut put = |row: usize, col: usize| {
                    let mut normal = Vec3::ZERO;
                    for near in row.saturating_sub(1)..(row + 1).min(spans) {
                        for side in [face(near, col + n - 1), face(near, col)] {
                            if side.dot(own) > SMOOTH * side.length() * own.length() {
                                normal = normal + side;
                            }
                        }
                    }
                    let uv = Vec2::new(col as f32 / n as f32, row as f32 / spans as f32);
                    let (p, ao) = at(row, col);
                    self.push_vert_ao(p, normal * 1.0e4, uv, ao)
                };
                let a = put(k, i);
                let b = put(k, i + 1);
                let c = put(k + 1, i + 1);
                let d = put(k + 1, i);
                self.push_quad(a, b, c, d);
            }
        }
    }

    /// Flat facet, listed counter-clockwise as seen from outside.
    fn facet(&mut self, points: &[Vec3], ao: f32) {
        let (Some(&a), Some(&b), Some(&c)) = (points.first(), points.get(1), points.get(2)) else {
            return;
        };
        let d = points.get(3).copied().unwrap_or(a);
        let max_abs = |v: Vec3| v.x.abs().max(v.y.abs()).max(v.z.abs());
        let scale = |v: Vec3, s: f32| Vec3::new(v.x / s, v.y / s, v.z / s);
        let (u, v) = (c - a, d - b);
        let (su, sv) = (max_abs(u), max_abs(v));
        let n = if su > 0.0 && sv > 0.0 && su.is_finite() && sv.is_finite() {
            let raw = scale(u, su).cross(scale(v, sv));
            let sr = max_abs(raw);
            if sr > 0.0 && sr.is_finite() {
                scale(raw, sr)
            } else {
                Vec3::UP
            }
        } else {
            Vec3::UP
        };
        let uv = Vec2::new(0.5, 0.5);
        let ids: Vec<u32> = points
            .iter()
            .map(|&p| self.push_vert_ao(p, n, uv, ao))
            .collect();
        for pair in ids.windows(2).skip(1) {
            if let (Some(&hub), &[i, j]) = (ids.first(), pair) {
                self.push_tri(hub, i, j);
            }
        }
    }

    /// Facet of a convex stone around the origin: it always faces outwards.
    fn gem_facet(&mut self, points: &[Vec3]) {
        let (Some(&a), Some(&b), Some(&c)) = (points.first(), points.get(1), points.get(2)) else {
            return;
        };
        if (b - a).cross(c - a).dot(a + b + c) < 0.0 {
            let turned: Vec<Vec3> = points.iter().rev().copied().collect();
            self.facet(&turned, 1.0);
        } else {
            self.facet(points, 1.0);
        }
    }

    /// Grid over a parametric surface given as position and ambient occlusion. `flip` turns it over.
    fn skin(&mut self, us: &[f32], vs: &[f32], at: &dyn Fn(f32, f32) -> (Vec3, f32), flip: bool) {
        const STEP: f32 = 6.0e-4;
        let base = u32::try_from(self.vertices.len()).unwrap_or(0);
        for &v in vs {
            for &u in us {
                let (p, ao) = at(u, v);
                let along_u = (at(u + STEP, v).0 - at(u - STEP, v).0) * (0.5 / STEP);
                let along_v = (at(u, v + STEP).0 - at(u, v - STEP).0) * (0.5 / STEP);
                let n = along_u.cross(along_v);
                let uv = Vec2::new(u * 0.5 + 0.5, v * 0.5 + 0.5);
                self.push_vert_ao(p, if flip { -n } else { n }, uv, ao);
            }
        }
        let (cols, rows) = (us.len() as u32, vs.len() as u32);
        for row in 1..rows {
            for col in 1..cols {
                let d = base + row * cols + col;
                let (a, b, c) = (d - cols - 1, d - cols, d - 1);
                if flip {
                    self.push_quad(a, c, d, b);
                } else {
                    self.push_quad(a, b, d, c);
                }
            }
        }
    }
}

/// Moulded crystal block: polished side wall, wide bevel and a face ground like a lens, the same on
/// both sides. `uv` maps the bounding box of the outline.
#[must_use]
pub fn crystal_block(outline: &[(f32, f32)], half: f32, bevel: f32, dome: f32) -> MeshData {
    const LIP: f32 = 0.009;
    const RINGS: u16 = 8;
    if outline.is_empty() {
        return MeshData::default();
    }
    let mut reach = 0.1_f32;
    let (mut low, mut high) = (Vec2::new(f32::MAX, f32::MAX), Vec2::new(f32::MIN, f32::MIN));
    for &(x, y) in outline {
        reach = reach.max(x.hypot(y));
        low = Vec2::new(low.x.min(x), low.y.min(y));
        high = Vec2::new(high.x.max(x), high.y.max(y));
    }
    let slope = 2.0 * (dome / reach);
    let depth_at = |x: f32, y: f32| {
        let (nx, ny) = (x / reach, y / reach);
        half + dome - (nx * nx + ny * ny) * dome
    };

    // The bevel rises from the wall to the lens, wherever its surface is
    let wall = half * 0.40;
    let mut rim = ring_at(outline, (bevel + LIP, 0.0, 1.0));
    let mut edge = ring_at(outline, (bevel, 0.0, 0.92));
    for (p, _) in &mut rim {
        p.z = depth_at(p.x, p.y);
    }
    for (p, _) in &mut edge {
        p.z = depth_at(p.x, p.y) - LIP * 0.6;
    }
    let front = [
        ring_at(outline, (0.0, wall, 1.0)),
        ring_at(outline, (LIP, wall + LIP * 0.6, 1.0)),
        edge,
        rim.clone(),
    ];
    let back = front.iter().rev().map(|ring| {
        let mirrored = ring.iter().map(|&(p, ao)| (Vec3::new(p.x, p.y, -p.z), ao));
        mirrored.collect::<Ring>()
    });
    let rings: Vec<Ring> = back.chain(front.iter().cloned()).collect();
    let mut m = MeshData::default();
    m.loft(&rings);

    let map = |x: f32, y: f32| {
        Vec2::new(
            (x - low.x) / (high.x - low.x).max(1.0e-3),
            (y - low.y) / (high.y - low.y).max(1.0e-3),
        )
    };
    for vertex in &mut m.vertices {
        let uv = map(vertex.pos[0], vertex.pos[1]);
        vertex.uv = [uv.x, uv.y];
    }
    for side in [1.0_f32, -1.0] {
        let top = Vec3::new(0.0, 0.0, side * depth_at(0.0, 0.0));
        let hub = m.push_vert(top, Vec3::new(0.0, 0.0, side), map(0.0, 0.0));
        let mut inner: Vec<u32> = Vec::new();
        for step in 1..=RINGS {
            let t = f32::from(step) / f32::from(RINGS);
            let ring: Vec<u32> = rim
                .iter()
                .map(|(p, _)| {
                    let (x, y) = (p.x * t, p.y * t);
                    let at = Vec3::new(x, y, side * depth_at(x, y));
                    let n = Vec3::new(slope * (x / reach), slope * (y / reach), side);
                    m.push_vert(at, n, map(x, y))
                })
                .collect();
            for (i, &b0) in ring.iter().enumerate() {
                let j = (i + 1) % ring.len();
                let Some(&b1) = ring.get(j) else {
                    continue;
                };
                match (inner.get(i), inner.get(j)) {
                    (Some(&a0), Some(&a1)) if side > 0.0 => m.push_quad(a0, b0, b1, a1),
                    (Some(&a0), Some(&a1)) => m.push_quad(a0, a1, b1, b0),
                    _ if side > 0.0 => m.push_tri(hub, b0, b1),
                    _ => m.push_tri(hub, b1, b0),
                }
            }
            inner = ring;
        }
    }
    m
}

/// Slim metal belt around an outline, with chamfered edges.
#[must_use]
pub fn bezel(outline: &[(f32, f32)], width: f32, half: f32) -> MeshData {
    let c = (width * 0.25).min(half * 0.4);
    let (outer, inner) = (-width * 0.5, width * 0.5);
    let section = [
        (outer + c, -half, 0.55),
        (outer, c - half, 0.75),
        (outer, half - c, 1.0),
        (outer + c, half, 1.0),
        (inner - c, half, 1.0),
        (inner, half - c, 0.70),
        (inner, c - half, 0.50),
        (inner - c, -half, 0.50),
        (outer + c, -half, 0.55),
    ];
    let mut m = MeshData::default();
    m.loft(&section.map(|point| ring_at(outline, point)));
    m
}

/// Malo chevron, cut into the crystal: flat facets fall from its outline (z = 0) to a V-shaped
/// groove, inside a narrow polished lip.
#[must_use]
pub fn engraved_chevron(depth: f32) -> MeshData {
    const LIP: f32 = 0.014;
    let outline = [
        (0.0, -0.27),
        (0.36, 0.05),
        (0.36, 0.25),
        (0.0, -0.05),
        (-0.36, 0.25),
        (-0.36, 0.05),
    ];
    let [bottom, low_r, high_r, top, high_l, low_l] = outline.map(|(x, y)| Vec3::new(x, y, 0.0));
    let mid = Vec3::new(0.0, -0.16, -depth);
    let (end_r, end_l) = (
        Vec3::new(0.274, 0.076, -depth),
        Vec3::new(-0.274, 0.076, -depth),
    );
    let mut m = MeshData::default();
    m.facet(&[bottom, low_r, end_r, mid], 0.92);
    m.facet(&[low_r, high_r, end_r], 0.96);
    m.facet(&[high_r, top, mid, end_r], 0.86);
    m.facet(&[top, high_l, end_l, mid], 0.86);
    m.facet(&[high_l, low_l, end_l], 0.96);
    m.facet(&[low_l, bottom, mid, end_l], 0.92);
    let lip = [(-LIP, 0.008, 1.0), (0.0, 0.0, 1.0)].map(|point| ring_at(&outline, point));
    m.loft(&lip);
    m
}

/// Open band of radius 1 and width 1 around +Z. `uv.x` runs along it and `uv.y` across.
#[must_use]
pub fn halo_band(segs: u16) -> MeshData {
    let mut m = MeshData::default();
    for i in 0..=segs {
        let u = f32::from(i) / f32::from(segs.max(1));
        let (sa, ca) = (u * TAU).sin_cos();
        let n = Vec3::new(ca, sa, 0.0);
        let back = m.push_vert(n - Vec3::new(0.0, 0.0, 0.5), n, Vec2::new(u, 0.0));
        m.push_vert(n + Vec3::new(0.0, 0.0, 0.5), n, Vec2::new(u, 1.0));
        if i > 0 {
            m.push_quad(back - 2, back, back + 1, back - 1);
        }
    }
    m
}

/// Spherical shell patch, with parameters from -1 to 1 in longitude and latitude.
struct Shell {
    radius: f32,
    half_lon: f32,
    half_lat: f32,
}

impl Shell {
    fn point(&self, u: f32, v: f32, r: f32) -> Vec3 {
        let (slon, clon) = (u * self.half_lon).sin_cos();
        let (slat, clat) = (v * self.half_lat).sin_cos();
        Vec3::new(clat * slon, slat, clat * clon) * r
    }

    /// Distance to the closest rim, along the surface. Negative outside.
    fn rim(&self, u: f32, v: f32) -> f32 {
        ((1.0 - u.abs()) * self.half_lon).min((1.0 - v.abs()) * self.half_lat) * self.radius
    }

    /// Grid lines from -1 to 1 on both sides of every crease of the relief, then at even steps.
    /// Creases are given as distances to the rim and, for the ribs, to the middle of the patch.
    fn lines(&self, half: f32, from_rim: &[f32], from_mid: &[f32], steps: u16) -> Vec<f32> {
        let span = half * self.radius;
        let mut lines: Vec<f32> = (0..=steps)
            .map(|i| f32::from(i) / f32::from(steps.max(1)) * 2.0 - 1.0)
            .collect();
        let creases = from_rim
            .iter()
            .map(|d| 1.0 - d / span)
            .chain(from_mid.iter().map(|d| d / span));
        for c in creases {
            for x in [c - 0.004, c + 0.004] {
                lines.push(x.clamp(-1.0, 1.0));
                lines.push((-x).clamp(-1.0, 1.0));
            }
        }
        lines.sort_by(f32::total_cmp);
        lines.dedup_by(|a, b| (*a - *b).abs() < 1.0e-3);
        lines
    }
}

/// Petal of the vault: a spherical shell with a chamfered rim, a fine panel line and flat side walls.
#[must_use]
pub fn vault_petal(outer_r: f32, thickness: f32, half_lon: f32, half_lat: f32) -> MeshData {
    const CHAMFER: f32 = 0.020;
    const LINE: f32 = 0.088;
    const LINE_HALF: f32 = 0.007;
    let shell = Shell {
        radius: outer_r,
        half_lon,
        half_lat,
    };
    let inner_r = outer_r - thickness;
    let rim_r = outer_r - CHAMFER * 0.8;
    let outside = |u: f32, v: f32| {
        let d = shell.rim(u, v);
        let line = (1.0 - (d - LINE).abs() / LINE_HALF).max(0.0);
        let r = outer_r - (CHAMFER - d).max(0.0) * 0.8 - line * 0.006;
        (shell.point(u, v, r), 1.0 - 0.5 * line)
    };
    let inside = |u: f32, v: f32| (shell.point(u, v, inner_r), 0.42);
    let creases = [CHAMFER, LINE - LINE_HALF, LINE, LINE + LINE_HALF];
    let us = shell.lines(half_lon, &creases, &[], 8);
    let vs = shell.lines(half_lat, &creases, &[], 16);

    let mut m = MeshData::default();
    m.skin(&us, &vs, &outside, false);
    m.skin(&us, &vs, &inside, true);
    let across = |w: f32| inner_r + (rim_r - inner_r) * (w * 0.5 + 0.5);
    for (end, flip) in [(-1.0_f32, false), (1.0, true)] {
        let side = |w: f32, v: f32| (shell.point(end, v, across(w)), 0.72);
        m.skin(&[-1.0, 1.0], &vs, &side, flip);
        let tip = |u: f32, w: f32| (shell.point(u, end, across(w)), 0.72);
        m.skin(&us, &[-1.0, 1.0], &tip, flip);
    }
    m
}

/// Inside of a petal: a skin stiffened by a frame, two meridian ribs and three cross ribs.
#[must_use]
pub fn vault_petal_liner(radius: f32, half_lon: f32, half_lat: f32) -> MeshData {
    const HEIGHT: f32 = 0.036;
    const FLANK: f32 = 0.008;
    let shell = Shell {
        radius,
        half_lon,
        half_lat,
    };
    let bar = |x: f32, half: f32| ((half + FLANK - x.abs()) / FLANK).clamp(0.0, 1.0);
    let (rib_u, rib_v) = (half_lon * radius * 0.38, half_lat * radius * 0.5);
    let relief = |u: f32, v: f32| {
        let d = shell.rim(u, v);
        let frame = bar(d - 0.036, 0.018);
        if d < 0.036 {
            return frame;
        }
        let (x, y) = (u * half_lon * radius, v * half_lat * radius);
        frame
            .max(bar(x.abs() - rib_u, 0.012))
            .max(bar(y, 0.014))
            .max(bar(y.abs() - rib_v, 0.014))
    };
    let at = |u: f32, v: f32| {
        let h = relief(u, v);
        (shell.point(u, v, radius - HEIGHT * h), 0.34 + 0.58 * h)
    };
    let around = |mid: f32, half: f32| [half + FLANK, half].map(|w| [mid - w, mid + w]);
    let frame = [0.010, 0.018, 0.054, 0.062];
    let ribs_u = around(rib_u, 0.012).concat();
    let ribs_v = [around(rib_v, 0.014).concat(), vec![0.014, 0.014 + FLANK]].concat();
    let us = shell.lines(half_lon, &frame, &ribs_u, 6);
    let vs = shell.lines(half_lat, &frame, &ribs_v, 14);
    let mut m = MeshData::default();
    m.skin(&us, &vs, &at, true);
    m
}

/// Polar cap of the vault: spherical shell with a chamfered skirt, a turned groove and a flat boss.
#[must_use]
pub fn vault_polar_cap(outer_r: f32, thickness: f32, min_lat: f32) -> MeshData {
    let at = |lat: f32, r: f32, ao: f32| ((lat.cos() * r).max(0.0), lat.sin() * r, ao);
    let arc = |from: f32, to: f32, r: f32, ao: f32| {
        (0..=10_u8).map(move |i| at(from + (to - from) * f32::from(i) / 10.0, r, ao))
    };
    let mut profile: Vec<(f32, f32, f32)> = Vec::with_capacity(32);
    profile.extend(arc(FRAC_PI_2, min_lat, outer_r - thickness, 0.40));
    profile.push(at(min_lat, outer_r - 0.016, 0.72));
    profile.extend(arc(min_lat + 0.026, 1.395, outer_r, 1.0));
    profile.push(at(1.400, outer_r - 0.010, 0.42));
    profile.push(at(1.425, outer_r - 0.010, 0.42));
    profile.push(at(1.430, outer_r + 0.003, 0.95));
    profile.push(at(1.442, outer_r + 0.009, 1.0));
    profile.push((0.0, outer_r + 0.010, 1.0));
    turned_part(&profile, 48)
}

/// Bearing hub around +Z: stepped flange, raised inner ring, open bore and six fasteners.
#[must_use]
pub fn lock_hinge_ring(outer_r: f32, bore_r: f32, depth: f32) -> MeshData {
    let h = depth * 0.5;
    let (flange, step) = (h - 0.012, 0.010);
    let ring_r = bore_r + (outer_r - bore_r) * 0.52;
    let upright = Mat4::rotate_x(FRAC_PI_2);
    let mut m = MeshData::default();
    m.append(
        &turned_part(
            &[
                (bore_r + 0.006, -h, 0.45),
                (outer_r - step, -h, 0.55),
                (outer_r, step - h, 0.75),
                (outer_r, flange - step, 0.95),
                (outer_r - step, flange, 1.0),
                (ring_r + 0.006, flange, 0.62),
                (ring_r, flange + 0.004, 0.70),
                (ring_r, h - 0.005, 1.0),
                (ring_r - 0.005, h, 1.0),
                (bore_r + 0.034, h, 1.0),
                (bore_r + 0.030, h - 0.014, 0.35),
                (bore_r + 0.016, h - 0.014, 0.35),
                (bore_r + 0.012, h - 0.003, 0.95),
                (bore_r + 0.006, h - 0.003, 1.0),
                (bore_r, h - 0.009, 0.90),
                (bore_r, 0.006 - h, 0.35),
                (bore_r + 0.006, -h, 0.45),
            ],
            48,
        ),
        upright,
    );
    let stud = turned_part(
        &[
            (0.0095, 0.0, 0.40),
            (0.0095, 0.005, 0.95),
            (0.0070, 0.0075, 1.0),
            (0.0, 0.0075, 1.0),
        ],
        10,
    );
    let orbit = f32::midpoint(ring_r, outer_r) - step * 0.3;
    for i in 0..6_u8 {
        let (sa, ca) = ((f32::from(i) + 0.5) / 6.0 * TAU).sin_cos();
        let seat = Vec3::new(ca * orbit, flange, sa * orbit);
        m.append(&stud, upright.mul(Mat4::translate(seat)));
    }
    m
}

/// Brilliant-cut stone: table, star, kite and girdle facets above, long pavilion facets below.
#[must_use]
pub fn brilliant_gem(radius: f32, height: f32) -> MeshData {
    let at = |turn: f32, r: f32, y: f32| {
        let (sa, ca) = (turn * FRAC_PI_4).sin_cos();
        Vec3::new(ca * r * radius, y * height, sa * r * radius)
    };
    let (table, culet) = (Vec3::new(0.0, 0.50, 0.0), Vec3::new(0.0, -0.50, 0.0));
    let (table, culet) = (table * height, culet * height);
    let mut m = MeshData::default();
    for i in 0..8_u8 {
        let k = f32::from(i);
        let (t0, t1) = (at(k, 0.54, 0.50), at(k + 1.0, 0.54, 0.50));
        let (star, star_before) = (at(k + 0.5, 0.76, 0.37), at(k - 0.5, 0.76, 0.37));
        let girdle = |turn: f32| (at(turn, 1.0, 0.150), at(turn, 1.0, 0.120));
        let ((g0, h0), (g1, h1), (g2, h2)) = (girdle(k), girdle(k + 0.5), girdle(k + 1.0));
        let (pav, pav_before) = (at(k + 0.5, 0.42, -0.255), at(k - 0.5, 0.42, -0.255));

        m.gem_facet(&[table, t0, t1]);
        m.gem_facet(&[t0, star, t1]);
        m.gem_facet(&[t0, star_before, g0, star]);
        m.gem_facet(&[star, g0, g1]);
        m.gem_facet(&[star, g1, g2]);
        m.gem_facet(&[g0, h0, h1, g1]);
        m.gem_facet(&[g1, h1, h2, g2]);
        m.gem_facet(&[h0, pav, h1]);
        m.gem_facet(&[h1, pav, h2]);
        m.gem_facet(&[h0, pav_before, culet, pav]);
    }
    m
}

/// Server disc around +Y: foot, body, light channel, chamfered shoulder and recessed deck. The dark
/// bottom of the channel (ambient occlusion 0.30) is where the shader sets the status lights.
#[must_use]
pub fn server_disc(radius: f32, height: f32) -> MeshData {
    let (r, h) = (radius, height * 0.5);
    turned_part(
        &[
            (0.0, -h, 0.50),
            (r * 0.80, -h, 0.50),
            (r * 0.83, 0.010 - h, 0.55),
            (r * 0.83, 0.020 - h, 0.50),
            (r - 0.012, 0.020 - h, 0.55),
            (r, 0.032 - h, 0.88),
            (r, -0.030, 0.95),
            (r - 0.007, -0.023, 0.95),
            (r - 0.024, -0.021, 0.30),
            (r - 0.024, 0.003, 0.30),
            (r - 0.007, 0.005, 0.95),
            (r, 0.012, 1.0),
            (r, h - 0.034, 1.0),
            (r - 0.016, h - 0.012, 1.0),
            (r * 0.87, h - 0.004, 1.0),
            (r * 0.835, h - 0.004, 1.0),
            (r * 0.815, h - 0.010, 0.85),
            (r * 0.80, h - 0.024, 0.45),
            (0.0, h - 0.024, 0.55),
        ],
        48,
    )
}

/// Glass lens around +Y: flat base, polished edge and a shallow dome.
#[must_use]
pub fn lens(radius: f32, edge: f32, dome: f32) -> MeshData {
    let c = edge * 0.35;
    let mut profile = vec![
        (0.0, 0.0, 0.60),
        (radius - c, 0.0, 0.70),
        (radius, c, 0.90),
        (radius, edge - c, 1.0),
    ];
    profile.extend((0..=10_u8).map(|i| {
        let t = 1.0 - f32::from(i) / 10.0;
        ((radius - c) * t, edge + dome * (1.0 - t * t), 1.0)
    }));
    turned_part(&profile, 48)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mesh::{malo_shield_outline, prod_shield_outline};

    #[test]
    fn sculpted_parts_have_outward_faces() {
        for m in [
            crystal_block(&malo_shield_outline(), 0.12, 0.115, 0.15),
            crystal_block(&prod_shield_outline(), 0.11, 0.09, 0.20),
            bezel(&malo_shield_outline(), 0.036, 0.036),
            engraved_chevron(0.10),
            halo_band(96),
            vault_petal(0.78, 0.092, 0.496, 1.24),
            vault_petal_liner(0.684, 0.470, 1.19),
            vault_polar_cap(0.785, 0.078, 1.19),
            lock_hinge_ring(0.24, 0.105, 0.095),
            brilliant_gem(0.20, 0.54),
            server_disc(0.35, 0.21),
            lens(0.27, 0.014, 0.018),
        ] {
            m.assert_sound();
        }
    }

    #[test]
    fn insets_keep_their_distance_even_at_sharp_corners() {
        for outline in [malo_shield_outline(), prod_shield_outline()] {
            for depth in [0.009, 0.10, 0.127] {
                let moved = inset(&outline, depth);
                assert_eq!(moved.len(), outline.len());
                for p in moved {
                    let edges = outline.iter().zip(outline.iter().cycle().skip(1));
                    let gap = edges.fold(f32::MAX, |gap, (&(ax, ay), &(bx, by))| {
                        gap.min(distance_to_segment(p, Vec2::new(ax, ay), Vec2::new(bx, by)))
                    });
                    assert!(
                        gap > depth * 0.98 && gap < depth * 1.03,
                        "{gap} for {depth}"
                    );
                }
            }
        }
    }

    #[test]
    fn ribs_stand_proud_of_the_liner() {
        let depth = |m: &MeshData| {
            m.vertices
                .iter()
                .fold((f32::MAX, 0.0_f32), |(low, high), v| {
                    let r = Vec3::new(v.pos[0], v.pos[1], v.pos[2]).length();
                    (low.min(r), high.max(r))
                })
        };
        let (rib, skin) = depth(&vault_petal_liner(0.684, 0.470, 1.19));
        assert!((skin - 0.684).abs() < 1.0e-3);
        assert!((skin - rib - 0.036).abs() < 1.0e-3);
    }
}
