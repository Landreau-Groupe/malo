//! Machined and moulded parts with hard edges: every facet keeps its own normals, so the studio
//! lights draw one crisp line per chamfer instead of a soft "melted plastic" gradient.

use std::f32::consts::{FRAC_1_SQRT_2, FRAC_PI_2, TAU};

use super::{MeshData, Vertex};
use crate::engine::math::{Mat4, Vec2, Vec3, cubic_bezier};

/// One band of a turned surface, between two circles around +Y.
struct Band {
    from: (f32, f32),
    to: (f32, f32),
    v: (f32, f32),
    ao: (f32, f32),
}

impl Band {
    /// Unit normal in the (radius, height) plane, or nothing for a band without extent.
    fn normal(&self) -> Option<(f32, f32)> {
        let (dr, dy) = (self.to.0 - self.from.0, self.to.1 - self.from.1);
        let len = dr.hypot(dy);
        (len > 1.0e-6).then_some((dy / len, -dr / len))
    }

    fn touches(&self, next: &Self) -> bool {
        (next.from.0 - self.to.0).hypot(next.from.1 - self.to.1) < 1.0e-6
    }
}

/// Normal at a joint between two bands. Where the surface merely curves both sides share it; past
/// about 25° the joint is a machined edge and stays crisp.
fn at_joint(own: (f32, f32), other: Option<(f32, f32)>) -> (f32, f32) {
    match other {
        Some(n) if own.0 * n.0 + own.1 * n.1 > 0.90 => {
            let (r, y) = (own.0 + n.0, own.1 + n.1);
            let len = r.hypot(y).max(1.0e-6);
            (r / len, y / len)
        }
        _ => own,
    }
}

impl MeshData {
    /// Adds a copy of `part`, placed by a rotation, a uniform scale and a translation.
    pub(super) fn append(&mut self, part: &Self, place: Mat4) {
        let base = u32::try_from(self.vertices.len()).unwrap_or(0);
        self.vertices.extend(part.vertices.iter().map(|v| {
            let [px, py, pz] = v.pos;
            let [nx, ny, nz] = v.normal;
            Vertex {
                pos: place.transform_point(Vec3::new(px, py, pz)).to_array(),
                normal: place
                    .transform_dir(Vec3::new(nx, ny, nz))
                    .normalize()
                    .to_array(),
                ..*v
            }
        }));
        self.indices.extend(part.indices.iter().map(|i| i + base));
    }

    /// Turns bands around +Y. Listing a profile with the material on its left (bottom, outside, top)
    /// makes every normal point outwards. `phase` is the angle where `uv.x` starts.
    fn revolve(&mut self, bands: &[Band], segs: usize, phase: f32) {
        let s = segs.max(6);
        for (k, band) in bands.iter().enumerate() {
            let (r0, y0) = band.from;
            let (r1, y1) = band.to;
            let Some(own) = band.normal() else {
                continue;
            };
            let below = k.checked_sub(1).and_then(|j| bands.get(j));
            let below = below.filter(|b| b.touches(band)).and_then(Band::normal);
            let above = bands.get(k + 1).filter(|b| band.touches(b));
            let (nr0, ny0) = at_joint(own, below);
            let (nr1, ny1) = at_joint(own, above.and_then(Band::normal));
            let mut prev: Option<(u32, u32)> = None;
            for i in 0..=s {
                let u = i as f32 / s as f32;
                let (sa, ca) = (phase + u * TAU).sin_cos();
                let low = Vec3::new(ca * r0, y0, sa * r0);
                let high = Vec3::new(ca * r1, y1, sa * r1);
                let n_low = Vec3::new(ca * nr0, ny0, sa * nr0);
                let n_high = Vec3::new(ca * nr1, ny1, sa * nr1);
                let a = self.push_vert_ao(low, n_low, Vec2::new(u, band.v.0), band.ao.0);
                let b = self.push_vert_ao(high, n_high, Vec2::new(u, band.v.1), band.ao.1);
                if let Some((pa, pb)) = prev {
                    self.push_quad(pa, pb, b, a);
                }
                prev = Some((a, b));
            }
        }
    }

    /// Sweeps a closed section around +Z along a circle. The section is listed counter-clockwise as
    /// (radial offset, depth offset, ambient occlusion); each stop is (angle, section scale).
    fn sweep_arc(
        &mut self,
        radius: f32,
        z_mid: f32,
        section: &[(f32, f32, f32)],
        stops: &[(f32, f32)],
    ) {
        let (Some(&(first, g_first)), Some(&(last, g_last))) = (stops.first(), stops.last()) else {
            return;
        };
        let sweep = (last - first).max(1.0e-4);
        let place = |angle: f32, grow: f32, dr: f32, dz: f32| {
            let (sa, ca) = angle.sin_cos();
            let r = radius + dr * grow;
            Vec3::new(ca * r, sa * r, z_mid + dz * grow)
        };
        for (k, &(dr0, dz0, ao0)) in section.iter().enumerate() {
            let Some(&(dr1, dz1, ao1)) = section.get((k + 1) % section.len()) else {
                continue;
            };
            let (er, ez) = (dr1 - dr0, dz1 - dz0);
            let len = er.hypot(ez).max(1.0e-6);
            let (nr, nz) = (ez / len, -er / len);
            let reach = (dr0 * nr + dz0 * nz).max(0.0);
            let v = k as f32 / section.len() as f32;
            for pair in stops.windows(2) {
                let &[(a0, g0), (a1, g1)] = pair else {
                    continue;
                };
                // Where the section grows or shrinks (end chamfers, grooves), the face leans.
                let lean = (g0 - g1) * reach / ((a1 - a0) * radius).max(1.0e-4);
                let normal = |angle: f32| {
                    let (sa, ca) = angle.sin_cos();
                    Vec3::new(ca * nr - sa * lean, sa * nr + ca * lean, nz)
                };
                let uv0 = Vec2::new((a0 - first) / sweep, v);
                let uv1 = Vec2::new((a1 - first) / sweep, v);
                let p00 = self.push_vert_ao(place(a0, g0, dr0, dz0), normal(a0), uv0, ao0);
                let p10 = self.push_vert_ao(place(a1, g1, dr0, dz0), normal(a1), uv1, ao0);
                let p11 = self.push_vert_ao(place(a1, g1, dr1, dz1), normal(a1), uv1, ao1);
                let p01 = self.push_vert_ao(place(a0, g0, dr1, dz1), normal(a0), uv0, ao1);
                self.push_quad(p00, p10, p11, p01);
            }
        }
        for (angle, grow, side) in [(first, g_first, -1.0_f32), (last, g_last, 1.0)] {
            let (sa, ca) = angle.sin_cos();
            let n = Vec3::new(-sa * side, ca * side, 0.0);
            let uv = Vec2::new(0.5, 0.5);
            let hub = self.push_vert_ao(place(angle, 0.0, 0.0, 0.0), n, uv, 0.8);
            let rim: Vec<u32> = section
                .iter()
                .map(|&(dr, dz, ao)| {
                    let corner = place(angle, grow, dr, dz);
                    self.push_vert_ao(corner, n, uv, ao * 0.9)
                })
                .collect();
            for (k, &a) in rim.iter().enumerate() {
                let Some(&b) = rim.get((k + 1) % rim.len()) else {
                    continue;
                };
                if side > 0.0 {
                    self.push_tri(hub, b, a);
                } else {
                    self.push_tri(hub, a, b);
                }
            }
        }
    }
}

/// Turned part around +Y, from a profile of (radius, height, ambient occlusion) points listed from
/// the bottom, up the outside, to the top. Its edges are crisp, its fine steps read as curves.
#[must_use]
pub fn turned_part(profile: &[(f32, f32, f32)], segs: usize) -> MeshData {
    let step = |a: &(f32, f32, f32), b: &(f32, f32, f32)| (b.0 - a.0).hypot(b.1 - a.1);
    let total: f32 = profile
        .iter()
        .zip(profile.iter().skip(1))
        .map(|(a, b)| step(a, b))
        .sum();
    let mut run = 0.0_f32;
    let bands: Vec<Band> = profile
        .iter()
        .zip(profile.iter().skip(1))
        .map(|(a, b)| {
            let v0 = run / total.max(1.0e-4);
            run += step(a, b);
            Band {
                from: (a.0, a.1),
                to: (b.0, b.1),
                v: (v0, run / total.max(1.0e-4)),
                ao: (a.2, b.2),
            }
        })
        .collect();
    let mut m = MeshData::default();
    m.revolve(&bands, segs, 0.0);
    m
}

/// Countdown crown: a real glass tube with bevelled lips. `uv.x` runs around it, 0.5 facing the
/// camera (+Z), and `uv.y` from the top lip (0) to the bottom one (1). The AO channel tells the
/// outer wall (1.0), the inner wall (0.8) and the polished lips (0.5) apart.
#[must_use]
pub fn glass_crown(radius: f32, height: f32, wall: f32, segs: usize) -> MeshData {
    if !radius.is_finite() || !height.is_finite() || !wall.is_finite() {
        return MeshData::default();
    }
    let radius = radius.max(0.0);
    let wall = wall.clamp(0.0, radius);
    let hh = height * 0.5;
    let b = (wall * 0.36).min(hh.max(0.0));
    let inner = radius - wall;
    let band = |from: (f32, f32), to: (f32, f32), v: (f32, f32), ao: f32| Band {
        from,
        to,
        v,
        ao: (ao, ao),
    };
    let mut m = MeshData::default();
    m.revolve(
        &[
            band((inner, hh - b), (inner, b - hh), (0.0, 1.0), 0.8),
            band((inner, b - hh), (inner + b, -hh), (1.0, 1.0), 0.5),
            band((inner + b, -hh), (radius - b, -hh), (1.0, 1.0), 0.5),
            band((radius - b, -hh), (radius, b - hh), (1.0, 1.0), 0.5),
            band((radius, b - hh), (radius, hh - b), (1.0, 0.0), 1.0),
            band((radius, hh - b), (radius - b, hh), (0.0, 0.0), 0.5),
            band((radius - b, hh), (inner + b, hh), (0.0, 0.0), 0.5),
            band((inner + b, hh), (inner, hh - b), (0.0, 0.0), 0.5),
        ],
        segs.max(48),
        -FRAC_PI_2,
    );
    m
}

// ── Critical capsule clamp ──────────────────────────────────────────────────────────────────────
//
// One jaw is modelled in units of the glass sphere radius and drawn as a single rigid body: every
// part below shares one model matrix, so rails, inlays, sleeves, arms and bolts can never drift
// apart. The right-hand jaw is built here; the left one is the same part turned by 180°.

/// Radius of the C-shaped rails.
const RAIL_R: f32 = 1.145;
/// Angle of the sleeves and bolts above and below the horizontal axis: 41°.
const BOLT_ANGLE: f32 = 0.715_585;
/// Where the bolts press on the glass: distance to the sphere axis and depth of its surface there.
/// Seen by the pop-up camera, the bolt heads line up with radius 0.86 of the 2D lens overlay.
const SEAT: (f32, f32) = (0.760, 0.328);
/// Lean of the glass surface at that seat.
const SEAT_LEAN: f32 = 0.5075;

/// Eight-sided bar section with equal chamfers.
fn bar_section(half_r: f32, half_z: f32, chamfer: f32) -> [(f32, f32, f32); 8] {
    let (ir, iz) = (half_r - chamfer, half_z - chamfer);
    [
        (-ir, -half_z, 0.55),
        (ir, -half_z, 0.70),
        (half_r, -iz, 0.85),
        (half_r, iz, 1.0),
        (ir, half_z, 1.0),
        (-ir, half_z, 1.0),
        (-half_r, iz, 0.80),
        (-half_r, -iz, 0.55),
    ]
}

/// Frame of a bolt: origin on the glass, +Y along the outward normal of its surface.
fn seat_frame(side: f32) -> Mat4 {
    Mat4::rotate_z(side * BOLT_ANGLE)
        .mul(Mat4::translate(Vec3::new(SEAT.0, 0.0, SEAT.1)))
        .mul(Mat4::rotate_y(SEAT_LEAN))
        .mul(Mat4::rotate_x(FRAC_PI_2))
}

fn on_both_bolts(part: &MeshData) -> MeshData {
    let mut m = MeshData::default();
    for side in [1.0_f32, -1.0] {
        m.append(part, seat_frame(side));
    }
    m
}

/// Titanium rail, with a channel milled in its front face for the copper inlay.
#[must_use]
pub fn clamp_rail() -> MeshData {
    let section = [
        (-0.040, -0.052, 0.55),
        (0.040, -0.052, 0.70),
        (0.052, -0.040, 0.90),
        (0.052, 0.040, 1.0),
        (0.040, 0.052, 1.0),
        (0.025, 0.052, 1.0),
        (0.018, 0.040, 0.40),
        (-0.018, 0.040, 0.40),
        (-0.025, 0.052, 1.0),
        (-0.040, 0.052, 1.0),
        (-0.052, 0.040, 0.85),
        (-0.052, -0.040, 0.50),
    ];
    let mut m = MeshData::default();
    m.sweep_arc(RAIL_R, 0.0, &section, &even_stops(-0.72, 0.72, 48));
    m
}

/// Satin copper: one strip set in the front channel, one fine trim on each side of the rail.
#[must_use]
pub fn clamp_inlays() -> MeshData {
    let stops = even_stops(-0.71, 0.71, 48);
    let mut m = MeshData::default();
    m.sweep_arc(RAIL_R, 0.039, &bar_section(0.0195, 0.0105, 0.004), &stops);
    for side in [-1.0_f32, 1.0] {
        let r = RAIL_R + side * 0.052;
        m.sweep_arc(r, 0.004, &bar_section(0.0075, 0.021, 0.003), &stops);
    }
    m
}

/// Chamfered sleeves closing both ends of the rail, swept along the same circle.
#[must_use]
pub fn clamp_sleeves() -> MeshData {
    let section = bar_section(0.078, 0.074, 0.021);
    let ring = [
        (0.608, 0.86),
        (0.621, 1.0),
        (0.640, 1.0),
        (0.645, 0.95),
        (0.655, 0.95),
        (0.660, 1.0),
        (0.700, 1.0),
        (0.735, 1.0),
        (0.770, 1.0),
        (0.806, 1.0),
        (0.824, 0.84),
    ];
    let mirrored: Vec<(f32, f32)> = ring.iter().rev().map(|&(a, g)| (-a, g)).collect();
    let mut m = MeshData::default();
    m.sweep_arc(RAIL_R, 0.004, &section, &ring);
    m.sweep_arc(RAIL_R, 0.004, &section, &mirrored);
    m
}

/// Arms leaving the sleeves towards the camera and curving over the glass to the bolt collars.
#[must_use]
pub fn clamp_arms() -> MeshData {
    const STEPS: usize = 18;
    let end = Vec3::new(SEAT.0 + 0.0165, 0.0, SEAT.1 + 0.0297);
    let at = |i: usize| {
        cubic_bezier(
            Vec3::new(1.136, 0.0, 0.020),
            Vec3::new(1.160, 0.0, 0.260),
            Vec3::new(1.000, 0.0, 0.425),
            end,
            i as f32 / STEPS as f32,
        )
    };
    // Wide where it leaves the sleeve, slimmer where it reaches the collar.
    let mut arm = MeshData::default();
    let mut prev: Option<[(Vec3, Vec3, Vec3); 8]> = None;
    for i in 0..=STEPS {
        let t = i as f32 / STEPS as f32;
        let along = (at((i + 1).min(STEPS)) - at(i.saturating_sub(1))).normalize();
        let up = Vec3::UP.cross(along);
        let section = bar_section(0.062 - 0.016 * t, 0.036 - 0.009 * t, 0.012);
        let mut ring = [(Vec3::ZERO, Vec3::ZERO, Vec3::ZERO); 8];
        for (k, slot) in ring.iter_mut().enumerate() {
            let (Some(&(s0, h0, _)), Some(&(s1, h1, _))) =
                (section.get(k), section.get((k + 1) % 8))
            else {
                continue;
            };
            let n = Vec3::UP * (h1 - h0) + up * (s0 - s1);
            let hub = at(i);
            *slot = (
                hub + Vec3::UP * s0 + up * h0,
                hub + Vec3::UP * s1 + up * h1,
                n,
            );
        }
        if let Some(back) = prev {
            for (k, (&(a0, a1, na), &(b0, b1, nb))) in back.iter().zip(ring.iter()).enumerate() {
                let v = k as f32 / 8.0;
                let (u0, u1) = (t - 1.0 / STEPS as f32, t);
                let p00 = arm.push_vert_ao(a0, na, Vec2::new(u0, v), 0.95);
                let p10 = arm.push_vert_ao(b0, nb, Vec2::new(u1, v), 0.95);
                let p11 = arm.push_vert_ao(b1, nb, Vec2::new(u1, v), 0.95);
                let p01 = arm.push_vert_ao(a1, na, Vec2::new(u0, v), 0.95);
                arm.push_quad(p00, p10, p11, p01);
            }
        }
        prev = Some(ring);
    }
    let mut m = MeshData::default();
    for side in [1.0_f32, -1.0] {
        m.append(&arm, Mat4::rotate_z(side * BOLT_ANGLE));
    }
    m
}

/// Stepped collars seated flat on the glass, with a countersunk well.
#[must_use]
pub fn clamp_collars() -> MeshData {
    on_both_bolts(&turned_part(
        &[
            (0.0, -0.030, 0.20),
            (0.100, -0.030, 0.25),
            (0.100, 0.008, 0.75),
            (0.092, 0.016, 0.95),
            (0.081, 0.016, 0.60),
            (0.077, 0.022, 0.60),
            (0.077, 0.052, 0.92),
            (0.069, 0.060, 1.0),
            (0.058, 0.060, 1.0),
            (0.053, 0.046, 0.40),
            (0.0, 0.046, 0.30),
        ],
        56,
    ))
}

/// Hexagonal bolt heads: flat flanks and a chamfered top.
#[must_use]
pub fn clamp_bolts() -> MeshData {
    const R: f32 = 0.037;
    const TOP: f32 = 0.073;
    const BEVEL: f32 = 0.006;
    let mut head = MeshData::default();
    let hub = head.push_vert(Vec3::new(0.0, TOP, 0.0), Vec3::UP, Vec2::new(0.5, 0.5));
    for i in 0..6_u8 {
        let a0 = f32::from(i) / 6.0 * TAU;
        let a1 = f32::from(i + 1) / 6.0 * TAU;
        let mid = f32::midpoint(a0, a1);
        let flank = Vec3::new(mid.cos(), 0.0, mid.sin());
        let at = |a: f32, r: f32, y: f32| Vec3::new(a.cos() * r, y, a.sin() * r);
        let slope = flank * FRAC_1_SQRT_2 + Vec3::UP * FRAC_1_SQRT_2;
        for (low, high, n) in [
            ((R, 0.040), (R, TOP - BEVEL), flank),
            ((R, TOP - BEVEL), (R - BEVEL, TOP), slope),
        ] {
            let uv = Vec2::new(0.5, 0.5);
            let p00 = head.push_vert(at(a0, low.0, low.1), n, uv);
            let p01 = head.push_vert(at(a0, high.0, high.1), n, uv);
            let p11 = head.push_vert(at(a1, high.0, high.1), n, uv);
            let p10 = head.push_vert(at(a1, low.0, low.1), n, uv);
            head.push_quad(p00, p01, p11, p10);
        }
        let uv = Vec2::new(0.5, 0.5);
        let t0 = head.push_vert(at(a0, R - BEVEL, TOP), Vec3::UP, uv);
        let t1 = head.push_vert(at(a1, R - BEVEL, TOP), Vec3::UP, uv);
        head.push_tri(hub, t1, t0);
    }
    on_both_bolts(&head)
}

/// Thin status rings glowing at the bottom of the collar wells.
#[must_use]
pub fn clamp_status_rings() -> MeshData {
    on_both_bolts(&turned_part(
        &[(0.051, 0.0475, 1.0), (0.041, 0.0475, 1.0)],
        40,
    ))
}

fn even_stops(from: f32, to: f32, count: u16) -> Vec<(f32, f32)> {
    (0..=count)
        .map(|i| {
            let t = f32::from(i) / f32::from(count.max(1));
            (from + (to - from) * t, 1.0)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        clamp_arms, clamp_bolts, clamp_collars, clamp_inlays, clamp_rail, clamp_sleeves,
        glass_crown, turned_part,
    };
    use crate::engine::math::Vec3;
    use crate::engine::mesh::MeshData;

    fn points(m: &MeshData) -> impl Iterator<Item = Vec3> + '_ {
        m.vertices.iter().map(|v| {
            let [x, y, z] = v.pos;
            Vec3::new(x, y, z)
        })
    }

    #[test]
    fn parts_have_outward_faces() {
        let cylinder = [
            (0.0, 0.0, 1.0),
            (1.0, 0.0, 1.0),
            (1.0, 1.0, 1.0),
            (0.0, 1.0, 1.0),
        ];
        for m in [
            clamp_rail(),
            clamp_inlays(),
            clamp_sleeves(),
            clamp_arms(),
            clamp_collars(),
            clamp_bolts(),
            glass_crown(1.0, 0.46, 0.05, 96),
            turned_part(&cylinder, 32),
        ] {
            m.assert_sound();
        }
    }

    #[test]
    fn sleeves_enclose_the_ends_of_the_rail_and_its_inlays() {
        let sleeve = clamp_sleeves();
        let reach = |m: &MeshData, from: f32| {
            points(m)
                .filter(|p| p.y.atan2(p.x) > from)
                .map(|p| (p.x.hypot(p.y), p.z))
                .fold((f32::MAX, f32::MIN, f32::MIN), |acc, (r, z)| {
                    (acc.0.min(r), acc.1.max(r), acc.2.max(z))
                })
        };
        let (in_s, out_s, top_s) = reach(&sleeve, 0.62);
        for part in [clamp_rail(), clamp_inlays()] {
            let (in_p, out_p, top_p) = reach(&part, 0.62);
            assert!(in_s < in_p && out_p < out_s && top_p < top_s);
            assert!(points(&part).all(|p| p.y.atan2(p.x).abs() < 0.80));
        }
    }

    #[test]
    fn arms_clear_the_glass_and_end_inside_the_collars() {
        // Outer glass shell of the capsule, in sphere radii: 1.02 wide, 0.51 deep.
        for p in points(&clamp_arms()) {
            let r = p.x.hypot(p.y);
            if (0.90..1.02).contains(&r) {
                let glass_z = 0.51 * (1.0 - (r / 1.02).powi(2)).sqrt() - 0.0124;
                assert!(p.z > glass_z, "arm sinks into the glass at r = {r}");
            }
        }
        let innermost = points(&clamp_arms())
            .map(|p| p.x.hypot(p.y))
            .fold(f32::MAX, f32::min);
        assert!((0.70..0.86).contains(&innermost));
    }
}
