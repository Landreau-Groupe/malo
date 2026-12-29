//! High-precision procedural 3D mesh builders for Malo Direction C « Chambre Holographique ».
//! Produces smooth Catmull-Rom domed crystal shields, chamfered titanium armatures,
//! watertight articulated vault orbs with polar caps & lock hinges, brilliant-cut diamonds,
//! curved rounded folder-tab optical plates, glass-domed SSH server capsules, volumetric
//! 3D containment shields, graduated cylindrical glass crowns, and hydraulic clamp brackets.

use std::f32::consts::{FRAC_PI_2, PI, TAU};

use bytemuck::{Pod, Zeroable};

use super::math::{Vec2, Vec3, cubic_bezier};

mod machined;
mod sculpted;
pub use machined::{
    clamp_arms, clamp_bolts, clamp_collars, clamp_inlays, clamp_rail, clamp_sleeves,
    clamp_status_rings, glass_crown,
};
pub use sculpted::{
    bezel, brilliant_gem, crystal_block, engraved_chevron, halo_band, lens, lock_hinge_ring,
    server_disc, vault_petal, vault_petal_liner, vault_polar_cap,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct Vertex {
    pub pos: [f32; 3],
    pub normal: [f32; 3],
    pub uv: [f32; 2],
    pub ao: f32,
}

impl Vertex {
    pub fn new(pos: Vec3, normal: Vec3, uv: Vec2) -> Self {
        Self::with_ao(pos, normal, uv, 1.0)
    }

    pub fn with_ao(pos: Vec3, normal: Vec3, uv: Vec2, ao: f32) -> Self {
        Self {
            pos: pos.to_array(),
            normal: normal.normalize().to_array(),
            uv: [uv.x, uv.y],
            ao: ao.clamp(0.05, 1.0),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MeshData {
    pub vertices: Vec<Vertex>,
    pub indices: Vec<u32>,
}

impl MeshData {
    fn push_vert(&mut self, pos: Vec3, normal: Vec3, uv: Vec2) -> u32 {
        self.push_vert_ao(pos, normal, uv, 1.0)
    }

    fn push_vert_ao(&mut self, pos: Vec3, normal: Vec3, uv: Vec2, ao: f32) -> u32 {
        let idx = u32::try_from(self.vertices.len()).unwrap_or(0);
        self.vertices.push(Vertex::with_ao(pos, normal, uv, ao));
        idx
    }

    fn push_tri(&mut self, a: u32, b: u32, c: u32) {
        self.indices.push(a);
        self.indices.push(b);
        self.indices.push(c);
    }

    fn push_quad(&mut self, a: u32, b: u32, c: u32, d: u32) {
        self.push_tri(a, b, c);
        self.push_tri(a, c, d);
    }
}

#[cfg(test)]
impl MeshData {
    /// Checks that triangles wind the same way as their normals and that every index is valid.
    fn assert_sound(&self) {
        assert_ne!(self.indices, [] as [u32; 0]);
        let (triangles, rest) = self.indices.as_chunks::<3>();
        assert_eq!(rest, [] as [u32; 0]);
        for tri in triangles {
            assert!(tri.iter().all(|&i| (i as usize) < self.vertices.len()));
            let corner = |i: u32| self.vertices.get(i as usize).copied().unwrap_or_default();
            let [a, b, c] = tri.map(corner);
            let vec = |p: [f32; 3]| Vec3::new(p[0], p[1], p[2]);
            let face = (vec(b.pos) - vec(a.pos)).cross(vec(c.pos) - vec(a.pos));
            if face.length() > 1.0e-7 {
                let shade = vec(a.normal) + vec(b.normal) + vec(c.normal);
                assert!(face.dot(shade) > 0.0, "inverted triangle at {:?}", a.pos);
            }
        }
    }
}

/// Evaluates a 2D cubic Bézier curve at `t in 0..=1`.
fn bezier2(p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let uu = u * u;
    let tt = t * t;
    let x = uu * u * p0.0 + 3.0 * uu * t * p1.0 + 3.0 * u * tt * p2.0 + tt * t * p3.0;
    let y = uu * u * p0.1 + 3.0 * uu * t * p1.1 + 3.0 * u * tt * p2.1 + tt * t * p3.1;
    (x, y)
}

fn append_bezier_seg(
    out: &mut Vec<(f32, f32)>,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
    steps: usize,
) {
    for i in 0..steps {
        let t = i as f32 / steps as f32;
        out.push(bezier2(p0, p1, p2, p3, t));
    }
}

/// Smooth high-resolution Malo shield silhouette (CCW, ~96 vertices):
/// preserves the signature pointed cat ears & bottom apex with ultra-clean optical curves.
#[must_use]
pub fn malo_shield_outline() -> Vec<(f32, f32)> {
    let mut pts = Vec::with_capacity(96);
    // Bottom point -> right cheek -> right ear tip
    append_bezier_seg(
        &mut pts,
        (0.0, -0.94),
        (0.36, -0.78),
        (0.68, -0.44),
        (0.75, -0.02),
        18,
    );
    append_bezier_seg(
        &mut pts,
        (0.75, -0.02),
        (0.79, 0.28),
        (0.78, 0.62),
        (0.73, 0.88),
        14,
    );
    // Right ear peak -> top crest valley -> center peak -> left ear peak (sculpted concept curve!)
    append_bezier_seg(
        &mut pts,
        (0.73, 0.88),
        (0.55, 0.71),
        (0.28, 0.65),
        (0.0, 0.82),
        16,
    );
    append_bezier_seg(
        &mut pts,
        (0.0, 0.82),
        (-0.28, 0.65),
        (-0.55, 0.71),
        (-0.73, 0.88),
        16,
    );
    // Left ear tip -> left cheek -> bottom point
    append_bezier_seg(
        &mut pts,
        (-0.73, 0.88),
        (-0.78, 0.62),
        (-0.79, 0.28),
        (-0.75, -0.02),
        14,
    );
    append_bezier_seg(
        &mut pts,
        (-0.75, -0.02),
        (-0.68, -0.44),
        (-0.36, -0.78),
        (0.0, -0.94),
        18,
    );
    pts
}

/// Classic curved security shield silhouette (for the 3D volumetric `prod` containment shield).
#[must_use]
pub fn prod_shield_outline() -> Vec<(f32, f32)> {
    let mut pts = Vec::with_capacity(64);
    append_bezier_seg(
        &mut pts,
        (0.0, -0.96),
        (0.38, -0.76),
        (0.70, -0.36),
        (0.76, 0.18),
        14,
    );
    append_bezier_seg(
        &mut pts,
        (0.76, 0.18),
        (0.78, 0.42),
        (0.75, 0.64),
        (0.72, 0.74),
        8,
    );
    append_bezier_seg(
        &mut pts,
        (0.72, 0.74),
        (0.45, 0.78),
        (0.22, 0.84),
        (0.0, 0.96),
        10,
    );
    append_bezier_seg(
        &mut pts,
        (0.0, 0.96),
        (-0.22, 0.84),
        (-0.45, 0.78),
        (-0.72, 0.74),
        10,
    );
    append_bezier_seg(
        &mut pts,
        (-0.72, 0.74),
        (-0.75, 0.64),
        (-0.78, 0.42),
        (-0.76, 0.18),
        8,
    );
    append_bezier_seg(
        &mut pts,
        (-0.76, 0.18),
        (-0.70, -0.36),
        (-0.38, -0.76),
        (0.0, -0.96),
        14,
    );
    pts
}

/// Computes smooth unit 2D outward edge normals for a closed CCW polygon.
fn outline_normals_2d(outline: &[(f32, f32)]) -> Vec<Vec2> {
    let n = outline.len();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let p_prev = outline.get((i + n - 1) % n).copied().unwrap_or((0.0, 0.0));
        let p_cur = outline.get(i).copied().unwrap_or((0.0, 0.0));
        let p_next = outline.get((i + 1) % n).copied().unwrap_or((0.0, 0.0));
        let e1 = Vec2::new(p_cur.0 - p_prev.0, p_cur.1 - p_prev.1);
        let e2 = Vec2::new(p_next.0 - p_cur.0, p_next.1 - p_cur.1);
        // Outward normal for CCW polygon is (dy, -dx)
        let l1 = e1.length().max(1.0e-5);
        let l2 = e2.length().max(1.0e-5);
        let n1 = Vec2::new(e1.y / l1, -e1.x / l1);
        let n2 = Vec2::new(e2.y / l2, -e2.x / l2);
        let avg = Vec2::new(n1.x + n2.x, n1.y + n2.y);
        let al = avg.length();
        if al > 1.0e-4 {
            out.push(Vec2::new(avg.x / al, avg.y / al));
        } else {
            out.push(n1);
        }
    }
    out
}

/// Builds a chamfered extruded solid from a closed counter-clockwise 2D polygon (star-shaped).
#[must_use]
pub fn extruded_bevel(outline: &[(f32, f32)], depth: f32, bevel: f32, inset: f32) -> MeshData {
    let mut m = MeshData::default();
    let n = outline.len();
    if n < 3 {
        return m;
    }
    let h = depth * 0.5;
    let b = bevel.min(h * 0.85);
    let inner = (1.0 - inset).clamp(0.05, 1.0);
    let mid_s = f32::midpoint(1.0, inner);
    let rings: [(f32, f32, f32); 6] = [
        (inner, -h, 0.0),
        (mid_s, -h + b * 0.35, 0.14),
        (1.0, -h + b, 0.28),
        (1.0, h - b, 0.72),
        (mid_s, h - b * 0.35, 0.86),
        (inner, h, 1.0),
    ];

    let mut min_x = f32::MAX;
    let mut max_x = f32::MIN;
    let mut min_y = f32::MAX;
    let mut max_y = f32::MIN;
    for &(x, y) in outline {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    let span_x = (max_x - min_x).max(0.001);
    let span_y = (max_y - min_y).max(0.001);

    let mut ring_ids = Vec::with_capacity(rings.len());
    for &(sc, z, v_coord) in &rings {
        let mut ids = Vec::with_capacity(n);
        for (i, &(x, y)) in outline.iter().enumerate() {
            let p = Vec3::new(x * sc, y * sc, z);
            let u = i as f32 / n as f32;
            let approx_n = Vec3::new(x, y, (z / h) * 0.55).normalize();
            ids.push(m.push_vert(p, approx_n, Vec2::new(u, v_coord)));
        }
        ring_ids.push(ids);
    }

    for r in 0..rings.len() - 1 {
        let (Some(a_ring), Some(b_ring)) = (ring_ids.get(r), ring_ids.get(r + 1)) else {
            continue;
        };
        for i in 0..n {
            let j = (i + 1) % n;
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (a_ring.get(i), a_ring.get(j), b_ring.get(i), b_ring.get(j))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }

    // Back cap (-Z)
    let back_c = m.push_vert(
        Vec3::new(0.0, 0.0, -h),
        Vec3::new(0.0, 0.0, -1.0),
        Vec2::new(0.5, 0.5),
    );
    let back_verts: Vec<u32> = outline
        .iter()
        .map(|&(x, y)| {
            let u = (x * inner - min_x) / span_x;
            let v = (y * inner - min_y) / span_y;
            m.push_vert(
                Vec3::new(x * inner, y * inner, -h),
                Vec3::new(0.0, 0.0, -1.0),
                Vec2::new(u, v),
            )
        })
        .collect();
    for i in 0..n {
        let j = (i + 1) % n;
        if let (Some(&a), Some(&b)) = (back_verts.get(i), back_verts.get(j)) {
            m.push_tri(back_c, b, a);
        }
    }

    // Front cap (+Z)
    let front_c = m.push_vert(
        Vec3::new(0.0, 0.0, h),
        Vec3::new(0.0, 0.0, 1.0),
        Vec2::new(0.5, 0.5),
    );
    let front_verts: Vec<u32> = outline
        .iter()
        .map(|&(x, y)| {
            let u = (x * inner - min_x) / span_x;
            let v = (y * inner - min_y) / span_y;
            m.push_vert(
                Vec3::new(x * inner, y * inner, h),
                Vec3::new(0.0, 0.0, 1.0),
                Vec2::new(u, v),
            )
        })
        .collect();
    for i in 0..n {
        let j = (i + 1) % n;
        if let (Some(&a), Some(&b)) = (front_verts.get(i), front_verts.get(j)) {
            m.push_tri(front_c, a, b);
        }
    }
    m
}

/// Builds a smooth high-resolution torus or elliptical glass ribbon band in the XY plane.
/// `uv.x` sweeps `0..1` clockwise from 12 o'clock (+Y).
#[must_use]
pub fn torus_arc(
    major_r: f32,
    tube_r: f32,
    sweep: f32,
    start_angle: f32,
    segs_u: usize,
    segs_v: usize,
    flatten_z: f32,
) -> MeshData {
    let mut m = MeshData::default();
    let su = segs_u.max(12);
    let sv = segs_v.max(8);
    for iu in 0..=su {
        let u = iu as f32 / su as f32;
        let theta = FRAC_PI_2 - start_angle - sweep * u;
        let (st, ct) = theta.sin_cos();
        let center = Vec3::new(ct * major_r, st * major_r, 0.0);
        let radial = Vec3::new(ct, st, 0.0);
        for iv in 0..=sv {
            let v = iv as f32 / sv as f32;
            let phi = v * TAU;
            let (sp, cp) = phi.sin_cos();
            let offset = radial * (cp * tube_r) + Vec3::new(0.0, 0.0, sp * tube_r * flatten_z);
            let n = (radial * cp + Vec3::new(0.0, 0.0, sp / flatten_z.max(0.15))).normalize();
            m.push_vert(center + offset, n, Vec2::new(u, v));
        }
    }
    let stride = (sv + 1) as u32;
    for iu in 0..su as u32 {
        for iv in 0..sv as u32 {
            let a = iu * stride + iv;
            let b = (iu + 1) * stride + iv;
            let c = (iu + 1) * stride + iv + 1;
            let d = iu * stride + iv + 1;
            m.push_quad(a, d, c, b);
        }
    }
    m
}

/// Generates a rounded-corner folder-tab 2D outline (CCW) for the sculpted Files glass plates.
fn folder_plate_outline(width: f32, height: f32, corner_r: f32) -> Vec<(f32, f32)> {
    let hw = width * 0.5;
    let hh = height * 0.5;
    let r = corner_r.min(hw * 0.35).min(hh * 0.35);
    let tab_y = hh + height * 0.11;
    let tab_end_x = -hw + width * 0.36;
    let mut pts = Vec::with_capacity(64);
    let add_arc =
        |pts: &mut Vec<(f32, f32)>, cx: f32, cy: f32, rad: f32, a0: f32, a1: f32, n: usize| {
            for i in 0..=n {
                let t = i as f32 / n as f32;
                let a = a0 + (a1 - a0) * t;
                pts.push((cx + a.cos() * rad, cy + a.sin() * rad));
            }
        };
    // Bottom-left corner
    add_arc(&mut pts, -hw + r, -hh + r, r, PI, PI * 1.5, 5);
    // Bottom-right corner
    add_arc(&mut pts, hw - r, -hh + r, r, PI * 1.5, TAU, 5);
    // Top-right corner
    add_arc(&mut pts, hw - r, hh - r, r, 0.0, FRAC_PI_2, 5);
    // Smooth folder tab step-up along top edge (right -> left)
    append_bezier_seg(
        &mut pts,
        (tab_end_x + 0.14, hh),
        (tab_end_x + 0.05, hh),
        (tab_end_x + 0.02, tab_y),
        (tab_end_x - 0.06, tab_y),
        8,
    );
    // Top-left corner of folder tab
    add_arc(&mut pts, -hw + r, tab_y - r, r, FRAC_PI_2, PI, 5);
    pts
}

/// Sculpted, gently curved beveled optical glass folder plate (for Protection Fichiers).
/// Curves smoothly in Z along X, with clean rounded folder-tab contour and beveled crystal edges.
#[must_use]
pub fn curved_folder_plate(
    width: f32,
    height: f32,
    thickness: f32,
    bend_depth: f32,
    corner_r: f32,
) -> MeshData {
    let outline = folder_plate_outline(width, height, corner_r);
    let mut m = MeshData::default();
    let n = outline.len();
    let hw = width * 0.5;
    let hh = height * 0.5;
    let ht = thickness * 0.5;
    let safe_w = width.max(1.0e-4);
    let safe_h = (hh * 2.2).max(1.0e-4);
    let norms2d = outline_normals_2d(&outline);

    let bend_z = |x: f32| -> (f32, f32) {
        let xn = (x / hw.max(0.01)).clamp(-1.1, 1.1);
        let z = (1.0 - xn * xn) * bend_depth;
        let dz_dx = -2.0 * xn * bend_depth / hw.max(0.01);
        (z, dz_dx)
    };

    // 4-ring beveled perimeter edge: (xy_inset, bevel_z_ratio)
    let edge_prof: [(f32, f32); 4] = [(0.018, -1.0), (0.0, -0.55), (0.0, 0.55), (0.018, 1.0)];
    let mut side_rings = Vec::with_capacity(4);
    for (r_idx, &(ins, dz_ratio)) in edge_prof.iter().enumerate() {
        let mut ring = Vec::with_capacity(n);
        let v_c = r_idx as f32 / 3.0;
        let dz = dz_ratio * ht;
        for (i, &(ox, oy)) in outline.iter().enumerate() {
            let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
            let px = ox - n2.x * ins;
            let py = oy - n2.y * ins;
            let (bz, dz_dx) = bend_z(px);
            let nn = Vec3::new(n2.x - dz_dx * dz_ratio * 0.3, n2.y, dz_ratio * 0.7).normalize();
            // The whole edge falls in the sand-blasted band of the glass shader
            let uv = Vec2::new((px / safe_w + 0.5).clamp(0.0, 1.0), 0.945 + 0.055 * v_c);
            ring.push(m.push_vert(Vec3::new(px, py, bz + dz), nn, uv));
        }
        side_rings.push(ring);
    }
    for r in 0..3 {
        let (Some(ra), Some(rb)) = (side_rings.get(r), side_rings.get(r + 1)) else {
            continue;
        };
        for i in 0..n {
            let j = (i + 1) % n;
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(j), rb.get(i), rb.get(j))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }

    // Concentric curved front (+Z) and back (-Z) faces
    let rad_steps = 5_usize;
    for side in [1.0_f32, -1.0_f32] {
        let (cz, _) = bend_z(0.0);
        let c_idx = m.push_vert(
            Vec3::new(0.0, 0.0, cz + side * ht),
            Vec3::new(0.0, 0.0, side),
            Vec2::new(0.5, 0.5),
        );
        let mut rings = Vec::with_capacity(rad_steps);
        for rs in 1..=rad_steps {
            let t = rs as f32 / rad_steps as f32;
            let mut ring = Vec::with_capacity(n);
            for (i, &(ox, oy)) in outline.iter().enumerate() {
                let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
                let px = (ox - n2.x * 0.018) * t;
                let py = (oy - n2.y * 0.018) * t;
                let (bz, dz_dx) = bend_z(px);
                let nn = Vec3::new(-dz_dx * side, 0.0, side).normalize();
                let u = (px / safe_w + 0.5).clamp(0.0, 1.0);
                let v = (py / safe_h + 0.5).clamp(0.0, 1.0);
                ring.push(m.push_vert(Vec3::new(px, py, bz + side * ht), nn, Vec2::new(u, v)));
            }
            rings.push(ring);
        }
        if let Some(first) = rings.first() {
            for i in 0..n {
                let j = (i + 1) % n;
                if let (Some(&a), Some(&b)) = (first.get(i), first.get(j)) {
                    if side > 0.0 {
                        m.push_tri(c_idx, a, b);
                    } else {
                        m.push_tri(c_idx, b, a);
                    }
                }
            }
        }
        for r in 0..rings.len() - 1 {
            let (Some(ra), Some(rb)) = (rings.get(r), rings.get(r + 1)) else {
                continue;
            };
            for i in 0..n {
                let j = (i + 1) % n;
                if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                    (ra.get(i), ra.get(j), rb.get(i), rb.get(j))
                {
                    if side > 0.0 {
                        m.push_quad(a0, b0, b1, a1);
                    } else {
                        m.push_quad(a0, a1, b1, b0);
                    }
                }
            }
        }
    }
    m
}

/// Sleek curved metallic spine rail matching the curvature of `curved_folder_plate`.
#[must_use]
pub fn curved_rail_bar(width: f32, height: f32, thickness: f32, bend_depth: f32) -> MeshData {
    let mut m = MeshData::default();
    let segs = 24_usize;
    let hw = width * 0.5;
    let hh = height * 0.5;
    let ht = thickness * 0.5;
    let prof: [(f32, f32); 6] = [
        (-hh, ht * 0.6),
        (-hh * 0.6, ht),
        (hh * 0.6, ht),
        (hh, ht * 0.6),
        (hh * 0.6, -ht),
        (-hh * 0.6, -ht),
    ];
    let mut rings = Vec::with_capacity(segs + 1);
    for i in 0..=segs {
        let u = i as f32 / segs as f32;
        let xn = u * 2.0 - 1.0;
        let x = xn * hw;
        let z = (1.0 - xn * xn) * bend_depth;
        let mut ring = Vec::with_capacity(prof.len());
        for (k, &(dy, dz)) in prof.iter().enumerate() {
            let n = Vec3::new(0.0, dy / hh.max(1.0e-4), dz / ht.max(1.0e-4)).normalize();
            ring.push(m.push_vert(Vec3::new(x, dy, z + dz), n, Vec2::new(u, k as f32 / 6.0)));
        }
        rings.push(ring);
    }
    for i in 0..segs {
        let (Some(ra), Some(rb)) = (rings.get(i), rings.get(i + 1)) else {
            continue;
        };
        for k in 0..prof.len() {
            let kn = (k + 1) % prof.len();
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    m
}

/// High-resolution smooth UV sphere (used for optical capsule domes, glass bubbles, photon beads).
#[must_use]
pub fn sphere(radius: f32, segs_u: usize, segs_v: usize) -> MeshData {
    let mut m = MeshData::default();
    let su = segs_u.max(12);
    let sv = segs_v.max(8);
    for iv in 0..=sv {
        let v = iv as f32 / sv as f32;
        let phi = v * PI;
        let (sp, cp) = phi.sin_cos();
        for iu in 0..=su {
            let u = iu as f32 / su as f32;
            let theta = u * TAU;
            let (st, ct) = theta.sin_cos();
            let n = Vec3::new(sp * ct, cp, sp * st);
            m.push_vert(n * radius, n, Vec2::new(u, v));
        }
    }
    let stride = (su + 1) as u32;
    for iv in 0..sv as u32 {
        for iu in 0..su as u32 {
            let a = iv * stride + iu;
            let b = a + 1;
            let c = (iv + 1) * stride + iu + 1;
            let d = (iv + 1) * stride + iu;
            m.push_quad(a, b, c, d);
        }
    }
    m
}

/// Curved arched optical ribbon (for the Decision Timeline sweeping across the lower foreground).
#[must_use]
pub fn arc_ribbon(radius: f32, height: f32, arc_angle: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(24);
    let hh = height * 0.5;
    for i in 0..=s {
        let u = i as f32 / s as f32;
        let ang = (u - 0.5) * arc_angle;
        let (sa, ca) = ang.sin_cos();
        let z = (1.0 - ca) * radius * 0.65;
        let p_bot = Vec3::new(sa * radius, -hh, z);
        let p_top = Vec3::new(sa * radius, hh, z);
        let n = Vec3::new(sa, 0.0, ca).normalize();
        m.push_vert(p_bot, n, Vec2::new(u, 1.0));
        m.push_vert(p_top, n, Vec2::new(u, 0.0));
    }
    for i in 0..s as u32 {
        let b0 = i * 2;
        let t0 = b0 + 1;
        let b1 = b0 + 2;
        let t1 = b0 + 3;
        m.push_quad(b0, b1, t1, t0);
    }
    m
}

/// Slim tubular optical rail tracing the exact curve of `arc_ribbon` (top/bottom glass edge trims).
#[must_use]
pub fn arc_rail(radius: f32, tube_r: f32, arc_angle: f32, segs_u: usize) -> MeshData {
    let mut m = MeshData::default();
    let su = segs_u.max(24);
    let sv = 8_usize;
    for iu in 0..=su {
        let u = iu as f32 / su as f32;
        let ang = (u - 0.5) * arc_angle;
        let (sa, ca) = ang.sin_cos();
        let center = Vec3::new(sa * radius, 0.0, (1.0 - ca) * radius * 0.65);
        // Curve tangent in XZ is `(ca, 0, 0.65 * sa)`; crossing with UP yields the true cross-section normal.
        let radial = Vec3::new(-0.65 * sa, 0.0, ca).normalize();
        for iv in 0..=sv {
            let v = iv as f32 / sv as f32;
            let phi = v * TAU;
            let (sp, cp) = phi.sin_cos();
            let n = (radial * cp + Vec3::UP * sp).normalize();
            m.push_vert(center + n * tube_r, n, Vec2::new(u, v));
        }
    }
    let stride = (sv + 1) as u32;
    for iu in 0..su as u32 {
        for iv in 0..sv as u32 {
            let a = iu * stride + iv;
            let b = (iu + 1) * stride + iv;
            let c = (iu + 1) * stride + iv + 1;
            let d = iu * stride + iv + 1;
            m.push_quad(a, b, c, d);
        }
    }
    m
}

/// Tubular optical light filament along a 3D cubic Bézier curve (for SSH network links).
#[must_use]
pub fn bezier_tube(
    p0: Vec3,
    p1: Vec3,
    p2: Vec3,
    p3: Vec3,
    radius: f32,
    segs_u: usize,
    segs_v: usize,
) -> MeshData {
    let mut m = MeshData::default();
    let su = segs_u.max(12);
    let sv = segs_v.max(6);
    for iu in 0..=su {
        let u = iu as f32 / su as f32;
        let p = cubic_bezier(p0, p1, p2, p3, u);
        let p_next = cubic_bezier(p0, p1, p2, p3, (u + 0.01).min(1.0));
        let p_prev = cubic_bezier(p0, p1, p2, p3, (u - 0.01).max(0.0));
        let tangent = (p_next - p_prev).normalize();
        let ref_up = if tangent.y.abs() > 0.92 {
            Vec3::new(1.0, 0.0, 0.0)
        } else {
            Vec3::UP
        };
        let side = tangent.cross(ref_up).normalize();
        let up = side.cross(tangent).normalize();
        // Delicate optical filament waist (slightly thicker in mid-span, sleek taper at endpoints)
        let r_u = radius * (0.65 + 0.35 * (u * PI).sin());
        for iv in 0..=sv {
            let v = iv as f32 / sv as f32;
            let a = v * TAU;
            let (sa, ca) = a.sin_cos();
            let n = (side * ca + up * sa).normalize();
            m.push_vert(p + n * r_u, n, Vec2::new(u, v));
        }
    }
    let stride = (sv + 1) as u32;
    for iu in 0..su as u32 {
        for iv in 0..sv as u32 {
            let a = iu * stride + iv;
            let b = (iu + 1) * stride + iv;
            let c = (iu + 1) * stride + iv + 1;
            let d = iu * stride + iv + 1;
            m.push_quad(a, b, c, d);
        }
    }
    m
}

/// Real 3D architectural rotunda chamber: lower curved plinth, smooth recessed curved gallery bays,
/// overhanging upper circular balcony, and visible stepped overhead circular skylight oculus.
#[must_use]
pub fn chamber_rotunda() -> MeshData {
    const SEGS: usize = 96;
    // Depth and count of the shallow bays carved in the recessed walls
    const BAY: f32 = 0.14;
    const BAYS: f32 = 24.0;
    // Revolution profile (radius, y, ambient occlusion, bays), scaled so that both curved galleries
    // and the oculus frame the viewport
    let profile: [(f32, f32, f32, bool); 32] = [
        (9.30, -1.80, 0.34, false),
        (9.40, -1.60, 0.62, false),
        (9.46, -1.22, 0.92, false), // lower plinth
        (9.54, -1.10, 1.00, false),
        (9.72, -1.05, 1.00, false), // its lit ledge
        (11.30, -1.04, 0.56, false),
        (11.45, -0.92, 0.42, true),
        (11.45, 0.78, 0.64, true), // main gallery wall
        (11.30, 0.92, 0.26, false),
        (9.52, 0.96, 0.24, false), // underside of the balcony
        (9.40, 0.93, 0.70, false),
        (9.28, 0.97, 0.80, false),
        (9.20, 1.09, 0.90, false),
        (9.20, 1.42, 0.94, false), // balcony fascia
        (9.26, 1.54, 1.00, false),
        (9.42, 1.60, 1.00, false),
        (10.65, 1.62, 0.64, false),
        (10.80, 1.72, 0.44, true),
        (10.80, 2.52, 0.66, true), // upper gallery wall
        (10.20, 2.68, 0.44, false),
        (6.40, 2.86, 0.72, false), // coffered ceiling
        (4.72, 2.98, 0.84, false),
        (4.60, 2.92, 1.00, false), // outer lip of the oculus ring
        (4.44, 2.92, 1.00, false),
        (4.32, 3.00, 0.90, false),
        (4.24, 3.12, 0.48, false),
        (3.66, 3.17, 0.78, false), // its sloping face
        (3.54, 3.13, 1.00, false),
        (3.42, 3.15, 1.00, false), // inner lip
        (3.34, 3.25, 0.86, false),
        (3.30, 3.48, 0.52, false),
        (3.30, 3.95, 0.40, false),
    ];
    let facing = |a: &(f32, f32, f32, bool), b: &(f32, f32, f32, bool)| {
        let (dr, dy) = (b.0 - a.0, b.1 - a.1);
        let len = dr.hypot(dy).max(1.0e-4);
        (-dy / len, dr / len)
    };
    let span = (profile.len() - 1) as f32;
    let mut m = MeshData::default();
    for (k, pair) in profile.windows(2).enumerate() {
        let [low, high] = pair else {
            continue;
        };
        let own = facing(low, high);
        // Neighbouring faces share a normal along a gentle curve and keep their own past 25°
        let joint = |other: Option<(f32, f32)>| match other {
            Some(n) if own.0 * n.0 + own.1 * n.1 > 0.90 => (own.0 + n.0, own.1 + n.1),
            _ => own,
        };
        let before = k.checked_sub(1).and_then(|j| profile.get(j));
        let after = profile.get(k + 2);
        let n_low = joint(before.map(|p| facing(p, low)));
        let n_high = joint(after.map(|p| facing(high, p)));
        let mut prev: Option<(u32, u32)> = None;
        for i in 0..=SEGS {
            let u = i as f32 / SEGS as f32;
            let (sa, ca) = (u * TAU).sin_cos();
            let wave = (u * TAU * BAYS * 0.5).cos().powi(2);
            let lean = BAY * 0.5 * BAYS * (u * TAU * BAYS).sin();
            let mut put = |p: &(f32, f32, f32, bool), n: (f32, f32), v: f32| {
                let (r, ao, turn) = if p.3 {
                    let ao = (p.2 - wave * BAY * 1.1).clamp(0.20, 1.0);
                    (p.0 - wave * BAY, ao, lean / p.0 * n.0.abs())
                } else {
                    (p.0, p.2, 0.0)
                };
                // The bays also turn the wall sideways, which is what makes them readable
                let normal = Vec3::new(ca * n.0 - sa * turn, n.1, sa * n.0 + ca * turn);
                let uv = Vec2::new(u * 4.0, v / span);
                m.push_vert_ao(Vec3::new(ca * r, p.1, sa * r), normal, uv, ao)
            };
            let a = put(low, n_low, k as f32);
            let b = put(high, n_high, k as f32 + 1.0);
            if let Some((pa, pb)) = prev {
                m.push_quad(pa, a, b, pb);
            }
            prev = Some((a, b));
        }
    }
    m
}

/// Smooth circular studio floor for the 3D holographic chamber (sits at y = -1.78).
#[must_use]
pub fn chamber_floor(radius: f32, segs_r: usize, segs_a: usize) -> MeshData {
    let mut m = MeshData::default();
    let sr = segs_r.max(8);
    let sa = segs_a.max(48);
    let center = m.push_vert_ao(Vec3::ZERO, Vec3::UP, Vec2::new(0.5, 0.5), 1.0);
    let mut rings = Vec::with_capacity(sr);
    for ir in 1..=sr {
        let t = ir as f32 / sr as f32;
        let r = radius * t;
        // Soft perimeter AO right where the floor meets the curved lower gallery plinth
        let ao = 1.0 - t.powi(4) * 0.48;
        let mut ring = Vec::with_capacity(sa + 1);
        for ia in 0..=sa {
            let a = ia as f32 / sa as f32 * TAU;
            let (s_a, c_a) = a.sin_cos();
            let u = 0.5 + c_a * t * 0.5;
            let v = 0.5 + s_a * t * 0.5;
            ring.push(m.push_vert_ao(
                Vec3::new(c_a * r, 0.0, s_a * r),
                Vec3::UP,
                Vec2::new(u, v),
                ao,
            ));
        }
        rings.push(ring);
    }
    if let Some(first) = rings.first() {
        for ia in 0..sa {
            if let (Some(&a), Some(&b)) = (first.get(ia), first.get(ia + 1)) {
                m.push_tri(center, b, a);
            }
        }
    }
    for ir in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(ir), rings.get(ir + 1)) else {
            continue;
        };
        for ia in 0..sa {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(ia), ra.get(ia + 1), rb.get(ia), rb.get(ia + 1))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }
    m
}

/// Overhead luminous frosted skylight diffuser disc inside the circular 3D oculus.
#[must_use]
pub fn chamber_oculus_disc(radius: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(40);
    let center = m.push_vert(Vec3::ZERO, Vec3::new(0.0, -1.0, 0.0), Vec2::new(0.5, 0.5));
    let mut ring = Vec::with_capacity(s + 1);
    for i in 0..=s {
        let a = i as f32 / s as f32 * TAU;
        let (sa, ca) = a.sin_cos();
        ring.push(m.push_vert(
            Vec3::new(ca * radius, 0.0, sa * radius),
            Vec3::new(0.0, -1.0, 0.0),
            Vec2::new(0.5 + ca * 0.5, 0.5 + sa * 0.5),
        ));
    }
    for i in 0..s {
        if let (Some(&a), Some(&b)) = (ring.get(i), ring.get(i + 1)) {
            m.push_tri(center, a, b);
        }
    }
    m
}

/// Soft open truncated cone for volumetric overhead skylight god-rays (`y = 0` bottom .. `y = height` top).
#[must_use]
pub fn volumetric_light_cone(top_r: f32, bot_r: f32, height: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(48);
    let rows = 8_usize;
    let mut rings = Vec::with_capacity(rows + 1);
    for ir in 0..=rows {
        let v = ir as f32 / rows as f32; // 0 = top (bright), 1 = bottom (soft fade)
        let y = height * (1.0 - v);
        let r = top_r + (bot_r - top_r) * v;
        let mut ring = Vec::with_capacity(s + 1);
        for i in 0..=s {
            let u = i as f32 / s as f32;
            let a = u * TAU;
            let (sa, ca) = a.sin_cos();
            let n = Vec3::new(ca, (bot_r - top_r) / height.max(0.1), sa).normalize();
            ring.push(m.push_vert(Vec3::new(ca * r, y, sa * r), n, Vec2::new(u, v)));
        }
        rings.push(ring);
    }
    for ir in 0..rows {
        let (Some(ra), Some(rb)) = (rings.get(ir), rings.get(ir + 1)) else {
            continue;
        };
        for i in 0..s {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(i + 1), rb.get(i), rb.get(i + 1))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }
    m
}

/// Sweeping curved lateral optical glass ribbon connecting the left `Fichiers` stack
/// gracefully around the left perimeter past `Coffre` toward the lower decision ribbon.
#[must_use]
pub fn left_sweep_ribbon(segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(40);
    // Smooth 3D cubic Bezier spine sweeping around the left side of the chamber
    let p0 = Vec3::new(-1.75, 0.90, -1.35);
    let p1 = Vec3::new(-4.55, 0.56, -0.78);
    let p2 = Vec3::new(-4.72, -0.52, 0.25);
    let p3 = Vec3::new(-3.55, -1.10, 0.20);
    let ribbon_h = 0.50_f32;
    for i in 0..=s {
        let u = i as f32 / s as f32;
        let c = cubic_bezier(p0, p1, p2, p3, u);
        let c_next = cubic_bezier(p0, p1, p2, p3, (u + 0.01).min(1.0));
        let c_prev = cubic_bezier(p0, p1, p2, p3, (u - 0.01).max(0.0));
        let tang = (c_next - c_prev).normalize();
        // Ribbon height slightly tapers smoothly near the two ends
        let h_u = ribbon_h * (0.68 + 0.32 * (u * PI).sin());
        let up = Vec3::new(0.0, 1.0, 0.0);
        let n = tang.cross(up).normalize();
        m.push_vert(c - up * (h_u * 0.5), n, Vec2::new(u, 1.0));
        m.push_vert(c + up * (h_u * 0.5), n, Vec2::new(u, 0.0));
    }
    for i in 0..s as u32 {
        let b0 = i * 2;
        let t0 = b0 + 1;
        let b1 = b0 + 2;
        let t1 = b0 + 3;
        m.push_quad(b0, b1, t1, t0);
    }
    m
}

/// Luminous top or bottom edge rail hugging `left_sweep_ribbon` (`side_sign = +1.0` top, `-1.0` bottom).
#[must_use]
pub fn left_sweep_rail(side_sign: f32, tube_r: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(40);
    let sv = 6_usize;
    let p0 = Vec3::new(-1.75, 0.90, -1.35);
    let p1 = Vec3::new(-4.55, 0.56, -0.78);
    let p2 = Vec3::new(-4.72, -0.52, 0.25);
    let p3 = Vec3::new(-3.55, -1.10, 0.20);
    let ribbon_h = 0.50_f32;
    for iu in 0..=s {
        let u = iu as f32 / s as f32;
        let h_u = ribbon_h * (0.68 + 0.32 * (u * PI).sin());
        let c = cubic_bezier(p0, p1, p2, p3, u) + Vec3::new(0.0, side_sign * h_u * 0.5, 0.0);
        let c_next = cubic_bezier(p0, p1, p2, p3, (u + 0.01).min(1.0));
        let c_prev = cubic_bezier(p0, p1, p2, p3, (u - 0.01).max(0.0));
        let tang = (c_next - c_prev).normalize();
        let side = tang.cross(Vec3::UP).normalize();
        let up = side.cross(tang).normalize();
        for iv in 0..=sv {
            let v = iv as f32 / sv as f32;
            let a = v * TAU;
            let (sa, ca) = a.sin_cos();
            let n = (side * ca + up * sa).normalize();
            m.push_vert(c + n * tube_r, n, Vec2::new(u, v));
        }
    }
    let stride = (sv + 1) as u32;
    for iu in 0..s as u32 {
        for iv in 0..sv as u32 {
            let a = iu * stride + iv;
            let b = (iu + 1) * stride + iv;
            let c = (iu + 1) * stride + iv + 1;
            let d = iu * stride + iv + 1;
            m.push_quad(a, b, c, d);
        }
    }
    m
}

/// Thick upright or tilted luminous gauge arc (e.g. `60s` indicator ring around `dev` SSH node).
#[must_use]
pub fn gauge_arc_ribbon(major_r: f32, width: f32, thickness: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let su = segs.max(64);
    let hw = width * 0.5;
    let ht = thickness * 0.5;
    let prof: [(f32, f32); 6] = [
        (-hw, ht * 0.6),
        (hw, ht * 0.6),
        (hw * 0.8, -ht),
        (-hw * 0.8, -ht),
        (-hw, 0.0),
        (-hw * 0.8, ht),
    ];
    let mut rings = Vec::with_capacity(su + 1);
    for iu in 0..=su {
        let u = iu as f32 / su as f32;
        let theta = FRAC_PI_2 - u * TAU;
        let (st, ct) = theta.sin_cos();
        let radial = Vec3::new(ct, st, 0.0);
        let mut ring = Vec::with_capacity(prof.len());
        for (k, &(dr, dz)) in prof.iter().enumerate() {
            let p = radial * (major_r + dr) + Vec3::new(0.0, 0.0, dz);
            let n =
                (radial * (dr / hw.max(1e-4)) + Vec3::new(0.0, 0.0, dz / ht.max(1e-4))).normalize();
            ring.push(m.push_vert(p, n, Vec2::new(u, k as f32 / prof.len() as f32)));
        }
        rings.push(ring);
    }
    for iu in 0..su {
        let (Some(ra), Some(rb)) = (rings.get(iu), rings.get(iu + 1)) else {
            continue;
        };
        for k in 0..prof.len() {
            let kn = (k + 1) % prof.len();
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    m
}

/// Flat XZ unit quad (`-0.5..0.5`) used for soft radial contact pools & floor glow.
#[must_use]
pub fn unit_quad() -> MeshData {
    let mut m = MeshData::default();
    let a = m.push_vert(Vec3::new(-0.5, 0.0, -0.5), Vec3::UP, Vec2::new(0.0, 0.0));
    let b = m.push_vert(Vec3::new(0.5, 0.0, -0.5), Vec3::UP, Vec2::new(1.0, 0.0));
    let c = m.push_vert(Vec3::new(0.5, 0.0, 0.5), Vec3::UP, Vec2::new(1.0, 1.0));
    let d = m.push_vert(Vec3::new(-0.5, 0.0, 0.5), Vec3::UP, Vec2::new(0.0, 1.0));
    m.push_quad(a, d, c, b);
    m
}

/// Regular polygon outline (e.g., Governance hex prism).
#[must_use]
pub fn regular_polygon(radius: f32, sides: usize) -> Vec<(f32, f32)> {
    (0..sides.max(3))
        .map(|i| {
            let a = FRAC_PI_2 + i as f32 / sides as f32 * TAU;
            (a.cos() * radius, a.sin() * radius)
        })
        .collect()
}
