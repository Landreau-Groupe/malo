//! High-precision procedural 3D mesh builders for Malo Direction C « Chambre Holographique ».
//! Produces smooth Catmull-Rom domed crystal shields, chamfered titanium armatures,
//! watertight articulated vault orbs with polar caps & lock hinges, brilliant-cut diamonds,
//! curved rounded folder-tab optical plates, glass-domed SSH server capsules, volumetric
//! 3D containment shields, graduated cylindrical glass crowns, and hydraulic clamp brackets.

use std::f32::consts::{FRAC_PI_2, PI, TAU};

use bytemuck::{Pod, Zeroable};

use super::math::{Vec2, Vec3, cubic_bezier};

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

    fn compute_smooth_normals(&mut self) {
        let mut acc = vec![Vec3::ZERO; self.vertices.len()];
        let (tri_chunks, _) = self.indices.as_chunks::<3>();
        for &[ia, ib, ic] in tri_chunks {
            let (Some(va), Some(vb), Some(vc)) = (
                self.vertices.get(ia as usize),
                self.vertices.get(ib as usize),
                self.vertices.get(ic as usize),
            ) else {
                continue;
            };
            let pa = Vec3::new(va.pos[0], va.pos[1], va.pos[2]);
            let pb = Vec3::new(vb.pos[0], vb.pos[1], vb.pos[2]);
            let pc = Vec3::new(vc.pos[0], vc.pos[1], vc.pos[2]);
            let n = (pb - pa).cross(pc - pa);
            for idx in [ia as usize, ib as usize, ic as usize] {
                if let Some(slot) = acc.get_mut(idx) {
                    *slot = *slot + n;
                }
            }
        }
        for (v, n) in self.vertices.iter_mut().zip(acc) {
            v.normal = n.normalize().to_array();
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

/// Angular chamfered chevron core inside the Malo crystalline shield (CCW).
#[must_use]
pub fn malo_chevron_outline() -> Vec<(f32, f32)> {
    vec![
        (0.0, -0.27),
        (0.36, 0.05),
        (0.36, 0.25),
        (0.0, -0.05),
        (-0.36, 0.25),
        (-0.36, 0.05),
    ]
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

/// Builds a sculpted, domed multi-bevel optical crystal shield body with concentric radial rings
/// so studio specular highlights glide naturally across the convex optical crystal surface.
#[must_use]
pub fn sculpted_shield_body(outline: &[(f32, f32)], depth: f32, dome_bulge: f32) -> MeshData {
    let mut m = MeshData::default();
    let n = outline.len();
    if n < 3 {
        return m;
    }
    let h = depth * 0.5;
    let norms2d = outline_normals_2d(outline);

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

    // 8-ring precision double-chamfered optical crystal edge band (catches crisp studio rims!)
    let bevel_rings: [(f32, f32, f32); 8] = [
        (0.072, -h, 0.92),
        (0.040, -h * 0.90, 1.0),
        (0.014, -h * 0.72, 1.0),
        (0.0, -h * 0.36, 0.85),
        (0.0, h * 0.36, 0.85),
        (0.014, h * 0.72, 1.0),
        (0.040, h * 0.90, 1.0),
        (0.072, h, 0.92),
    ];
    let mut side_ids: Vec<Vec<u32>> = Vec::with_capacity(bevel_rings.len());
    for (r_idx, &(inset, z, ao)) in bevel_rings.iter().enumerate() {
        let mut ring = Vec::with_capacity(n);
        let v_c = r_idx as f32 / (bevel_rings.len() - 1) as f32;
        for (i, &(x, y)) in outline.iter().enumerate() {
            let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
            let px = x - n2.x * inset;
            let py = y - n2.y * inset;
            let z_slope = (v_c * 2.0 - 1.0) * 0.88;
            let nn = Vec3::new(n2.x, n2.y, z_slope).normalize();
            ring.push(m.push_vert_ao(
                Vec3::new(px, py, z),
                nn,
                Vec2::new(i as f32 / n as f32, v_c),
                ao,
            ));
        }
        side_ids.push(ring);
    }
    for r in 0..side_ids.len() - 1 {
        let (Some(ra), Some(rb)) = (side_ids.get(r), side_ids.get(r + 1)) else {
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

    // Smoothly domed concentric front (+Z) and back (-Z) optical crystal faces
    let radial_steps = 6_usize;
    for side_sign in [1.0_f32, -1.0_f32] {
        let center_z = side_sign * (h + dome_bulge);
        let c_idx = m.push_vert(
            Vec3::new(0.0, 0.0, center_z),
            Vec3::new(0.0, 0.0, side_sign),
            Vec2::new(0.5, 0.5),
        );
        let mut cap_rings: Vec<Vec<u32>> = Vec::with_capacity(radial_steps);
        for rs in 1..=radial_steps {
            let t = rs as f32 / radial_steps as f32; // 0 = center, 1 = perimeter
            // Smooth optical spherical dome profile: z = h + dome * (1 - t^2)
            let z_off = h + dome_bulge * (1.0 - t * t);
            let mut ring = Vec::with_capacity(n);
            for (i, &(x, y)) in outline.iter().enumerate() {
                let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
                let edge_x = x - n2.x * 0.072;
                let edge_y = y - n2.y * 0.072;
                let px = edge_x * t;
                let py = edge_y * t;
                // Analytic convex dome normal with subtle recessed inner channel groove at t ~ 0.84
                let groove = (-((t - 0.86) * 16.0).powi(2)).exp();
                let slope = 2.0 * dome_bulge * t + (t - 0.86) * groove * 0.55;
                let z_final = z_off - groove * 0.016;
                let nn = Vec3::new(n2.x * slope * 0.92, n2.y * slope * 0.92, side_sign).normalize();
                let u = (px - min_x) / span_x;
                let v = (py - min_y) / span_y;
                let ao = 1.0 - groove * 0.18;
                ring.push(m.push_vert_ao(
                    Vec3::new(px, py, side_sign * z_final),
                    nn,
                    Vec2::new(u, v),
                    ao,
                ));
            }
            cap_rings.push(ring);
        }
        // Center fan
        if let Some(first_ring) = cap_rings.first() {
            for i in 0..n {
                let j = (i + 1) % n;
                if let (Some(&a), Some(&b)) = (first_ring.get(i), first_ring.get(j)) {
                    if side_sign > 0.0 {
                        m.push_tri(c_idx, a, b);
                    } else {
                        m.push_tri(c_idx, b, a);
                    }
                }
            }
        }
        // Concentric rings
        for r in 0..cap_rings.len() - 1 {
            let (Some(ra), Some(rb)) = (cap_rings.get(r), cap_rings.get(r + 1)) else {
                continue;
            };
            for i in 0..n {
                let j = (i + 1) % n;
                if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                    (ra.get(i), ra.get(j), rb.get(i), rb.get(j))
                {
                    if side_sign > 0.0 {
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

/// Builds a precision 8-sided chamfered metallic frame tracing any closed 2D outline
/// using outward edge normals (uniform thickness even around sharp ear tips!).
#[must_use]
pub fn outline_frame(outline: &[(f32, f32)], thickness: f32, depth: f32) -> MeshData {
    let mut m = MeshData::default();
    let n = outline.len();
    if n < 3 {
        return m;
    }
    let norms2d = outline_normals_2d(outline);
    let ht = thickness * 0.5;
    let hz = depth * 0.5;
    let c = 0.72_f32;
    // Octagonal chamfered machined cross-section: (radial_offset, z_offset)
    let profile: [(f32, f32); 8] = [
        (-ht * c, hz),
        (ht * c, hz),
        (ht, hz * c),
        (ht, -hz * c),
        (ht * c, -hz),
        (-ht * c, -hz),
        (-ht, -hz * c),
        (-ht, hz * c),
    ];
    let mut rings: Vec<Vec<u32>> = Vec::with_capacity(n);
    for (i, &(x, y)) in outline.iter().enumerate() {
        let u = i as f32 / n as f32;
        let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
        let mut ring = Vec::with_capacity(8);
        for (p_idx, &(dr, dz)) in profile.iter().enumerate() {
            let p = Vec3::new(x + n2.x * dr, y + n2.y * dr, dz);
            let nn = Vec3::new(
                n2.x * dr / ht.max(1.0e-4),
                n2.y * dr / ht.max(1.0e-4),
                dz / hz.max(1.0e-4),
            )
            .normalize();
            ring.push(m.push_vert(p, nn, Vec2::new(u, p_idx as f32 / 8.0)));
        }
        rings.push(ring);
    }
    for i in 0..n {
        let j = (i + 1) % n;
        let (Some(ra), Some(rb)) = (rings.get(i), rings.get(j)) else {
            continue;
        };
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    m.compute_smooth_normals();
    m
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
            m.push_quad(a, b, c, d);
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
    let norms2d = outline_normals_2d(&outline);

    let bend_z = |x: f32| -> (f32, f32) {
        let xn = (x / hw.max(0.01)).clamp(-1.1, 1.1);
        let z = (1.0 - xn * xn) * bend_depth;
        let dz_dx = -2.0 * xn * bend_depth / hw.max(0.01);
        (z, dz_dx)
    };

    // 4-ring beveled perimeter edge
    let edge_prof: [(f32, f32); 4] = [
        (0.018, -ht),
        (0.0, -ht * 0.55),
        (0.0, ht * 0.55),
        (0.018, ht),
    ];
    let mut side_rings = Vec::with_capacity(4);
    for (r_idx, &(ins, dz)) in edge_prof.iter().enumerate() {
        let mut ring = Vec::with_capacity(n);
        let v_c = r_idx as f32 / 3.0;
        for (i, &(ox, oy)) in outline.iter().enumerate() {
            let n2 = norms2d.get(i).copied().unwrap_or(Vec2::new(1.0, 0.0));
            let px = ox - n2.x * ins;
            let py = oy - n2.y * ins;
            let (bz, dz_dx) = bend_z(px);
            let nn = Vec3::new(n2.x - dz_dx * (dz / ht) * 0.3, n2.y, dz / ht * 0.7).normalize();
            ring.push(m.push_vert(
                Vec3::new(px, py, bz + dz),
                nn,
                Vec2::new(i as f32 / n as f32, v_c),
            ));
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
                let u = (px / width + 0.5).clamp(0.0, 1.0);
                let v = (py / (hh * 2.2) + 0.5).clamp(0.0, 1.0);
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

/// Full-meridian machined spherical shell petal (`lat = -half_arc_v..+half_arc_v`).
/// Pairs seamlessly with `vault_polar_cap` so the closed Vault Orb is 100% watertight with
/// crisp beveled mechanical seams and ZERO polar holes!
#[must_use]
pub fn vault_petal(outer_r: f32, thickness: f32, half_arc_u: f32, half_arc_v: f32) -> MeshData {
    let mut m = MeshData::default();
    let su = 16_usize;
    let sv = 18_usize;
    let inner_r = (outer_r - thickness).max(0.1);

    let sample_dir = |u: f32, v: f32| -> Vec3 {
        let lon = (u * 2.0 - 1.0) * half_arc_u;
        let lat = (v * 2.0 - 1.0) * half_arc_v;
        let (slat, clat) = lat.sin_cos();
        let (slon, clon) = lon.sin_cos();
        Vec3::new(clat * slon, slat, clat * clon)
    };

    let mut outer_ids = Vec::with_capacity((su + 1) * (sv + 1));
    let mut inner_ids = Vec::with_capacity((su + 1) * (sv + 1));
    for iv in 0..=sv {
        let v = iv as f32 / sv as f32;
        for iu in 0..=su {
            let u = iu as f32 / su as f32;
            let d = sample_dir(u, v);
            let edge_u = (u - 0.5).abs() * 2.0;
            let edge_v = (v - 0.5).abs() * 2.0;
            let edge_t = edge_u.max(edge_v);
            // Multi-step precision aerospace bevel & subtle panel groove near the seam
            let step_groove = (-((edge_t - 0.82) * 14.0).powi(2)).exp() * thickness * 0.14;
            let seam_r = outer_r - (edge_t.powi(6) * thickness * 0.34) - step_groove;
            let outer_ao = (1.0 - edge_t.powi(6) * 0.38 - step_groove * 2.2).clamp(0.45, 1.0);
            // Deep recessed mechanical interior gets strong AO so cyan core light pops dramatically
            let inner_ao = (0.28 + (1.0 - edge_t) * 0.24).clamp(0.22, 0.55);
            outer_ids.push(m.push_vert_ao(d * seam_r, d, Vec2::new(u, v), outer_ao));
            inner_ids.push(m.push_vert_ao(d * inner_r, -d, Vec2::new(u, v), inner_ao));
        }
    }
    let stride = (su + 1) as u32;
    for iv in 0..sv as u32 {
        for iu in 0..su as u32 {
            let idx = |r: u32, c: u32| (r * stride + c) as usize;
            if let (Some(&o00), Some(&o10), Some(&o01), Some(&o11)) = (
                outer_ids.get(idx(iv, iu)),
                outer_ids.get(idx(iv, iu + 1)),
                outer_ids.get(idx(iv + 1, iu)),
                outer_ids.get(idx(iv + 1, iu + 1)),
            ) {
                m.push_quad(o00, o10, o11, o01);
            }
            if let (Some(&i00), Some(&i10), Some(&i01), Some(&i11)) = (
                inner_ids.get(idx(iv, iu)),
                inner_ids.get(idx(iv, iu + 1)),
                inner_ids.get(idx(iv + 1, iu)),
                inner_ids.get(idx(iv + 1, iu + 1)),
            ) {
                m.push_quad(i10, i00, i01, i11);
            }
        }
    }
    // Stitch perimeter machined side walls with crisp side normals
    for iu in 0..su as u32 {
        let i0 = iu as usize;
        let i1 = (iu + 1) as usize;
        if let (Some(&o0), Some(&o1), Some(&in0), Some(&in1)) = (
            outer_ids.get(i0),
            outer_ids.get(i1),
            inner_ids.get(i0),
            inner_ids.get(i1),
        ) {
            m.push_quad(in0, in1, o1, o0);
        }
        let top = (sv as u32 * stride) as usize;
        if let (Some(&o0), Some(&o1), Some(&in0), Some(&in1)) = (
            outer_ids.get(top + i0),
            outer_ids.get(top + i1),
            inner_ids.get(top + i0),
            inner_ids.get(top + i1),
        ) {
            m.push_quad(o0, o1, in1, in0);
        }
    }
    for iv in 0..sv as u32 {
        let l0 = (iv * stride) as usize;
        let l1 = ((iv + 1) * stride) as usize;
        if let (Some(&o0), Some(&o1), Some(&in0), Some(&in1)) = (
            outer_ids.get(l0),
            outer_ids.get(l1),
            inner_ids.get(l0),
            inner_ids.get(l1),
        ) {
            m.push_quad(o0, o1, in1, in0);
        }
        let r0 = l0 + su;
        let r1 = l1 + su;
        if let (Some(&o0), Some(&o1), Some(&in0), Some(&in1)) = (
            outer_ids.get(r0),
            outer_ids.get(r1),
            inner_ids.get(r0),
            inner_ids.get(r1),
        ) {
            m.push_quad(in0, in1, o1, o0);
        }
    }
    m
}

/// Precision machined spherical polar end-cap (closes the north & south poles of the Vault Orb).
#[must_use]
pub fn vault_polar_cap(outer_r: f32, thickness: f32, min_lat: f32) -> MeshData {
    let mut m = MeshData::default();
    let su = 40_usize;
    let sv = 10_usize;
    let inner_r = (outer_r - thickness).max(0.1);
    let mut outer_rings = Vec::with_capacity(sv + 1);
    let mut inner_rings = Vec::with_capacity(sv + 1);
    for iv in 0..=sv {
        let v = iv as f32 / sv as f32;
        let lat = min_lat + (FRAC_PI_2 - min_lat) * v;
        let (slat, clat) = lat.sin_cos();
        let mut o_ring = Vec::with_capacity(su + 1);
        let mut i_ring = Vec::with_capacity(su + 1);
        for iu in 0..=su {
            let u = iu as f32 / su as f32;
            let lon = u * TAU;
            let (slon, clon) = lon.sin_cos();
            let d = Vec3::new(clat * clon, slat, clat * slon);
            // Subtle chamfer lip along the lower collar rim
            let r_eff = if iv == 0 {
                outer_r - thickness * 0.22
            } else {
                outer_r
            };
            o_ring.push(m.push_vert(d * r_eff, d, Vec2::new(u, v)));
            i_ring.push(m.push_vert(d * inner_r, -d, Vec2::new(u, v)));
        }
        outer_rings.push(o_ring);
        inner_rings.push(i_ring);
    }
    for iv in 0..sv {
        let (Some(oa), Some(ob), Some(ia), Some(ib)) = (
            outer_rings.get(iv),
            outer_rings.get(iv + 1),
            inner_rings.get(iv),
            inner_rings.get(iv + 1),
        ) else {
            continue;
        };
        for iu in 0..su {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (oa.get(iu), oa.get(iu + 1), ob.get(iu), ob.get(iu + 1))
            {
                m.push_quad(a0, b0, b1, a1);
            }
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ia.get(iu), ia.get(iu + 1), ib.get(iu), ib.get(iu + 1))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }
    // Stitch lower annular skirt rim
    if let (Some(o0), Some(i0)) = (outer_rings.first(), inner_rings.first()) {
        for iu in 0..su {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (o0.get(iu), o0.get(iu + 1), i0.get(iu), i0.get(iu + 1))
            {
                m.push_quad(a0, a1, b1, b0);
            }
        }
    }
    m
}

/// Machined multi-step annular lock bezel / mechanical bearing hub with recessed groove & micro-bolts.
#[must_use]
pub fn lock_hinge_ring(outer_r: f32, inner_r: f32, depth: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(24);
    let hz = depth * 0.5;
    let mid_r = f32::midpoint(outer_r, inner_r);
    let dr = (outer_r - inner_r).max(0.02);
    // 12-point stepped aerospace bearing flange profile (r, z, ao)
    let prof: [(f32, f32, f32); 12] = [
        (inner_r, hz * 0.45, 0.35),
        (inner_r + dr * 0.14, hz * 0.88, 0.92),
        (mid_r - dr * 0.12, hz * 0.88, 0.96),
        (mid_r - dr * 0.04, hz * 0.52, 0.24), // dark recessed bearing groove
        (mid_r + dr * 0.12, hz * 0.52, 0.24),
        (mid_r + dr * 0.20, hz, 1.0), // raised machined outer flange
        (outer_r - dr * 0.12, hz, 1.0),
        (outer_r, hz * 0.65, 0.92),
        (outer_r, -hz * 0.72, 0.72),
        (outer_r - dr * 0.15, -hz, 0.55),
        (inner_r + dr * 0.15, -hz, 0.40),
        (inner_r, -hz * 0.65, 0.32),
    ];
    let mut rings = Vec::with_capacity(s + 1);
    for i in 0..=s {
        let u = i as f32 / s as f32;
        let a = u * TAU;
        let (sa, ca) = a.sin_cos();
        let mut ring = Vec::with_capacity(prof.len());
        for (k, &(r, z, ao)) in prof.iter().enumerate() {
            let p = Vec3::new(ca * r, sa * r, z);
            let nr = (r - mid_r) / (dr * 0.5).max(1.0e-4);
            let n = Vec3::new(ca * nr, sa * nr, z / hz.max(1.0e-4)).normalize();
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, k as f32 / prof.len() as f32), ao));
        }
        rings.push(ring);
    }
    for i in 0..s {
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
    // 6 recessed micro-fastener studs seated around the outer flange
    let stud_r = dr * 0.11;
    let stud_orbit = mid_r + dr * 0.30;
    for b_idx in 0..6 {
        let ang = (b_idx as f32 + 0.5) / 6.0 * TAU;
        let cx = ang.cos() * stud_orbit;
        let cy = ang.sin() * stud_orbit;
        let top_c = m.push_vert_ao(
            Vec3::new(cx, cy, hz + stud_r * 0.55),
            Vec3::new(0.0, 0.0, 1.0),
            Vec2::new(0.5, 0.5),
            0.95,
        );
        let mut top_ring = Vec::with_capacity(8);
        let mut base_ring = Vec::with_capacity(8);
        for k in 0..8 {
            let ka = k as f32 / 8.0 * TAU;
            let (sk, ck) = ka.sin_cos();
            let nr = Vec3::new(ck, sk, 0.25).normalize();
            top_ring.push(m.push_vert_ao(
                Vec3::new(
                    cx + ck * stud_r * 0.8,
                    cy + sk * stud_r * 0.8,
                    hz + stud_r * 0.5,
                ),
                nr,
                Vec2::new(0.5, 0.5),
                0.90,
            ));
            base_ring.push(m.push_vert_ao(
                Vec3::new(cx + ck * stud_r, cy + sk * stud_r, hz * 0.92),
                Vec3::new(ck, sk, 0.0),
                Vec2::new(0.5, 0.5),
                0.30,
            ));
        }
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&t0), Some(&t1), Some(&b0), Some(&b1)) = (
                top_ring.get(k),
                top_ring.get(kn),
                base_ring.get(k),
                base_ring.get(kn),
            ) {
                m.push_tri(top_c, t0, t1);
                m.push_quad(b0, b1, t1, t0);
            }
        }
    }
    m
}

/// Multi-tier brilliant-cut faceted crystal diamond (floats inside the opened Vault Orb!).
#[must_use]
pub fn crystal_shard(radius: f32, height: f32, sides: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = sides.max(6);
    let top = Vec3::new(0.0, height * 0.54, 0.0);
    let crown_y = height * 0.28;
    let girdle_y = height * 0.06;
    let pav_y = -height * 0.22;
    let bot = Vec3::new(0.0, -height * 0.50, 0.0);

    let ring_pt = |i: usize, phase: f32, rad: f32, y: f32| -> Vec3 {
        let a = (i as f32 + phase) / s as f32 * TAU;
        Vec3::new(a.cos() * rad, y, a.sin() * rad)
    };
    let push_flat_tri = |m: &mut MeshData, a: Vec3, b: Vec3, c: Vec3| {
        let n = (b - a).cross(c - a).normalize();
        let ia = m.push_vert(a, n, Vec2::new(0.5, 1.0));
        let ib = m.push_vert(b, n, Vec2::new(0.0, 0.5));
        let ic = m.push_vert(c, n, Vec2::new(1.0, 0.5));
        m.push_tri(ia, ib, ic);
    };

    for i in 0..s {
        let j = (i + 1) % s;
        let c0 = ring_pt(i, 0.0, radius * 0.62, crown_y);
        let c1 = ring_pt(j, 0.0, radius * 0.62, crown_y);
        let g0 = ring_pt(i, 0.5, radius, girdle_y);
        let g_prev = ring_pt((i + s - 1) % s, 0.5, radius, girdle_y);
        let p0 = ring_pt(i, 0.0, radius * 0.56, pav_y);
        let p1 = ring_pt(j, 0.0, radius * 0.56, pav_y);

        // Top star facets
        push_flat_tri(&mut m, top, c1, c0);
        // Upper crown kite facets
        push_flat_tri(&mut m, c0, c1, g0);
        push_flat_tri(&mut m, c0, g0, g_prev);
        // Lower girdle -> pavilion facets
        push_flat_tri(&mut m, g0, p1, p0);
        push_flat_tri(&mut m, g_prev, g0, p0);
        // Deep pavilion apex facets
        push_flat_tri(&mut m, bot, p0, p1);
    }
    m
}

/// Multi-step precision-machined SSH server chassis puck (aligned along Y axis) with baked groove AO.
#[must_use]
pub fn ssh_server_puck(radius: f32, height: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(24);
    let hh = height * 0.5;
    // Stepped precision aerospace puck profile (r, y, ao)
    let profile: [(f32, f32, f32); 13] = [
        (0.0, -hh, 0.35),
        (radius * 0.80, -hh, 0.42),
        (radius * 0.88, -hh * 0.85, 0.68),
        (radius, -hh * 0.56, 0.88),
        (radius, -hh * 0.16, 0.90),
        (radius * 0.91, -hh * 0.04, 0.28), // deep dark recessed equatorial LED channel
        (radius * 0.91, hh * 0.04, 0.28),
        (radius, hh * 0.16, 0.94),
        (radius, hh * 0.66, 0.98),
        (radius * 0.91, hh * 0.94, 1.0),
        (radius * 0.82, hh, 1.0),
        (radius * 0.68, hh * 0.94, 0.62), // recessed luminous top diffuser seat
        (0.0, hh * 0.94, 0.72),
    ];
    let mut rings = Vec::with_capacity(profile.len());
    for (p_idx, &(r, y, ao)) in profile.iter().enumerate() {
        let mut ring = Vec::with_capacity(s + 1);
        let v = p_idx as f32 / (profile.len() - 1) as f32;
        for i in 0..=s {
            let u = i as f32 / s as f32;
            let a = u * TAU;
            let (sa, ca) = a.sin_cos();
            let p = Vec3::new(ca * r, y, sa * r);
            let n = if p_idx == 0 {
                Vec3::new(0.0, -1.0, 0.0)
            } else if p_idx >= profile.len() - 2 {
                Vec3::new(0.0, 1.0, 0.0)
            } else {
                let ny = match p_idx {
                    1 | 2 => -0.58,
                    9 | 10 => 0.62,
                    _ => 0.0,
                };
                Vec3::new(ca, ny, sa).normalize()
            };
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, v), ao));
        }
        rings.push(ring);
    }
    for r in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(r), rings.get(r + 1)) else {
            continue;
        };
        for i in 0..s {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(i + 1), rb.get(i), rb.get(i + 1))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    m
}

/// Smooth chamfered cylinder/puck aligned along Y (used for lids, pivot bolts, micro-collars).
#[must_use]
pub fn chamfer_cylinder(radius: f32, height: f32, bevel: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(12);
    let hh = height * 0.5;
    let b = bevel.min(hh * 0.45).min(radius * 0.35);
    let profile = [
        (0.0, -hh),
        (radius - b, -hh),
        (radius, -hh + b),
        (radius, hh - b),
        (radius - b, hh),
        (0.0, hh),
    ];
    let mut rings = Vec::with_capacity(profile.len());
    for (p_idx, &(r, y)) in profile.iter().enumerate() {
        let mut ring = Vec::with_capacity(s + 1);
        let v = p_idx as f32 / (profile.len() - 1) as f32;
        for i in 0..=s {
            let u = i as f32 / s as f32;
            let a = u * TAU;
            let (sa, ca) = a.sin_cos();
            let p = Vec3::new(ca * r, y, sa * r);
            let n = if p_idx == 0 {
                Vec3::new(0.0, -1.0, 0.0)
            } else if p_idx == profile.len() - 1 {
                Vec3::new(0.0, 1.0, 0.0)
            } else {
                Vec3::new(
                    ca,
                    if p_idx == 1 || p_idx == 4 {
                        y.signum() * 0.5
                    } else {
                        0.0
                    },
                    sa,
                )
                .normalize()
            };
            ring.push(m.push_vert(p, n, Vec2::new(u, v)));
        }
        rings.push(ring);
    }
    for r in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(r), rings.get(r + 1)) else {
            continue;
        };
        for i in 0..s {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(i + 1), rb.get(i), rb.get(i + 1))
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

/// Vertical open cylindrical glass collar / graduated countdown crown (sits cleanly atop the
/// Critical Quarantine Capsule, with `uv.x = 0.5` facing directly toward the camera +Z!).
#[must_use]
pub fn open_cylinder_crown(radius: f32, height: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(32);
    let hh = height * 0.5;
    for iu in 0..=s {
        let u = iu as f32 / s as f32;
        // Center u = 0.5 at +Z (facing camera), wrap smoothly around -Z behind
        let theta = (u - 0.5) * TAU + FRAC_PI_2;
        let (st, ct) = theta.sin_cos();
        let n = Vec3::new(ct, 0.0, st);
        m.push_vert(
            Vec3::new(ct * radius, hh, st * radius),
            n,
            Vec2::new(u, 0.0),
        );
        m.push_vert(
            Vec3::new(ct * radius, -hh, st * radius),
            n,
            Vec2::new(u, 1.0),
        );
    }
    for iu in 0..s as u32 {
        let t0 = iu * 2;
        let b0 = t0 + 1;
        let t1 = t0 + 2;
        let b1 = t0 + 3;
        m.push_quad(t0, b0, b1, t1);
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
        let radial = Vec3::new(sa, 0.0, ca).normalize();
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

/// Precision-machined chamfered C-clamp jaw arc (unit-normalized around `radius`, with heavy
/// 10-point stepped aerospace profile & baked recessed channel AO).
#[must_use]
pub fn jaw_clamp_arc(radius: f32, width: f32, thickness: f32, sweep: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(32);
    let ht = thickness * 0.5;
    let hw = width * 0.5;
    let c = 0.76_f32;
    // Stepped I-channel aerospace profile: (radial_offset, z_offset, ao)
    let profile: [(f32, f32, f32); 10] = [
        (-ht * c, -hw, 0.55),
        (ht * c, -hw, 0.72),
        (ht, -hw * c, 0.90),
        (ht, hw * c, 1.0),
        (ht * c, hw, 1.0),
        (-ht * 0.35, hw, 0.96),
        (-ht * 0.80, hw * 0.80, 0.85),
        (-ht, hw * 0.45, 0.42), // recessed dark inner side bevel
        (-ht, -hw * 0.45, 0.35),
        (-ht * 0.80, -hw * 0.80, 0.45),
    ];
    let mut rings = Vec::with_capacity(s + 1);
    for i in 0..=s {
        let u = i as f32 / s as f32;
        let a = (u - 0.5) * sweep;
        let (sa, ca) = a.sin_cos();
        // Slight sculptural taper toward mid-span + thicker shoulder reinforcement near ends
        let end_boost = 1.0 + 0.14 * ((u * 2.0 - 1.0).powi(4));
        let mut ring = Vec::with_capacity(profile.len());
        for (k, &(dr, dz, ao)) in profile.iter().enumerate() {
            let r = radius + dr * end_boost;
            let p = Vec3::new(ca * r, sa * r, dz * end_boost);
            let nr = dr / ht.max(1.0e-4);
            let nz = dz / hw.max(1.0e-4);
            let n = Vec3::new(ca * nr, sa * nr, nz).normalize();
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, k as f32 / profile.len() as f32), ao));
        }
        rings.push(ring);
    }
    for i in 0..s {
        let (Some(ra), Some(rb)) = (rings.get(i), rings.get(i + 1)) else {
            continue;
        };
        for k in 0..profile.len() {
            let kn = (k + 1) % profile.len();
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    // Clean beveled end caps
    for (ring_opt, flip) in [(rings.first(), true), (rings.last(), false)] {
        let Some(ring) = ring_opt else { continue };
        let end_a = if flip { -0.5 * sweep } else { 0.5 * sweep };
        let (sa, ca) = end_a.sin_cos();
        let cap_n = if flip {
            Vec3::new(sa, -ca, 0.0)
        } else {
            Vec3::new(-sa, ca, 0.0)
        };
        let center = m.push_vert_ao(
            Vec3::new(ca * radius, sa * radius, 0.0),
            cap_n,
            Vec2::new(0.5, 0.5),
            0.85,
        );
        for k in 0..profile.len() {
            let kn = (k + 1) % profile.len();
            if let (Some(&va), Some(&vb)) = (ring.get(k), ring.get(kn)) {
                if flip {
                    m.push_tri(center, vb, va);
                } else {
                    m.push_tri(center, va, vb);
                }
            }
        }
    }
    m
}

/// Sculpted telescopic machined hydraulic clamping strut extending along +X from `0..length`.
/// Features a stepped piston waist, chamfered clevis end, and baked joint AO.
#[must_use]
pub fn jaw_strut_arm(length: f32, width: f32, depth: f32) -> MeshData {
    let mut m = MeshData::default();
    let hw = width * 0.5;
    let hd = depth * 0.5;
    let c = 0.74_f32;
    let prof: [(f32, f32); 8] = [
        (-hw * c, -hd),
        (hw * c, -hd),
        (hw, -hd * c),
        (hw, hd * c),
        (hw * c, hd),
        (-hw * c, hd),
        (-hw, hd * c),
        (-hw, -hd * c),
    ];
    // Stepped aerospace piston linkage: collar -> recessed neck -> flared outer clevis
    let x_stops: [(f32, f32, f32); 7] = [
        (0.0, 0.96, 0.38),
        (length * 0.14, 1.05, 0.92),
        (length * 0.24, 0.76, 0.34), // dark recessed hydraulic neck
        (length * 0.56, 0.76, 0.85),
        (length * 0.66, 1.08, 0.98), // stepped outer sleeve
        (length * 0.92, 1.12, 1.0),
        (length, 0.98, 0.80),
    ];
    let mut rings = Vec::with_capacity(x_stops.len());
    for (s_idx, &(x, sc, ao)) in x_stops.iter().enumerate() {
        let mut ring = Vec::with_capacity(8);
        let u = s_idx as f32 / (x_stops.len() - 1) as f32;
        for (k, &(dy, dz)) in prof.iter().enumerate() {
            let p = Vec3::new(x, dy * sc, dz * sc);
            let n = Vec3::new(0.0, dy / hw.max(1.0e-4), dz / hd.max(1.0e-4)).normalize();
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, k as f32 / 8.0), ao));
        }
        rings.push(ring);
    }
    for s in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(s), rings.get(s + 1)) else {
            continue;
        };
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    if let Some(first) = rings.first() {
        let c0 = m.push_vert_ao(
            Vec3::ZERO,
            Vec3::new(-1.0, 0.0, 0.0),
            Vec2::new(0.5, 0.5),
            0.35,
        );
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&va), Some(&vb)) = (first.get(k), first.get(kn)) {
                m.push_tri(c0, vb, va);
            }
        }
    }
    if let Some(last) = rings.last() {
        let c1 = m.push_vert_ao(
            Vec3::new(length, 0.0, 0.0),
            Vec3::new(1.0, 0.0, 0.0),
            Vec2::new(0.5, 0.5),
            0.85,
        );
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&va), Some(&vb)) = (last.get(k), last.get(kn)) {
                m.push_tri(c1, va, vb);
            }
        }
    }
    m
}

/// Heavy chamfered aerospace clevis terminal shoulder block capping the 4 ends of the C-clamp rails.
#[must_use]
pub fn jaw_shoulder_block(length: f32, width: f32, depth: f32) -> MeshData {
    let mut m = MeshData::default();
    let hl = length * 0.5;
    let hw = width * 0.5;
    let hd = depth * 0.5;
    let b = 0.78_f32;
    let prof: [(f32, f32); 8] = [
        (-hw * b, -hd),
        (hw * b, -hd),
        (hw, -hd * b),
        (hw, hd * b),
        (hw * b, hd),
        (-hw * b, hd),
        (-hw, hd * b),
        (-hw, -hd * b),
    ];
    let stops: [(f32, f32, f32); 5] = [
        (-hl, 0.80, 0.65),
        (-hl * 0.82, 1.0, 0.96),
        (0.0, 1.02, 1.0),
        (hl * 0.82, 0.98, 0.98),
        (hl, 0.78, 0.88),
    ];
    let mut rings = Vec::with_capacity(stops.len());
    for (idx, &(x, sc, ao)) in stops.iter().enumerate() {
        let mut ring = Vec::with_capacity(8);
        let u = idx as f32 / (stops.len() - 1) as f32;
        for (k, &(dy, dz)) in prof.iter().enumerate() {
            let p = Vec3::new(x, dy * sc, dz * sc);
            let n = Vec3::new(0.0, dy / hw.max(1.0e-4), dz / hd.max(1.0e-4)).normalize();
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, k as f32 / 8.0), ao));
        }
        rings.push(ring);
    }
    for s in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(s), rings.get(s + 1)) else {
            continue;
        };
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(k), ra.get(kn), rb.get(k), rb.get(kn))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    if let Some(first) = rings.first() {
        let c0 = m.push_vert_ao(
            Vec3::new(-hl, 0.0, 0.0),
            Vec3::new(-1.0, 0.0, 0.0),
            Vec2::new(0.5, 0.5),
            0.70,
        );
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&va), Some(&vb)) = (first.get(k), first.get(kn)) {
                m.push_tri(c0, vb, va);
            }
        }
    }
    if let Some(last) = rings.last() {
        let c1 = m.push_vert_ao(
            Vec3::new(hl, 0.0, 0.0),
            Vec3::new(1.0, 0.0, 0.0),
            Vec2::new(0.5, 0.5),
            0.95,
        );
        for k in 0..8 {
            let kn = (k + 1) % 8;
            if let (Some(&va), Some(&vb)) = (last.get(k), last.get(kn)) {
                m.push_tri(c1, va, vb);
            }
        }
    }
    m
}

/// Multi-stage recessed circular bolt housing seated on the glass capsule (aligned along Y).
#[must_use]
pub fn bolt_socket_housing(radius: f32, height: f32, segs: usize) -> MeshData {
    let mut m = MeshData::default();
    let s = segs.max(24);
    let hh = height * 0.5;
    // Outer seat flange -> raised bevel rim -> deep dark countersunk well -> raised inner hex pin
    let profile: [(f32, f32, f32); 12] = [
        (0.0, -hh, 0.22),
        (radius * 1.12, -hh, 0.25),
        (radius * 1.05, -hh * 0.55, 0.65),
        (radius * 0.96, hh * 0.45, 0.95),
        (radius * 0.84, hh * 0.82, 1.0),
        (radius * 0.68, hh * 0.82, 0.90),
        (radius * 0.62, hh * 0.15, 0.18), // deep dark countersunk collar well
        (radius * 0.44, hh * 0.15, 0.18),
        (radius * 0.42, hh * 0.95, 0.96), // inner stepped machined bolt head
        (radius * 0.28, hh, 1.0),
        (radius * 0.16, hh * 0.60, 0.20), // central hex socket recess
        (0.0, hh * 0.60, 0.18),
    ];
    let mut rings = Vec::with_capacity(profile.len());
    for (p_idx, &(r, y, ao)) in profile.iter().enumerate() {
        let mut ring = Vec::with_capacity(s + 1);
        let v = p_idx as f32 / (profile.len() - 1) as f32;
        for i in 0..=s {
            let u = i as f32 / s as f32;
            let a = u * TAU;
            let (sa, ca) = a.sin_cos();
            let p = Vec3::new(ca * r, y, sa * r);
            let n = if p_idx == 0 {
                Vec3::new(0.0, -1.0, 0.0)
            } else if p_idx == 4 || p_idx == 5 || p_idx == 9 || p_idx >= 10 {
                Vec3::new(0.0, 1.0, 0.0)
            } else if p_idx == 6 || p_idx == 7 {
                Vec3::new(-ca * 0.6, 0.8, -sa * 0.6).normalize()
            } else {
                Vec3::new(ca, 0.25, sa).normalize()
            };
            ring.push(m.push_vert_ao(p, n, Vec2::new(u, v), ao));
        }
        rings.push(ring);
    }
    for r in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(r), rings.get(r + 1)) else {
            continue;
        };
        for i in 0..s {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(i + 1), rb.get(i), rb.get(i + 1))
            {
                m.push_quad(a0, b0, b1, a1);
            }
        }
    }
    m
}

/// Real 3D architectural rotunda chamber: lower curved plinth, smooth recessed curved gallery bays,
/// overhanging upper circular balcony, and visible stepped overhead circular skylight oculus.
#[must_use]
pub fn chamber_rotunda() -> MeshData {
    let mut m = MeshData::default();
    let segs = 96_usize;
    // Revolution profile (radius, y, ao) carefully scaled so the stepped circular skylight oculus
    // and both curved gallery tiers frame the camera viewport just like the validated concept!
    let profile: [(f32, f32, f32); 22] = [
        (9.35, -1.80, 0.34),  // floor contact cove
        (9.45, -1.52, 0.64),  // lower plinth vertical face
        (9.55, -1.16, 0.94),  // lower plinth top front bevel
        (9.86, -1.06, 1.00),  // lower plinth bright catch-light ledge
        (11.35, -1.04, 0.56), // recessed floor behind lower plinth
        (11.45, -0.92, 0.42), // lower bay shadow groove
        (11.45, 0.78, 0.64),  // main curved lower gallery wall
        (11.30, 0.92, 0.26),  // deep shadow cove under upper balcony
        (9.42, 0.96, 0.24),   // upper balcony underside overhang
        (9.22, 1.06, 0.60),   // upper balcony lower chamfer
        (9.20, 1.48, 0.92),   // upper balcony curved fascia
        (9.38, 1.60, 1.00),   // upper balcony bright top catch-light lip
        (10.65, 1.62, 0.64),  // upper balcony deck
        (10.80, 1.72, 0.44),  // upper gallery base shadow
        (10.80, 2.52, 0.66),  // upper gallery perimeter wall
        (10.20, 2.68, 0.44),  // ceiling cove transition
        (6.40, 2.86, 0.72),   // curved coffered ceiling outer ring
        (4.35, 3.00, 0.88),   // outer oculus stepped architectural collar
        (4.15, 3.18, 0.46),   // inner oculus vertical shadow reveal
        (3.32, 3.24, 0.96),   // inner bright oculus bezel
        (3.15, 3.52, 0.78),   // skylight shaft inner wall
        (3.15, 3.95, 1.00),   // skylight shaft top
    ];

    let mut rings = Vec::with_capacity(profile.len());
    for (p_idx, &(r, y, ao)) in profile.iter().enumerate() {
        let mut ring = Vec::with_capacity(segs + 1);
        let v = p_idx as f32 / (profile.len() - 1) as f32;
        let (r_prev, y_prev, _) = profile
            .get(p_idx.saturating_sub(1))
            .copied()
            .unwrap_or((r, y, ao));
        let (r_next, y_next, _) = profile
            .get((p_idx + 1).min(profile.len() - 1))
            .copied()
            .unwrap_or((r, y, ao));
        let dr = r_next - r_prev;
        let dy = y_next - y_prev;
        let t_len = (dr * dr + dy * dy).sqrt().max(1.0e-4);
        let nr = -dy / t_len;
        let ny = dr / t_len;

        for i in 0..=segs {
            let u = i as f32 / segs as f32;
            let a = u * TAU;
            let (sa, ca) = a.sin_cos();
            // Subtle smooth architectural bay modulation on the recessed walls (zero boxy pillars!)
            let in_recess = (5..=7).contains(&p_idx) || (13..=15).contains(&p_idx);
            let flute = if in_recess {
                (a * 12.0).cos().powi(2) * 0.14
            } else {
                0.0
            };
            let r_eff = r - flute;
            let ao_eff = if in_recess {
                (ao - flute * 1.1).clamp(0.20, 1.0)
            } else {
                ao
            };
            let pos = Vec3::new(ca * r_eff, y, sa * r_eff);
            let n = Vec3::new(ca * nr, ny, sa * nr).normalize();
            ring.push(m.push_vert_ao(pos, n, Vec2::new(u * 4.0, v), ao_eff));
        }
        rings.push(ring);
    }
    for r in 0..rings.len() - 1 {
        let (Some(ra), Some(rb)) = (rings.get(r), rings.get(r + 1)) else {
            continue;
        };
        for i in 0..segs {
            if let (Some(&a0), Some(&a1), Some(&b0), Some(&b1)) =
                (ra.get(i), ra.get(i + 1), rb.get(i), rb.get(i + 1))
            {
                m.push_quad(a0, a1, b1, b0);
            }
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
                m.push_quad(a0, b0, b1, a1);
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
    let ribbon_h = 0.68_f32;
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
    let ribbon_h = 0.68_f32;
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

/// Recessed dark anodized mechanical rib liner fitting inside each Vault petal.
#[must_use]
pub fn vault_petal_liner(outer_r: f32, half_arc_u: f32, half_arc_v: f32) -> MeshData {
    vault_petal(outer_r, 0.042, half_arc_u * 0.88, half_arc_v * 0.88)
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
