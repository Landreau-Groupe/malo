//! Compact column-major 3D math primitives for Malo's spatial engine.
//! No external dependency, `#![forbid(unsafe_code)]`, deterministic f32 operations.

use bytemuck::{Pod, Zeroable};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Pod, Zeroable)]
pub struct Vec2 {
    pub x: f32,
    pub y: f32,
}

impl Vec2 {
    #[must_use]
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
    #[must_use]
    pub fn length(self) -> f32 {
        (self.x * self.x + self.y * self.y).sqrt()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Pod, Zeroable)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const ZERO: Self = Self::new(0.0, 0.0, 0.0);
    pub const UP: Self = Self::new(0.0, 1.0, 0.0);

    #[must_use]
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }
    #[must_use]
    pub fn dot(self, rhs: Self) -> f32 {
        self.x * rhs.x + self.y * rhs.y + self.z * rhs.z
    }
    #[must_use]
    pub fn cross(self, rhs: Self) -> Self {
        Self::new(
            self.y * rhs.z - self.z * rhs.y,
            self.z * rhs.x - self.x * rhs.z,
            self.x * rhs.y - self.y * rhs.x,
        )
    }
    #[must_use]
    pub fn length_sq(self) -> f32 {
        self.dot(self)
    }
    #[must_use]
    pub fn length(self) -> f32 {
        self.length_sq().sqrt()
    }
    #[must_use]
    pub fn normalize(self) -> Self {
        let len = self.length();
        if len > 1.0e-6 {
            self * (1.0 / len)
        } else {
            Self::UP
        }
    }
    #[must_use]
    pub fn lerp(self, to: Self, t: f32) -> Self {
        self + (to - self) * t
    }
    #[must_use]
    pub const fn to_array(self) -> [f32; 3] {
        [self.x, self.y, self.z]
    }
    #[must_use]
    pub fn rotate_x(self, angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self::new(self.x, self.y * c - self.z * s, self.y * s + self.z * c)
    }
    #[must_use]
    pub fn rotate_y(self, angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self::new(self.x * c + self.z * s, self.y, -self.x * s + self.z * c)
    }
    #[must_use]
    pub fn rotate_z(self, angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self::new(self.x * c - self.y * s, self.x * s + self.y * c, self.z)
    }
}

impl std::ops::Add for Vec3 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::new(self.x + rhs.x, self.y + rhs.y, self.z + rhs.z)
    }
}
impl std::ops::Sub for Vec3 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self::new(self.x - rhs.x, self.y - rhs.y, self.z - rhs.z)
    }
}
impl std::ops::Neg for Vec3 {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(-self.x, -self.y, -self.z)
    }
}
impl std::ops::Mul<f32> for Vec3 {
    type Output = Self;
    fn mul(self, rhs: f32) -> Self {
        Self::new(self.x * rhs, self.y * rhs, self.z * rhs)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Pod, Zeroable)]
pub struct Vec4 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
}

impl Vec4 {
    #[must_use]
    pub const fn new(x: f32, y: f32, z: f32, w: f32) -> Self {
        Self { x, y, z, w }
    }
    #[must_use]
    pub const fn rgba(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self::new(r, g, b, a)
    }
    #[must_use]
    pub const fn hex(hex: u32, alpha: f32) -> Self {
        let r = ((hex >> 16) & 0xFF) as f32 / 255.0;
        let g = ((hex >> 8) & 0xFF) as f32 / 255.0;
        let b = (hex & 0xFF) as f32 / 255.0;
        Self::new(r, g, b, alpha)
    }
    #[must_use]
    pub fn with_alpha(self, a: f32) -> Self {
        Self::new(self.x, self.y, self.z, a)
    }
    #[must_use]
    pub fn lerp(self, to: Self, t: f32) -> Self {
        Self::new(
            self.x + (to.x - self.x) * t,
            self.y + (to.y - self.y) * t,
            self.z + (to.z - self.z) * t,
            self.w + (to.w - self.w) * t,
        )
    }
    #[must_use]
    pub const fn to_array(self) -> [f32; 4] {
        [self.x, self.y, self.z, self.w]
    }
}

/// Column-major 4×4 transform matrix matching WGSL `mat4x4<f32>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Pod, Zeroable)]
pub struct Mat4 {
    pub cols: [[f32; 4]; 4],
}

impl Default for Mat4 {
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl Mat4 {
    pub const IDENTITY: Self = Self {
        cols: [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ],
    };

    #[must_use]
    pub fn mul(self, rhs: Self) -> Self {
        let mut out = [[0.0_f32; 4]; 4];
        for (c, out_col) in out.iter_mut().enumerate() {
            let Some(rhs_col) = rhs.cols.get(c) else {
                continue;
            };
            for (r, out_val) in out_col.iter_mut().enumerate() {
                let mut sum = 0.0_f32;
                for (k, &rv) in rhs_col.iter().enumerate() {
                    let lv = self
                        .cols
                        .get(k)
                        .and_then(|col| col.get(r))
                        .copied()
                        .unwrap_or(0.0);
                    sum += lv * rv;
                }
                *out_val = sum;
            }
        }
        Self { cols: out }
    }

    #[must_use]
    pub const fn translate(t: Vec3) -> Self {
        Self {
            cols: [
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [t.x, t.y, t.z, 1.0],
            ],
        }
    }

    #[must_use]
    pub const fn scale(s: Vec3) -> Self {
        Self {
            cols: [
                [s.x, 0.0, 0.0, 0.0],
                [0.0, s.y, 0.0, 0.0],
                [0.0, 0.0, s.z, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[must_use]
    pub fn rotate_x(angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self {
            cols: [
                [1.0, 0.0, 0.0, 0.0],
                [0.0, c, s, 0.0],
                [0.0, -s, c, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[must_use]
    pub fn rotate_y(angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self {
            cols: [
                [c, 0.0, -s, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [s, 0.0, c, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[must_use]
    pub fn rotate_z(angle: f32) -> Self {
        let (s, c) = angle.sin_cos();
        Self {
            cols: [
                [c, s, 0.0, 0.0],
                [-s, c, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[must_use]
    pub fn perspective(fov_y_rad: f32, aspect: f32, z_near: f32, z_far: f32) -> Self {
        let f = 1.0 / (fov_y_rad * 0.5).tan().max(1.0e-4);
        let a = aspect.max(0.05);
        let range = z_near - z_far;
        let (m22, m32) = if range.is_finite() && range.abs() > 1.0e-6 {
            let nf = 1.0 / range;
            let c22 = z_far * nf;
            let c32 = z_near * z_far * nf;
            if c22.is_finite() && c32.is_finite() {
                (c22, c32)
            } else {
                (0.0, 0.0)
            }
        } else {
            (0.0, 0.0)
        };
        Self {
            cols: [
                [f / a, 0.0, 0.0, 0.0],
                [0.0, f, 0.0, 0.0],
                [0.0, 0.0, m22, -1.0],
                [0.0, 0.0, m32, 0.0],
            ],
        }
    }

    /// Right-handed orthographic projection mapping view-space depth `-z_near..-z_far` to `0..1`.
    #[must_use]
    pub fn orthographic(
        left: f32,
        right: f32,
        bottom: f32,
        top: f32,
        z_near: f32,
        z_far: f32,
    ) -> Self {
        let rl = (right - left).max(1.0e-4);
        let tb = (top - bottom).max(1.0e-4);
        let nf = z_near - z_far;
        let (z_scale, z_bias) = if nf.is_finite() && nf.abs() > 1.0e-6 {
            let s = 1.0 / nf;
            let b = z_near / nf;
            if s.is_finite() && b.is_finite() {
                (s, b)
            } else {
                (0.0, 0.0)
            }
        } else {
            (0.0, 0.0)
        };
        Self {
            cols: [
                [2.0 / rl, 0.0, 0.0, 0.0],
                [0.0, 2.0 / tb, 0.0, 0.0],
                [0.0, 0.0, z_scale, 0.0],
                [-(right + left) / rl, -(top + bottom) / tb, z_bias, 1.0],
            ],
        }
    }

    #[must_use]
    pub fn look_at(eye: Vec3, target: Vec3, up: Vec3) -> Self {
        let f = (target - eye).normalize();
        let raw_s = f.cross(up);
        let raw_s_len = raw_s.length();
        let s = if raw_s_len.is_finite() && raw_s_len > 1.0e-6 {
            raw_s * (1.0 / raw_s_len)
        } else {
            let alt_up = if f.z.abs() < 0.9 {
                Vec3::new(0.0, 0.0, -1.0)
            } else {
                Vec3::new(1.0, 0.0, 0.0)
            };
            f.cross(alt_up).normalize()
        };
        let u = s.cross(f);
        Self {
            cols: [
                [s.x, u.x, -f.x, 0.0],
                [s.y, u.y, -f.y, 0.0],
                [s.z, u.z, -f.z, 0.0],
                [-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0],
            ],
        }
    }

    #[must_use]
    pub fn transform_point(self, p: Vec3) -> Vec3 {
        let c = self.cols;
        let x = c[0][0] * p.x + c[1][0] * p.y + c[2][0] * p.z + c[3][0];
        let y = c[0][1] * p.x + c[1][1] * p.y + c[2][1] * p.z + c[3][1];
        let z = c[0][2] * p.x + c[1][2] * p.y + c[2][2] * p.z + c[3][2];
        let w = c[0][3] * p.x + c[1][3] * p.y + c[2][3] * p.z + c[3][3];
        if w.abs() > 1.0e-6 {
            Vec3::new(x / w, y / w, z / w)
        } else {
            Vec3::new(x, y, z)
        }
    }

    #[must_use]
    pub fn transform_dir(self, d: Vec3) -> Vec3 {
        let c = self.cols;
        Vec3::new(
            c[0][0] * d.x + c[1][0] * d.y + c[2][0] * d.z,
            c[0][1] * d.x + c[1][1] * d.y + c[2][1] * d.z,
            c[0][2] * d.x + c[1][2] * d.y + c[2][2] * d.z,
        )
    }
}

/// Projects a world point to screen logical pixels `(x, y)` and depth `z` in `0..1`.
/// Returns `None` if behind the camera.
#[must_use]
pub fn project_to_screen(vp: Mat4, world: Vec3, width: f32, height: f32) -> Option<(Vec2, f32)> {
    let c = vp.cols;
    let x = c[0][0] * world.x + c[1][0] * world.y + c[2][0] * world.z + c[3][0];
    let y = c[0][1] * world.x + c[1][1] * world.y + c[2][1] * world.z + c[3][1];
    let z = c[0][2] * world.x + c[1][2] * world.y + c[2][2] * world.z + c[3][2];
    let w = c[0][3] * world.x + c[1][3] * world.y + c[2][3] * world.z + c[3][3];
    if w <= 0.05 {
        return None;
    }
    let ndc_x = x / w;
    let ndc_y = y / w;
    let ndc_z = z / w;
    let sx = (ndc_x * 0.5 + 0.5) * width;
    let sy = (0.5 - ndc_y * 0.5) * height;
    Some((Vec2::new(sx, sy), ndc_z))
}

#[must_use]
pub fn smooth_lerp(current: f32, target: f32, speed: f32, dt: f32) -> f32 {
    let t = (1.0 - (-speed * dt.max(0.0)).exp()).clamp(0.0, 1.0);
    current + (target - current) * t
}

#[must_use]
pub fn smooth_vec3(current: Vec3, target: Vec3, speed: f32, dt: f32) -> Vec3 {
    let t = (1.0 - (-speed * dt.max(0.0)).exp()).clamp(0.0, 1.0);
    current.lerp(target, t)
}

#[must_use]
pub fn cubic_bezier(p0: Vec3, p1: Vec3, p2: Vec3, p3: Vec3, t: f32) -> Vec3 {
    let u = 1.0 - t;
    let tt = t * t;
    let uu = u * u;
    p0 * (uu * u) + p1 * (3.0 * uu * t) + p2 * (3.0 * u * tt) + p3 * (tt * t)
}

#[must_use]
pub fn srgb_to_linear(c: f32) -> f32 {
    if c <= 0.040_45 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

#[must_use]
pub fn hex_linear(hex: u32) -> [f32; 3] {
    let r = srgb_to_linear(((hex >> 16) & 0xFF) as f32 / 255.0);
    let g = srgb_to_linear(((hex >> 8) & 0xFF) as f32 / 255.0);
    let b = srgb_to_linear((hex & 0xFF) as f32 / 255.0);
    [r, g, b]
}
