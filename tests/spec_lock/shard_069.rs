use std::f32::consts::{FRAC_PI_2, FRAC_PI_4};
use std::mem::{align_of, size_of};

use malo_ui::engine::math::{
    Mat4, Vec2, Vec3, Vec4, cubic_bezier, hex_linear, project_to_screen, smooth_lerp, smooth_vec3,
    srgb_to_linear,
};

fn assert_near(actual: f32, expected: f32, eps: f32) {
    assert!(
        (actual - expected).abs() <= eps,
        "expected {expected} ± {eps}, got {actual}"
    );
}

fn assert_vec3_near(actual: Vec3, expected: Vec3, eps: f32) {
    assert_near(actual.x, expected.x, eps);
    assert_near(actual.y, expected.y, eps);
    assert_near(actual.z, expected.z, eps);
}

#[test]
fn math_repr_sizes_and_defaults() {
    assert_eq!(size_of::<Vec2>(), 8);
    assert_eq!(align_of::<Vec2>(), 4);
    assert_eq!(size_of::<Vec3>(), 12);
    assert_eq!(align_of::<Vec3>(), 4);
    assert_eq!(size_of::<Vec4>(), 16);
    assert_eq!(align_of::<Vec4>(), 4);
    assert_eq!(size_of::<Mat4>(), 64);
    assert_eq!(align_of::<Mat4>(), 4);

    assert_eq!(Vec2::default(), Vec2::new(0.0, 0.0));
    assert_eq!(Vec3::default(), Vec3::ZERO);
    assert_eq!(Vec3::UP, Vec3::new(0.0, 1.0, 0.0));
    assert_eq!(Vec4::default(), Vec4::new(0.0, 0.0, 0.0, 0.0));
    assert_eq!(Mat4::default(), Mat4::IDENTITY);
}

#[test]
fn vec2_and_vec3_ops_and_normalize_fallbacks() {
    assert_near(Vec2::new(3.0, 4.0).length(), 5.0, 1.0e-6);

    let a = Vec3::new(1.0, 2.0, 3.0);
    let b = Vec3::new(4.0, -5.0, 6.0);
    assert_near(a.dot(b), 12.0, 1.0e-6);
    assert_vec3_near(
        Vec3::new(1.0, 0.0, 0.0).cross(Vec3::UP),
        Vec3::new(0.0, 0.0, 1.0),
        1.0e-6,
    );
    assert_near(Vec3::new(3.0, 4.0, 0.0).length_sq(), 25.0, 1.0e-6);
    assert_near(Vec3::new(3.0, 4.0, 0.0).length(), 5.0, 1.0e-6);
    assert_vec3_near(
        Vec3::new(3.0, 4.0, 0.0).normalize(),
        Vec3::new(0.6, 0.8, 0.0),
        1.0e-6,
    );

    // Existing intentional fallbacks for zero, sub-threshold, and NaN vectors.
    assert_eq!(Vec3::ZERO.normalize(), Vec3::UP);
    assert_eq!(Vec3::new(1.0e-7, 0.0, 0.0).normalize(), Vec3::UP);
    assert_eq!(Vec3::new(f32::NAN, 0.0, 0.0).normalize(), Vec3::UP);

    assert_vec3_near(a + b, Vec3::new(5.0, -3.0, 9.0), 1.0e-6);
    assert_vec3_near(a - b, Vec3::new(-3.0, 7.0, -3.0), 1.0e-6);
    assert_vec3_near(-a, Vec3::new(-1.0, -2.0, -3.0), 1.0e-6);
    assert_vec3_near(a * 2.0, Vec3::new(2.0, 4.0, 6.0), 1.0e-6);
    assert_vec3_near(a.lerp(b, 0.25), Vec3::new(1.75, 0.25, 3.75), 1.0e-6);
    assert_eq!(a.to_array(), [1.0, 2.0, 3.0]);
}

#[test]
fn vec3_and_mat4_rotations_match_right_handed_convention() {
    let v = Vec3::new(1.0, 2.0, -3.0);
    let angle = 0.73_f32;

    assert_vec3_near(
        v.rotate_x(angle),
        Mat4::rotate_x(angle).transform_dir(v),
        1.0e-5,
    );
    assert_vec3_near(
        v.rotate_y(angle),
        Mat4::rotate_y(angle).transform_dir(v),
        1.0e-5,
    );
    assert_vec3_near(
        v.rotate_z(angle),
        Mat4::rotate_z(angle).transform_dir(v),
        1.0e-5,
    );

    assert_vec3_near(
        Vec3::UP.rotate_x(FRAC_PI_2),
        Vec3::new(0.0, 0.0, 1.0),
        1.0e-6,
    );
    assert_vec3_near(
        Vec3::new(0.0, 0.0, 1.0).rotate_y(FRAC_PI_2),
        Vec3::new(1.0, 0.0, 0.0),
        1.0e-6,
    );
    assert_vec3_near(
        Vec3::new(1.0, 0.0, 0.0).rotate_z(FRAC_PI_2),
        Vec3::UP,
        1.0e-6,
    );
}

#[test]
fn vec4_constructors_alpha_and_lerp() {
    let c = Vec4::hex(0xFF_66_33_CC, 0.5);
    assert_near(c.x, 0x66 as f32 / 255.0, 1.0e-6);
    assert_near(c.y, 0x33 as f32 / 255.0, 1.0e-6);
    assert_near(c.z, 0xCC as f32 / 255.0, 1.0e-6);
    assert_near(c.w, 0.5, 1.0e-6);
    assert_eq!(c, Vec4::hex(0x00_66_33_CC, 0.5));
    assert_eq!(c.with_alpha(0.25), Vec4::rgba(c.x, c.y, c.z, 0.25));
    assert_eq!(c.to_array(), [c.x, c.y, c.z, 0.5]);

    let mixed = Vec4::new(0.0, 2.0, 4.0, 6.0).lerp(Vec4::new(10.0, 6.0, 4.0, 2.0), 0.25);
    assert_near(mixed.x, 2.5, 1.0e-6);
    assert_near(mixed.y, 3.0, 1.0e-6);
    assert_near(mixed.z, 4.0, 1.0e-6);
    assert_near(mixed.w, 5.0, 1.0e-6);
}

#[test]
fn mat4_mul_transform_point_and_dir_behavior() {
    let t = Mat4::translate(Vec3::new(10.0, -2.0, 3.0));
    let s = Mat4::scale(Vec3::new(2.0, 3.0, 4.0));
    assert_eq!(Mat4::IDENTITY.mul(t), t);

    let ts = t.mul(s);
    assert_vec3_near(
        ts.transform_point(Vec3::new(1.0, 1.0, 1.0)),
        Vec3::new(12.0, 1.0, 7.0),
        1.0e-6,
    );
    assert_vec3_near(
        ts.transform_dir(Vec3::new(1.0, 1.0, 1.0)),
        Vec3::new(2.0, 3.0, 4.0),
        1.0e-6,
    );

    // Existing fallback: when |w| <= 1e-6, transform_point returns undivided (x, y, z).
    let zero_w = Mat4 {
        cols: [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [2.0, 3.0, 4.0, 0.0],
        ],
    };
    assert_vec3_near(
        zero_w.transform_point(Vec3::new(1.0, 2.0, 3.0)),
        Vec3::new(3.0, 5.0, 7.0),
        1.0e-6,
    );
}

#[test]
fn mat4_projections_and_look_at_nominal_depth_mapping() {
    let persp = Mat4::perspective(0.72, 16.0 / 9.0, 0.1, 60.0);
    assert_near(persp.transform_point(Vec3::new(0.0, 0.0, -0.1)).z, 0.0, 1.0e-5);
    assert_near(persp.transform_point(Vec3::new(0.0, 0.0, -60.0)).z, 1.0, 1.0e-5);

    let ortho = Mat4::orthographic(-4.0, 4.0, -2.0, 2.0, 1.0, 11.0);
    assert_vec3_near(
        ortho.transform_point(Vec3::new(-4.0, -2.0, -1.0)),
        Vec3::new(-1.0, -1.0, 0.0),
        1.0e-6,
    );
    assert_vec3_near(
        ortho.transform_point(Vec3::new(4.0, 2.0, -11.0)),
        Vec3::new(1.0, 1.0, 1.0),
        1.0e-6,
    );

    let eye = Vec3::new(0.0, 0.0, 5.0);
    let view = Mat4::look_at(eye, Vec3::ZERO, Vec3::UP);
    assert_vec3_near(view.transform_point(eye), Vec3::ZERO, 1.0e-6);
    assert_vec3_near(
        view.transform_point(Vec3::ZERO),
        Vec3::new(0.0, 0.0, -5.0),
        1.0e-6,
    );
    assert_near(FRAC_PI_4.tan(), 1.0, 1.0e-6);
}

#[test]
fn project_to_screen_nominal_and_behind_camera() {
    let view = Mat4::look_at(Vec3::new(0.0, 0.0, 5.0), Vec3::ZERO, Vec3::UP);
    let vp = Mat4::perspective(FRAC_PI_2, 1.0, 0.1, 100.0).mul(view);

    let (center, depth) = project_to_screen(vp, Vec3::ZERO, 800.0, 600.0)
        .expect("origin should project in front of camera");
    assert_near(center.x, 400.0, 1.0e-3);
    assert_near(center.y, 300.0, 1.0e-3);
    assert!(depth > 0.0 && depth < 1.0);

    let (top, _) = project_to_screen(vp, Vec3::new(0.0, 4.0, 1.0), 800.0, 600.0)
        .expect("upper frustum edge should project");
    assert_near(top.x, 400.0, 1.0e-3);
    assert_near(top.y, 0.0, 1.0e-2);

    assert!(project_to_screen(vp, Vec3::new(0.0, 0.0, 4.9), 800.0, 600.0).is_some());
    assert!(project_to_screen(vp, Vec3::new(0.0, 0.0, 4.99), 800.0, 600.0).is_none());
    assert!(project_to_screen(vp, Vec3::new(0.0, 0.0, 10.0), 800.0, 600.0).is_none());
}

#[test]
fn smooth_interpolation_and_cubic_bezier() {
    assert_near(smooth_lerp(2.0, 10.0, 5.0, 0.0), 2.0, 1.0e-6);
    assert_near(smooth_lerp(2.0, 10.0, 5.0, -1.0), 2.0, 1.0e-6);
    assert_near(smooth_lerp(2.0, 10.0, -5.0, 1.0), 2.0, 1.0e-6);

    let expected_t = 1.0 - (-5.0_f32).exp();
    assert_near(
        smooth_lerp(2.0, 10.0, 5.0, 1.0),
        2.0 + 8.0 * expected_t,
        1.0e-5,
    );
    assert_vec3_near(
        smooth_vec3(Vec3::new(2.0, 0.0, -2.0), Vec3::new(10.0, 8.0, 6.0), 5.0, 1.0),
        Vec3::new(
            2.0 + 8.0 * expected_t,
            8.0 * expected_t,
            -2.0 + 8.0 * expected_t,
        ),
        1.0e-5,
    );

    let p0 = Vec3::new(0.0, 0.0, 0.0);
    let p1 = Vec3::new(0.0, 4.0, 0.0);
    let p2 = Vec3::new(4.0, 4.0, 0.0);
    let p3 = Vec3::new(4.0, 0.0, 0.0);
    assert_vec3_near(cubic_bezier(p0, p1, p2, p3, 0.0), p0, 1.0e-6);
    assert_vec3_near(cubic_bezier(p0, p1, p2, p3, 1.0), p3, 1.0e-6);
    assert_vec3_near(
        cubic_bezier(p0, p1, p2, p3, 0.5),
        Vec3::new(2.0, 3.0, 0.0),
        1.0e-6,
    );
}

#[test]
fn srgb_to_linear_and_hex_linear_contract() {
    assert_near(srgb_to_linear(0.0), 0.0, 1.0e-7);
    assert_near(srgb_to_linear(1.0), 1.0, 1.0e-6);
    assert_near(srgb_to_linear(0.040_45), 0.040_45 / 12.92, 1.0e-7);
    assert_near(
        srgb_to_linear(0.5),
        ((0.5_f32 + 0.055) / 1.055).powf(2.4),
        1.0e-6,
    );

    assert_eq!(hex_linear(0x00_00_00), [0.0, 0.0, 0.0]);
    let white = hex_linear(0xFF_FF_FF);
    assert_near(white[0], 1.0, 1.0e-6);
    assert_near(white[1], 1.0, 1.0e-6);
    assert_near(white[2], 1.0, 1.0e-6);

    assert_eq!(hex_linear(0xFF_67_D9_F4), hex_linear(0x00_67_D9_F4));
    let orange = hex_linear(0xFF_80_00);
    assert_near(orange[0], 1.0, 1.0e-6);
    assert_near(orange[1], srgb_to_linear(0x80 as f32 / 255.0), 1.0e-6);
    assert_near(orange[2], 0.0, 1.0e-7);
}
