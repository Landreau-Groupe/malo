use malo_ui::engine::math::{Mat4, Vec3, project_to_screen, smooth_lerp, smooth_vec3};

/// HARDENING-ID: shard_069-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:277 Mat4::perspective
#[test]
fn perspective_equal_near_far_must_stay_finite() {
    for z in [0.0_f32, 1.0_f32] {
        let m = Mat4::perspective(0.72, 1.5, z, z);
        assert!(
            m.cols.iter().flatten().all(|v| v.is_finite()),
            "Mat4::perspective with z_near == z_far == {z} produced non-finite entries: {m:?}"
        );
    }
}

/// HARDENING-ID: shard_069-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:299 Mat4::orthographic
#[test]
fn orthographic_equal_near_far_must_stay_finite() {
    for z in [0.0_f32, 2.0_f32] {
        let m = Mat4::orthographic(-1.0, 1.0, -1.0, 1.0, z, z);
        assert!(
            m.cols.iter().flatten().all(|v| v.is_finite()),
            "Mat4::orthographic with z_near == z_far == {z} produced non-finite entries: {m:?}"
        );
    }
}

/// HARDENING-ID: shard_069-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:314 Mat4::look_at
#[test]
fn look_at_collinear_up_must_remain_orthonormal() {
    let cases = [
        (Vec3::ZERO, Vec3::UP, Vec3::UP),
        (Vec3::new(0.0, 5.0, 0.0), Vec3::ZERO, Vec3::UP),
        (Vec3::ZERO, Vec3::ZERO, Vec3::UP),
    ];
    for (eye, target, up) in cases {
        let m = Mat4::look_at(eye, target, up);
        assert!(
            m.cols.iter().flatten().all(|v| v.is_finite()),
            "non-finite look_at matrix for eye={eye:?} target={target:?} up={up:?}: {m:?}"
        );
        let s = Vec3::new(m.cols[0][0], m.cols[1][0], m.cols[2][0]);
        let u = Vec3::new(m.cols[0][1], m.cols[1][1], m.cols[2][1]);
        let neg_f = Vec3::new(m.cols[0][2], m.cols[1][2], m.cols[2][2]);
        assert!(
            (s.length() - 1.0).abs() < 1.0e-4
                && (u.length() - 1.0).abs() < 1.0e-4
                && (neg_f.length() - 1.0).abs() < 1.0e-4,
            "degenerate basis in look_at(eye={eye:?}, target={target:?}, up={up:?}): s={s:?} u={u:?} -f={neg_f:?}"
        );
        assert!(
            s.dot(u).abs() < 1.0e-4 && s.dot(neg_f).abs() < 1.0e-4 && u.dot(neg_f).abs() < 1.0e-4,
            "non-orthogonal basis in look_at(eye={eye:?}, target={target:?}, up={up:?})"
        );
    }
}

/// HARDENING-ID: shard_069-H04 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:360 project_to_screen
#[test]
fn project_to_screen_rejects_nan_w() {
    let vp = Mat4::perspective(0.72, 1.5, 0.1, 60.0);
    let projected = project_to_screen(vp, Vec3::new(0.0, 0.0, f32::NAN), 800.0, 600.0);
    assert!(
        projected.is_none(),
        "expected None when clip-space w is NaN, got {projected:?}"
    );
}

/// HARDENING-ID: shard_069-H05 | RISK: Overflow | TARGET: crates/malo-ui/src/engine/math.rs:62 Vec3::normalize
#[test]
fn vec3_normalize_handles_large_finite_and_infinite_inputs() {
    let large = Vec3::new(1.0e20, 0.0, 0.0).normalize();
    assert!(
        (large.x - 1.0).abs() < 1.0e-5 && (large.length() - 1.0).abs() < 1.0e-5,
        "large finite vector failed to normalize cleanly: {large:?}"
    );

    let infinite = Vec3::new(f32::INFINITY, 0.0, 0.0).normalize();
    assert!(
        infinite.x.is_finite() && infinite.y.is_finite() && infinite.z.is_finite(),
        "infinite vector produced non-finite output: {infinite:?}"
    );
}

/// HARDENING-ID: shard_069-H06 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:373 smooth_lerp
#[test]
fn smooth_lerp_must_not_produce_nan_on_extreme_speed_or_span() {
    let nan_speed = smooth_lerp(2.0, 10.0, f32::NAN, 0.016);
    assert!(
        nan_speed.is_finite(),
        "smooth_lerp with NaN speed returned {nan_speed}"
    );

    let inf_zero_dt = smooth_lerp(2.0, 10.0, f32::INFINITY, 0.0);
    assert!(
        inf_zero_dt.is_finite(),
        "smooth_lerp with INFINITY speed and dt=0 returned {inf_zero_dt}"
    );

    let wide_zero_dt = smooth_lerp(-f32::MAX, f32::MAX, 5.0, 0.0);
    assert!(
        wide_zero_dt.is_finite(),
        "smooth_lerp with full f32 span and dt=0 returned {wide_zero_dt}"
    );
}

/// HARDENING-ID: shard_069-H07 | RISK: NaN | TARGET: crates/malo-ui/src/engine/math.rs:379 smooth_vec3
#[test]
fn smooth_vec3_must_not_produce_nan_on_extreme_speed_or_span() {
    let nan_speed = smooth_vec3(Vec3::ZERO, Vec3::UP, f32::NAN, 0.016);
    assert!(
        nan_speed.x.is_finite() && nan_speed.y.is_finite() && nan_speed.z.is_finite(),
        "smooth_vec3 with NaN speed returned {nan_speed:?}"
    );

    let inf_zero_dt = smooth_vec3(Vec3::ZERO, Vec3::UP, f32::INFINITY, 0.0);
    assert!(
        inf_zero_dt.x.is_finite() && inf_zero_dt.y.is_finite() && inf_zero_dt.z.is_finite(),
        "smooth_vec3 with INFINITY speed and dt=0 returned {inf_zero_dt:?}"
    );

    let wide_zero_dt = smooth_vec3(
        Vec3::new(-f32::MAX, 0.0, 0.0),
        Vec3::new(f32::MAX, 0.0, 0.0),
        5.0,
        0.0,
    );
    assert!(
        wide_zero_dt.x.is_finite() && wide_zero_dt.y.is_finite() && wide_zero_dt.z.is_finite(),
        "smooth_vec3 with full f32 span and dt=0 returned {wide_zero_dt:?}"
    );
}
