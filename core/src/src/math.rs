//! Small linear algebra needed by the ESP: vectors, a row-major 4x4 matrix,
//! world->screen projection and camera-position extraction.
//!
//! The conventions match the reference implementation: the matrix is
//! row-major, the clip-space `w` is row 3 (`m[3], m[7], m[11], m[15]`), and
//! screen coordinates are top-left origin.

use std::ops::{Add, Mul, Sub};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    pub fn from_array(a: [f32; 3]) -> Self {
        Self::new(a[0], a[1], a[2])
    }

    pub fn to_array(self) -> [f32; 3] {
        [self.x, self.y, self.z]
    }

    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }

    pub fn is_zero(self) -> bool {
        self.x == 0.0 && self.y == 0.0 && self.z == 0.0
    }

    pub fn dot(self, o: Self) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }

    pub fn length(self) -> f32 {
        self.dot(self).sqrt()
    }

    pub fn distance(self, o: Self) -> f32 {
        (self - o).length()
    }

    pub fn normalize(self) -> Self {
        let len = self.length();
        if len <= 1e-6 {
            Self::ZERO
        } else {
            self * (1.0 / len)
        }
    }

    pub fn with_y(self, y: f32) -> Self {
        Self::new(self.x, y, self.z)
    }
}

impl Add for Vec3 {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Self::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }
}

impl Sub for Vec3 {
    type Output = Self;
    fn sub(self, o: Self) -> Self {
        Self::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }
}

impl Mul<f32> for Vec3 {
    type Output = Self;
    fn mul(self, s: f32) -> Self {
        Self::new(self.x * s, self.y * s, self.z * s)
    }
}

/// Row-major 4x4 matrix.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mat4 {
    pub m: [f32; 16],
}

impl Default for Mat4 {
    fn default() -> Self {
        let mut m = [0.0f32; 16];
        m[0] = 1.0;
        m[5] = 1.0;
        m[10] = 1.0;
        m[15] = 1.0;
        Self { m }
    }
}

impl Mat4 {
    pub const fn from_cols_array(m: [f32; 16]) -> Self {
        Self { m }
    }

    pub fn is_finite(&self) -> bool {
        self.m.iter().all(|v| v.is_finite())
    }

    /// Projects a world position into screen pixels (top-left origin).
    pub fn world_to_screen(&self, world: Vec3, screen: [f32; 2]) -> Option<[f32; 2]> {
        let m = &self.m;
        let w = m[3] * world.x + m[7] * world.y + m[11] * world.z + m[15];
        if !w.is_finite() || w < 0.01 {
            return None;
        }
        let x = m[0] * world.x + m[4] * world.y + m[8] * world.z + m[12];
        let y = m[1] * world.x + m[5] * world.y + m[9] * world.z + m[13];
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let inv_w = 1.0 / w;
        Some([
            screen[0] * 0.5 * (1.0 + x * inv_w),
            screen[1] * 0.5 * (1.0 - y * inv_w),
        ])
    }

    /// Row-major matrix product (`self * rhs`). With the row-vector convention
    /// used here, `view * projection` is the world->clip matrix.
    pub fn mul(&self, rhs: &Mat4) -> Mat4 {
        let a = &self.m;
        let b = &rhs.m;
        let mut out = [0.0f32; 16];
        for row in 0..4 {
            for col in 0..4 {
                let mut acc = 0.0;
                for k in 0..4 {
                    acc += a[row * 4 + k] * b[k * 4 + col];
                }
                out[row * 4 + col] = acc;
            }
        }
        Mat4::from_cols_array(out)
    }

    /// Loosely validates a perspective projection matrix.
    pub fn is_plausible_projection(&self) -> bool {
        let m = &self.m;
        m.iter().all(|v| v.is_finite())
            && m[0].abs() > 0.01
            && m[0].abs() < 10.0
            && m[5].abs() > 0.01
            && m[5].abs() < 10.0
    }

    /// Camera world position derived from the inverse of a world->view matrix
    /// (same cofactor expansion as the reference).
    pub fn camera_position(&self) -> Option<Vec3> {
        let d = &self.m;
        let a = d[5] * d[10] - d[9] * d[6];
        let b = d[9] * d[2] - d[1] * d[10];
        let c = d[1] * d[6] - d[5] * d[2];
        let z = d[0] * a + d[4] * b + d[8] * c;
        if !z.is_finite() || z.abs() <= 0.0001 {
            return None;
        }
        let dd = d[8] * d[6] - d[4] * d[10];
        let e = d[0] * d[10] - d[8] * d[2];
        let f = d[4] * d[2] - d[0] * d[6];
        let g = d[4] * d[9] - d[8] * d[5];
        let h = d[8] * d[1] - d[0] * d[9];
        let k = d[0] * d[5] - d[4] * d[1];

        let cam = Vec3::new(
            -(d[12] * a + d[13] * dd + d[14] * g) / z,
            -(d[12] * b + d[13] * e + d[14] * h) / z,
            -(d[12] * c + d[13] * f + d[14] * k) / z,
        );
        if cam.is_finite() {
            Some(cam)
        } else {
            None
        }
    }
}

pub fn rotate_y(p: Vec3, angle: f32) -> Vec3 {
    let (s, c) = angle.sin_cos();
    Vec3::new(p.x * c + p.z * s, p.y, -p.x * s + p.z * c)
}

/// Axis-aligned screen rectangle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Rect {
    pub fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn width(&self) -> f32 {
        (self.right - self.left).max(0.0)
    }

    pub fn height(&self) -> f32 {
        (self.bottom - self.top).max(0.0)
    }

    pub fn center_x(&self) -> f32 {
        (self.left + self.right) * 0.5
    }

    pub fn is_sane(&self) -> bool {
        self.left.is_finite()
            && self.top.is_finite()
            && self.right.is_finite()
            && self.bottom.is_finite()
            && self.width() > 1.0
            && self.height() > 1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn translation_scale(cam: Vec3, scale: f32) -> Mat4 {
        let mut m = [0.0f32; 16];
        m[0] = scale;
        m[5] = scale;
        m[10] = scale;
        m[12] = -cam.x * scale;
        m[13] = -cam.y * scale;
        m[14] = -cam.z * scale;
        m[15] = 1.0;
        Mat4::from_cols_array(m)
    }

    #[test]
    fn projection_puts_the_camera_target_in_the_middle() {
        let cam = Vec3::new(0.0, 2.0, -10.0);
        let view = translation_scale(cam, 0.1);
        let p = view.world_to_screen(Vec3::new(0.0, 2.0, 0.0), [1920.0, 1080.0]);
        let [sx, sy] = p.unwrap();
        assert!((sx - 960.0).abs() < 0.01);
        assert!((sy - 540.0).abs() < 0.01);
    }

    #[test]
    fn points_behind_the_camera_are_rejected() {
        let mut m = Mat4::default().m;
        m[15] = 0.0;
        m[3] = 1.0; // w = x
        let view = Mat4::from_cols_array(m);
        assert!(view
            .world_to_screen(Vec3::new(-2.0, 0.0, 0.0), [100.0, 100.0])
            .is_none());
    }

    #[test]
    fn camera_position_from_identity_is_origin() {
        assert_eq!(Mat4::default().camera_position(), Some(Vec3::ZERO));
    }

    #[test]
    fn camera_position_inverts_a_translation() {
        let view = Mat4::from_cols_array([
            1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, -5.0, -2.0, 7.0, 1.0,
        ]);
        let cam = view.camera_position().unwrap();
        assert!((cam.x - 5.0).abs() < 1e-5);
        assert!((cam.y - 2.0).abs() < 1e-5);
        assert!((cam.z + 7.0).abs() < 1e-5);
    }

    #[test]
    fn rotate_y_matches_the_reference() {
        let r = rotate_y(Vec3::new(1.0, 0.0, 0.0), std::f32::consts::FRAC_PI_2);
        assert!((r.x - 0.0).abs() < 1e-5);
        assert!((r.z + 1.0).abs() < 1e-5);
    }

    #[test]
    fn rect_math() {
        let r = Rect::new(10.0, 20.0, 30.0, 60.0);
        assert_eq!(r.width(), 20.0);
        assert_eq!(r.height(), 40.0);
        assert_eq!(r.center_x(), 20.0);
        assert!(r.is_sane());
        assert!(!Rect::new(0.0, 0.0, 0.5, 20.0).is_sane());
    }
}
