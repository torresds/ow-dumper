//! Visibility fallback: geometric line-of-sight against hitbox capsules.
//!
//! The `0x4` bit in `vis + 0x98` is the primary visibility source, but #7647
//! reports one-sided false negatives. This module cross-checks "invisible"
//! against the hitbox capsules of every *other* entity.
//!
//! Limits (#7702, #7718): capsules model entities, not walls. Wall occlusion
//! needs the in-game raycast (see [`crate::raycast_native`]), which requires
//! code execution in the target process.

use crate::reader::{MemError, MemoryReader};

pub mod model {
    pub const POSITION: u32 = 0x200;
    pub const HITBOX: u32 = 0xC8;
}

pub mod hitbox {
    pub const CAPSULE_ARRAY: u32 = 0x10;
    pub const CAPSULE_COUNT: u32 = 0x2C;
    pub const STRIDE: u32 = 0x50;
    pub const PT_A: u32 = 0x00;
    pub const PT_B: u32 = 0x10;
    pub const RADIUS: u32 = 0x20;
    pub const BONE_IDX: u32 = 0x40;
    pub const MAX_CAPSULES: u32 = 64;
}

pub mod movement {
    pub const YAW_U16: u32 = 0x80; // u16, 65536 = full turn
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Capsule {
    pub a: [f32; 3],
    pub b: [f32; 3],
    pub radius: f32,
    pub bone_idx: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Transform {
    pub root_world: [f32; 3],
    pub yaw_rad: f32,
}

// ─────────────────────────────────────────────────────────────
// Capsule / transform readers
// ─────────────────────────────────────────────────────────────
pub fn read_capsules<R: MemoryReader>(
    reader: &R,
    model_comp: u64,
) -> Result<Vec<Capsule>, MemError> {
    if model_comp == 0 {
        return Ok(Vec::new());
    }

    let header: u64 = reader.read_t(model_comp + model::HITBOX as u64)?;
    if header == 0 {
        return Ok(Vec::new());
    }

    let arr: u64 = reader.read_t(header + hitbox::CAPSULE_ARRAY as u64)?;
    let count: u32 = reader.read_t(header + hitbox::CAPSULE_COUNT as u64)?;
    if arr == 0 || count == 0 || count > hitbox::MAX_CAPSULES {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as u64 {
        let base = arr + i * hitbox::STRIDE as u64;
        out.push(Capsule {
            a: reader.read_t(base + hitbox::PT_A as u64)?,
            b: reader.read_t(base + hitbox::PT_B as u64)?,
            radius: reader.read_t(base + hitbox::RADIUS as u64)?,
            bone_idx: reader.read_t(base + hitbox::BONE_IDX as u64)?,
        });
    }
    Ok(out)
}

/// Reads the model root position and movement yaw.
pub fn read_transform<R: MemoryReader>(
    reader: &R,
    model_comp: u64,
    movement_comp: u64,
) -> Result<Transform, MemError> {
    if model_comp == 0 {
        return Err(MemError::InvalidAddress(model_comp));
    }
    let root_world: [f32; 3] = reader.read_t(model_comp + model::POSITION as u64)?;
    let raw_yaw: u16 = if movement_comp != 0 {
        reader.read_t(movement_comp + movement::YAW_U16 as u64)?
    } else {
        0
    };
    let yaw_rad = (raw_yaw as f32 / 65536.0) * std::f32::consts::TAU - std::f32::consts::PI;
    Ok(Transform {
        root_world,
        yaw_rad,
    })
}

#[inline]
fn rotate_y(p: [f32; 3], angle: f32) -> [f32; 3] {
    let (s, c) = angle.sin_cos();
    [p[0] * c + p[2] * s, p[1], -p[0] * s + p[2] * c]
}

#[inline]
fn to_world(local: [f32; 3], t: &Transform) -> [f32; 3] {
    let r = rotate_y(local, t.yaw_rad);
    [
        r[0] + t.root_world[0],
        r[1] + t.root_world[1],
        r[2] + t.root_world[2],
    ]
}

// ─────────────────────────────────────────────────────────────
// LOS against capsules
// ─────────────────────────────────────────────────────────────
/// `true` if the segment `origin -> target` is **not** blocked by any capsule.
pub fn los_clear_against(
    origin: [f32; 3],
    target: [f32; 3],
    blockers: impl IntoIterator<Item = (Transform, Vec<Capsule>)>,
) -> bool {
    let owned: Vec<(Transform, Vec<Capsule>)> = blockers.into_iter().collect();
    los_clear_against_refs(
        origin,
        target,
        owned.iter().map(|(xf, caps)| (*xf, caps.as_slice())),
    )
}

/// Borrowed variant used by the per-frame loop (avoids cloning capsule arrays).
pub fn los_clear_against_refs<'a>(
    origin: [f32; 3],
    target: [f32; 3],
    blockers: impl IntoIterator<Item = (Transform, &'a [Capsule])>,
) -> bool {
    let delta = sub(target, origin);
    let dist = length(delta);
    if dist < 0.01 {
        return true;
    }
    let dir = normalize(delta);

    for (xf, caps) in blockers {
        for cap in caps {
            let wa = to_world(cap.a, &xf);
            let wb = to_world(cap.b, &xf);

            if let Some(t) = ray_capsule_t(origin, dir, wa, wb, cap.radius) {
                // Only a hit strictly before the target blocks the segment.
                if t > 0.01 && t < dist - 0.05 {
                    return false;
                }
            }
        }
    }
    true
}

/// Ray/capsule closest-approach intersection; returns the ray parameter `t`.
fn ray_capsule_t(o: [f32; 3], d: [f32; 3], a: [f32; 3], b: [f32; 3], r: f32) -> Option<f32> {
    let seg = sub(b, a);
    let seg_len = length(seg);
    if seg_len < 1e-6 {
        return ray_sphere_t(o, d, a, r);
    }
    let seg_dir = mul(seg, 1.0 / seg_len);
    let diff = sub(o, a);

    let d_dot_s = dot(d, seg_dir);
    let det = 1.0 - d_dot_s * d_dot_s;

    let (s, t) = if det.abs() < 1e-6 {
        // Parallel: closest point on the segment.
        let s = dot(seg_dir, diff).clamp(0.0, seg_len);
        let t = dot(d, sub(sub(a, o), mul(seg_dir, s))).max(0.0);
        (s, t)
    } else {
        let d_dot_diff = dot(d, diff);
        let s_dot_diff = dot(seg_dir, diff);
        let s = (d_dot_diff * d_dot_s - s_dot_diff) / det;
        let s = s.clamp(0.0, seg_len);
        let t = (s * d_dot_s - d_dot_diff).max(0.0);
        (s, t)
    };

    let p_ray = add(o, mul(d, t));
    let p_seg = add(a, mul(seg_dir, s));
    // `<=` so a ray grazing the capsule surface still counts as a hit.
    if dist_sq(p_ray, p_seg) <= r * r + 1e-6 {
        Some(t)
    } else {
        None
    }
}

fn ray_sphere_t(o: [f32; 3], d: [f32; 3], c: [f32; 3], r: f32) -> Option<f32> {
    let oc = sub(o, c);
    let b = dot(oc, d);
    let cc = dot(oc, oc) - r * r;
    let disc = b * b - cc;
    if disc < 0.0 {
        return None;
    }
    let t = -b - disc.sqrt();
    if t >= 0.0 {
        Some(t)
    } else {
        None
    }
}

// ─────────────────────────────────────────────────────────────
// Small vector algebra
// ─────────────────────────────────────────────────────────────
#[inline]
fn sub(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}
#[inline]
fn add(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}
#[inline]
fn mul(a: [f32; 3], s: f32) -> [f32; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}
#[inline]
fn dot(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
#[inline]
fn length(a: [f32; 3]) -> f32 {
    dot(a, a).sqrt()
}
#[inline]
fn dist_sq(a: [f32; 3], b: [f32; 3]) -> f32 {
    let d = sub(a, b);
    dot(d, d)
}
#[inline]
fn normalize(a: [f32; 3]) -> [f32; 3] {
    let l = length(a);
    if l < 1e-6 {
        [0.0, 0.0, 0.0]
    } else {
        mul(a, 1.0 / l)
    }
}

// ─────────────────────────────────────────────────────────────
// Visibility hysteresis (#7766): tolerate N consecutive flicker frames.
// ─────────────────────────────────────────────────────────────
pub struct VisibilityTracker {
    states: std::collections::HashMap<u64, VisState>,
    frame: u64,
}

struct VisState {
    last_frame: u64,
    visible: bool,
    hidden_streak: u8,
}

/// Number of consecutive "hidden" observations required before hiding.
const OCC_HYST_N: u8 = 2;

impl VisibilityTracker {
    pub fn new() -> Self {
        Self {
            states: std::collections::HashMap::new(),
            frame: 0,
        }
    }

    pub fn next_frame(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        // Drop entries that have been absent for a long time.
        let f = self.frame;
        self.states
            .retain(|_, s| f.wrapping_sub(s.last_frame) < 256);
    }

    pub fn update(&mut self, uid: u64, raw: Option<bool>) -> bool {
        let frame = self.frame;
        let entry = self.states.entry(uid).or_insert(VisState {
            // Not updated yet in this frame: `update` must process `raw`
            // instead of returning the cached value.
            last_frame: frame.wrapping_sub(1),
            // Assume visible until N consecutive hidden observations: the
            // first hidden frame must not flicker the target off.
            visible: true,
            hidden_streak: 0,
        });

        if entry.last_frame == frame {
            return entry.visible;
        }

        match raw {
            Some(true) => {
                entry.visible = true;
                entry.hidden_streak = 0;
            }
            Some(false) => {
                entry.hidden_streak = entry.hidden_streak.saturating_add(1);
                if entry.hidden_streak >= OCC_HYST_N {
                    entry.visible = false;
                }
            }
            None => { /* keep previous state */ }
        }
        entry.last_frame = frame;
        entry.visible
    }
}

impl Default for VisibilityTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ray_capsule_direct_hit() {
        // Capsule (0,0,0)-(0,0,1), r=0.5; ray from (2,0,0.5), dir -X.
        let hit = ray_capsule_t(
            [2.0, 0.0, 0.5],
            [-1.0, 0.0, 0.0],
            [0.0, 0.0, 0.0],
            [0.0, 0.0, 1.0],
            0.5,
        );
        assert!(hit.is_some());
        assert!((hit.unwrap() - 2.0).abs() < 1e-4);
    }

    #[test]
    fn ray_capsule_miss() {
        let hit = ray_capsule_t(
            [2.0, 5.0, 0.5],
            [-1.0, 0.0, 0.0],
            [0.0, 0.0, 0.0],
            [0.0, 0.0, 1.0],
            0.5,
        );
        assert!(hit.is_none());
    }

    #[test]
    fn capsule_blocks_segment_before_target() {
        let blocker = Transform {
            root_world: [0.0; 3],
            yaw_rad: 0.0,
        };
        let caps = vec![Capsule {
            a: [1.0, 0.0, 0.0],
            b: [1.0, 0.0, 1.0],
            radius: 0.4,
            bone_idx: 0,
        }];
        assert!(!los_clear_against(
            [0.0; 3],
            [5.0, 0.0, 0.5],
            vec![(blocker, caps.clone())]
        ));
        // A ray that misses the capsule is clear.
        assert!(los_clear_against(
            [0.0; 3],
            [5.0, 3.0, 0.5],
            vec![(blocker, caps)]
        ));
    }

    #[test]
    fn transform_rotation_places_local_offsets() {
        let t = Transform {
            root_world: [10.0, 0.0, -2.0],
            yaw_rad: std::f32::consts::FRAC_PI_2,
        };
        let w = to_world([1.0, 0.0, 0.0], &t);
        // +X rotated 90deg maps to -Z, then translated.
        assert!((w[0] - 10.0).abs() < 1e-5);
        assert!((w[2] - (-3.0)).abs() < 1e-5);
    }

    #[test]
    fn visibility_hysteresis_matches_forum_rule() {
        let mut v = VisibilityTracker::new();
        v.next_frame();
        assert!(v.update(1, Some(false))); // streak 0 -> 1: still shown
        v.next_frame();
        assert!(!v.update(1, Some(false))); // streak 2: hide
        v.next_frame();
        assert!(v.update(1, Some(true))); // visible resets
    }

    #[test]
    fn visibility_none_keeps_previous_state() {
        let mut v = VisibilityTracker::new();
        v.next_frame();
        assert!(v.update(9, Some(true)));
        v.next_frame();
        assert!(v.update(9, None));
    }
}
