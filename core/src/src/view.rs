//! Camera view/projection reader (2.25.0.0.154088).
//!
//! ```text
//! enc  = *(base + 0x3AD8F18)
//! dec  = ((enc + 0xEAE9FFFDFBDB2C9F) ^ 0xF0E9B9E60E77F60D) - 0x2BBB67E6D9ABB5EE
//! p1   = *(dec + 0x20)
//! p2   = *(p1 + 0x48)
//! view = *(p2 + 0x140)      // row-major 4x4
//! proj = *(p2 + 0xB0)       // row-major 4x4
//! ```
//!
//! `clip = view * proj` (row-vector convention, exactly like the reference:
//! `CameraMatrix = view_matrix * projection_matrix`). The camera position is
//! recovered by inverting the view matrix.

use crate::math::{Mat4, Vec3};
use crate::offsets::{is_valid_ptr, patch};
use crate::reader::{MemError, MemoryReader};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct View {
    /// World -> clip matrix (`view * proj`, or `view` alone if `proj` is bad).
    pub matrix: Mat4,
    pub view: Mat4,
    pub projection: Option<Mat4>,
    /// Camera world position, inverted from the view matrix.
    pub camera: Vec3,
}

impl View {
    pub fn world_to_screen(&self, world: Vec3, screen: [f32; 2]) -> Option<[f32; 2]> {
        self.matrix.world_to_screen(world, screen)
    }
}

/// Reads the current view using the patch default RVA.
pub fn read_view<R: MemoryReader>(reader: &R, base: u64) -> Result<Option<View>, MemError> {
    read_view_at(reader, base, patch::CAMERA_RVA)
}

/// Reads the current view at an explicit RVA (mock worlds, tools).
pub fn read_view_at<R: MemoryReader>(
    reader: &R,
    base: u64,
    rva: u32,
) -> Result<Option<View>, MemError> {
    let enc: u64 = reader.read_t(base + rva as u64)?;
    if enc == 0 {
        return Ok(None);
    }

    let dec = enc.wrapping_add(patch::CAMERA_CHAIN_ADD) ^ patch::CAMERA_CHAIN_XOR;
    let dec = dec.wrapping_sub(patch::CAMERA_CHAIN_SUB);
    if !is_valid_ptr(dec) {
        return Ok(None);
    }

    let p1: u64 = reader.read_t(dec.wrapping_add(0x20))?;
    if !is_valid_ptr(p1) {
        return Ok(None);
    }
    let p2: u64 = reader.read_t(p1.wrapping_add(0x48))?;
    if !is_valid_ptr(p2) {
        return Ok(None);
    }

    let view_raw: [f32; 16] = reader.read_t(p2.wrapping_add(patch::CAMERA_VIEW_OFF as u64))?;
    let view = Mat4::from_cols_array(view_raw);
    if !view.is_finite() {
        return Ok(None);
    }

    let projection = reader
        .read_t::<[f32; 16]>(p2.wrapping_add(patch::CAMERA_PROJ_OFF as u64))
        .ok()
        .map(Mat4::from_cols_array)
        .filter(Mat4::is_plausible_projection);

    let matrix = match projection {
        Some(proj) => view.mul(&proj),
        None => view,
    };
    if !matrix.is_finite() {
        return Ok(None);
    }

    Ok(Some(View {
        matrix,
        view,
        projection,
        camera: view.camera_position().unwrap_or(Vec3::ZERO),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_world_to_screen_delegates_to_matrix() {
        let v = View {
            matrix: Mat4::default(),
            view: Mat4::default(),
            projection: None,
            camera: Vec3::ZERO,
        };
        let p = v
            .world_to_screen(Vec3::new(0.0, 0.0, 0.0), [100.0, 100.0])
            .unwrap();
        assert_eq!(p, [50.0, 50.0]);
    }

    #[test]
    fn composition_is_used_for_world_to_screen() {
        // View translates the world, projection is identity: clip = view*proj.
        let view = Mat4::from_cols_array([
            1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, -5.0, -2.0, 7.0, 1.0,
        ]);
        let clip = view.mul(&Mat4::default());
        let p = clip
            .world_to_screen(Vec3::new(5.0, 2.0, -7.0), [100.0, 100.0])
            .unwrap();
        assert!((p[0] - 50.0).abs() < 1e-4);
        assert!((p[1] - 50.0).abs() < 1e-4);
    }
}
