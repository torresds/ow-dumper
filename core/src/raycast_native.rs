//! Native raycast through remote code execution.
//!
//! Capsule LOS (see [`crate::raycast`]) cannot see walls. The only reliable
//! wall check is the game's own `FnRaycast`: build a `RayCastIn` in the target
//! process, call the function, read `RayCastOut` back.
//!
//! The executor is a trait on purpose: this crate does not ship a driver,
//! `CreateRemoteThread` stub, or shellcode. Plug your execution primitive in
//! via [`RemoteExecutor`].

use std::mem::size_of;

use crate::reader::{MemError, MemoryReader, MemoryWriter};

// ─────────────────────────────────────────────────────────────
// RayCastIn layout (offsets relative to the struct start)
// ─────────────────────────────────────────────────────────────
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RayCastIn {
    pub start: [f32; 3],      // +0x00
    pub _pad0: f32,           // +0x0C
    pub end: [f32; 3],        // +0x10
    pub _pad1: f32,           // +0x1C
    pub ray_scale: f32,       // +0x20 must be 1.0
    pub _pad2: [u8; 0x1C],    // +0x24
    pub _zeroed0: [u8; 0x20], // +0x40
    pub arr0_ptr: u64,        // +0x60 -> arr0_buf
    pub arr0_size: u32,       // +0x68
    pub arr0_cap: u32,        // +0x6C must be 0x80000004
    pub arr0_buf: [u8; 0x20], // +0x70
    pub arr1_ptr: u64,        // +0x90
    pub arr1_size: u32,       // +0x98
    pub arr1_cap: u32,        // +0x9C
    pub arr1_buf: [u8; 0x20], // +0xA0
    pub arr2_ptr: u64,        // +0xC0
    pub arr2_size: u32,       // +0xC8
    pub arr2_cap: u32,        // +0xCC
    pub arr2_buf: [u8; 0x20], // +0xD0
    pub _zeroed1: [u8; 0x10], // +0xF0
    pub arr3_ptr: u64,        // +0x100
    pub arr3_size: u32,       // +0x108
    pub arr3_cap: u32,        // +0x10C
    pub arr3_buf: [u8; 0x80], // +0x110
    pub _pad3: [u8; 0x10],    // +0x190
    pub _pad4: [u8; 0x18],    // +0x1A0
    pub _pad5: [u8; 0x10],    // +0x1B8
    pub type_handle: u32,     // +0x1C8 low32 of (game_base + 0x10000)
    pub _pad6: u8,            // +0x1CC
    pub valid_flag: u8,       // +0x1CD = 1
    pub _pad7: [u8; 0x1A],    // +0x1CE
    pub session: u64,         // +0x1E8
    pub world_mgr: u64,       // +0x1F0
    pub tail: [u8; 0x80],     // +0x1F8
}

// ─────────────────────────────────────────────────────────────
// RayCastOut layout
// ─────────────────────────────────────────────────────────────
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RayCastOut {
    pub location: [f32; 3], // +0x00
    pub _pad0: f32,         // +0x0C
    pub target: [f32; 3],   // +0x10
    pub _pad1: f32,         // +0x1C
    pub entity: u64,        // +0x20 hit entity
    pub _pad2: [u8; 0x10],  // +0x28
    pub bone: u16,          // +0x38
    pub _pad3: [u8; 6],     // +0x3A
    pub hb_guid: u64,       // +0x40 == SHIELD_BONE_GUID for shields
}

pub const SHIELD_BONE_GUID: u64 = 0x0DA0_0000_0000_00D;

// ─────────────────────────────────────────────────────────────
// Collision masks (#6350)
// ─────────────────────────────────────────────────────────────
pub mod mask {
    pub const IGNORE_ALL: u64 = 0x0690_0000_0000_0017;
    pub const IGNORE_OBJECT: u64 = 0x0690_0000_0000_0015;
    pub const IGNORE_SHIELD: u64 = 0x0690_0000_0000_0051;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitResult {
    Miss = 0,
    Shielded = 1,
    Clean = 2,
}

// ─────────────────────────────────────────────────────────────
// Execution context
// ─────────────────────────────────────────────────────────────
pub struct NativeRaycastCtx {
    /// e.g. 0xD2A170 for 2.25 (#7647); caller already adds the module base.
    pub fn_raycast: u64,
    pub type_handle_base: u64,
    pub world_mgr: u64,
    pub session: u64,
    /// RWX scratch buffer for RayCastIn.
    pub scratch_in: u64,
    /// Scratch buffer for RayCastOut.
    pub scratch_out: u64,
}

/// Remote execution primitive. Implement with a driver, a thread hijack or a
/// DMA device; this crate stays out of the injection business.
pub trait RemoteExecutor {
    /// Calls `fn_addr` with `args` using the target's calling convention.
    /// Returns the function's return value (0 = no hit).
    fn call(&self, fn_addr: u64, args: &[u64]) -> Result<u64, MemError>;
}

/// A placeholder executor for builds/tests that never call game code.
pub struct NullExecutor;

impl RemoteExecutor for NullExecutor {
    fn call(&self, _fn_addr: u64, _args: &[u64]) -> Result<u64, MemError> {
        Err(MemError::Unsupported("no remote executor configured"))
    }
}

/// Fills `RayCastIn` in the target and calls `FnRaycast`.
pub fn native_raycast<R, W, X>(
    reader: &R,
    writer: &W,
    exec: &X,
    ctx: &NativeRaycastCtx,
    start: [f32; 3],
    end: [f32; 3],
    collision_mask: u64,
) -> Result<Option<RayCastOut>, MemError>
where
    R: MemoryReader,
    W: MemoryWriter,
    X: RemoteExecutor,
{
    // 1. Build RayCastIn locally.
    let mut in_ = RayCastIn {
        start,
        end,
        ray_scale: 1.0,
        valid_flag: 1,
        type_handle: (ctx.type_handle_base & 0xFFFF_FFFF) as u32,
        world_mgr: ctx.world_mgr,
        session: ctx.session,
        // SAFETY: RayCastIn is plain-old-data; zero is a valid state.
        ..unsafe { std::mem::zeroed() }
    };

    // Arrays point inside the struct itself.
    let buf_base = ctx.scratch_in;
    in_.arr0_ptr = buf_base + 0x70;
    in_.arr0_cap = 0x8000_0004;
    in_.arr1_ptr = buf_base + 0xA0;
    in_.arr1_cap = 0x8000_0004;
    in_.arr2_ptr = buf_base + 0xD0;
    in_.arr2_cap = 0x8000_0004;
    in_.arr3_ptr = buf_base + 0x110;
    in_.arr3_cap = 0x8000_0008;

    // 2. Write the struct.
    // SAFETY: `in_` is initialized (zeroed base + explicit fields); reading its
    // bytes for the duration of the call is valid.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&in_ as *const RayCastIn).cast::<u8>(),
            size_of::<RayCastIn>(),
        )
    };
    writer.write(buf_base, bytes)?;

    // 3. Collision mask lives at +0x58.
    writer.write_t(buf_base + 0x58, collision_mask)?;

    // 4. fn(rcin, 0, rcout)
    let ret = exec.call(ctx.fn_raycast, &[buf_base, 0, ctx.scratch_out])?;
    if ret == 0 {
        return Ok(None);
    }

    // 5. Read RayCastOut.
    let mut out = RayCastOut::default();
    // SAFETY: `out` is initialized and readable as bytes afterwards.
    let out_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut out as *mut RayCastOut).cast::<u8>(),
            size_of::<RayCastOut>(),
        )
    };
    reader.read(ctx.scratch_out, out_bytes)?;

    Ok(Some(out))
}

// ─────────────────────────────────────────────────────────────
// High-level helpers
// ─────────────────────────────────────────────────────────────
/// `true` when nothing occludes `start -> end` (walls included).
pub fn los_clear<R, W, X>(
    reader: &R,
    writer: &W,
    exec: &X,
    ctx: &NativeRaycastCtx,
    start: [f32; 3],
    end: [f32; 3],
) -> Result<bool, MemError>
where
    R: MemoryReader,
    W: MemoryWriter,
    X: RemoteExecutor,
{
    Ok(native_raycast(reader, writer, exec, ctx, start, end, mask::IGNORE_ALL)?.is_none())
}

/// Checks whether a shot aimed at `target_entity` would connect.
pub fn hittable<R, W, X>(
    reader: &R,
    writer: &W,
    exec: &X,
    ctx: &NativeRaycastCtx,
    start: [f32; 3],
    end: [f32; 3],
    target_entity: u64,
) -> Result<HitResult, MemError>
where
    R: MemoryReader,
    W: MemoryWriter,
    X: RemoteExecutor,
{
    let Some(out) = native_raycast(reader, writer, exec, ctx, start, end, mask::IGNORE_OBJECT)?
    else {
        return Ok(HitResult::Miss);
    };
    if target_entity != 0 && out.entity != target_entity {
        return Ok(HitResult::Miss);
    }
    if out.hb_guid == SHIELD_BONE_GUID {
        return Ok(HitResult::Shielded);
    }
    Ok(HitResult::Clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMemory;

    #[test]
    fn layouts_have_expected_size() {
        // Sanity: fields cover the documented 0x278 bytes of RayCastIn and
        // 0x48 bytes of RayCastOut.
        assert_eq!(size_of::<RayCastOut>(), 0x48);
        assert!(size_of::<RayCastIn>() >= 0x278);
    }

    #[test]
    fn null_executor_is_unsupported() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let ctx = NativeRaycastCtx {
            fn_raycast: 0x1_0000_2000,
            type_handle_base: 0x1_0000_0000,
            world_mgr: 0,
            session: 0,
            scratch_in: 0x1_0000_1000,
            scratch_out: 0x1_0000_1800,
        };
        let err = native_raycast(
            &mem,
            &mem,
            &NullExecutor,
            &ctx,
            [0.0; 3],
            [1.0, 0.0, 0.0],
            mask::IGNORE_ALL,
        )
        .unwrap_err();
        assert!(matches!(err, MemError::Unsupported(_)));
        // The RayCastIn was still written before the call failed.
        assert!(mem
            .writes()
            .iter()
            .any(|w| w.addr == ctx.scratch_in && w.len == size_of::<RayCastIn>()));
    }
}
