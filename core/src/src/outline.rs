//! Outline ("chams") writer for 2.25.
//!
//! The border type is encrypted and written at `outline + 0x58` (#7729):
//! `1` = visible only, `2` = through-wall, `0` = off. The colour is resolved
//! upstream from a separate pointer (`+0xF0`, #7634), so writing colours here
//! is a legacy, best-effort extra.

use crate::reader::{MemError, MemoryWriter};

pub mod layout {
    pub const BORDER_FLAG: u32 = 0x58;
    pub const COLOR_PTR: u32 = 0xF0;
    pub const LEGACY_COLOR_PRIMARY: u32 = 0x110;
    pub const LEGACY_COLOR_SECONDARY: u32 = 0x124;
    pub const LEGACY_COLOR_ENABLED: u32 = 0x114;
    pub const LEGACY_THICKNESS: u32 = 0x130;
}

/// 2.25 outline cipher (identical constants since 153480, #7729/#7562).
pub fn encrypt_outline(flag: u64) -> u64 {
    let mut v = flag;
    v = v.wrapping_add(0x5925_E33F_101A_57B4);
    v ^= 0x3D12_FFA7_28D5_E188;
    v = v.rotate_right(52);
    v ^= 0x7B7E_9872_253B_9C17;
    v ^= 0xF3EE_9302_E038_8A61;
    v = v.rotate_right(45);
    v = v.rotate_left(33);
    v.wrapping_add(0x5459_B6C2_847D_2A52)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum OutlineType {
    None = 0,
    Visible = 1,
    Both = 2,
    Invisible = 3,
}

/// Writes the encrypted border type. This is the supported 2.25 path.
pub fn set_outline<W: MemoryWriter>(
    writer: &W,
    outline_comp: u64,
    kind: OutlineType,
) -> Result<(), MemError> {
    if outline_comp == 0 {
        return Ok(());
    }
    writer.write_t(
        outline_comp + layout::BORDER_FLAG as u64,
        encrypt_outline(kind as u64),
    )
}

/// Legacy colour writer (153480-era layout). Not used by default because the
/// colour is resolved upstream on 2.25.
pub fn set_outline_legacy<W: MemoryWriter>(
    writer: &W,
    outline_comp: u64,
    kind: OutlineType,
    color_argb: u32,
    thickness: f32,
) -> Result<(), MemError> {
    if outline_comp == 0 {
        return Ok(());
    }
    writer.write_t(
        outline_comp + layout::BORDER_FLAG as u64,
        encrypt_outline(kind as u64),
    )?;
    if kind == OutlineType::None {
        writer.write_t(outline_comp + layout::LEGACY_COLOR_ENABLED as u64, 0u8)?;
        return Ok(());
    }
    writer.write_t(
        outline_comp + layout::LEGACY_COLOR_PRIMARY as u64,
        color_argb,
    )?;
    writer.write_t(
        outline_comp + layout::LEGACY_COLOR_SECONDARY as u64,
        color_argb,
    )?;
    writer.write_t(outline_comp + layout::LEGACY_COLOR_ENABLED as u64, 1u8)?;
    writer.write_t(
        outline_comp + layout::LEGACY_THICKNESS as u64,
        thickness.clamp(0.5, 3.0),
    )?;
    Ok(())
}

/// Applies a batch of `(component, type)` pairs; returns how many were written.
pub fn apply_batch<W: MemoryWriter>(
    writer: &W,
    items: impl IntoIterator<Item = (u64, OutlineType)>,
) -> Result<usize, MemError> {
    let mut n = 0;
    for (comp, kind) in items {
        if comp == 0 {
            continue;
        }
        set_outline(writer, comp, kind)?;
        n += 1;
    }
    Ok(n)
}

// Default colours (ARGB) for the legacy writer / ESP theme.
pub const COLOR_TEAM0_RED: u32 = 0xFF_FC_03_00;
pub const COLOR_TEAM1_CYAN: u32 = 0xFF_00_FF_FB;
pub const COLOR_ENEMY_VIS: u32 = 0xFF_00_FF_00;
pub const COLOR_ENEMY_INV: u32 = 0xFF_FF_80_00;
pub const COLOR_TEAMMATE: u32 = 0xFF_00_A0_FF;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMemory;

    #[test]
    fn cipher_is_deterministic_and_injective() {
        assert_eq!(encrypt_outline(1), encrypt_outline(1));
        assert_ne!(encrypt_outline(1), encrypt_outline(2));
        assert_ne!(encrypt_outline(0), encrypt_outline(1));
    }

    #[test]
    fn writes_flag_at_0x58() {
        let mem = MockMemory::new(0x1_0000_0000, 0x1000);
        let comp = mem.alloc(0x200);
        set_outline(&mem, comp, OutlineType::Both).unwrap();
        assert_eq!(
            mem.peek_t::<u64>(comp + layout::BORDER_FLAG as u64),
            encrypt_outline(2)
        );
    }

    #[test]
    fn legacy_writer_sets_colour_and_thickness() {
        let mem = MockMemory::new(0x1_0000_0000, 0x1000);
        let comp = mem.alloc(0x200);
        set_outline_legacy(&mem, comp, OutlineType::Visible, COLOR_ENEMY_VIS, 9.0).unwrap();
        assert_eq!(
            mem.peek_t::<u32>(comp + layout::LEGACY_COLOR_PRIMARY as u64),
            COLOR_ENEMY_VIS
        );
        assert_eq!(
            mem.peek_t::<f32>(comp + layout::LEGACY_THICKNESS as u64),
            3.0
        );
    }

    #[test]
    fn zero_component_is_a_noop() {
        let mem = MockMemory::new(0x1_0000_0000, 0x1000);
        assert!(set_outline(&mem, 0, OutlineType::Both).is_ok());
        assert!(mem.writes().is_empty());
    }
}
