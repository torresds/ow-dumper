//! UserCmd reader.
//!
//! The command ring is the same structure backtrack touches: 32 entries of 28
//! bytes, `{ tick, yaw, pitch, mouse[4], buttons, state, flag, ... }`.
//! Two other sources exist: `ConnectionComponent + 0x121C` (buttons the engine
//! is about to consume) and `+0x1260` (normalised view direction).

use crate::reader::{MemError, MemoryReader};

pub mod conn {
    pub const BUTTONS: u32 = 0x121C; // u32
    pub const VIEW_DIR: u32 = 0x1260; // f32[3]
    pub const RING: u32 = 0x0E30; // start of the command ring
    pub const RING_ENTRIES: u32 = 0x0020; // +0x20 of the ring = array
    pub const RING_WRITE_IDX: u32 = 0x03B0; // +0x3B0 of the ring
    pub const RING_STRIDE: u32 = 28;
    pub const RING_CAPACITY: u32 = 32;
}

/// One ring entry (28 bytes including trailing padding).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct UserCmdEntry {
    pub tick: u32,      // +0x00
    pub yaw: i16,       // +0x04
    pub pitch: i16,     // +0x06
    pub mouse: [u8; 4], // +0x08
    pub buttons: u32,   // +0x0C
    pub state: u8,      // +0x10
    pub flag: u8,       // +0x11
    pub _pad: [u8; 10], // +0x12..0x1C
}

impl UserCmdEntry {
    /// View angles in radians (int16 full turn).
    pub fn view_angles_rad(&self) -> (f32, f32) {
        let yaw = (self.yaw as f32) / 65536.0 * std::f32::consts::TAU;
        let pitch = (self.pitch as f32) / 65536.0 * std::f32::consts::TAU;
        (yaw, pitch)
    }

    pub fn is_fire(&self) -> bool {
        self.buttons & 0x1 != 0
    }
    pub fn is_alt_fire(&self) -> bool {
        self.buttons & 0x2 != 0
    }
    pub fn is_ult(&self) -> bool {
        self.buttons & 0x20 != 0
    }
    pub fn is_jump(&self) -> bool {
        self.buttons & 0x40 != 0
    }
    pub fn is_crouch(&self) -> bool {
        self.buttons & 0x80 != 0
    }
}

pub struct UserCmdReader;

impl UserCmdReader {
    /// Reads the newest entry (`write_idx`).
    pub fn latest<R: MemoryReader>(
        reader: &R,
        connection_comp: u64,
    ) -> Result<Option<UserCmdEntry>, MemError> {
        if connection_comp == 0 {
            return Ok(None);
        }
        let ring = connection_comp + conn::RING as u64;
        let widx: i32 = reader.read_t(ring + conn::RING_WRITE_IDX as u64)?;
        if widx < 0 || widx as u32 >= conn::RING_CAPACITY {
            return Ok(None);
        }
        Self::at_index(reader, connection_comp, widx as u32)
    }

    pub fn at_index<R: MemoryReader>(
        reader: &R,
        connection_comp: u64,
        index: u32,
    ) -> Result<Option<UserCmdEntry>, MemError> {
        if index >= conn::RING_CAPACITY {
            return Ok(None);
        }
        let base = connection_comp
            + conn::RING as u64
            + conn::RING_ENTRIES as u64
            + (index as u64) * conn::RING_STRIDE as u64;
        let entry: UserCmdEntry = reader.read_t(base)?;
        Ok(Some(entry))
    }

    /// All non-empty entries, oldest -> newest.
    pub fn iter_all<R: MemoryReader>(
        reader: &R,
        connection_comp: u64,
    ) -> Result<Vec<UserCmdEntry>, MemError> {
        let mut out = Vec::with_capacity(conn::RING_CAPACITY as usize);
        for i in 0..conn::RING_CAPACITY {
            if let Some(e) = Self::at_index(reader, connection_comp, i)? {
                if e.tick != 0 {
                    out.push(e);
                }
            }
        }
        Ok(out)
    }

    /// Buttons currently consumed by the engine (triggerbot hook point).
    pub fn buttons<R: MemoryReader>(reader: &R, connection_comp: u64) -> Result<u32, MemError> {
        reader.read_t(connection_comp + conn::BUTTONS as u64)
    }

    /// Normalised view direction.
    pub fn view_dir<R: MemoryReader>(
        reader: &R,
        connection_comp: u64,
    ) -> Result<[f32; 3], MemError> {
        reader.read_t(connection_comp + conn::VIEW_DIR as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMemory;

    fn fixture() -> (MockMemory, u64) {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let conn = mem.alloc(0x1400);
        (mem, conn)
    }

    #[test]
    fn entry_size_is_the_ring_stride() {
        assert_eq!(
            std::mem::size_of::<UserCmdEntry>(),
            conn::RING_STRIDE as usize
        );
    }

    #[test]
    fn latest_reads_write_index() {
        let (mem, conn) = fixture();
        let ring = conn + conn::RING as u64;
        mem.poke_t::<i32>(ring + conn::RING_WRITE_IDX as u64, 2);
        let entry_addr = ring + conn::RING_ENTRIES as u64 + 2 * conn::RING_STRIDE as u64;
        mem.poke_t::<u32>(entry_addr, 77); // tick
        mem.poke_t::<i16>(entry_addr + 4, 16384); // yaw = quarter turn
        mem.poke_t::<u32>(entry_addr + 0x0C, 0x41); // fire + jump

        let e = UserCmdReader::latest(&mem, conn).unwrap().unwrap();
        assert_eq!(e.tick, 77);
        assert!(e.is_fire() && e.is_jump() && !e.is_ult());
        assert!((e.view_angles_rad().0 - std::f32::consts::FRAC_PI_2).abs() < 1e-4);
    }

    #[test]
    fn out_of_range_write_index_yields_none() {
        let (mem, conn) = fixture();
        let ring = conn + conn::RING as u64;
        mem.poke_t::<i32>(ring + conn::RING_WRITE_IDX as u64, 99);
        assert!(UserCmdReader::latest(&mem, conn).unwrap().is_none());
    }

    #[test]
    fn iter_all_skips_empty_slots() {
        let (mem, conn) = fixture();
        let ring = conn + conn::RING as u64;
        let e0 = ring + conn::RING_ENTRIES as u64;
        mem.poke_t::<u32>(e0, 5);
        let e1 = e0 + conn::RING_STRIDE as u64;
        mem.poke_t::<u32>(e1, 0); // empty
        let entries = UserCmdReader::iter_all(&mem, conn).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].tick, 5);
    }

    #[test]
    fn buttons_and_view_dir() {
        let (mem, conn) = fixture();
        mem.poke_t::<u32>(conn + conn::BUTTONS as u64, 0x3);
        mem.poke_t::<[f32; 3]>(conn + conn::VIEW_DIR as u64, [0.0, 0.0, 1.0]);
        assert_eq!(UserCmdReader::buttons(&mem, conn).unwrap(), 0x3);
        assert_eq!(
            UserCmdReader::view_dir(&mem, conn).unwrap(),
            [0.0, 0.0, 1.0]
        );
    }
}
