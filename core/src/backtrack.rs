//! Backtrack: command-ring latency manipulation + local bone history.
//!
//! Two independent mechanisms:
//!
//! 1. **Command ring** (forum #7538): bump the latency field of the newest
//!    entry in `connection + 0xE30`. The server may or may not honour it.
//! 2. **Local snapshot ring**: keep `BoneSnapshot`s per player so a caller can
//!    aim at where the target *was*.
//!
//! What the forum ruled out (#7761): `lagcomp_rewind_snapshot_hub` does not
//! store snapshots and every rewind call site passes NULL, so an external
//! rewind via that hub is not available. The command ring is the only
//! external lever, and its effect must be measured, not assumed.

use std::collections::{HashMap, VecDeque};

use crate::reader::{MemError, MemoryReader, MemoryWriter};

// ─────────────────────────────────────────────────────────────
// Layout of the connection component + command ring
// ─────────────────────────────────────────────────────────────
pub mod ring {
    /// Ring lives at `connection_comp + OFF_FROM_CONN`.
    pub const OFF_FROM_CONN: u32 = 0xE30;
    pub const REAL_LATENCY: u16 = 0x18;
    pub const ENTRIES: u32 = 0x20;
    pub const CAPACITY: u32 = 0x3A0;
    pub const WRITE_IDX: u32 = 0x3B0;
    pub const STRIDE: u32 = 28;
    pub const ENTRY_LATENCY: u32 = 0x18;
    /// Counter ceiling (units, not ms: 2 units per ms).
    pub const TOTAL_CAP_UNITS: u16 = 400;
    pub const MAX_ENTRIES: u32 = 32;
}

// ─────────────────────────────────────────────────────────────
// Local bone snapshot ring
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone)]
pub struct BoneSnapshot {
    pub timestamp_ms: u64,
    /// bone id -> world position
    pub bones: HashMap<u16, [f32; 3]>,
    /// Body yaw at that time (to rebuild hitboxes if needed).
    pub yaw: f32,
    /// Root position (MODEL + 0x200).
    pub root_pos: [f32; 3],
}

/// Per-player ring of snapshots (32 entries ~ 0.5 s at 60 Hz).
pub struct BacktrackHistory {
    by_uid: HashMap<u64, VecDeque<BoneSnapshot>>,
    capacity: usize,
}

impl BacktrackHistory {
    pub fn new() -> Self {
        Self {
            by_uid: HashMap::new(),
            capacity: 32,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            by_uid: HashMap::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn record(&mut self, uid: u64, snap: BoneSnapshot) {
        let q = self.by_uid.entry(uid).or_default();
        if q.len() == self.capacity {
            q.pop_front();
        }
        q.push_back(snap);
    }

    /// Snapshot whose timestamp is closest to `target_ms`.
    pub fn at_time(&self, uid: u64, target_ms: u64) -> Option<&BoneSnapshot> {
        self.by_uid
            .get(&uid)?
            .iter()
            .min_by_key(|s| s.timestamp_ms.abs_diff(target_ms))
    }

    /// Oldest snapshot within `max_age_ms` of `now_ms`.
    pub fn oldest_within(&self, uid: u64, now_ms: u64, max_age_ms: u64) -> Option<&BoneSnapshot> {
        let cutoff = now_ms.saturating_sub(max_age_ms);
        self.by_uid
            .get(&uid)?
            .iter()
            .filter(|s| s.timestamp_ms >= cutoff)
            .min_by_key(|s| s.timestamp_ms)
    }

    pub fn len(&self, uid: u64) -> usize {
        self.by_uid.get(&uid).map_or(0, VecDeque::len)
    }

    pub fn uids(&self) -> impl Iterator<Item = u64> + '_ {
        self.by_uid.keys().copied()
    }

    pub fn clear(&mut self) {
        self.by_uid.clear();
    }
}

impl Default for BacktrackHistory {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────
// Command ring manipulation
// ─────────────────────────────────────────────────────────────

/// Adds `ms` to the newest ring entry's latency.
///
/// `*2` units per ms (#7538); capped at [`ring::TOTAL_CAP_UNITS`]. Only ever
/// increases, never decreases, to avoid oscillation while the server is
/// already measuring RTT.
///
/// Returns how many ms were effectively applied (0 if saturated/out of range).
pub fn apply_latency_boost<R, W>(
    reader: &R,
    writer: &W,
    connection_comp: u64,
    ms: u16,
) -> Result<u16, MemError>
where
    R: MemoryReader,
    W: MemoryWriter,
{
    if connection_comp == 0 || ms == 0 {
        return Ok(0);
    }

    let ring = connection_comp + ring::OFF_FROM_CONN as u64;

    let widx: i32 = reader.read_t(ring + ring::WRITE_IDX as u64)?;
    if widx < 0 || widx as u32 >= ring::MAX_ENTRIES {
        return Ok(0);
    }

    let real_lat: u16 = reader.read_t(ring + ring::REAL_LATENCY as u64)?;
    let entry = ring + ring::ENTRIES as u64 + (widx as u64) * ring::STRIDE as u64;
    let cur: u16 = reader.read_t(entry + ring::ENTRY_LATENCY as u64)?;

    let target = cur.saturating_add(ms.saturating_mul(2));
    let new_val = target
        .max(real_lat.saturating_add(ms.saturating_mul(2)))
        .min(ring::TOTAL_CAP_UNITS);

    if new_val == cur {
        return Ok(0);
    }

    writer.write_t(entry + ring::ENTRY_LATENCY as u64, new_val)?;
    Ok((new_val - cur) / 2)
}

/// Applies the boost to every non-empty ring entry (covers a stale write idx).
pub fn apply_latency_boost_all<R, W>(
    reader: &R,
    writer: &W,
    connection_comp: u64,
    ms: u16,
) -> Result<u32, MemError>
where
    R: MemoryReader,
    W: MemoryWriter,
{
    if connection_comp == 0 || ms == 0 {
        return Ok(0);
    }
    let ring = connection_comp + ring::OFF_FROM_CONN as u64;
    let entries = ring + ring::ENTRIES as u64;
    let mut touched = 0;

    for i in 0..ring::MAX_ENTRIES as u64 {
        let e = entries + i * ring::STRIDE as u64;
        let cur: u16 = reader.read_t(e + ring::ENTRY_LATENCY as u64)?;
        if cur == 0 {
            continue; // empty slot
        }
        let nv = cur
            .saturating_add(ms.saturating_mul(2))
            .min(ring::TOTAL_CAP_UNITS);
        if nv != cur {
            writer.write_t(e + ring::ENTRY_LATENCY as u64, nv)?;
            touched += 1;
        }
    }
    Ok(touched)
}

/// Restores one entry (undo).
pub fn restore_latency<W: MemoryWriter>(
    writer: &W,
    connection_comp: u64,
    entry_index: u32,
    original: u16,
) -> Result<(), MemError> {
    if entry_index >= ring::MAX_ENTRIES {
        return Err(MemError::InvalidAddress(entry_index as u64));
    }
    let e = connection_comp
        + ring::OFF_FROM_CONN as u64
        + ring::ENTRIES as u64
        + (entry_index as u64) * ring::STRIDE as u64;
    writer.write_t(e + ring::ENTRY_LATENCY as u64, original)
}

/// Reads the raw (unmodified) latency fields, for diagnostics/falsification.
pub fn read_ring_latencies<R: MemoryReader>(
    reader: &R,
    connection_comp: u64,
) -> Result<Vec<u16>, MemError> {
    if connection_comp == 0 {
        return Ok(Vec::new());
    }
    let ring = connection_comp + ring::OFF_FROM_CONN as u64;
    let mut out = Vec::with_capacity(ring::MAX_ENTRIES as usize);
    for i in 0..ring::MAX_ENTRIES as u64 {
        let e = ring + ring::ENTRIES as u64 + i * ring::STRIDE as u64;
        out.push(reader.read_t::<u16>(e + ring::ENTRY_LATENCY as u64)?);
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────────
// Notes from the forum (kept next to the code they falsify)
// ─────────────────────────────────────────────────────────────
//
// Post #7761 (Wind42): "153480 is the previous build and 153619 is out.
//  Your displacements probably held but the RVAs didn't so re-validate."
//
// Post #7761 also: "Plenty of lag comp clamps server-side to measured RTT
//  and ignores whatever the client declares."
//
// -> Falsifier: run 5 min with boost 0, then 5 min with a fixed boost.
//    Equal hit rate means the field never reaches the server on this patch.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMemory;

    fn ring_fixture(mem: &MockMemory) -> u64 {
        let conn = mem.alloc(0x1800);
        let ring = conn + ring::OFF_FROM_CONN as u64;
        mem.poke_t::<u16>(ring + ring::REAL_LATENCY as u64, 20); // 20 units = 10 ms
        mem.poke_t::<i32>(ring + ring::WRITE_IDX as u64, 3);
        let entry = ring + ring::ENTRIES as u64 + 3 * ring::STRIDE as u64;
        mem.poke_t::<u16>(entry + ring::ENTRY_LATENCY as u64, 30);
        conn
    }

    #[test]
    fn boost_raises_only_the_newest_entry() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let conn = ring_fixture(&mem);
        // 16 ms = 32 units; the return value is the delta in *ms*.
        let applied = apply_latency_boost(&mem, &mem, conn, 16).unwrap();
        assert_eq!(applied, 16);

        let ring = conn + ring::OFF_FROM_CONN as u64;
        let entry = ring + ring::ENTRIES as u64 + 3 * ring::STRIDE as u64;
        assert_eq!(mem.peek_t::<u16>(entry + ring::ENTRY_LATENCY as u64), 62);

        // Another entry untouched.
        let other = ring + ring::ENTRIES as u64 + 2 * ring::STRIDE as u64;
        assert_eq!(mem.peek_t::<u16>(other + ring::ENTRY_LATENCY as u64), 0);
    }

    #[test]
    fn boost_is_capped_and_monotonic() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let conn = ring_fixture(&mem);
        // Ask for 500 ms; cap is 400 units = 200 ms.
        let applied = apply_latency_boost(&mem, &mem, conn, 500).unwrap();
        assert_eq!(applied, (ring::TOTAL_CAP_UNITS - 30) / 2);
        // Second call is a no-op at the cap.
        assert_eq!(apply_latency_boost(&mem, &mem, conn, 500).unwrap(), 0);
    }

    #[test]
    fn bad_write_index_is_rejected() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let conn = ring_fixture(&mem);
        let ring = conn + ring::OFF_FROM_CONN as u64;
        mem.poke_t::<i32>(ring + ring::WRITE_IDX as u64, -5);
        assert_eq!(apply_latency_boost(&mem, &mem, conn, 16).unwrap(), 0);
    }

    #[test]
    fn history_keeps_capacity_and_picks_nearest() {
        let mut h = BacktrackHistory::with_capacity(3);
        for i in 0..5u64 {
            h.record(
                7,
                BoneSnapshot {
                    timestamp_ms: i * 10,
                    bones: HashMap::new(),
                    yaw: 0.0,
                    root_pos: [0.0; 3],
                },
            );
        }
        assert_eq!(h.len(7), 3);
        assert_eq!(h.at_time(7, 21).unwrap().timestamp_ms, 20);
        assert_eq!(h.at_time(7, 1000).unwrap().timestamp_ms, 40);
        assert!(h.oldest_within(7, 30, 100).is_some());
        assert!(h.oldest_within(7, 30, 5).is_some()); // 30 itself is in range
        h.clear();
        assert_eq!(h.len(7), 0);
    }
}
