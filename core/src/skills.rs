//! Skill / script property tables.
//!
//! Two tables coexist in the skill component (#6317, #6984, #7400):
//!
//! 1. **Dynamic** (`skill + 0x5B0`): 16 buckets, stride 0x20. Each bucket is
//!    `{ list_ptr @ 0, count @ 8 }`; entries are 16 bytes
//!    `{ id: u16, pad[6], props_ptr: u64 }`.
//!    Props: `{ state @ 0x48, value @ 0x60, kind @ 0x6C }`.
//!    Carries ult charge, shift/e states, scoping.
//! 2. **Static** (`skill + 0xC8 -> entityData + 0x1858`): entry stride 0x80,
//!    `value @ 0x30`. Carries sniper/weapon charge.

use std::collections::HashMap;

use crate::reader::{MemError, MemoryReader};

// ─────────────────────────────────────────────────────────────
// Known script ids
// ─────────────────────────────────────────────────────────────
pub mod ids {
    pub const ULTIMATE: u16 = 0x1E32;
    pub const SHIFT_STATE: u16 = 0x189C;
    pub const E_STATE: u16 = 0x1F89;
    pub const SCOPING: u16 = 0x2B2;
    pub const SNIPER_CHARGE: u16 = 0x00A1;
    pub const WEAPON_CHARGE: u16 = 0x00C9;
    pub const SOJOURN_RAIL: u16 = 0x00F6; // 2.25 (#7756)
    pub const SKILL_COOLDOWN: u16 = 0x003D;
    pub const STATE_RELOADING: u16 = 0x04BF;
}

// ─────────────────────────────────────────────────────────────
// Layouts
// ─────────────────────────────────────────────────────────────
pub mod dyn_tbl {
    pub const BASE: u32 = 0x5B0;
    pub const BUCKET_STRIDE: u32 = 0x20;
    pub const BUCKETS: u32 = 16;
    pub const BUCKET_LIST: u32 = 0x00;
    pub const BUCKET_COUNT: u32 = 0x08;
    pub const ENTRY_STRIDE: u32 = 0x10;
    pub const ENTRY_ID: u32 = 0x00;
    pub const ENTRY_PROPS: u32 = 0x08;
    pub const PROPS_STATE: u32 = 0x48;
    pub const PROPS_VALUE: u32 = 0x60;
    pub const PROPS_KIND: u32 = 0x6C;
    pub const MAX_BUCKET_ENTRIES: i32 = 200;
}

pub mod static_tbl {
    pub const ENTITY_DATA_2_25: u32 = 0xC8;
    pub const ENTITY_DATA_LEGACY: u32 = 0xC0;
    pub const ENTITY_DATA_OLD: u32 = 0x110;
    pub const SKILL_BASE_2_25: u32 = 0x1858;
    pub const SKILL_BASE_OLD: u32 = 0x17D8;
    pub const ENTRIES: u32 = 0x10;
    pub const COUNT: u32 = 0x18;
    pub const ENTRY_STRIDE: u32 = 0x80;
    pub const ENTRY_ID: u32 = 0x00;
    pub const ENTRY_VALUE: u32 = 0x30;
    pub const MAX_ENTRIES: u32 = 1024;
}

// ─────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScriptProperty {
    pub state: u32,
    pub value: f32,
    pub kind: u32,
}

impl ScriptProperty {
    pub fn is_active(&self) -> bool {
        self.state != 0
    }
}

/// Per-player cache. Table *layout* is stable across frames; only values move.
pub struct SkillCache {
    /// id -> props pointer (fast re-read of value/state)
    dynamic: HashMap<u16, u64>,
    /// id -> static table entry address
    r#static: HashMap<u16, u64>,
    built_at_ms: u64,
    owner_uid: u64,
}

impl SkillCache {
    pub fn empty() -> Self {
        Self {
            dynamic: HashMap::new(),
            r#static: HashMap::new(),
            built_at_ms: 0,
            owner_uid: 0,
        }
    }

    pub fn is_fresh(&self, uid: u64, now_ms: u64, ttl_ms: u64) -> bool {
        self.owner_uid == uid && now_ms.saturating_sub(self.built_at_ms) < ttl_ms
    }

    pub fn dynamic_len(&self) -> usize {
        self.dynamic.len()
    }

    pub fn static_len(&self) -> usize {
        self.r#static.len()
    }

    pub fn has_dynamic(&self, id: u16) -> bool {
        self.dynamic.contains_key(&id)
    }

    // ── Single-value reads ──────────────────────────────────
    pub fn read_dynamic<R: MemoryReader>(
        &self,
        reader: &R,
        id: u16,
    ) -> Result<Option<ScriptProperty>, MemError> {
        let Some(&props) = self.dynamic.get(&id) else {
            return Ok(None);
        };
        if props == 0 {
            return Ok(None);
        }
        Ok(Some(ScriptProperty {
            state: reader.read_t(props + dyn_tbl::PROPS_STATE as u64)?,
            value: read_f32_or_int(
                reader,
                props + dyn_tbl::PROPS_VALUE as u64,
                props + dyn_tbl::PROPS_KIND as u64,
            )?,
            kind: reader.read_t(props + dyn_tbl::PROPS_KIND as u64)?,
        }))
    }

    pub fn read_static<R: MemoryReader>(
        &self,
        reader: &R,
        id: u16,
    ) -> Result<Option<f32>, MemError> {
        let Some(&entry) = self.r#static.get(&id) else {
            return Ok(None);
        };
        if entry == 0 {
            return Ok(None);
        }
        Ok(Some(reader.read_t(entry + static_tbl::ENTRY_VALUE as u64)?))
    }

    // ── Convenience ─────────────────────────────────────────
    /// Ult charge in percent. Some heroes store `[0..1]`, others `[0..100]`
    /// (#6317), so normalise heuristically.
    pub fn ult_charge_pct<R: MemoryReader>(&self, reader: &R) -> Result<Option<f32>, MemError> {
        let Some(p) = self.read_dynamic(reader, ids::ULTIMATE)? else {
            return Ok(None);
        };
        let pct = if p.value <= 1.001 {
            p.value * 100.0
        } else {
            p.value
        };
        Ok(Some(pct.clamp(0.0, 100.0)))
    }

    pub fn sniper_charge<R: MemoryReader>(&self, reader: &R) -> Result<Option<f32>, MemError> {
        let Some(v) = self.read_static(reader, ids::SNIPER_CHARGE)? else {
            return Ok(None);
        };
        Ok(Some((v * 100.0).clamp(0.0, 100.0)))
    }

    pub fn weapon_charge<R: MemoryReader>(&self, reader: &R) -> Result<Option<f32>, MemError> {
        self.read_static(reader, ids::WEAPON_CHARGE)
    }
}

// ─────────────────────────────────────────────────────────────
// Cache construction
// ─────────────────────────────────────────────────────────────
pub fn build_cache<R: MemoryReader>(
    reader: &R,
    skill_comp: u64,
    owner_uid: u64,
    now_ms: u64,
) -> Result<SkillCache, MemError> {
    let mut cache = SkillCache::empty();
    cache.owner_uid = owner_uid;
    cache.built_at_ms = now_ms;

    if skill_comp == 0 {
        return Ok(cache);
    }

    // ── Dynamic table ───────────────────────────────────────
    let bucket_base = skill_comp + dyn_tbl::BASE as u64;
    for i in 0..dyn_tbl::BUCKETS {
        let bucket = bucket_base + (i as u64) * dyn_tbl::BUCKET_STRIDE as u64;
        let list: u64 = reader
            .read_t(bucket + dyn_tbl::BUCKET_LIST as u64)
            .unwrap_or(0);
        let count: i32 = reader
            .read_t(bucket + dyn_tbl::BUCKET_COUNT as u64)
            .unwrap_or(0);
        if list == 0 || count <= 0 || count > dyn_tbl::MAX_BUCKET_ENTRIES {
            continue;
        }
        for j in 0..count as u64 {
            let entry = list + j * dyn_tbl::ENTRY_STRIDE as u64;
            let id: u16 = reader.read_t(entry + dyn_tbl::ENTRY_ID as u64)?;
            let props: u64 = reader.read_t(entry + dyn_tbl::ENTRY_PROPS as u64)?;
            if props != 0 {
                cache.dynamic.insert(id, props);
            }
        }
    }

    // ── Static table (2.25 -> +0xC8, with fallbacks) ────────
    // 2.25 moved the pointer to +0xC0; +0xC8 is the 153480-era slot.
    let entity_data = [
        static_tbl::ENTITY_DATA_LEGACY,
        static_tbl::ENTITY_DATA_2_25,
        static_tbl::ENTITY_DATA_OLD,
    ]
    .iter()
    .find_map(|off| reader.read_t::<u64>(skill_comp + *off as u64).ok())
    .unwrap_or(0);

    if entity_data != 0 {
        let skill_base = [static_tbl::SKILL_BASE_2_25, static_tbl::SKILL_BASE_OLD]
            .iter()
            .find_map(|off| reader.read_t::<u64>(entity_data + *off as u64).ok())
            .unwrap_or(0);

        if skill_base != 0 {
            let entries: u64 = reader.read_t(skill_base + static_tbl::ENTRIES as u64)?;
            let count: u32 = reader.read_t(skill_base + static_tbl::COUNT as u64)?;
            if entries != 0 && count > 0 && count < static_tbl::MAX_ENTRIES {
                for i in 0..count as u64 {
                    let entry = entries + i * static_tbl::ENTRY_STRIDE as u64;
                    let id: u16 = reader.read_t(entry + static_tbl::ENTRY_ID as u64)?;
                    cache.r#static.insert(id, entry);
                }
            }
        }
    }

    Ok(cache)
}

/// Reads the ultimate charge as a percentage directly from the script table.
///
/// The ultimate lives in dynamic bucket 3 (`0x5B0 + 3 * 0x20`), whose entries
/// are scanned newest-first for id `0x1E32`; the charge float is at
/// `props + 0x60`. Some builds store `0..1`, others `0..100` (both handled).
pub fn read_ultimate_percent<R: MemoryReader>(
    reader: &R,
    skill_comp: u64,
) -> Result<Option<f32>, MemError> {
    if skill_comp == 0 {
        return Ok(None);
    }
    let bucket = skill_comp + dyn_tbl::BASE as u64 + 3 * dyn_tbl::BUCKET_STRIDE as u64;
    let Ok(list) = reader.read_t::<u64>(bucket + dyn_tbl::BUCKET_LIST as u64) else {
        return Ok(None);
    };
    let Ok(count) = reader.read_t::<u32>(bucket + dyn_tbl::BUCKET_COUNT as u64) else {
        return Ok(None);
    };
    if !crate::offsets::is_valid_ptr(list) || count == 0 || count > 512 {
        return Ok(None);
    }

    for i in (0..count as u64).rev() {
        let entry = list + i * dyn_tbl::ENTRY_STRIDE as u64;
        let Ok(id) = reader.read_t::<u16>(entry + dyn_tbl::ENTRY_ID as u64) else {
            continue;
        };
        if id != ids::ULTIMATE {
            continue;
        }
        let Ok(props) = reader.read_t::<u64>(entry + dyn_tbl::ENTRY_PROPS as u64) else {
            continue;
        };
        if !crate::offsets::is_valid_ptr(props) {
            continue;
        }
        let Ok(charge) = reader.read_t::<f32>(props + dyn_tbl::PROPS_VALUE as u64) else {
            continue;
        };
        if !charge.is_finite() || charge < 0.0 {
            continue;
        }
        let pct = if charge <= 1.001 {
            charge * 100.0
        } else {
            charge
        };
        return Ok(Some(pct.clamp(0.0, 100.0)));
    }

    Ok(None)
}

/// `kind == 3` stores an f32; otherwise the value is an i32 (#6317).
fn read_f32_or_int<R: MemoryReader>(
    reader: &R,
    value_addr: u64,
    kind_addr: u64,
) -> Result<f32, MemError> {
    let kind: u32 = reader.read_t(kind_addr)?;
    if kind == 3 {
        reader.read_t::<f32>(value_addr)
    } else {
        let raw: u32 = reader.read_t(value_addr)?;
        Ok(raw as i32 as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_state() {
        let p = ScriptProperty {
            state: 1,
            value: 0.0,
            kind: 3,
        };
        assert!(p.is_active());
        let p = ScriptProperty {
            state: 0,
            value: 0.0,
            kind: 3,
        };
        assert!(!p.is_active());
    }

    #[test]
    fn empty_skill_component_yields_empty_cache() {
        let mem = crate::mock::MockMemory::new(0x1_0000_0000, 0x1000);
        let sc = mem.alloc(0x100);
        let cache = build_cache(&mem, sc, 42, 1).unwrap();
        assert_eq!(cache.dynamic_len(), 0);
        assert_eq!(cache.static_len(), 0);
        assert!(cache.is_fresh(42, 999, 1000));
        assert!(!cache.is_fresh(43, 999, 1000));
    }
}
