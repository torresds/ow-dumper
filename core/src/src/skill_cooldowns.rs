//! Per-hero cooldown resolution.
//!
//! Combines the static `(hero, key) -> skill_id` table (forum #7322) with the
//! dynamic `SkillCache` values (#6984, #7400). The table maps an ability key
//! to a script id; readiness is `state == 0 && value <= 0`.

use std::collections::HashMap;

use crate::reader::{MemError, MemoryReader};
use crate::skills::{ids, ScriptProperty, SkillCache};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbilityKey {
    Shift,
    E,
    Rmb,
    Space,
    Ctrl,
    R,
}

#[derive(Debug, Clone, Copy)]
pub struct SkillEntry {
    pub hero_id: u32,
    pub key: AbilityKey,
    pub weapon_index: u8,
    pub skill_id: u16,
}

/// Subset of the #7322 table, converted to Rust. Extend as needed: the shape
/// is what matters, and `SkillTable` indexes it at startup.
pub const SKILL_TABLE: &[SkillEntry] = &[
    // Reaper
    SkillEntry {
        hero_id: 0x02,
        key: AbilityKey::Shift,
        weapon_index: 0x07,
        skill_id: ids::SKILL_COOLDOWN,
    },
    SkillEntry {
        hero_id: 0x02,
        key: AbilityKey::E,
        weapon_index: 0x08,
        skill_id: ids::SKILL_COOLDOWN,
    },
    // Tracer
    SkillEntry {
        hero_id: 0x03,
        key: AbilityKey::Shift,
        weapon_index: 0x03,
        skill_id: ids::SKILL_COOLDOWN,
    },
    SkillEntry {
        hero_id: 0x03,
        key: AbilityKey::E,
        weapon_index: 0x02,
        skill_id: ids::SKILL_COOLDOWN,
    },
    // Hanzo
    SkillEntry {
        hero_id: 0x05,
        key: AbilityKey::Shift,
        weapon_index: 0x05,
        skill_id: ids::SKILL_COOLDOWN,
    },
    SkillEntry {
        hero_id: 0x05,
        key: AbilityKey::E,
        weapon_index: 0x06,
        skill_id: ids::SKILL_COOLDOWN,
    },
    // Reinhardt
    SkillEntry {
        hero_id: 0x07,
        key: AbilityKey::Shift,
        weapon_index: 0x03,
        skill_id: ids::SKILL_COOLDOWN,
    },
    SkillEntry {
        hero_id: 0x07,
        key: AbilityKey::E,
        weapon_index: 0x08,
        skill_id: ids::SKILL_COOLDOWN,
    },
    // Bastion
    SkillEntry {
        hero_id: 0x15,
        key: AbilityKey::Shift,
        weapon_index: 0x04,
        skill_id: ids::SKILL_COOLDOWN,
    },
    // Symmetra
    SkillEntry {
        hero_id: 0x16,
        key: AbilityKey::Shift,
        weapon_index: 0x06,
        skill_id: ids::SKILL_COOLDOWN,
    },
];

/// Fast `(hero_id, key)` index.
pub struct SkillTable {
    index: HashMap<(u32, AbilityKey), SkillEntry>,
}

impl SkillTable {
    pub fn new() -> Self {
        let mut index = HashMap::with_capacity(SKILL_TABLE.len());
        for &e in SKILL_TABLE {
            index.insert((e.hero_id, e.key), e);
        }
        Self { index }
    }

    pub fn get(&self, hero_id: u32, key: AbilityKey) -> Option<&SkillEntry> {
        self.index.get(&(hero_id, key))
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

impl Default for SkillTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CooldownInfo {
    pub state: u32,
    pub value: f32,
    pub is_ready: bool,
}

impl CooldownInfo {
    pub fn from_props(p: &ScriptProperty) -> Self {
        Self {
            state: p.state,
            value: p.value,
            is_ready: p.state == 0 && p.value <= 0.001,
        }
    }
}

/// Cooldown for one ability of one hero (needs that player's cached table).
pub fn read_cooldown<R: MemoryReader>(
    cache: &SkillCache,
    reader: &R,
    table: &SkillTable,
    hero_id: u32,
    key: AbilityKey,
) -> Result<Option<CooldownInfo>, MemError> {
    let Some(entry) = table.get(hero_id, key) else {
        return Ok(None);
    };
    let Some(props) = cache.read_dynamic(reader, entry.skill_id)? else {
        return Ok(None);
    };
    Ok(Some(CooldownInfo::from_props(&props)))
}

/// All mapped cooldowns for a hero.
pub fn read_all_cooldowns<R: MemoryReader>(
    cache: &SkillCache,
    reader: &R,
    table: &SkillTable,
    hero_id: u32,
) -> Result<HashMap<AbilityKey, CooldownInfo>, MemError> {
    let mut out = HashMap::new();
    for key in [
        AbilityKey::Shift,
        AbilityKey::E,
        AbilityKey::Rmb,
        AbilityKey::Space,
    ] {
        if let Some(info) = read_cooldown(cache, reader, table, hero_id, key)? {
            out.insert(key, info);
        }
    }
    Ok(out)
}

/// Fallback through generic state ids when the hero is not in the table.
pub fn read_cooldown_fallback<R: MemoryReader>(
    cache: &SkillCache,
    reader: &R,
    key: AbilityKey,
) -> Result<Option<bool>, MemError> {
    let id = match key {
        AbilityKey::Shift => ids::SHIFT_STATE,
        AbilityKey::E => ids::E_STATE,
        _ => return Ok(None),
    };
    Ok(cache.read_dynamic(reader, id)?.map(|p| p.is_active()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_indexes_known_heroes() {
        let t = SkillTable::new();
        assert!(t.get(0x02, AbilityKey::Shift).is_some());
        assert!(t.get(0x02, AbilityKey::R).is_none());
        assert!(!t.is_empty());
    }

    #[test]
    fn ready_means_zero_state_and_value() {
        let ready = CooldownInfo::from_props(&ScriptProperty {
            state: 0,
            value: 0.0,
            kind: 3,
        });
        assert!(ready.is_ready);
        let cooling = CooldownInfo::from_props(&ScriptProperty {
            state: 0,
            value: 2.5,
            kind: 3,
        });
        assert!(!cooling.is_ready);
    }
}
