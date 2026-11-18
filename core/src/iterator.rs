//! Entity enumeration, controller <-> pawn pairing and component extraction.
//!
//! 2026-10 model (reference `RsExternal/src/memory.cpp`):
//!
//! * the "entity list" is a pointer to a bare `{ entity, pad }` array sized by
//!   its committed memory region;
//! * pawns are the entities whose bitmap has HEALTH; their UID is at `+0x138`;
//! * controllers are the entities whose bitmap has LINK; `[link + 0xD4]` is the
//!   paired pawn's UID;
//! * HEALTH is a single `{ current @ +0xE0, max @ +0xDC }` pair on current
//!   builds; the 2.22-2.25 pools remain as a fallback;
//! * MODEL (`0x04`) carries position (`+0x200`) and the bone data (`+0x8B0`);
//! * ROTATION (`0x2F`) gives the body yaw through `[+0x888] + 0x90C`.
//!
//! Only the local player's controller owns a `CONTROLLER` (`0x43`) component.

use std::collections::{HashMap, HashSet};

use tracing::trace;

use crate::backtrack::BacktrackHistory;
use crate::decryptor::{has_component, Decryptor};
use crate::math::{rotate_y, Vec3};
use crate::offsets::{bone, comp, entity, fields, health_pools, is_valid_ptr, patch, registry};
use crate::reader::{MemError, MemoryReader, MemoryWriter};
use crate::skills::read_ultimate_percent;

pub const BONE_COUNT: usize = bone::COUNT;

/// Component pointers resolved for one player.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComponentSet {
    pub model: Option<u64>,
    pub health: Option<u64>,
    pub visibility: Option<u64>,
    pub outline: Option<u64>,
    pub skill: Option<u64>,
    pub rotation: Option<u64>,
    pub link: Option<u64>,
}

/// High-level view of one player.
#[derive(Debug, Clone, PartialEq)]
pub struct PlayerEntity {
    /// Entity owning LINK (input side).
    pub controller: u64,
    /// Entity owning HEALTH/MODEL (body side).
    pub pawn: u64,
    pub uid: u32,
    pub hero_id: u16,
    pub team_id: u8,
    pub health: f32,
    pub health_max: f32,
    pub position: Vec3,
    pub yaw: f32,
    /// 18 ordered bones, world space; zeros when missing.
    pub bones: [Vec3; BONE_COUNT],
    pub has_bones: bool,
    pub is_local: bool,
    /// `true` when the entity has a `CONTROLLER` component.
    pub has_controller: bool,
    pub is_visible: bool,
    pub ult_pct: Option<u8>,
    pub components: ComponentSet,
}

impl Default for PlayerEntity {
    fn default() -> Self {
        Self {
            controller: 0,
            pawn: 0,
            uid: 0,
            hero_id: 0,
            team_id: 0,
            health: 0.0,
            health_max: 0.0,
            position: Vec3::ZERO,
            yaw: 0.0,
            bones: [Vec3::ZERO; BONE_COUNT],
            has_bones: false,
            is_local: false,
            has_controller: false,
            is_visible: true,
            ult_pct: None,
            components: ComponentSet::default(),
        }
    }
}

impl PlayerEntity {
    pub fn is_alive(&self) -> bool {
        self.health > 0.5
    }

    pub fn health_pct(&self) -> f32 {
        if self.health_max > 0.0 {
            (self.health / self.health_max * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        }
    }

    pub fn distance_to(&self, other: Vec3) -> f32 {
        self.position.distance(other)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub base: u64,
    pub entity_list_rva: u32,
    pub view_matrix_rva: u32,
    /// Known local UID, when available (avoids relying on CONTROLLER alone).
    pub local_uid: u32,
    pub max_entities: usize,
}

impl Config {
    pub fn new(base: u64, entity_list_rva: u32, local_uid: u32) -> Self {
        Self {
            base,
            entity_list_rva,
            view_matrix_rva: patch::CAMERA_RVA,
            local_uid,
            max_entities: patch::MAX_ENTITIES,
        }
    }

    pub fn with_view_rva(mut self, rva: u32) -> Self {
        self.view_matrix_rva = rva;
        self
    }
}

pub struct EntityIterator<'a, D, R>
where
    D: Decryptor,
    R: MemoryReader,
{
    decryptor: &'a D,
    reader: &'a R,
    config: Config,
    pub backtrack: BacktrackHistory,
}

impl<'a, D, R> EntityIterator<'a, D, R>
where
    D: Decryptor,
    R: MemoryReader,
{
    pub fn new(decryptor: &'a D, reader: &'a R, config: Config) -> Self {
        Self {
            decryptor,
            reader,
            config,
            backtrack: BacktrackHistory::new(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn decryptor(&self) -> &D {
        self.decryptor
    }

    /// Resolves a component pointer, swallowing "not present" and read errors.
    pub fn component(&self, entity: u64, cid: u8) -> Option<u64> {
        self.decryptor
            .decrypt_component(entity, cid)
            .ok()
            .filter(|&v| v != 0)
    }

    pub fn has(&self, entity: u64, cid: u8) -> bool {
        has_component(self.reader, entity, cid).unwrap_or(false)
    }

    /// Number of 16-byte entries in the entity array.
    pub fn entity_count(&self, list_ptr: u64) -> usize {
        let max = self.config.max_entities;

        // The registry header is validated on 2.25 (capacity/count/free list).
        if list_ptr >= registry::HEADER_BACK as u64 {
            let header = list_ptr - registry::HEADER_BACK as u64;
            if let (Ok(capacity), Ok(count)) = (
                self.reader
                    .read_t::<u32>(header + registry::HDR_CAPACITY as u64),
                self.reader
                    .read_t::<u32>(header + registry::HDR_COUNT as u64),
            ) {
                if count > 0 && count <= capacity && count as usize <= max {
                    return count as usize;
                }
            }
        }

        // Fallback: the committed region size, with the sanity cap from #7550.
        if let Some(size) = self.reader.region_size(list_ptr) {
            if (entity::ARRAY_STRIDE..=patch::MAX_REGION_SIZE).contains(&size) {
                return (size / entity::ARRAY_STRIDE).min(max);
            }
        }

        0
    }

    /// Reads the entity array and returns candidate entity pointers.
    pub fn enumerate_raw(&mut self) -> Result<Vec<u64>, MemError> {
        let list_ptr: u64 = self
            .reader
            .read_t(self.config.base + self.config.entity_list_rva as u64)?;
        if !is_valid_ptr(list_ptr) {
            return Ok(Vec::new());
        }

        let count = self.entity_count(list_ptr);
        if count == 0 {
            trace!(
                list_ptr = format!("{list_ptr:#x}"),
                "entity array has no entries"
            );
            return Ok(Vec::new());
        }

        let mut buf = vec![0u8; count * entity::ARRAY_STRIDE];
        if self.reader.read(list_ptr, &mut buf).is_err() {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * entity::ARRAY_STRIDE;
            let ent = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
            if is_valid_ptr(ent) {
                out.push(ent);
            }
        }
        Ok(out)
    }

    /// Builds the full player list: one entry per controller/pawn pair.
    pub fn snapshot(&mut self) -> Result<Vec<PlayerEntity>, MemError> {
        let raw = self.enumerate_raw()?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }

        // 1. UID -> pawn for every entity that carries HEALTH.
        let mut uid_to_pawn: HashMap<u32, u64> = HashMap::with_capacity(raw.len());
        for &e in &raw {
            if !self.has(e, comp::HEALTH) {
                continue;
            }
            let Ok(uid) = self.reader.read_t::<u32>(e + entity::UID as u64) else {
                continue;
            };
            if uid != 0 {
                uid_to_pawn.entry(uid).or_insert(e);
            }
        }

        // 2. Resolve every controller (LINK) to its pawn.
        let mut out = Vec::with_capacity(uid_to_pawn.len());
        let mut seen: HashSet<u64> = HashSet::with_capacity(uid_to_pawn.len());

        for &ctrl in &raw {
            let Some(link) = self.component(ctrl, comp::LINK) else {
                continue;
            };
            let mut uid = self
                .reader
                .read_t::<u32>(link + fields::LINK_PAWN_UID as u64)
                .unwrap_or(0);
            if uid == 0 {
                // One 2.25 report uses +0xD0 for the same field.
                uid = self
                    .reader
                    .read_t::<u32>(link + fields::LINK_PAWN_UID_ALT as u64)
                    .unwrap_or(0);
            }
            if uid == 0 {
                continue;
            }
            let Some(&pawn) = uid_to_pawn.get(&uid) else {
                continue;
            };
            if pawn == ctrl || !seen.insert(pawn) {
                continue;
            }

            out.push(self.read_player(ctrl, pawn, uid));
        }

        Ok(out)
    }

    fn read_player(&self, ctrl: u64, pawn: u64, uid: u32) -> PlayerEntity {
        let components = ComponentSet {
            model: self.component(pawn, comp::MODEL),
            health: self.component(pawn, comp::HEALTH),
            visibility: self.component(pawn, comp::VISIBILITY),
            outline: self.component(pawn, comp::OUTLINE),
            skill: self.component(pawn, comp::SKILL),
            rotation: self.component(pawn, comp::ROTATION),
            link: self.component(ctrl, comp::LINK),
        };

        let (health, health_max) = components
            .health
            .and_then(|hc| self.read_health(hc))
            .unwrap_or((0.0, 0.0));

        let position = components
            .model
            .and_then(|m| self.read_position(m))
            .unwrap_or(Vec3::ZERO);

        let yaw = components
            .rotation
            .and_then(|r| self.read_yaw(r))
            .unwrap_or(0.0);

        let (bones, has_bones) = components
            .model
            .map(|m| self.read_bones(m, position, yaw))
            .unwrap_or(([Vec3::ZERO; BONE_COUNT], false));

        let hero_id = self.component(ctrl, comp::HERO).map_or(0, |h| {
            self.reader
                .read_t::<u64>(h + fields::HERO_ID as u64)
                .map(|v| (v & 0xFFFF) as u16)
                .unwrap_or(0)
        });

        let team_id = self.component(pawn, comp::TEAM).map_or(0, |t| {
            self.reader
                .read_t::<u32>(t + fields::TEAM_FLAGS as u64)
                .map(decode_team)
                .unwrap_or(0)
        });

        let is_visible = match components.visibility {
            Some(vc) => self.decryptor.is_visible(vc).unwrap_or(true),
            None => true,
        };

        let has_controller = self.component(ctrl, comp::CONTROLLER).is_some();
        let is_local =
            has_controller || (self.config.local_uid != 0 && uid == self.config.local_uid);

        let ult_pct = components
            .skill
            .or_else(|| self.component(ctrl, comp::SKILL))
            .and_then(|sc| read_ultimate_percent(self.reader, sc).ok().flatten())
            .map(|pct| pct.round().clamp(0.0, 100.0) as u8);

        PlayerEntity {
            controller: ctrl,
            pawn,
            uid,
            hero_id,
            team_id,
            health,
            health_max,
            position,
            yaw,
            bones,
            has_bones,
            is_local,
            has_controller,
            is_visible,
            ult_pct,
            components,
        }
    }

    fn read_position(&self, model: u64) -> Option<Vec3> {
        let mut pos: [f32; 3] = self
            .reader
            .read_t(model + fields::MODEL_POSITION as u64)
            .ok()?;
        pos[1] -= fields::POSITION_Y_BIAS;
        let v = Vec3::from_array(pos);
        (v.is_finite() && !v.is_zero()).then_some(v)
    }

    fn read_yaw(&self, rotation: u64) -> Option<f32> {
        let ptr: u64 = self
            .reader
            .read_t(rotation + fields::ROTATION_PTR as u64)
            .ok()?;
        if !is_valid_ptr(ptr) {
            return None;
        }
        // 0x8EC is the corrected 2.25 offset; 0x90C is the earlier one.
        for off in [fields::ROTATION_YAW, fields::ROTATION_YAW_ALT] {
            if let Ok(rot) = self.reader.read_t::<[f32; 3]>(ptr + off as u64) {
                if rot[0].is_finite() {
                    return Some(rot[0]);
                }
            }
        }
        None
    }

    fn read_bones(&self, model: u64, position: Vec3, yaw: f32) -> ([Vec3; BONE_COUNT], bool) {
        let mut out = [Vec3::ZERO; BONE_COUNT];

        let Ok(bone_data) = self
            .reader
            .read_t::<u64>(model + fields::MODEL_BONE_DATA as u64)
        else {
            return (out, false);
        };
        if !is_valid_ptr(bone_data) {
            return (out, false);
        }
        let Ok(inner) = self
            .reader
            .read_t::<u64>(bone_data + bone::INNER_PTR_OFF as u64)
        else {
            return (out, false);
        };
        let Ok(table) = self.reader.read_t::<u64>(inner + bone::INNER_TABLE as u64) else {
            return (out, false);
        };
        let mut count: u16 = self
            .reader
            .read_t(inner + bone::INNER_COUNT as u64)
            .unwrap_or(0);
        if count == 0 {
            count = self
                .reader
                .read_t(inner + bone::INNER_COUNT_ALT as u64)
                .unwrap_or(0);
        }
        let Ok(base) = self.reader.read_t::<u64>(bone_data + bone::BASE_PTR as u64) else {
            return (out, false);
        };

        let count = count as usize;
        if !is_valid_ptr(base) || count == 0 || count > bone::MAX_BONES {
            return (out, false);
        }

        // The remap table may be NULL; fall back to the bone id as index.
        let ids: Vec<u16> = if is_valid_ptr(table) {
            let mut ids_buf = vec![0u8; count * 2];
            if self.reader.read(table, &mut ids_buf).is_err() {
                Vec::new()
            } else {
                ids_buf
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect()
            }
        } else {
            Vec::new()
        };

        let mut found = 0usize;
        for (i, wanted) in bone::IDS.iter().enumerate() {
            let idx = ids.iter().position(|&b| b as i32 == *wanted).or_else(|| {
                // Without a remap table, ids are direct slots.
                ((*wanted as usize) < count).then_some(*wanted as usize)
            });
            let Some(idx) = idx else {
                continue;
            };
            let Ok(local) = self
                .reader
                .read_t::<[f32; 3]>(base + (idx as u64) * bone::STRIDE as u64 + bone::POS as u64)
            else {
                continue;
            };
            let local = Vec3::from_array(local);
            if !local.is_finite() || local.is_zero() {
                continue;
            }
            out[i] = rotate_y(local, yaw) + position;
            found += 1;
        }

        (out, found >= bone::MIN_UNIQUE)
    }

    fn read_health(&self, hc: u64) -> Option<(f32, f32)> {
        // 2.25: three pool blocks (HP, armor, barrier), four active entries
        // each, gated on flag15 set and flag16 clear (#7788/#7796).
        let mut cur_sum = 0.0f32;
        let mut max_sum = 0.0f32;
        for bank in health_pools::BANK_OFFSETS {
            for i in 0..health_pools::SLOTS_PER_BANK {
                let entry = hc + bank as u64 + (i * health_pools::SLOT_STRIDE) as u64;
                let Ok(flag_a) = self
                    .reader
                    .read_t::<u8>(entry + health_pools::FLAG_A as u64)
                else {
                    continue;
                };
                let Ok(flag_b) = self
                    .reader
                    .read_t::<u8>(entry + health_pools::FLAG_B as u64)
                else {
                    continue;
                };
                if flag_a == 0 || flag_b != 0 {
                    continue;
                }
                let (Ok(mx), Ok(cv)) = (
                    self.reader.read_t::<f32>(entry + health_pools::MAX as u64),
                    self.reader.read_t::<f32>(entry + health_pools::CUR as u64),
                ) else {
                    continue;
                };
                if !is_sane_hp(mx) {
                    continue;
                }
                max_sum += mx;
                cur_sum += cv.clamp(0.0, mx);
            }
        }
        if max_sum > 0.0 {
            return Some((cur_sum, max_sum));
        }

        // Single-field shortcut: pool 0's max_effective/current.
        let cur: f32 = self.reader.read_t(hc + fields::HEALTH_CUR as u64).ok()?;
        let max: f32 = self.reader.read_t(hc + fields::HEALTH_MAX as u64).ok()?;
        if is_sane_hp(max) && max > 0.0 && is_sane_hp(cur) {
            return Some((cur.clamp(0.0, max), max));
        }

        None
    }

    /// Applies a latency boost to the local player's command ring.
    pub fn apply_backtrack<W: MemoryWriter>(
        &self,
        writer: &W,
        local: &PlayerEntity,
        ms: u16,
    ) -> Result<u16, MemError> {
        let Some(conn) = self.component(local.controller, comp::CONTROLLER) else {
            return Ok(0);
        };
        crate::backtrack::apply_latency_boost(self.reader, writer, conn, ms)
    }
}

/// Team flags: `(flags & 0x0F800000) >> 23` is the 2.25 form (#7568).
/// The older bit-23/24/27 decode remains as a fallback.
pub fn decode_team(flags: u32) -> u8 {
    let masked = ((flags & fields::TEAM_MASK) >> fields::TEAM_SHIFT) as u8;
    if masked != 0 {
        return masked;
    }
    if flags & (1 << 23) != 0 {
        1
    } else if flags & (1 << 24) != 0 {
        2
    } else if flags & (1 << 27) != 0 {
        5
    } else if flags & 0xFF != 0 {
        ((flags & 0xFF) + 10) as u8
    } else {
        0
    }
}

#[inline]
fn is_sane_hp(v: f32) -> bool {
    v.is_finite() && (0.0..=100_000.0).contains(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn team_flags_decode_matches_reference() {
        // The 2.25 encoding is a 5-bit field at bit 23.
        assert_eq!(decode_team(1 << 23), 1);
        assert_eq!(decode_team(2 << 23), 2);
        assert_eq!(decode_team(5 << 23), 5);
        assert_eq!(decode_team(1 << 27), 16);
        assert_eq!(decode_team(0x0000_0003), 13);
    }

    #[test]
    fn player_helpers() {
        let mut p = PlayerEntity::default();
        assert!(!p.is_alive());
        p.health = 150.0;
        p.health_max = 200.0;
        assert!(p.is_alive());
        assert!((p.health_pct() - 75.0).abs() < 1e-4);
        assert!(!p.has_bones);
    }

    #[test]
    fn pointer_bounds() {
        assert!(is_valid_ptr(0x1_0000));
        assert!(!is_valid_ptr(0x10));
        assert!(!is_valid_ptr(0x8000_0000_0000));
    }
}
