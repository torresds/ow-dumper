//! Builds a complete fake target process that matches the 2.25 layout.
//!
//! It writes the registry header + slots, per-player component bitmaps/tables,
//! health pools, team/visibility flags, model + bone data, rotation, skill
//! table, the camera view/projection chain and outlines. This is the fixture
//! for the integration tests and keeps the core honest without the game.

use crate::decryptor::{identity_decryptor, Decryptor};
use crate::esp::{build_scene, EspOptions, Scene};
use crate::iterator::Config;
use crate::math::{Mat4, Vec3};
use crate::mock::MockMemory;
use crate::offsets::{bone, comp, entity, fields, health_pools, is_valid_ptr, patch, registry};
use crate::skills::{dyn_tbl, ids as skill_ids};
use crate::view::View;

pub const BASE: u64 = 0x1_4000_0000;
const ARENA: usize = 0x40_0000;
const CAMERA: Vec3 = Vec3::new(0.0, 2.0, -12.0);
const VIEW_SCALE: f32 = 0.05;

#[derive(Debug, Clone)]
pub struct MockPlayerSpec {
    pub uid: u32,
    pub hero_id: u16,
    pub team_id: u8,
    pub health: f32,
    pub health_max: f32,
    pub visible: bool,
    pub is_local: bool,
    pub position: [f32; 3],
    /// Ult charge as stored by the game (0..1).
    pub ult: f32,
}

#[derive(Debug, Clone)]
pub struct MockPlayer {
    pub uid: u32,
    pub hero_id: u16,
    pub team_id: u8,
    pub pawn: u64,
    pub controller: u64,
    pub outline: u64,
    pub skill: u64,
    pub is_local: bool,
    pub visible: bool,
}

pub struct MockWorld {
    pub mem: MockMemory,
    pub base: u64,
    pub entity_list_rva: u32,
    pub view_rva: u32,
    pub local_uid: u32,
    pub players: Vec<MockPlayer>,
}

impl MockWorld {
    pub fn build() -> Self {
        let mem = MockMemory::new(BASE, ARENA);

        let specs = [
            spec(
                0x1000_0001,
                0x07,
                1,
                175.0,
                200.0,
                true,
                true,
                [0.0, 0.0, 0.0],
                0.62,
            ),
            spec(
                0x1000_0002,
                0x03,
                0,
                150.0,
                150.0,
                true,
                false,
                [6.0, 0.0, 0.0],
                0.31,
            ),
            spec(
                0x1000_0003,
                0x05,
                2,
                80.0,
                175.0,
                false,
                false,
                [12.0, 0.0, 0.0],
                0.05,
            ),
            spec(
                0x1000_0004,
                0x16,
                1,
                200.0,
                200.0,
                true,
                false,
                [-6.0, 0.0, 0.0],
                0.99,
            ),
        ];

        // ── Registry: header + slots ────────────────────────────
        let entity_count = (specs.len() * 2) as u32;
        let registry_block = mem
            .alloc(registry::HEADER_BACK as usize + entity_count as usize * entity::ARRAY_STRIDE);
        let slots = registry_block + registry::HEADER_BACK as u64;
        mem.poke_t::<u32>(registry_block + registry::HDR_CAPACITY as u64, entity_count);
        mem.poke_t::<u32>(registry_block + registry::HDR_COUNT as u64, entity_count);
        mem.poke_t::<u32>(registry_block + registry::HDR_FREE_HEAD as u64, 0);

        let rva_slot = mem.alloc(8);
        mem.poke_t::<u64>(rva_slot, slots);
        let entity_list_rva = (rva_slot - BASE) as u32;

        // ── Players ─────────────────────────────────────────────
        let mut players = Vec::with_capacity(specs.len());
        for (i, s) in specs.iter().enumerate() {
            let (pawn, controller, outline, skill) = build_player(&mem, s);
            players.push(MockPlayer {
                uid: s.uid,
                hero_id: s.hero_id,
                team_id: s.team_id,
                pawn,
                controller,
                outline,
                skill,
                is_local: s.is_local,
                visible: s.visible,
            });

            for (j, ent) in [pawn, controller].into_iter().enumerate() {
                let index = i * 2 + j;
                let slot = slots + index as u64 * entity::ARRAY_STRIDE as u64;
                mem.poke_t::<u64>(slot + registry::SLOT_ENTITY as u64, ent);
                mem.poke_t::<u32>(slot + registry::SLOT_GENERATION as u64, 1 + index as u32);
                mem.poke_t::<i32>(slot + registry::SLOT_MARKER as u64, registry::MARKER_IN_USE);
            }
        }

        let view_rva = build_view_chain(&mem);

        Self {
            mem,
            base: BASE,
            entity_list_rva,
            view_rva,
            local_uid: 0x1000_0001,
            players,
        }
    }

    pub fn config(&self) -> Config {
        Config::new(self.base, self.entity_list_rva, self.local_uid).with_view_rva(self.view_rva)
    }

    pub fn local(&self) -> &MockPlayer {
        self.players
            .iter()
            .find(|p| p.is_local)
            .expect("local player")
    }

    pub fn player(&self, uid: u32) -> Option<&MockPlayer> {
        self.players.iter().find(|p| p.uid == uid)
    }

    pub fn view(&self) -> View {
        crate::view::read_view_at(&self.mem, self.base, self.view_rva)
            .unwrap()
            .expect("mock view chain")
    }

    /// Projects the mock players using the mock camera.
    pub fn scene(&self, opts: &EspOptions) -> Scene {
        let decryptor = identity_decryptor(&self.mem);
        let mut it = crate::iterator::EntityIterator::new(&decryptor, &self.mem, self.config());
        let players = it.snapshot().unwrap();
        build_scene(&players, &self.view(), [1920.0, 1080.0], opts)
    }

    /// Simulates a health change in pool 0.
    pub fn set_health(&self, uid: u32, cur: f32) {
        let Some(p) = self.player(uid) else { return };
        let hc = component_of(&self.mem, p.pawn, comp::HEALTH).expect("health comp");
        let base = hc + health_pools::BANK_OFFSETS[0] as u64;
        let max = self.mem.peek_t::<f32>(base + health_pools::MAX as u64);
        self.mem
            .poke_t::<f32>(base + health_pools::CUR as u64, cur.clamp(0.0, max));
    }
}

#[allow(clippy::too_many_arguments)]
fn spec(
    uid: u32,
    hero_id: u16,
    team_id: u8,
    health: f32,
    health_max: f32,
    visible: bool,
    is_local: bool,
    position: [f32; 3],
    ult: f32,
) -> MockPlayerSpec {
    MockPlayerSpec {
        uid,
        hero_id,
        team_id,
        health,
        health_max,
        visible,
        is_local,
        position,
        ult,
    }
}

// ─────────────────────────────────────────────────────────────
// Entity construction
// ─────────────────────────────────────────────────────────────
fn build_player(mem: &MockMemory, s: &MockPlayerSpec) -> (u64, u64, u64, u64) {
    let pawn = mem.alloc(0x400);
    let controller = mem.alloc(0x400);

    let model = build_model(mem, s.position);
    let health = build_health(mem, s.health, s.health_max, s.uid == 0x1000_0004);
    let team = build_team(mem, s.team_id);
    let visibility = build_visibility(mem, s.visible);
    let outline = mem.alloc(0x200);
    let skill = build_skill(mem, s.ult);
    let rotation = build_rotation(mem);

    write_entity(
        mem,
        pawn,
        s.uid,
        &[
            (comp::MODEL, model),
            (comp::TEAM, team),
            (comp::VISIBILITY, visibility),
            (comp::OUTLINE, outline),
            (comp::SKILL, skill),
            (comp::ROTATION, rotation),
            (comp::HEALTH, health),
        ],
    );

    let link = build_link(mem, s.uid);
    let hero = build_hero(mem, s.hero_id);

    let mut controller_comps = vec![(comp::LINK, link), (comp::HERO, hero)];
    if s.is_local {
        let pc = mem.alloc(0x100);
        controller_comps.push((comp::CONTROLLER, pc));
    }
    write_entity(mem, controller, s.uid, &controller_comps);

    (pawn, controller, outline, skill)
}

fn build_model(mem: &MockMemory, position: [f32; 3]) -> u64 {
    let m = mem.alloc(0x400);
    mem.poke_t::<[f32; 3]>(m + fields::MODEL_POSITION as u64, position);

    // Bone data: bone_data -> inner -> table/count; bone_data+0x20 -> bones.
    let count = bone::COUNT;
    let table = mem.alloc(count * 2);
    for (i, id) in bone::IDS.iter().enumerate() {
        mem.poke_t::<u16>(table + (i as u64) * 2, *id as u16);
    }

    let inner = mem.alloc(0x80);
    mem.poke_t::<u64>(inner + bone::INNER_TABLE as u64, table);
    mem.poke_t::<u16>(inner + bone::INNER_COUNT as u64, count as u16);
    mem.poke_t::<u16>(inner + bone::INNER_COUNT_ALT as u64, count as u16);

    let bones = mem.alloc(count * bone::STRIDE as usize);
    for i in 0..count {
        let local = if i == 0 {
            [0.0f32, 1.70, 0.0]
        } else {
            [
                0.12 * ((i % 3) as f32 - 1.0),
                1.70 - 0.08 * i as f32,
                0.06 * ((i % 2) as f32 * 2.0 - 1.0),
            ]
        };
        mem.poke_t::<[f32; 3]>(
            bones + (i as u64) * bone::STRIDE as u64 + bone::POS as u64,
            local,
        );
    }

    let bone_data = mem.alloc(0x40);
    mem.poke_t::<u64>(bone_data + bone::INNER_PTR_OFF as u64, inner);
    mem.poke_t::<u64>(bone_data + bone::BASE_PTR as u64, bones);
    mem.poke_t::<u64>(m + fields::MODEL_BONE_DATA as u64, bone_data);

    m
}

fn build_health(mem: &MockMemory, cur: f32, max: f32, with_armor: bool) -> u64 {
    let hc = mem.alloc(0x800);
    write_pool(mem, hc, 0, max, cur, 0);
    if with_armor {
        write_pool(mem, hc, 1, 25.0, 25.0, 1);
    }
    hc
}

fn write_pool(mem: &MockMemory, hc: u64, bank: usize, max: f32, cur: f32, kind: u32) {
    let base = hc + health_pools::BANK_OFFSETS[bank] as u64;
    mem.poke_t::<u8>(base + health_pools::FLAG_A as u64, 1);
    mem.poke_t::<u8>(base + health_pools::FLAG_B as u64, 0);
    mem.poke_t::<f32>(base + health_pools::MAX as u64, max);
    mem.poke_t::<f32>(base + health_pools::CUR as u64, cur);
    mem.poke_t::<u32>(base + health_pools::KIND as u64, kind);
}

fn build_team(mem: &MockMemory, team: u8) -> u64 {
    let t = mem.alloc(0x100);
    mem.poke_t::<u32>(
        t + fields::TEAM_FLAGS as u64,
        (team as u32) << fields::TEAM_SHIFT,
    );
    t
}

fn build_visibility(mem: &MockMemory, visible: bool) -> u64 {
    let v = mem.alloc(0x100);
    mem.poke_t::<u64>(
        v + fields::VIS_FLAGS as u64,
        if visible { fields::VIS_VISIBLE_BIT } else { 0 },
    );
    v
}

fn build_rotation(mem: &MockMemory) -> u64 {
    let rot = mem.alloc(0x100);
    let block = mem.alloc(0x100);
    mem.poke_t::<u64>(rot + fields::ROTATION_PTR as u64, block);
    let yaw = [0.0f32, 0.0, 0.0];
    mem.poke_t::<[f32; 3]>(block + fields::ROTATION_YAW as u64, yaw);
    mem.poke_t::<[f32; 3]>(block + fields::ROTATION_YAW_ALT as u64, yaw);
    rot
}

fn build_skill(mem: &MockMemory, ult: f32) -> u64 {
    let skill = mem.alloc(0x1000);
    let bucket = skill + dyn_tbl::BASE as u64 + 3 * dyn_tbl::BUCKET_STRIDE as u64;
    let list = mem.alloc(0x100);
    let props = mem.alloc(0x80);
    mem.poke_t::<u64>(bucket + dyn_tbl::BUCKET_LIST as u64, list);
    mem.poke_t::<u32>(bucket + dyn_tbl::BUCKET_COUNT as u64, 1);
    mem.poke_t::<u16>(list + dyn_tbl::ENTRY_ID as u64, skill_ids::ULTIMATE);
    mem.poke_t::<u64>(list + dyn_tbl::ENTRY_PROPS as u64, props);
    mem.poke_t::<u32>(props + dyn_tbl::PROPS_STATE as u64, 0);
    mem.poke_t::<f32>(props + dyn_tbl::PROPS_VALUE as u64, ult);
    mem.poke_t::<u32>(props + dyn_tbl::PROPS_KIND as u64, 3);
    skill
}

fn build_link(mem: &MockMemory, uid: u32) -> u64 {
    let link = mem.alloc(0x100);
    mem.poke_t::<u32>(link + fields::LINK_PAWN_UID as u64, uid);
    mem.poke_t::<u32>(link + fields::LINK_PAWN_UID_ALT as u64, uid);
    link
}

fn build_hero(mem: &MockMemory, hero_id: u16) -> u64 {
    let h = mem.alloc(0x100);
    mem.poke_t::<u64>(h + fields::HERO_ID as u64, hero_id as u64);
    h
}

/// Builds the 2.25 camera chain and returns its RVA slot.
fn build_view_chain(mem: &MockMemory) -> u32 {
    let p2 = mem.alloc(0x800);
    let p1 = mem.alloc(0x100);
    let dec = mem.alloc(0x100);
    mem.poke_t::<u64>(p1 + 0x48, p2);
    mem.poke_t::<u64>(dec + 0x20, p1);

    // Row-vector view matrix with uniform scale and camera translation.
    let mut view = [0.0f32; 16];
    view[0] = VIEW_SCALE;
    view[5] = VIEW_SCALE;
    view[10] = VIEW_SCALE;
    view[12] = -CAMERA.x * VIEW_SCALE;
    view[13] = -CAMERA.y * VIEW_SCALE;
    view[14] = -CAMERA.z * VIEW_SCALE;
    view[15] = 1.0;
    mem.poke_t::<[f32; 16]>(p2 + patch::CAMERA_VIEW_OFF as u64, view);
    // Identity projection -> combined matrix == view.
    mem.poke_t::<[f32; 16]>(p2 + patch::CAMERA_PROJ_OFF as u64, Mat4::default().m);

    // enc = ((dec + SUB) ^ XOR) - ADD   (inverse of the decrypt chain)
    let dec_addr = dec;
    let enc = (dec_addr.wrapping_add(patch::CAMERA_CHAIN_SUB) ^ patch::CAMERA_CHAIN_XOR)
        .wrapping_sub(patch::CAMERA_CHAIN_ADD);
    let enc_slot = mem.alloc(8);
    mem.poke_t::<u64>(enc_slot, enc);
    (enc_slot - BASE) as u32
}

/// Writes the component bitmap, per-group index bytes and the component table.
fn write_entity(mem: &MockMemory, ent: u64, uid: u32, comps: &[(u8, u64)]) {
    const GROUP_BASE: [u8; 3] = [0, 8, 16];
    let mut sorted = comps.to_vec();
    sorted.sort_by_key(|(cid, _)| *cid);

    let table = mem.alloc(24 * 8);
    mem.poke_t::<u64>(ent + entity::COMPONENT_TABLE as u64, table);
    mem.poke_t::<u32>(ent + entity::UID as u64, uid);

    for group in 0..3u8 {
        let entries: Vec<(u8, u64)> = sorted
            .iter()
            .copied()
            .filter(|(cid, _)| (cid >> 6) == group)
            .collect();

        let mut bitmap = 0u64;
        for (rank, (cid, addr)) in entries.iter().enumerate() {
            bitmap |= 1u64 << (cid & 0x3F);
            let slot = GROUP_BASE[group as usize] as u64 + rank as u64;
            mem.poke_t::<u64>(table + slot * 8, *addr);
        }

        mem.poke_t::<u64>(
            ent + entity::COMPONENT_BITMAP as u64 + group as u64 * 8,
            bitmap,
        );
        mem.poke_t::<u8>(
            ent + entity::COMPONENT_INDEX as u64 + group as u64,
            GROUP_BASE[group as usize],
        );
    }
}

/// Reads a component address back out of the mock (test helper).
pub fn component_of(mem: &MockMemory, ent: u64, cid: u8) -> Option<u64> {
    let dec = identity_decryptor(mem);
    dec.decrypt_component(ent, cid).ok().filter(|&v| v != 0)
}

/// `true` when the mock pointer is inside the arena.
pub fn is_mock_ptr(p: u64) -> bool {
    is_valid_ptr(p) && p >= BASE && p < BASE + ARENA as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn world_is_self_consistent() {
        let w = MockWorld::build();
        for p in &w.players {
            assert!(component_of(&w.mem, p.pawn, comp::HEALTH).is_some());
            assert!(component_of(&w.mem, p.pawn, comp::MODEL).is_some());
            assert!(component_of(&w.mem, p.controller, comp::LINK).is_some());
            assert!(component_of(&w.mem, p.controller, comp::HERO).is_some());
            assert!(is_mock_ptr(p.outline));
        }
    }

    #[test]
    fn view_chain_roundtrips() {
        let w = MockWorld::build();
        let view = w.view();
        assert!(view.matrix.is_finite());
        assert!((view.camera.x - CAMERA.x).abs() < 1e-3);
        assert!((view.camera.z - CAMERA.z).abs() < 1e-3);
    }
}
