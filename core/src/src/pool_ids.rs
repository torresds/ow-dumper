//! PoolId identification (#6558, #6478, #6857).
//!
//! `pool_ptr = *(entity + 0x30) & !0x3F`; the id is a 64-bit GUID at
//! `pool_ptr + 0x10`. It survives respawns and is how deployables, projectiles
//! and health packs can be classified without parsing models.

use std::collections::HashMap;

use crate::reader::{MemError, MemoryReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum PoolId {
    // Deployables
    TorbTurret = 0x4000_0000_0002_8B7,
    IllariPylon = 0x4000_0000_0004_BCA,
    BaptisteImmortality = 0x4000_0000_0002_9A9,
    LifeweaverPlatform = 0x4000_0000_0004_504,
    SymmetraSentry = 0x4000_0000_0002_658,
    SymmetraTeleportStart = 0x4000_0000_0002_6F2,
    SymmetraTeleportEnd = 0x4000_0000_0002_72D,
    AsheBob = 0x4000_0000_0002_5C3,
    JunkratSteelTrap = 0x4000_0000_0001_03B,
    JunkratConcussionMine = 0x4000_0000_0000_F9B,
    MeiIceWall = 0x4000_0000_0000_932,
    MeiBlizzard = 0x4000_0000_0000_946,
    WreckingBallMine = 0x4000_0000_0002_578,
    WidowmakerVenomMine = 0x4000_0000_0000_0AE,
    SoldierBioticField = 0x4000_0000_0000_68A,
    HazardJaggedWall = 0x4000_0000_0005_920,

    // Shields
    WinstonBarrier = 0x4000_0000_0000_1C3,
    OrisaBarrier = 0x4000_0000_0001_4A1,
    DominaBarrier = 0x4000_0000_0006_79F,
    RamattraBarrier = 0x4000_0000_0003_43F,
    ReinhardtBarrier = 0x4000_0000_0000_11A,
    BrigitteBarrier = 0x4000_0000_0002_284,
    SigmaBarrier = 0x4000_0000_0002_D25,
    ZaryaBarrierSelf = 0x4000_0000_0001_3F4,
    ZaryaBarrierOther = 0x4000_0000_0000_3DA,

    // Health packs
    HealthPackSmall = 0x4000_0000_0000_060,
    HealthPackLarge = 0x4000_0000_0000_05F,
    HealthPackMega = 0x4000_0000_0004_80A,

    // Projectiles
    TracerPulseBomb = 0x4000_0000_0000_045,
    AsheDynamite = 0x4000_0000_0002_533,
    AnaAntiHeal = 0x4000_0000_0001_426,
    AnaSleepDart = 0x4000_0000_0001_5E8,
    SigmaAccretion = 0x4000_0000_0001_8B7,
    BastionGrenade = 0x4000_0000_0003_F69,
    HanzoArrow = 0x4000_0000_0000_20B,
    HanzoStormArrow = 0x4000_0000_0002_70F,
    JunkratFrag = 0x4000_0000_0000_385,
    RoadhogHook = 0x4000_0000_0000_3F7,
    OrisaJavelin = 0x4000_0000_0004_147,
    GenjiShuriken = 0x4000_0000_0000_7CA,
    CassidyFlashbang = 0x4000_0000_0000_37D,
    VentureSeismic = 0x4000_0000_0004_D90,
    ZaryaGraviton = 0x4000_0000_0000_8CE, // #7767
}

impl PoolId {
    pub fn from_raw(raw: u64) -> Option<Self> {
        // Manual comparison instead of a giant match: no UB, no transmute.
        const ALL: &[PoolId] = &[
            PoolId::TorbTurret,
            PoolId::IllariPylon,
            PoolId::BaptisteImmortality,
            PoolId::LifeweaverPlatform,
            PoolId::SymmetraSentry,
            PoolId::SymmetraTeleportStart,
            PoolId::SymmetraTeleportEnd,
            PoolId::AsheBob,
            PoolId::JunkratSteelTrap,
            PoolId::JunkratConcussionMine,
            PoolId::MeiIceWall,
            PoolId::MeiBlizzard,
            PoolId::WreckingBallMine,
            PoolId::WidowmakerVenomMine,
            PoolId::SoldierBioticField,
            PoolId::HazardJaggedWall,
            PoolId::WinstonBarrier,
            PoolId::OrisaBarrier,
            PoolId::DominaBarrier,
            PoolId::RamattraBarrier,
            PoolId::ReinhardtBarrier,
            PoolId::BrigitteBarrier,
            PoolId::SigmaBarrier,
            PoolId::ZaryaBarrierSelf,
            PoolId::ZaryaBarrierOther,
            PoolId::HealthPackSmall,
            PoolId::HealthPackLarge,
            PoolId::HealthPackMega,
            PoolId::TracerPulseBomb,
            PoolId::AsheDynamite,
            PoolId::AnaAntiHeal,
            PoolId::AnaSleepDart,
            PoolId::SigmaAccretion,
            PoolId::BastionGrenade,
            PoolId::HanzoArrow,
            PoolId::HanzoStormArrow,
            PoolId::JunkratFrag,
            PoolId::RoadhogHook,
            PoolId::OrisaJavelin,
            PoolId::GenjiShuriken,
            PoolId::CassidyFlashbang,
            PoolId::VentureSeismic,
            PoolId::ZaryaGraviton,
        ];
        ALL.iter().copied().find(|id| *id as u64 == raw)
    }

    pub fn raw(self) -> u64 {
        self as u64
    }

    pub fn category(self) -> PoolCategory {
        use PoolId::*;
        match self {
            HealthPackSmall | HealthPackLarge | HealthPackMega => PoolCategory::HealthPack,
            TracerPulseBomb | AsheDynamite | AnaAntiHeal | AnaSleepDart | SigmaAccretion
            | BastionGrenade | HanzoArrow | HanzoStormArrow | JunkratFrag | RoadhogHook
            | OrisaJavelin | GenjiShuriken | CassidyFlashbang | VentureSeismic | ZaryaGraviton => {
                PoolCategory::Projectile
            }
            _ => PoolCategory::Deployable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolCategory {
    Deployable,
    Projectile,
    HealthPack,
}

// ─────────────────────────────────────────────────────────────
// Reading a PoolId from an entity
// ─────────────────────────────────────────────────────────────
pub fn read_pool_id<R: MemoryReader>(reader: &R, entity: u64) -> Result<Option<PoolId>, MemError> {
    if entity == 0 {
        return Ok(None);
    }

    let pool_ptr_raw: u64 = reader.read_t(entity + 0x30)?;
    let pool_ptr = pool_ptr_raw & !0x3F;
    if !(0x1_0000..=0x7FFF_FFFF_FFFF).contains(&pool_ptr) {
        return Ok(None);
    }

    let raw: u64 = reader.read_t(pool_ptr + 0x10)?;
    Ok(PoolId::from_raw(raw))
}

/// Per-entity PoolId cache (avoids re-reading in the ESP loop).
pub struct PoolIdCache {
    by_entity: HashMap<u64, Option<PoolId>>,
}

impl PoolIdCache {
    pub fn new() -> Self {
        Self {
            by_entity: HashMap::new(),
        }
    }

    pub fn get<R: MemoryReader>(
        &mut self,
        reader: &R,
        entity: u64,
    ) -> Result<Option<PoolId>, MemError> {
        if let Some(&cached) = self.by_entity.get(&entity) {
            return Ok(cached);
        }
        let id = read_pool_id(reader, entity)?;
        self.by_entity.insert(entity, id);
        Ok(id)
    }

    pub fn clear(&mut self) {
        self.by_entity.clear();
    }

    pub fn len(&self) -> usize {
        self.by_entity.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_entity.is_empty()
    }
}

impl Default for PoolIdCache {
    fn default() -> Self {
        Self::new()
    }
}

pub fn is_health_pack(id: PoolId) -> bool {
    matches!(id.category(), PoolCategory::HealthPack)
}
pub fn is_projectile(id: PoolId) -> bool {
    matches!(id.category(), PoolCategory::Projectile)
}
pub fn is_deployable(id: PoolId) -> bool {
    matches!(id.category(), PoolCategory::Deployable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMemory;

    #[test]
    fn all_ids_roundtrip() {
        for id in [
            PoolId::ReinhardtBarrier,
            PoolId::HealthPackMega,
            PoolId::ZaryaGraviton,
        ] {
            assert_eq!(PoolId::from_raw(id.raw()), Some(id));
        }
        assert_eq!(PoolId::from_raw(1), None);
    }

    #[test]
    fn categories() {
        assert_eq!(PoolId::HealthPackSmall.category(), PoolCategory::HealthPack);
        assert_eq!(PoolId::HanzoArrow.category(), PoolCategory::Projectile);
        assert_eq!(PoolId::TorbTurret.category(), PoolCategory::Deployable);
    }

    #[test]
    fn reads_pool_pointer_with_alignment_mask() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let ent = mem.alloc(0x200);
        let pool = mem.alloc_aligned(0x100, 0x40);
        // Low 6 bits of the pointer are used as a tag; they must be masked off.
        mem.poke_t::<u64>(ent + 0x30, pool | 0x2A);
        mem.poke_t::<u64>(pool + 0x10, PoolId::ReinhardtBarrier.raw());
        assert_eq!(
            read_pool_id(&mem, ent).unwrap(),
            Some(PoolId::ReinhardtBarrier)
        );
    }

    #[test]
    fn invalid_pool_pointer_is_none() {
        let mem = MockMemory::new(0x1_0000_0000, 0x4000);
        let ent = mem.alloc(0x200);
        mem.poke_t::<u64>(ent + 0x30, 0x20);
        assert_eq!(read_pool_id(&mem, ent).unwrap(), None);
    }
}
