//! Match state via singletons (#7563, #6857, #7039).
//!
//! `GlobalAdmin + 0x160` holds an encrypted pointer to the singleton table;
//! index `0x30` is `MapData`, which points at the map record with map id, mode
//! id, playlist id and `max_team_size` (5v5 vs 6v6).

use crate::reader::{MemError, MemoryReader};

pub mod singleton {
    pub const MAP_DATA: u8 = 0x30;
    /// `map_data + MAP_RECORD_OFF` -> map record.
    pub const MAP_RECORD_OFF: u32 = 0x180;
    pub const MAP_ID_OFF: u32 = 0x18;
    pub const MODE_ID_OFF: u32 = 0x20;
    pub const MAX_TEAM_SIZE_OFF: u32 = 0x28;
    pub const PLAYLIST_ID_OFF: u32 = 0x30;
}

// ─────────────────────────────────────────────────────────────
// Maps and modes
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GameMap {
    Practice,
    Hanaoka,
    ThroneOfAnubis,
    AntarcticPeninsula,
    Busan,
    Ilios,
    LijiangTower,
    Nepal,
    Oasis,
    Samoa,
    CircuitRoyal,
    Dorado,
    Havana,
    Junkertown,
    Rialto,
    Route66,
    ShambaliMonastery,
    WatchpointGibraltar,
    Aatlis,
    NewJunkCity,
    Suravasa,
    BlizzardWorld,
    Eichenwalde,
    Hollywood,
    KingsRow,
    Midtown,
    Numbani,
    Paraiso,
    Esperanca,
    NewQueenStreet,
    Colosseo,
    Runasapi,
    NeonJunction,
}

impl GameMap {
    pub fn from_id(id: u64) -> Option<Self> {
        Some(match id {
            0x8000_0000_0000_688 => Self::Practice,
            0x8000_0000_0001_157 => Self::Hanaoka,
            0x8000_0000_0001_160 => Self::ThroneOfAnubis,
            0x8000_0000_0000_CF2 => Self::AntarcticPeninsula,
            0x8000_0000_0000_7E2 => Self::Busan,
            0x8000_0000_0000_66D => Self::Ilios,
            0x8000_0000_0000_662 => Self::LijiangTower,
            0x8000_0000_0000_4B7 => Self::Nepal,
            0x8000_0000_0000_69E => Self::Oasis,
            0x8000_0000_0000_EC0 => Self::Samoa,
            0x8000_0000_0000_827 => Self::CircuitRoyal,
            0x8000_0000_0000_2C3 => Self::Dorado,
            0x8000_0000_0000_A44 => Self::Havana,
            0x8000_0000_0000_756 => Self::Junkertown,
            0x8000_0000_0000_871 => Self::Rialto,
            0x8000_0000_0000_5BB => Self::Route66,
            0x8000_0000_0000_C85 => Self::ShambaliMonastery,
            0x8000_0000_0000_184 => Self::WatchpointGibraltar,
            0x8000_0000_0000_F35 => Self::Aatlis,
            0x8000_0000_0000_E13 => Self::NewJunkCity,
            0x8000_0000_0000_D3E => Self::Suravasa,
            0x8000_0000_0000_75E => Self::BlizzardWorld,
            0x8000_0000_0000_68D => Self::Eichenwalde,
            0x8000_0000_0000_2AF => Self::Hollywood,
            0x8000_0000_0000_0D4 => Self::KingsRow,
            0x8000_0000_0000_B4C => Self::Midtown,
            0x8000_0000_0000_1D4 => Self::Numbani,
            0x8000_0000_0000_938 => Self::Paraiso,
            0x8000_0000_0000_D53 => Self::Esperanca,
            0x8000_0000_0000_AEB => Self::NewQueenStreet,
            0x8000_0000_0000_B34 => Self::Colosseo,
            0x8000_0000_0000_EB2 => Self::Runasapi,
            0x8000_0000_0001_02C => Self::NeonJunction,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameMode {
    PracticeRange,
    PracticeStadium,
    Hybrid,
    Flashpoint,
    Escort,
    Control,
    Clash,
    Assault,
    Push,
    Clash6v6,
    Control6v6,
    Escort6v6,
    Flashpoint6v6,
    Hybrid6v6,
    Push6v6,
    Deathmatch,
    TeamDeathmatch,
    Skirmish,
}

impl GameMode {
    pub fn from_id(id: u64) -> Option<Self> {
        Some(match id {
            0x2300_0000_0000_05A => Self::PracticeRange,
            0x2300_0000_0000_143 => Self::PracticeStadium,
            0x2300_0000_0000_016 => Self::Hybrid,
            0x2300_0000_0000_06D => Self::Flashpoint,
            0x2300_0000_0000_015 => Self::Escort,
            0x2300_0000_0000_017 => Self::Control,
            0x2300_0000_0000_0E0 => Self::Clash,
            0x2300_0000_0000_014 => Self::Assault,
            0x2300_0000_0000_040 => Self::Push,
            0x2300_0000_0000_125 => Self::Clash6v6,
            0x2300_0000_0000_124 => Self::Control6v6,
            0x2300_0000_0000_128 => Self::Escort6v6,
            0x2300_0000_0000_126 => Self::Flashpoint6v6,
            0x2300_0000_0000_127 => Self::Hybrid6v6,
            0x2300_0000_0000_129 => Self::Push6v6,
            0x2300_0000_0000_01E => Self::Deathmatch,
            0x2300_0000_0000_01D => Self::TeamDeathmatch,
            0x2300_0000_0000_010 => Self::Skirmish,
            _ => return None,
        })
    }

    pub fn is_6v6(&self) -> bool {
        matches!(
            self,
            Self::Clash6v6
                | Self::Control6v6
                | Self::Escort6v6
                | Self::Flashpoint6v6
                | Self::Hybrid6v6
                | Self::Push6v6
        )
    }
}

// ─────────────────────────────────────────────────────────────
// Match state
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchState {
    pub map_id: Option<u64>,
    pub mode_id: Option<u64>,
    pub max_team_size: Option<u32>,
    pub playlist_id: Option<u64>,
    pub map: Option<GameMap>,
    pub mode: Option<GameMode>,
}

impl MatchState {
    pub fn team_size_label(&self) -> &'static str {
        match self.max_team_size {
            Some(5) => "5v5",
            Some(6) => "6v6",
            _ => "?",
        }
    }

    pub fn is_mystery_heroes(&self) -> bool {
        self.mode == Some(GameMode::Hybrid6v6) && self.max_team_size == Some(6)
    }
}

// ─────────────────────────────────────────────────────────────
// Singleton decryption (2.25 chain, #7729)
// ─────────────────────────────────────────────────────────────
pub fn decrypt_singleton_list<R: MemoryReader>(
    reader: &R,
    global_admin: u64,
) -> Result<u64, MemError> {
    if global_admin == 0 {
        return Ok(0);
    }
    let v: u64 = reader.read_t(global_admin + 0x160)?;
    if v == 0 {
        return Ok(0);
    }
    // 2.25: +0x3CF11946BA169D9C, ror 47, ^0xB8FF652355B21667,
    //       -0x70DF847C514208B1
    let mut v = v.wrapping_add(0x3CF1_1946_BA16_9D9C);
    v = v.rotate_right(47);
    v ^= 0xB8FF_6523_55B2_1667;
    v = v.wrapping_sub(0x70DF_847C_5142_08B1);
    Ok(v)
}

pub fn get_singleton<R: MemoryReader>(
    reader: &R,
    global_admin: u64,
    index: u8,
) -> Result<u64, MemError> {
    let list = decrypt_singleton_list(reader, global_admin)?;
    if list == 0 {
        return Ok(0);
    }
    reader.read_t(list + (index as u64) * 8)
}

/// Reads the whole `MatchState` from `GlobalAdmin`.
pub fn read_match_state<R: MemoryReader>(
    reader: &R,
    global_admin: u64,
) -> Result<MatchState, MemError> {
    let mut state = MatchState::default();

    let map_data = get_singleton(reader, global_admin, singleton::MAP_DATA)?;
    if map_data == 0 {
        return Ok(state);
    }

    let map_record: u64 = reader.read_t(map_data + singleton::MAP_RECORD_OFF as u64)?;
    if map_record == 0 {
        return Ok(state);
    }

    // Map ids are 64-bit GUIDs (`0x8000_...`), not small indices: masking
    // them would make GameMap::from_id miss every map.
    let map_id = reader.read_t::<u64>(map_record + singleton::MAP_ID_OFF as u64)?;
    let mode_id: u64 = reader.read_t(map_record + singleton::MODE_ID_OFF as u64)?;
    let max_team: u32 = reader.read_t(map_record + singleton::MAX_TEAM_SIZE_OFF as u64)?;
    let playlist: u64 = reader.read_t(map_record + singleton::PLAYLIST_ID_OFF as u64)?;

    state.map_id = Some(map_id);
    state.mode_id = Some(mode_id);
    state.max_team_size = Some(max_team);
    state.playlist_id = Some(playlist);
    state.map = GameMap::from_id(map_id);
    state.mode = GameMode::from_id(mode_id);

    Ok(state)
}

// ─────────────────────────────────────────────────────────────
// Client state (menu / playing / spectating)
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Menu = 1,
    Playing = 2,
    Spectating = 3,
}

pub fn read_client_state<R: MemoryReader>(
    reader: &R,
    client_game: u64,
) -> Result<Option<ClientState>, MemError> {
    if client_game == 0 {
        return Ok(None);
    }
    let v: u32 = reader.read_t(client_game + 0x50)?;
    Ok(match v {
        1 => Some(ClientState::Menu),
        2 => Some(ClientState::Playing),
        3 => Some(ClientState::Spectating),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_parse() {
        assert_eq!(GameMap::from_id(0x8000_0000_0000_66D), Some(GameMap::Ilios));
        assert_eq!(GameMap::from_id(1), None);
    }

    #[test]
    fn modes_and_team_sizes() {
        assert_eq!(
            GameMode::from_id(0x2300_0000_0000_017),
            Some(GameMode::Control)
        );
        assert!(GameMode::from_id(0x2300_0000_0000_124).unwrap().is_6v6());
        assert!(!GameMode::from_id(0x2300_0000_0000_017).unwrap().is_6v6());

        let s = MatchState {
            max_team_size: Some(6),
            ..Default::default()
        };
        assert_eq!(s.team_size_label(), "6v6");
    }

    #[test]
    fn singleton_chain_is_deterministic() {
        let mem = crate::mock::MockMemory::new(0x1_0000_0000, 0x1000);
        let ga = mem.alloc(0x200);
        mem.poke_t::<u64>(ga + 0x160, 0xDEAD_BEEF);
        let a = decrypt_singleton_list(&mem, ga).unwrap();
        let b = decrypt_singleton_list(&mem, ga).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, 0);
        // Zero global admin is handled without touching memory.
        assert_eq!(decrypt_singleton_list(&mem, 0).unwrap(), 0);
    }
}
