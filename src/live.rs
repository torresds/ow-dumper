//! Live layout discovery + component-key brute force for 2.25.1.

use ow_core::offsets::is_valid_ptr;
use ow_core::reader::MemoryReader;
use ow_core::win::WindowsProcess;

pub const ENTITY_GLOBAL_RVA: u64 = 0x3A4E998;
pub const ENTITY_SLOTS_OFF: u64 = 0xD40;
pub const ENTITY_COUNT_OFF: u64 = 0xD38;
pub const ENTITY_BITMAP: u64 = 0x110;
pub const ENTITY_INDEX: u64 = 0x130;
pub const ENTITY_TABLE: u64 = 0x80;
pub const ENTITY_UID: u64 = 0x138;

#[derive(Debug, Clone)]
pub struct LiveEntity {
    pub base: u64,
    pub slots: u64,
    pub count: u32,
    pub capacity: u32,
    pub entities: Vec<u64>,
}

pub fn read_entity_list(process: &WindowsProcess, base: u64, limit: usize) -> Option<LiveEntity> {
    let global = process.read_t::<u64>(base + ENTITY_GLOBAL_RVA).ok()?;
    if !is_valid_ptr(global) {
        return None;
    }
    let slots = global + ENTITY_SLOTS_OFF;
    let count = process.read_t::<u32>(slots.wrapping_sub(8)).ok()?;
    let capacity = process
        .read_t::<u32>(slots.wrapping_sub(4))
        .ok()
        .filter(|c| *c < 1_000_000)
        .unwrap_or(0);
    if count == 0 || count > 100_000 {
        return None;
    }
    let n = (count as usize).min(limit);
    let mut buf = vec![0u8; n * 0x10];
    process.read(slots, &mut buf).ok()?;
    let mut entities = Vec::new();
    for i in 0..n {
        let o = i * 0x10;
        let ent = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        let marker = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
        if marker == -1 && is_valid_ptr(ent) && ent & 0x7 == 0 {
            entities.push(ent);
        }
    }
    Some(LiveEntity {
        base: global,
        slots,
        count,
        capacity,
        entities,
    })
}

/// Encrypted component table entries for the first entity with a non-empty bitmap.
pub fn component_entries(process: &WindowsProcess, entities: &[u64]) -> Vec<(u8, u64)> {
    let mut best: Option<(u64, [u64; 3], u32)> = None;
    for ent in entities {
        let Ok(bitmap) = process.read_t::<[u64; 3]>(*ent + ENTITY_BITMAP) else {
            continue;
        };
        let pop = bitmap.iter().map(|b| b.count_ones()).sum::<u32>();
        if pop == 0 {
            continue;
        }
        if best.as_ref().is_none_or(|(_, _, p)| pop > *p) {
            best = Some((*ent, bitmap, pop));
        }
    }
    let Some((ent, bitmap, _)) = best else {
        return Vec::new();
    };
    let Ok(index) = process.read_t::<[u8; 3]>(ent + ENTITY_INDEX) else {
        return Vec::new();
    };
    let Ok(table) = process.read_t::<u64>(ent + ENTITY_TABLE) else {
        return Vec::new();
    };
    if !is_valid_ptr(table) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for g in 0..3usize {
        let mut bits = bitmap[g];
        while bits != 0 {
            let bit = bits.trailing_zeros() as u8;
            bits &= bits - 1;
            let cid = (g as u8) * 64 + bit;
            let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
            let prefix = (bitmap[g] & lower).count_ones() as u64;
            let slot = index[g] as u64 + prefix;
            if let Ok(enc) = process.read_t::<u64>(table + slot * 8) {
                if enc != 0 {
                    out.push((cid, enc));
                }
            }
            if out.len() >= 32 {
                return out;
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct KeyHit {
    pub key: u64,
    pub key_rva: u64,
    pub variant: usize,
    pub plain: Vec<u64>,
}

const C1: u64 = 0x0613_65BA_9261_3D6E;
const C2: u64 = 0x0DE3_42D5_317F_56B5;
const BYTE_KEY: u8 = 0xF2;

fn valid_target(x: u64) -> bool {
    is_valid_ptr(x) && x & 0xF == 0
}

fn decrypt(enc: u64, key: u64, variant: usize) -> u64 {
    let mut x = match variant {
        0 => enc.rotate_left(31),
        1 => enc.rotate_left(33),
        2 => (enc >> 33) | (enc << 31),
        3 => (enc >> 31) | (enc << 33),
        4 => enc,
        _ => enc.rotate_right(3),
    };
    x ^= key;
    x = x.wrapping_add(C1);
    x ^= BYTE_KEY as u64;
    x = x.rotate_right(3);
    x ^= C2;
    x
}

/// Brute-forces the key qword over every qword in readable data. The correct
/// key must decode every encrypted entry to a readable heap pointer.
pub fn brute_key(entries: &[(u8, u64)], candidates: &[(u64, u64)], variants: usize) -> Vec<KeyHit> {
    if entries.len() < 3 {
        return Vec::new();
    }
    let probe: Vec<u64> = entries.iter().take(8).map(|(_, e)| *e).collect();
    let mut hits = Vec::new();
    for (key, rva) in candidates {
        for variant in 0..variants {
            let mut plain = Vec::with_capacity(probe.len());
            let mut ok = true;
            for enc in &probe {
                let p = decrypt(*enc, *key, variant);
                if !valid_target(p) {
                    ok = false;
                    break;
                }
                plain.push(p);
            }
            if ok {
                hits.push(KeyHit {
                    key: *key,
                    key_rva: *rva,
                    variant,
                    plain,
                });
                if hits.len() > 32 {
                    return hits;
                }
            }
        }
    }
    hits
}

/// Applies the reconstructed chain. `variant` selects rotate/sign/helper
/// hypotheses; `key_off` is only used by callers that read the key object.
pub fn chain(enc: u64, key: u64, byte: u8, variant: usize) -> u64 {
    let mut x = match variant {
        0 | 1 | 2 | 3 => enc.rotate_left(31),
        4 => enc.rotate_left(33),
        5 => enc.rotate_right(33),
        _ => enc,
    };
    match variant {
        1 => x = x.wrapping_add(key),
        2 => x ^= key.rotate_left(13),
        _ => x ^= key,
    }
    x = x.wrapping_add(C1);
    if variant != 3 {
        x ^= byte as u64;
    }
    x = x.rotate_right(3);
    if variant != 1 && variant != 4 {
        x ^= C2;
    }
    x
}

/// Reads the global key object and returns candidate key qwords at the known
/// offsets (`+0x2C` from the getter) plus the old `+0x32`.
pub fn read_key_candidates(process: &WindowsProcess, base: u64) -> Vec<(u64, u64, u64)> {
    let mut out = Vec::new();
    let Ok(keyobj) = process.read_t::<u64>(base + 0x3BB1F98) else {
        return out;
    };
    if !is_valid_ptr(keyobj) {
        return out;
    }
    for off in [0x2Cu64, 0x32, 0x30, 0x28] {
        if let Ok(key) = process.read_t::<u64>(keyobj + off) {
            out.push((key, keyobj + off, off));
        }
    }
    out
}
