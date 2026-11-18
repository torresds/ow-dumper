//! Component decryption for 2.25.0.0.154088.
//!
//! ```text
//! key  = ru64(ru64(base + 0x3CA3558) + 0x32)
//! bkey = ru8(base + 0x3972A3B)
//!
//! v += 0x71BB63C5EAF78BAF
//! v  = ror64(v, 13)
//! v += 0xE855E0A80EBF17A4
//! v ^= bkey
//! v += 0xC09FFEDCBD53E5FD
//! v ^= 0xC30428F894B27FE8
//! v += 0x6EAA12A7C85CB2C1
//! v ^= key
//! v ^= 0x1E1BD7260A5582DC
//! ```
//!
//! Visibility is *not* encrypted on this build: the bit `0x4` of the raw
//! `u64` at `vis + 0x98` is the answer (#7729, #7766, #7777). Outline is
//! encrypted with a keyless chain in [`crate::outline`].

use crate::offsets::{comp, entity, fields};
use crate::reader::{MemError, MemoryReader};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PatchKeys {
    pub component_qword: u64,
    pub component_byte: u8,
}

impl PatchKeys {
    pub fn is_valid(&self) -> bool {
        self.component_qword != 0 || self.component_byte != 0
    }
}

/// Walks bitmap/index/table and returns the encrypted component pointer.
pub fn component_slot<R: MemoryReader>(
    reader: &R,
    entity: u64,
    cid: u8,
) -> Result<Option<u64>, MemError> {
    let group = (cid >> 6) as u32;
    if group >= entity::BITMAP_GROUPS {
        return Ok(None);
    }

    let bit = 1u64 << (cid & 0x3F);
    let bitmap: u64 = reader.read_t(entity + entity::COMPONENT_BITMAP as u64 + group as u64 * 8)?;
    if bitmap & bit == 0 {
        return Ok(None);
    }

    let index_byte: u8 = reader.read_t(entity + entity::COMPONENT_INDEX as u64 + group as u64)?;
    let prefix = (bitmap & (bit - 1)).count_ones() as u64;
    let slot = index_byte as u64 + prefix;

    let table: u64 = reader.read_t(entity + entity::COMPONENT_TABLE as u64)?;
    if table == 0 {
        return Ok(None);
    }
    let enc: u64 = reader.read_t(table + slot * 8)?;
    Ok((enc != 0).then_some(enc))
}

/// Cheap presence check for a component id (bitmap only).
pub fn has_component<R: MemoryReader>(reader: &R, entity: u64, cid: u8) -> Result<bool, MemError> {
    let group = (cid >> 6) as u32;
    if group >= entity::BITMAP_GROUPS {
        return Ok(false);
    }
    let bitmap: u64 = reader.read_t(entity + entity::COMPONENT_BITMAP as u64 + group as u64 * 8)?;
    Ok(bitmap & (1u64 << (cid & 0x3F)) != 0)
}

pub trait Decryptor: Send + Sync {
    fn decrypt_component(&self, entity: u64, cid: u8) -> Result<u64, MemError>;

    /// Raw visibility bit for a VISIBILITY component pointer.
    fn is_visible(&self, _vis_comp: u64) -> Result<bool, MemError> {
        Ok(true)
    }

    /// Snapshot of the loaded keys (diagnostics / UI).
    fn keys(&self) -> PatchKeys {
        PatchKeys::default()
    }
}

/// 2.25 component chain.
pub fn decrypt_component_2_25(enc: u64, keys: &PatchKeys) -> u64 {
    let mut v = enc;
    v = v.wrapping_add(0x71BB_63C5_EAF7_8BAF);
    v = v.rotate_right(13);
    v = v.wrapping_add(0xE855_E0A8_0EBF_17A4);
    v ^= keys.component_byte as u64;
    v = v.wrapping_add(0xC09F_FEDC_BD53_E5FD);
    v ^= 0xC304_28F8_94B2_7FE8;
    v = v.wrapping_add(0x6EAA_12A7_C85C_B2C1);
    v ^= keys.component_qword;
    v ^= 0x1E1B_D726_0A55_82DC;
    v
}

/// Compatibility alias used by older snippets.
pub use decrypt_component_2_25 as decrypt_2025_0;

/// Reads the raw visibility word and applies the 2.25 bit test.
pub fn visibility_from_raw(raw: u64) -> bool {
    raw & fields::VIS_VISIBLE_BIT != 0
}

// ─────────────────────────────────────────────────────────────
// Generic implementation
// ─────────────────────────────────────────────────────────────
pub struct DecryptorImpl<R, K, F>
where
    R: MemoryReader,
    K: Fn(&R) -> PatchKeys + Send + Sync,
    F: Fn(u64, &PatchKeys) -> u64 + Send + Sync,
{
    reader: R,
    key_provider: K,
    decrypt_fn: F,
}

impl<R, K, F> DecryptorImpl<R, K, F>
where
    R: MemoryReader,
    K: Fn(&R) -> PatchKeys + Send + Sync,
    F: Fn(u64, &PatchKeys) -> u64 + Send + Sync,
{
    pub fn new(reader: R, key_provider: K, decrypt_fn: F) -> Self {
        Self {
            reader,
            key_provider,
            decrypt_fn,
        }
    }

    pub fn reader(&self) -> &R {
        &self.reader
    }
}

impl<R, K, F> Decryptor for DecryptorImpl<R, K, F>
where
    R: MemoryReader,
    K: Fn(&R) -> PatchKeys + Send + Sync,
    F: Fn(u64, &PatchKeys) -> u64 + Send + Sync,
{
    fn decrypt_component(&self, entity: u64, cid: u8) -> Result<u64, MemError> {
        let Some(enc) = component_slot(&self.reader, entity, cid)? else {
            return Ok(0);
        };
        let keys = (self.key_provider)(&self.reader);
        Ok((self.decrypt_fn)(enc, &keys))
    }

    fn is_visible(&self, vis_comp: u64) -> Result<bool, MemError> {
        if vis_comp == 0 {
            return Ok(true);
        }
        let raw: u64 = self.reader.read_t(vis_comp + fields::VIS_FLAGS as u64)?;
        Ok(visibility_from_raw(raw))
    }

    fn keys(&self) -> PatchKeys {
        (self.key_provider)(&self.reader)
    }
}

/// Decryptor for the mock world: the table already stores the address, and
/// the visibility word is a plain `0x4`/`0` flag.
pub struct IdentityDecryptor<R> {
    reader: R,
}

impl<R: MemoryReader> IdentityDecryptor<R> {
    pub fn new(reader: R) -> Self {
        Self { reader }
    }
}

impl<R: MemoryReader> Decryptor for IdentityDecryptor<R> {
    fn decrypt_component(&self, entity: u64, cid: u8) -> Result<u64, MemError> {
        Ok(component_slot(&self.reader, entity, cid)?.unwrap_or(0))
    }

    fn is_visible(&self, vis_comp: u64) -> Result<bool, MemError> {
        if vis_comp == 0 {
            return Ok(true);
        }
        let raw: u64 = self.reader.read_t(vis_comp + fields::VIS_FLAGS as u64)?;
        Ok(visibility_from_raw(raw))
    }
}

pub fn identity_decryptor<R: MemoryReader>(reader: R) -> IdentityDecryptor<R> {
    IdentityDecryptor::new(reader)
}

pub struct NullDecryptor;

impl Decryptor for NullDecryptor {
    fn decrypt_component(&self, _entity: u64, _cid: u8) -> Result<u64, MemError> {
        Ok(0)
    }
}

pub fn is_known_component(cid: u8) -> bool {
    matches!(
        cid,
        comp::MODEL
            | comp::TEAM
            | comp::ROTATION
            | comp::LINK
            | comp::VISIBILITY
            | comp::SKILL
            | comp::HEALTH
            | comp::CONTROLLER
            | comp::HERO
            | comp::OUTLINE
            | comp::ABILITY
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> PatchKeys {
        PatchKeys {
            component_qword: 0x1122_3344_5566_7788,
            component_byte: 0xA5,
        }
    }

    #[test]
    fn chain_is_deterministic() {
        let k = keys();
        let a = decrypt_component_2_25(0x1234_5678_9ABC_DEF0, &k);
        let b = decrypt_component_2_25(0x1234_5678_9ABC_DEF0, &k);
        assert_eq!(a, b);
        assert_ne!(a, 0);
    }

    #[test]
    fn chain_depends_on_both_keys() {
        let k = keys();
        let enc = 0x0BAD_F00D_1234_5678;
        let other_byte = PatchKeys {
            component_byte: 1,
            ..k
        };
        let other_key = PatchKeys {
            component_qword: u64::MAX,
            ..k
        };
        assert_ne!(
            decrypt_component_2_25(enc, &k),
            decrypt_component_2_25(enc, &other_byte)
        );
        assert_ne!(
            decrypt_component_2_25(enc, &k),
            decrypt_component_2_25(enc, &other_key)
        );
    }

    #[test]
    fn visibility_bit() {
        assert!(visibility_from_raw(0x4));
        assert!(visibility_from_raw(0x5));
        assert!(!visibility_from_raw(0x0));
        assert!(!visibility_from_raw(0x80));
    }

    #[test]
    fn known_components() {
        assert!(is_known_component(comp::LINK));
        assert!(is_known_component(comp::HEALTH));
        assert!(!is_known_component(0x00));
    }

    #[test]
    fn null_decryptor_is_inert() {
        assert_eq!(
            NullDecryptor
                .decrypt_component(0x1000, comp::HEALTH)
                .unwrap(),
            0
        );
        assert!(NullDecryptor.is_visible(0x1000).unwrap());
    }
}
