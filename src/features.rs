//! Live inspection of outline/glow components and the FOV value.
//!
//! The dumper is primarily a discovery tool; this module turns the discovered
//! entity/decrypt chain into something useful: it finds every entity that has
//! an OUTLINE component, dumps the raw fields around the border/colour block
//! and can enable/disable outlines through WPM.
//!
//! Current build under test: 2.25.1.0.155284. The constants below are the ones
//! validated live by `--game`/`--features`; update them when the patch moves.

use anyhow::Result;
use ow_core::offsets::is_valid_ptr;
use ow_core::outline::{encrypt_outline, OutlineType};
use ow_core::offsets::patch_2_25_1;
use ow_core::win::WindowsProcess;
use ow_core::{MemoryReader, MemoryWriter};

pub const ENTITY_GLOBAL_RVA: u64 = 0x3A4E998;
pub const ENTITY_CAPACITY_RVA: u64 = 0x3A4E984;
pub const ENTITY_COUNT_RVA: u64 = 0x3A4E988;
pub const ENTITY_STRIDE: u64 = 0x10;
pub const ENTITY_TABLE: u64 = 0x80;
pub const ENTITY_BITMAP: u64 = 0x110;
pub const ENTITY_INDEX: u64 = 0x130;
pub const ENTITY_UID: u64 = 0x138;

pub const KEY_PTR_RVA: u64 = 0x3BB1F98;
pub const KEY_OFF: u64 = 0x2C;
pub const BYTE_KEY_RVA: u64 = 0x387E182;
pub const HELPER_RVA: u64 = 0x5456F0;

pub const COMP_HEALTH: u8 = 0x3A;
pub const COMP_OUTLINE: u8 = 0x5A;

/// Candidate offsets inside the OUTLINE component (2.25.0 era).
pub const OUTLINE_BORDER_FLAG: u64 = 0x58;
pub const OUTLINE_COLOR_PTR: u64 = 0xF0;
pub const OUTLINE_COLOR_PRIMARY: u64 = 0x110;
pub const OUTLINE_COLOR_SECONDARY: u64 = 0x124;
pub const OUTLINE_COLOR_ENABLED: u64 = 0x114;
pub const OUTLINE_THICKNESS: u64 = 0x130;

pub struct Ctx<'a> {
    pub process: &'a WindowsProcess,
    pub base: u64,
    pub key: u64,
    pub byte: u8,
    pub helper: u64,
    pub entities: Vec<(u32, u64)>,
}

impl<'a> Ctx<'a> {
    pub fn new(process: &'a WindowsProcess, base: u64) -> Self {
        let keyobj = process.read_t::<u64>(base + KEY_PTR_RVA).unwrap_or(0);
        let key = if is_valid_ptr(keyobj) {
            process.read_t::<u64>(keyobj + KEY_OFF).unwrap_or(0)
        } else {
            0
        };
        let byte = process.read_t::<u8>(base + BYTE_KEY_RVA).unwrap_or(0);
        // `mov rax, imm64` at HELPER_RVA; immediate starts at +2.
        let helper = process.read_t::<u64>(base + HELPER_RVA + 2).unwrap_or(0);
        let mut ctx = Self { process, base, key, byte, helper, entities: Vec::new() };
        ctx.entities = ctx.read_entities();
        ctx
    }

    fn read_entities(&self) -> Vec<(u32, u64)> {
        let capacity = self
            .process
            .read_t::<u32>(self.base + ENTITY_CAPACITY_RVA)
            .unwrap_or(0)
            .min(0x4000);
        let count = self
            .process
            .read_t::<u32>(self.base + ENTITY_COUNT_RVA)
            .unwrap_or(0)
            .min(capacity);
        if count == 0 {
            return Vec::new();
        }
        let slots = self
            .process
            .read_t::<u64>(self.base + ENTITY_GLOBAL_RVA)
            .unwrap_or(0);
        if !is_valid_ptr(slots) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for i in 0..count as u64 {
            let slot = slots + i * ENTITY_STRIDE;
            let marker = self.process.read_t::<i32>(slot + 0x0C).unwrap_or(0);
            if marker != -1 {
                continue;
            }
            let ent = self.process.read_t::<u64>(slot).unwrap_or(0);
            if !is_valid_ptr(ent) || ent & 7 != 0 {
                continue;
            }
            let uid = self.process.read_t::<u32>(ent + ENTITY_UID).unwrap_or(0);
            if uid == 0 || !seen.insert(uid) {
                continue;
            }
            out.push((uid, ent));
        }
        out
    }

    pub fn component(&self, entity: u64, cid: u8) -> Option<u64> {
        let bitmap = self
            .process
            .read_t::<[u64; 3]>(entity + ENTITY_BITMAP)
            .ok()?;
        let g = (cid / 64) as usize;
        let bit = cid % 64;
        if bitmap[g] & (1u64 << bit) == 0 {
            return None;
        }
        let index = self
            .process
            .read_t::<[u8; 3]>(entity + ENTITY_INDEX)
            .ok()?;
        let table = self.process.read_t::<u64>(entity + ENTITY_TABLE).ok()?;
        if !is_valid_ptr(table) {
            return None;
        }
        let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
        let prefix = (bitmap[g] & lower).count_ones() as u64;
        let slot = index[g] as u64 + prefix;
        let enc = self.process.read_t::<u64>(table + slot * 8).ok()?;
        if enc == 0 {
            return None;
        }
        let plain = patch_2_25_1::decrypt_component(enc, self.key, self.byte, self.helper);
        (is_valid_ptr(plain) && plain & 0xF == 0).then_some(plain)
    }

    pub fn is_live_entity(&self, entity: u64) -> bool {
        self.component(entity, 0x01).is_some() || self.component(entity, 0x03).is_some()
    }

    pub fn has_bitmap_bit(&self, entity: u64, cid: u8) -> bool {
        self.process
            .read_t::<[u64; 3]>(entity + ENTITY_BITMAP)
            .map(|b| b[(cid / 64) as usize] & (1u64 << (cid % 64)) != 0)
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OutlineSample {
    pub uid: u32,
    pub entity: u64,
    pub comp: u64,
    pub flag: u64,
    pub color_ptr: u64,
    pub color_primary: u32,
    pub color_secondary: u32,
    pub color_enabled: u8,
    pub thickness: f32,
}

pub fn outline_samples(ctx: &Ctx<'_>, limit: usize) -> Vec<OutlineSample> {
    let mut out = Vec::new();
    for (uid, ent) in &ctx.entities {
        if out.len() >= limit {
            break;
        }
        if !ctx.has_bitmap_bit(*ent, COMP_OUTLINE) || !ctx.is_live_entity(*ent) {
            continue;
        }
        let Some(comp) = ctx.component(*ent, COMP_OUTLINE) else {
            continue;
        };
        let p = ctx.process;
        let flag = p.read_t::<u64>(comp + OUTLINE_BORDER_FLAG).unwrap_or(0);
        let color_ptr = p.read_t::<u64>(comp + OUTLINE_COLOR_PTR).unwrap_or(0);
        let color_primary = p.read_t::<u32>(comp + OUTLINE_COLOR_PRIMARY).unwrap_or(0);
        let color_secondary = p.read_t::<u32>(comp + OUTLINE_COLOR_SECONDARY).unwrap_or(0);
        let color_enabled = p.read_t::<u8>(comp + OUTLINE_COLOR_ENABLED).unwrap_or(0);
        let thickness = p.read_t::<f32>(comp + OUTLINE_THICKNESS).unwrap_or(0.0);
        out.push(OutlineSample {
            uid: *uid,
            entity: *ent,
            comp,
            flag,
            color_ptr,
            color_primary,
            color_secondary,
            color_enabled,
            thickness,
        });
    }
    out
}

fn try_chain(enc: u64, key: u64, byte: u8, helper: u64, rot: u32) -> u64 {
    let mut v = enc.rotate_left(rot);
    v ^= key;
    v = v.wrapping_add(0x0613_65BA_9261_3D6E);
    v ^= byte as u64;
    v = v.rotate_right(3);
    v = v.wrapping_add(helper);
    v ^ 0xDE34_2D53_17F5_6B5D
}

fn brute_chain(ctx: &Ctx<'_>) {
    let p = ctx.process;
    let mut samples: Vec<(u8, u64, u64)> = Vec::new();
    for (_, ent) in ctx.entities.iter().take(40) {
        let Ok(bitmap) = p.read_t::<[u64; 3]>(*ent + ENTITY_BITMAP) else {
            continue;
        };
        let Ok(index) = p.read_t::<[u8; 3]>(*ent + ENTITY_INDEX) else {
            continue;
        };
        let Ok(table) = p.read_t::<u64>(*ent + ENTITY_TABLE) else {
            continue;
        };
        if !is_valid_ptr(table) {
            continue;
        }
        let mut n = 0;
        for g in 0..3usize {
            let mut bits = bitmap[g];
            while bits != 0 && n < 6 {
                let bit = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                let cid = (g as u8) * 64 + bit;
                let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
                let prefix = (bitmap[g] & lower).count_ones() as u64;
                let slot = index[g] as u64 + prefix;
                if let Ok(enc) = p.read_t::<u64>(table + slot * 8) {
                    if enc != 0 {
                        samples.push((cid, enc, table));
                        n += 1;
                    }
                }
            }
        }
        if samples.len() >= 12 {
            break;
        }
    }
    println!("\n-- brute chain: {} samples --", samples.len());
    let keyobj = p.read_t::<u64>(ctx.base + KEY_PTR_RVA).unwrap_or(0);
    let mut keys: Vec<(u64, String)> = Vec::new();
    for (_, _, table) in samples.iter().take(4) {
        for off in [0x20u64, 0x28, 0x2C, 0x30, 0x38, 0x40] {
            if let Ok(k) = p.read_t::<u64>(table + off) {
                keys.push((k, format!("table+{off:#x}")));
            }
        }
    }
    for off in [0x20u64, 0x28, 0x2C, 0x30, 0x38, 0x40] {
        if let Ok(k) = p.read_t::<u64>(keyobj + off) {
            keys.push((k, format!("keyobj+{off:#x}")));
        }
    }
    keys.push((0, "zero".into()));
    keys.sort_by_key(|k| k.0);
    keys.dedup_by_key(|k| k.0);

    for rot in 1..64u32 {
        for (key, name) in &keys {
            for helper in [ctx.helper, 0] {
                let mut ok = 0usize;
                let mut ids_ok = 0usize;
                for (cid, enc, _) in &samples {
                    let plain = try_chain(*enc, *key, ctx.byte, helper, rot);
                    if is_valid_ptr(plain) && plain & 0xF == 0 {
                        ok += 1;
                        if p.read_t::<u8>(plain + 0x10)
                            .map(|id| id == *cid)
                            .unwrap_or(false)
                        {
                            ids_ok += 1;
                        }
                    }
                }
                if ids_ok >= 2 || ok >= samples.len().saturating_sub(1) {
                    println!(
                        "HIT rot={rot} key={key:#018x} ({name}) helper={helper:#x} valid={ok}/{} id_ok={ids_ok}",
                        samples.len()
                    );
                    for (cid, enc, _) in samples.iter().take(8) {
                        let plain = try_chain(*enc, *key, ctx.byte, helper, rot);
                        let id = p.read_t::<u8>(plain + 0x10).unwrap_or(0);
                        println!("   cid={cid:#04x} enc={enc:#018x} plain={plain:#018x} id={id:#04x}");
                    }
                }
            }
        }
    }
}

fn scan_slots(ctx: &Ctx<'_>, ent: u64, want: &[u8]) {
    let p = ctx.process;
    let table = p.read_t::<u64>(ent + ENTITY_TABLE).unwrap_or(0);
    println!("slot scan ent={ent:#x} table={table:#x} want={want:x?}");
    for slot in 0..0x100u64 {
        let Ok(enc) = p.read_t::<u64>(table + slot * 8) else { break };
        if enc == 0 { continue; }
        let plain = patch_2_25_1::decrypt_component(enc, ctx.key, ctx.byte, ctx.helper);
        if !is_valid_ptr(plain) || plain & 0xF != 0 { continue; }
        let Ok(id) = p.read_t::<u8>(plain + 0x10) else { continue };
        if want.contains(&id) || id != 0 {
            println!("  slot={slot} enc={enc:#018x} plain={plain:#x} id={id:#04x}");
        }
    }
}
fn brute_entry_key(ctx: &Ctx<'_>, ent: u64, cid: u8) {
    let p = ctx.process;
    let bitmap = p.read_t::<[u64; 3]>(ent + ENTITY_BITMAP).unwrap_or([0; 3]);
    let index = p.read_t::<[u8; 3]>(ent + ENTITY_INDEX).unwrap_or([0; 3]);
    let table = p.read_t::<u64>(ent + ENTITY_TABLE).unwrap_or(0);
    let g = (cid / 64) as usize;
    let bit = cid % 64;
    if bitmap[g] & (1u64 << bit) == 0 { return; }
    let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
    let slot = index[g] as u64 + (bitmap[g] & lower).count_ones() as u64;
    let enc = p.read_t::<u64>(table + slot * 8).unwrap_or(0);
    println!("brute_entry cid={cid:#x} ent={ent:#x} enc={enc:#018x} slot={slot}");
    let keyobj = p.read_t::<u64>(ctx.base + KEY_PTR_RVA).unwrap_or(0);
    let mut keys: Vec<(u64, String)> = Vec::new();
    for base_addr in [keyobj, table, ent] {
        for off in (0..0x220u64).step_by(8) {
            if let Ok(k) = p.read_t::<u64>(base_addr + off) {
                keys.push((k, format!("{base_addr:#x}+{off:#x}")));
            }
        }
    }
    for (key, name) in keys {
        let plain = patch_2_25_1::decrypt_component(enc, key, ctx.byte, ctx.helper);
        if is_valid_ptr(plain) && plain & 0xF == 0 {
            let id = p.read_t::<u8>(plain + 0x10).unwrap_or(0);
            if id == cid {
                println!("  KEYHIT {name} key={key:#018x} plain={plain:#x}");
            }
        }
    }
}
fn debug_entity(ctx: &Ctx<'_>, ent: u64) {
    let p = ctx.process;
    println!("entity layout ent={ent:#x}");
    for off in (0x80u64..=0x140).step_by(8) {
        let v = p.read_t::<u64>(ent + off).unwrap_or(0);
        println!("  +{off:#04x}: {v:#018x}");
    }
    let table = p.read_t::<u64>(ent + ENTITY_TABLE).unwrap_or(0);
    println!("table entries (keyobj):");
    for slot in 0..0x40u64 {
        let enc = p.read_t::<u64>(table + slot * 8).unwrap_or(0);
        if enc == 0 { continue; }
        let plain = patch_2_25_1::decrypt_component(enc, ctx.key, ctx.byte, ctx.helper);
        let id = if is_valid_ptr(plain) { p.read_t::<u8>(plain + 0x10).unwrap_or(0) } else { 0 };
        println!("  slot={slot:02} enc={enc:#018x} plain={plain:#018x} id={id:#04x}");
    }
}
fn debug_link(ctx: &Ctx<'_>) {
    let p = ctx.process;
    let mut n = 0;
    for (uid, ent) in ctx.entities.iter() {
        if !ctx.has_bitmap_bit(*ent, 0x33) { continue; }
        let Some(link) = ctx.component(*ent, 0x33) else { continue };
        let target = p.read_t::<u32>(link + 0xD4).unwrap_or(0);
        let outline = ctx.component(*ent, COMP_OUTLINE);
        println!("LINK uid={uid:#010x} ent={ent:#x} link={link:#x} -> pawn={target:#010x} outline={outline:x?}");
        n += 1;
        if n >= 6 { break; }
    }
    println!("link resolved={n}");
}
fn debug_outline(ctx: &Ctx<'_>) {
    let p = ctx.process;
    println!("\n-- outline slot debug --");
    let mut n = 0;
    let mut scanned = false;
    if let Some((_, ent)) = ctx.entities.iter().find(|(_, e)| ctx.has_bitmap_bit(*e, COMP_OUTLINE)) {
        debug_entity(ctx, *ent);
        brute_entry_key(ctx, *ent, COMP_HEALTH);
        brute_entry_key(ctx, *ent, COMP_OUTLINE);
        scanned = true;
    }
    for (uid, ent) in ctx.entities.iter() {
        if !ctx.has_bitmap_bit(*ent, COMP_OUTLINE) || !ctx.is_live_entity(*ent) {
            continue;
        }
        let bitmap = p.read_t::<[u64; 3]>(*ent + ENTITY_BITMAP).unwrap_or([0; 3]);
        if !scanned {
            debug_entity(ctx, *ent);
            brute_entry_key(ctx, *ent, COMP_HEALTH);
            brute_entry_key(ctx, *ent, COMP_OUTLINE);
            scan_slots(ctx, *ent, &[COMP_HEALTH, COMP_OUTLINE, 0x04]);
            scanned = true;
        }
        let index = p.read_t::<[u8; 3]>(*ent + ENTITY_INDEX).unwrap_or([0; 3]);
        let table = p.read_t::<u64>(*ent + ENTITY_TABLE).unwrap_or(0);
        let g = (COMP_OUTLINE / 64) as usize;
        let bit = COMP_OUTLINE % 64;
        let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
        let prefix = (bitmap[g] & lower).count_ones() as u64;
        let slot = index[g] as u64 + prefix;
        let enc = p.read_t::<u64>(table + slot * 8).unwrap_or(0);
        let tkey = p.read_t::<u64>(table + 0x2C).unwrap_or(0);
        let a = patch_2_25_1::decrypt_component(enc, ctx.key, ctx.byte, ctx.helper);
        let b = patch_2_25_1::decrypt_component(enc, tkey, ctx.byte, ctx.helper);
        let ida = if is_valid_ptr(a) { p.read_t::<u8>(a + 0x10).unwrap_or(0) } else { 0 };
        let idb = if is_valid_ptr(b) { p.read_t::<u8>(b + 0x10).unwrap_or(0) } else { 0 };
        println!(
            "uid={uid:#010x} ent={ent:#x} tbl={table:#x} slot={slot} enc={enc:#018x} key={:#x} tkey={:#x} a={a:#x}(id={ida:#x}) b={b:#x}(id={idb:#x})",
            ctx.key, tkey
        );
        n += 1;
        if n >= 5 {
            break;
        }
    }
}
fn debug_components(ctx: &Ctx<'_>) {
    let p = ctx.process;
    println!("\n-- component decrypt debug --");
    let keyobj = p.read_t::<u64>(ctx.base + KEY_PTR_RVA).unwrap_or(0);
    let mut keys: Vec<(u64, u64)> = Vec::new();
    for off in [0x2Cu64, 0x28, 0x30, 0x32, 0x34, 0x38] {
        if let Ok(k) = p.read_t::<u64>(keyobj + off) {
            keys.push((k, off));
        }
    }
    let mut helpers = [ctx.helper, 0u64, 0u64];
    // raw bytes of the stub: 48 B8 imm64 48 01 01 C3
    let mut stub = [0u8; 12];
    if p.read(ctx.base + HELPER_RVA, &mut stub).is_ok() {
        println!("helper stub: {:02x?}", stub);
        helpers[2] = u64::from_le_bytes(stub[2..10].try_into().unwrap());
    }
    for (uid, ent) in ctx.entities.iter().filter(|(_, e)| ctx.has_bitmap_bit(*e, COMP_HEALTH)).take(2) {
        let bitmap = p.read_t::<[u64; 3]>(*ent + ENTITY_BITMAP).unwrap_or([0; 3]);
        let index = p.read_t::<[u8; 3]>(*ent + ENTITY_INDEX).unwrap_or([0; 3]);
        let table = p.read_t::<u64>(*ent + ENTITY_TABLE).unwrap_or(0);
        let tkey = p.read_t::<u64>(table + 0x2C).unwrap_or(0);
        println!("entity {uid:#010x} ent={ent:#x} bitmap={bitmap:x?} index={index:x?} table={table:#x} tkey={tkey:#018x}");
        for cid in [COMP_HEALTH, COMP_OUTLINE, 0x04] {
            let g = (cid / 64) as usize;
            let bit = cid % 64;
            if bitmap[g] & (1u64 << bit) == 0 {
                continue;
            }
            let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
            let prefix = (bitmap[g] & lower).count_ones() as u64;
            let slot = index[g] as u64 + prefix;
            let enc = p.read_t::<u64>(table + slot * 8).unwrap_or(0);
            println!("  cid={cid:#04x} slot={slot} enc={enc:#018x}");
            for (key, koff) in &keys {
                let _ = koff;
                for helper in helpers {
                    let plain = patch_2_25_1::decrypt_component(enc, *key, ctx.byte, helper);
                    let tplain = patch_2_25_1::decrypt_component(enc, tkey, ctx.byte, helper);
                    if tplain & 0xF == 0 && is_valid_ptr(tplain) {
                        println!("    TABLEKEY helper={helper:#x} -> {tplain:#018x} VALID");
                    }
                    let valid = is_valid_ptr(plain) && plain & 0xF == 0;
                    if valid || helper == ctx.helper {
                        println!(
                            "    keyoff={koff:#x} key={key:#018x} helper={helper:#018x} -> {plain:#018x} valid={valid}"
                        );
                    }
                }
            }
        }
    }
}
/// Finds the FOV global by AOB on the game's own `movss [rip+disp], xmm0`.
pub fn fov_scan(
    process: &WindowsProcess,
    base: u64,
    regions: &[crate::scan::Region],
    set: Option<f32>,
) -> Result<()> {
    // The full 2.25 signature is often one byte off after a patch; start with
    // the bare `movss [rip+disp32], xmm0` and validate the target value.
    let mut chosen: Option<(u64, f32)> = None;
    for pattern in [
        "F3 0F 11 05 ? ? ? ? 48 85 C9 74 ? 48 8D 55",
        "F3 0F 11 05 ? ? ? ?",
    ] {
        let hits = crate::aob::scan(regions, pattern);
        println!("fov pattern {pattern:?}: {} hits", hits.len());
        for hit in hits.iter().take(2000) {
            let Some(target) = crate::aob::rip_target(process, *hit, 4, 8) else {
                continue;
            };
            let rva = target.wrapping_sub(base);
            let value = process.read_t::<f32>(target).unwrap_or(f32::NAN);
            let plausible = value.is_finite() && (30.0..=140.0).contains(&value);
            if plausible {
                println!(
                    "  hit={hit:#x} target={target:#x} rva={rva:#x} value={value:.3}"
                );
                if chosen.is_none() {
                    chosen = Some((target, value));
                }
            }
        }
        if chosen.is_some() {
            break;
        }
    }

    if chosen.is_none() {
        // Fallback: the initializer writes 103.0f into a small cluster.
        println!("fov: scanning writable data for 103.0f clusters");
        let mut found = 0usize;
        for region in regions.iter().filter(|r| r.writable && !r.executable) {
            let bytes = &region.bytes;
            let mut i = 0usize;
            while i + 4 <= bytes.len() {
                let v = f32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
                if (v - 103.0).abs() < 0.01 {
                    let addr = region.base + i as u64;
                    println!("  103.0f addr={addr:#x} rva={:#x}", addr - base);
                    found += 1;
                    if found >= 80 { break; }
                }
                i += 4;
            }
            if found >= 80 { break; }
        }
        println!("fov: 103.0f occurrences shown={found}");
    }
    match chosen {
        Some((target, value)) => {
            println!("fov chosen: addr={target:#x} rva={:#x} value={value:.3}", target - base);
            if let Some(new_value) = set {
                process.write_t(target, new_value)?;
                let after = process.read_t::<f32>(target).unwrap_or(f32::NAN);
                println!("fov write: {new_value:.3} -> readback {after:.3}");
            }
        }
        None => println!("no plausible FOV target found (signature may have changed)"),
    }
    Ok(())
}
pub fn inspect(process: &WindowsProcess, base: u64) -> Result<()> {
    let ctx = Ctx::new(process, base);
    println!("\n== live features ==");
    println!("key object   : {:#x}", process.read_t::<u64>(base + KEY_PTR_RVA).unwrap_or(0));
    println!("component key: {:#018x} byte={:#04x} helper={:#018x}", ctx.key, ctx.byte, ctx.helper);
    println!("entities     : {}", ctx.entities.len());

    let health = ctx
        .entities
        .iter()
        .filter(|(_, e)| ctx.has_bitmap_bit(*e, COMP_HEALTH))
        .count();
    let with_outline_bit = ctx
        .entities
        .iter()
        .filter(|(_, e)| ctx.has_bitmap_bit(*e, COMP_OUTLINE))
        .count();
    println!("with HEALTH   : {health}");
    println!("with OUTLINE  : {with_outline_bit}");

    brute_chain(&ctx);
    debug_link(&ctx);
    debug_outline(&ctx);
    debug_components(&ctx);
    let samples = outline_samples(&ctx, 16);
    println!("resolved outline comps: {}", samples.len());
    for s in &samples {
        println!(
            "  uid={:#010x} ent={:#014x} out={:#014x} flag={:#018x} ptrF0={:#x} colA={:#010x} colB={:#010x} en={} th={:.2}",
            s.uid,
            s.entity,
            s.comp,
            s.flag,
            s.color_ptr,
            s.color_primary,
            s.color_secondary,
            s.color_enabled,
            s.thickness
        );
    }

    let enc: Vec<u64> = (0..=3).map(encrypt_outline).collect();
    println!(
        "outline cipher: off={:#018x} vis={:#018x} both={:#018x} inv={:#018x}",
        enc[0], enc[1], enc[2], enc[3]
    );

    // Raw hex around the outline block for the first resolved component.
    if let Some(s) = samples.first() {
        println!("raw [out+0x00..0x140] for uid {:#010x}:", s.uid);
        for row in 0..0x14u64 {
            let addr = s.comp + row * 0x10;
            let q = process.read_t::<u64>(addr).unwrap_or(0);
            let q2 = process.read_t::<u64>(addr + 8).unwrap_or(0);
            println!("  +{:#04x}: {q:#018x} {q2:#018x}", row * 0x10);
        }
    }

    // FOV candidates around the last known RVA.
    let fov_rvas = [0x4263DB8u64, 0x41DB528, 0x3A4E984];
    for rva in fov_rvas {
        let addr = base + rva;
        let f = process.read_t::<f32>(addr).unwrap_or(f32::NAN);
        let q = process.read_t::<u64>(addr).unwrap_or(0);
        println!("fov candidate rva={rva:#x} f32={f} u64={q:#x}");
    }

    Ok(())
}

/// Enables/disables outlines on every entity that has the component.
/// `team` optionally filters by the TEAM component (writes only other teams).
pub fn set_outline_all(ctx: &Ctx<'_>, kind: OutlineType, team: Option<u8>) -> Result<usize> {
    let mut n = 0usize;
    for s in outline_samples(ctx, usize::MAX) {
        if let Some(filter) = team {
            let Some(tc) = ctx.component(s.entity, 0x20) else {
                continue;
            };
            let flags = ctx.process.read_t::<u32>(tc + 0x58).unwrap_or(0);
            let entity_team = ((flags & 0x0F80_0000) >> 23) as u8;
            if entity_team == filter {
                continue;
            }
        }
        ctx.process
            .write_t(s.comp + OUTLINE_BORDER_FLAG, encrypt_outline(kind as u64))?;
        n += 1;
    }
    Ok(n)
}
