//! Structural scanners: registry, camera chain and component keys.
//!
//! Everything here is heuristic and read-only. Each candidate is validated by
//! reading the structures it should point at, so the output is a ranking, not
//! a guess.

use std::collections::HashSet;

use ow_core::decryptor::decrypt_component_2_25;
use ow_core::math::Mat4;
use ow_core::offsets::{is_valid_ptr, patch};
use ow_core::{MemoryReader, PatchKeys};

use crate::pe::PeImage;

pub struct Region {
    pub name: String,
    pub base: u64,
    pub writable: bool,
    pub executable: bool,
    pub bytes: Vec<u8>,
}

/// Reads every readable section into memory. Sections that fail (protected
/// `.text` pages, for instance) are reported and skipped.
pub fn read_regions(reader: &impl MemoryReader, pe: &PeImage) -> Vec<Region> {
    let mut out = Vec::new();
    for s in &pe.sections {
        if !s.readable() || s.vsize == 0 || s.vsize > 256 * 1024 * 1024 {
            continue;
        }
        let mut bytes = vec![0u8; s.vsize as usize];
        if reader.read(pe.base + s.va, &mut bytes).is_ok() {
            out.push(Region {
                name: s.name.clone(),
                base: pe.base + s.va,
                writable: s.writable(),
                executable: s.executable(),
                bytes,
            });
            println!(
                "  section {:<8} va={:#010x} size={:#x}: readable",
                s.name, s.va, s.vsize
            );
            continue;
        }

        // Partially protected section (often .text): read 64 KiB chunks and
        // fall back to 4 KiB pages inside a failing chunk.
        let mut off = 0u64;
        let mut ok_bytes = 0u64;
        while off < s.vsize {
            let len = (s.vsize - off).min(0x10000);
            let addr = pe.base + s.va + off;
            let mut buf = vec![0u8; len as usize];
            if reader.read(addr, &mut buf).is_ok() {
                ok_bytes += len;
                out.push(Region {
                    name: s.name.clone(),
                    base: addr,
                    writable: s.writable(),
                    executable: s.executable(),
                    bytes: buf,
                });
            } else {
                let mut page = 0u64;
                while page < len {
                    let plen = (len - page).min(0x1000);
                    let paddr = addr + page;
                    let mut pbuf = vec![0u8; plen as usize];
                    if reader.read(paddr, &mut pbuf).is_ok() {
                        ok_bytes += plen;
                        out.push(Region {
                            name: s.name.clone(),
                            base: paddr,
                            writable: s.writable(),
                            executable: s.executable(),
                            bytes: pbuf,
                        });
                    }
                    page += plen;
                }
            }
            off += len;
        }
        println!(
            "  section {:<8} va={:#010x} size={:#x}: partially readable ({} bytes)",
            s.name, s.va, s.vsize, ok_bytes
        );
    }
    out
}

/// Finds a byte pattern across readable regions; returns virtual addresses.
pub fn find_pattern(regions: &[Region], pattern: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    if pattern.is_empty() {
        return out;
    }
    for region in regions {
        if region.bytes.len() < pattern.len() {
            continue;
        }
        let mut i = 0usize;
        while i + pattern.len() <= region.bytes.len() {
            if &region.bytes[i..i + pattern.len()] == pattern {
                out.push(region.base + i as u64);
                i += pattern.len();
            } else {
                i += 1;
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct RegistryHit {
    pub rva: u64,
    pub slots: u64,
    pub capacity: u32,
    pub count: u32,
    pub valid: usize,
    pub score: i64,
    pub sample: Vec<(u64, u32)>,
}

/// Finds `{header} + slots` candidates whose slots contain real entities.
pub fn find_registry(
    reader: &impl MemoryReader,
    regions: &[Region],
    module: (u64, u64),
) -> Vec<RegistryHit> {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut hits: Vec<RegistryHit> = Vec::new();

    for region in regions.iter().filter(|r| r.writable && !r.executable) {
        let bytes = &region.bytes;
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let q = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            let addr = region.base + off as u64;
            off += 8;
            if q < 0x1_0000 || q > 0x7FFF_FFFF_FFFF || q & 0xF != 0 {
                continue;
            }
            // Skip pointers inside the module image itself: the candidates we
            // want are heap arrays.
            if q >= module.0 && q < module.0 + module.1 {
                continue;
            }
            if !seen.insert(q) {
                continue;
            }

            let header_addr = q.wrapping_sub(0x14);
            let mut hdr = [0u8; 0x18];
            if reader.read(header_addr, &mut hdr).is_err() {
                continue;
            }
            let capacity = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let count = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if capacity == 0 || capacity > 0x4_0000 || count == 0 || count > capacity {
                continue;
            }

            let sample_count = count.min(96) as usize;
            let mut slots = vec![0u8; sample_count * 0x10];
            if reader.read(q, &mut slots).is_err() {
                continue;
            }

            let mut valid = 0usize;
            let mut sample = Vec::new();
            for i in 0..sample_count {
                let o = i * 0x10;
                let ent = u64::from_le_bytes(slots[o..o + 8].try_into().unwrap());
                let marker = i32::from_le_bytes(slots[o + 0x0C..o + 0x10].try_into().unwrap());
                if marker != -1 || !is_valid_ptr(ent) || ent & 0x7 != 0 {
                    continue;
                }
                // Real entities are heap allocations below the module image.
                if ent >= module.0 {
                    continue;
                }
                let Ok(bitmap) = reader.read_t::<[u64; 3]>(ent + 0x110) else {
                    continue;
                };
                if bitmap.iter().map(|b| b.count_ones()).sum::<u32>() < 2 {
                    continue;
                }
                let mut table = [0u8; 8];
                if reader.read(ent + 0x80, &mut table).is_err() {
                    continue;
                }
                if !is_valid_ptr(u64::from_le_bytes(table)) {
                    continue;
                }
                let mut uid = [0u8; 4];
                if reader.read(ent + 0x138, &mut uid).is_err() {
                    continue;
                }
                valid += 1;
                if sample.len() < 6 {
                    sample.push((ent, u32::from_le_bytes(uid)));
                }
            }

            if valid < 3 || valid * 2 < sample_count {
                continue;
            }
            let tightness = (capacity.saturating_sub(count) as i64).min(4096);
            let score = (valid as i64) * 10 + (count.min(64)) as i64 - tightness / 8;
            hits.push(RegistryHit {
                rva: addr.wrapping_sub(module.0),
                slots: q,
                capacity,
                count,
                valid,
                score,
                sample,
            });
        }
    }

    hits.sort_by_key(|h| std::cmp::Reverse(h.score));
    hits.truncate(10);
    hits
}

#[derive(Debug, Clone)]
pub struct CameraHit {
    pub rva: u64,
    pub dec: u64,
    pub view: [f32; 16],
    pub proj: Option<[f32; 16]>,
    pub camera: [f32; 3],
}

/// Tests every qword in writable data against the 2.25 camera chain.
pub fn find_camera(
    reader: &impl MemoryReader,
    regions: &[Region],
    module: (u64, u64),
) -> Vec<CameraHit> {
    let mut hits: Vec<CameraHit> = Vec::new();
    let mut seen = HashSet::new();

    for region in regions.iter().filter(|r| !r.executable) {
        let bytes = &region.bytes;
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let enc = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            let addr = region.base + off as u64;
            off += 8;
            let dec = enc.wrapping_add(patch::CAMERA_CHAIN_ADD) ^ patch::CAMERA_CHAIN_XOR;
            let dec = dec.wrapping_sub(patch::CAMERA_CHAIN_SUB);
            if !is_valid_ptr(dec) || !seen.insert(dec) {
                continue;
            }
            let Ok(p1) = reader.read_t::<u64>(dec.wrapping_add(0x20)) else {
                continue;
            };
            if !is_valid_ptr(p1) {
                continue;
            }
            let Ok(p2) = reader.read_t::<u64>(p1.wrapping_add(0x48)) else {
                continue;
            };
            if !is_valid_ptr(p2) {
                continue;
            }
            let Ok(view) = reader.read_t::<[f32; 16]>(p2 + patch::CAMERA_VIEW_OFF as u64) else {
                continue;
            };
            if view.iter().any(|v| !v.is_finite()) || view.iter().all(|v| *v == 0.0) {
                continue;
            }
            let view_m = Mat4::from_cols_array(view);
            let Some(camera) = view_m.camera_position() else {
                continue;
            };
            if camera.to_array().iter().any(|v| v.abs() > 1.0e6) {
                continue;
            }
            let proj = reader
                .read_t::<[f32; 16]>(p2 + patch::CAMERA_PROJ_OFF as u64)
                .ok()
                .filter(|m| m.iter().all(|v| v.is_finite()) && m[0].abs() > 0.01);
            hits.push(CameraHit {
                rva: addr.wrapping_sub(module.0),
                dec,
                view,
                proj,
                camera: camera.to_array(),
            });
        }
    }

    hits.sort_by_key(|h| {
        let proj = h.proj.is_some() as i64 * 10;
        let diag = (h.view[0].abs() + h.view[5].abs() + h.view[10].abs()).min(50.0) as i64;
        std::cmp::Reverse(proj + diag)
    });
    hits.truncate(10);
    hits
}

#[derive(Debug, Clone)]
pub struct KeyHit {
    pub rva: u64,
    pub key_ptr: u64,
    pub keys: PatchKeys,
    pub hits: usize,
    pub checked: usize,
}

/// Encrypted table entries for one entity, keyed by component id.
pub fn collect_entries(reader: &impl MemoryReader, slots: u64, count: u32) -> Vec<(u8, u64)> {
    let mut out = Vec::new();
    let n = count.min(32) as usize;
    let mut buf = vec![0u8; n * 0x10];
    if reader.read(slots, &mut buf).is_err() {
        return out;
    }
    for i in 0..n {
        let o = i * 0x10;
        let ent = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
        let marker = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
        if marker != -1 || !is_valid_ptr(ent) {
            continue;
        }
        let Ok(bitmap) = reader.read_t::<[u64; 3]>(ent + 0x110) else {
            continue;
        };
        if bitmap.iter().all(|b| *b == 0) {
            continue;
        }
        let Ok(index) = reader.read_t::<[u8; 3]>(ent + 0x130) else {
            continue;
        };
        let Ok(table) = reader.read_t::<u64>(ent + 0x80) else {
            continue;
        };
        if !is_valid_ptr(table) {
            continue;
        }
        for g in 0..3usize {
            let mut bits = bitmap[g];
            while bits != 0 {
                let bit = bits.trailing_zeros() as u8;
                bits &= bits - 1;
                let cid = (g as u8) * 64 + bit;
                let lower = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
                let prefix = (bitmap[g] & lower).count_ones() as u64;
                let slot = index[g] as u64 + prefix;
                if let Ok(enc) = reader.read_t::<u64>(table + slot * 8) {
                    if enc != 0 {
                        out.push((cid, enc));
                    }
                }
                if out.len() >= 64 {
                    return out;
                }
            }
        }
    }
    out
}

/// Brute-forces the key pointer and byte key against a handful of encrypted
/// entries. The correct pair makes *all* of them decode to readable pointers.
pub fn find_keys(
    reader: &impl MemoryReader,
    regions: &[Region],
    module: (u64, u64),
    entries: &[(u8, u64)],
) -> Vec<KeyHit> {
    if entries.len() < 3 {
        return Vec::new();
    }
    let probe: Vec<u64> = entries.iter().take(6).map(|(_, enc)| *enc).collect();
    let mut seen = HashSet::new();
    let mut hits: Vec<KeyHit> = Vec::new();

    for region in regions.iter().filter(|r| r.writable && !r.executable) {
        let bytes = &region.bytes;
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let q = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            let addr = region.base + off as u64;
            off += 8;
            if q < 0x1_0000 || q > 0x7FFF_FFFF_FFFF || q & 0xF != 0 {
                continue;
            }
            if q >= module.0 && q < module.0 + module.1 {
                continue;
            }
            if !seen.insert(q) {
                continue;
            }

            let mut blob = [0u8; 0x100];
            if reader.read(q, &mut blob).is_err() {
                continue;
            }
            let key = u64::from_le_bytes(blob[0x32..0x3A].try_into().unwrap());
            if key == 0 {
                continue;
            }
            // The key object also carries the neighbouring key slots; at
            // least one of them should be non-zero.
            let alt = u64::from_le_bytes(blob[0x55..0x5D].try_into().unwrap())
                | u64::from_le_bytes(blob[0x97..0x9F].try_into().unwrap())
                | u64::from_le_bytes(blob[0xB2..0xBA].try_into().unwrap());
            if alt == 0 {
                continue;
            }

            for byte in 0..=255u8 {
                let k = PatchKeys {
                    component_qword: key,
                    component_byte: byte,
                };
                let mut ok = 0usize;
                for &enc in &probe {
                    let dec = decrypt_component_2_25(enc, &k);
                    if !is_valid_ptr(dec) {
                        continue;
                    }
                    if let Ok(first) = reader.read_t::<u64>(dec) {
                        if first != 0 {
                            ok += 1;
                        }
                    }
                }
                if ok == probe.len() {
                    hits.push(KeyHit {
                        rva: addr.wrapping_sub(module.0),
                        key_ptr: q,
                        keys: k,
                        hits: ok,
                        checked: probe.len(),
                    });
                    break;
                }
            }
        }
    }

    hits.sort_by_key(|h| std::cmp::Reverse(h.hits));
    hits.truncate(8);
    hits
}

/// Best-effort build strings in readable data (ASCII + UTF-16LE).
pub fn find_build_strings(regions: &[Region]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for region in regions {
        let b = &region.bytes;
        let mut i = 0usize;
        while i < b.len() {
            if (0x20..=0x7E).contains(&b[i]) {
                let start = i;
                while i < b.len() && (0x20..=0x7E).contains(&b[i]) {
                    i += 1;
                }
                let s = String::from_utf8_lossy(&b[start..i]).to_string();
                if (6..=64).contains(&s.len()) && is_version_like(&s) && seen.insert(s.clone()) {
                    out.push(s);
                }
            } else {
                i += 1;
            }
        }

        let mut i = 0usize;
        while i + 2 < b.len() {
            if b[i + 1] == 0 && (0x20..=0x7E).contains(&b[i]) {
                let mut s = String::new();
                while i + 1 < b.len() && b[i + 1] == 0 && (0x20..=0x7E).contains(&b[i]) {
                    s.push(b[i] as char);
                    i += 2;
                }
                if (6..=64).contains(&s.len()) && is_version_like(&s) && seen.insert(s.clone()) {
                    out.push(s);
                }
            } else {
                i += 1;
            }
        }
    }

    out.truncate(40);
    out
}

fn is_version_like(s: &str) -> bool {
    let bytes = s.as_bytes();
    let digits = bytes.iter().filter(|c| c.is_ascii_digit()).count();
    let dots = bytes.iter().filter(|c| **c == b'.').count();
    let lower = s.to_ascii_lowercase();
    (digits >= 4 && dots >= 2)
        || lower.contains("overwatch")
        || lower.contains("build")
        || lower.contains("2.2")
}

#[derive(Debug, Clone)]
pub struct HeaderCand {
    pub rva: u64,
    pub slots: u64,
    pub capacity: u32,
    pub count: u32,
    pub heap_slots: usize,
    pub module_slots: usize,
    pub sample: Vec<(u64, i32)>,
}

/// Dumps every qword whose preceding 0x14 bytes look like a registry header,
/// without requiring valid entities. Useful when the entity pointer format
/// changed: the real registry stands out by capacity/count and slot density.
pub fn find_headers(
    reader: &impl MemoryReader,
    regions: &[Region],
    module: (u64, u64),
) -> Vec<HeaderCand> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for region in regions
        .iter()
        .filter(|r| !r.executable && !r.bytes.is_empty())
    {
        let mut off = 0usize;
        while off + 8 <= region.bytes.len() {
            let q = u64::from_le_bytes(region.bytes[off..off + 8].try_into().unwrap());
            let addr = region.base + off as u64;
            off += 8;
            if q < 0x1_0000 || q > 0x7FFF_FFFF_FFFF || q & 0xF != 0 {
                continue;
            }
            if q >= module.0 && q < module.0 + module.1 {
                continue;
            }
            if !seen.insert(q) {
                continue;
            }
            let mut hdr = [0u8; 0x18];
            if reader.read(q.wrapping_sub(0x14), &mut hdr).is_err() {
                continue;
            }
            let capacity = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let count = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if capacity < 4 || capacity > 0x20_0000 || count < 4 || count > capacity {
                continue;
            }
            let n = count.min(8) as usize;
            let mut buf = vec![0u8; n * 0x10];
            if reader.read(q, &mut buf).is_err() {
                continue;
            }
            let mut heap_slots = 0usize;
            let mut module_slots = 0usize;
            let mut sample = Vec::new();
            for i in 0..n {
                let o = i * 0x10;
                let ent = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                let marker = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
                if sample.len() < 4 {
                    sample.push((ent, marker));
                }
                if is_valid_ptr(ent) && ent & 0x7 == 0 {
                    if ent >= module.0 && ent < module.0 + module.1 {
                        module_slots += 1;
                    } else {
                        heap_slots += 1;
                    }
                }
            }
            out.push(HeaderCand {
                rva: addr.wrapping_sub(module.0),
                slots: q,
                capacity,
                count,
                heap_slots,
                module_slots,
                sample,
            });
        }
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.count));
    out.truncate(40);
    out
}
#[derive(Debug, Clone)]
pub struct SlotArray {
    pub rva: u64,
    pub slots: u64,
    pub run: usize,
    pub header: Option<(u32, u32)>,
    pub header_raw: [u8; 16],
    pub entity_like: usize,
    pub sample: Vec<u64>,
}

/// For every heap pointer stored in writable data, checks whether it starts a
/// long run of entity slots. Works even if the header moved.
pub fn find_slot_arrays(
    reader: &impl MemoryReader,
    regions: &[Region],
    module: (u64, u64),
) -> Vec<SlotArray> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for region in regions.iter().filter(|r| r.writable && !r.executable) {
        let bytes = &region.bytes;
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let q = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            let addr = region.base + off as u64;
            off += 8;
            if q < 0x1_0000 || q > 0x7FFF_FFFF_FFFF || q & 0xF != 0 {
                continue;
            }
            if q >= module.0 && q < module.0 + module.1 {
                continue;
            }
            if !seen.insert(q) {
                continue;
            }
            let mut buf = vec![0u8; 0x1000];
            if reader.read(q, &mut buf).is_err() {
                continue;
            }
            let mut best = 0usize;
            let mut best_start = 0usize;
            let mut sample = Vec::new();
            let mut o = 0usize;
            while o + 0x10 <= buf.len() {
                let marker = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
                let ent = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                if marker != -1 || !is_valid_ptr(ent) || ent & 0x7 != 0 || ent >= module.0 {
                    o += 0x10;
                    continue;
                }
                let start = o;
                let mut run = 0usize;
                let mut run_sample = Vec::new();
                while o + 0x10 <= buf.len() {
                    let m = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
                    let e = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                    if m != -1 || !is_valid_ptr(e) || e & 0x7 != 0 || e >= module.0 {
                        break;
                    }
                    if run_sample.len() < 4 {
                        run_sample.push(e);
                    }
                    run += 1;
                    o += 0x10;
                }
                if run > best {
                    best = run;
                    best_start = start;
                    sample = run_sample;
                }
            }
            if best < 8 {
                continue;
            }
            let slots = q + best_start as u64;
            let mut hdr = [0u8; 0x18];
            let header = if reader.read(q.wrapping_sub(0x14), &mut hdr).is_ok() {
                let cap = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let cnt = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                (cap > 0 && cnt > 0 && cnt <= cap).then_some((cap, cnt))
            } else {
                None
            };
            let mut header_raw = [0u8; 16];
            let _ = reader.read(q.wrapping_sub(0x14), &mut header_raw);
            let mut entity_like = 0usize;
            for ent in &sample {
                let Ok(bm) = reader.read_t::<[u64; 3]>(*ent + 0x110) else {
                    continue;
                };
                if bm.iter().map(|b| b.count_ones()).sum::<u32>() == 0 {
                    continue;
                }
                let Ok(tb) = reader.read_t::<u64>(*ent + 0x80) else {
                    continue;
                };
                if !is_valid_ptr(tb) {
                    continue;
                }
                let Ok(uid) = reader.read_t::<u32>(*ent + 0x138) else {
                    continue;
                };
                if uid != 0 {
                    entity_like += 1;
                }
            }
            out.push(SlotArray {
                rva: addr.wrapping_sub(module.0),
                slots,
                run: best,
                header,
                header_raw,
                entity_like,
                sample,
            });
        }
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.run));
    out.truncate(20);
    out
}
