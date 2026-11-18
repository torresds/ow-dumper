//! Heap scanning: finds the entity slot array without trusting the global
//! pointer (which may be encrypted or relocated in a new patch).
//!
//! Signature: a run of 16-byte slots whose marker (`+0x0C`) is `-1` and whose
//! entity qword is non-zero. A random heap chunk will not produce long runs.
//! Candidate entities are then validated through their bitmap/table/UID.

use std::ffi::c_void;
use std::mem::size_of;

use ow_core::offsets::is_valid_ptr;
use ow_core::reader::MemoryReader;
use ow_core::win::WindowsProcess;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};

#[derive(Debug, Clone)]
pub struct SlotRun {
    pub slots: u64,
    pub run: usize,
    pub total_runs: usize,
    pub header: Option<(u32, u32)>,
    pub valid_entities: usize,
    pub sample: Vec<(u64, i32)>,
    pub rva_pointer: Option<(u64, u64)>,
}

pub struct HeapStats {
    pub regions: usize,
    pub scanned: u64,
    pub runs: usize,
}

fn readable_protect(protect: u32) -> bool {
    let base = protect & 0xFF;
    base == PAGE_READONLY.0
        || base == PAGE_READWRITE.0
        || base == PAGE_WRITECOPY.0
        || base == PAGE_EXECUTE_READ.0
        || base == PAGE_EXECUTE_READWRITE.0
        || base == PAGE_EXECUTE_WRITECOPY.0
}

fn region_chunks(handle: HANDLE) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut addr: u64 = 0x1_0000;
    while addr < 0x7FFF_FFFF_FFFF {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let written = unsafe {
            VirtualQueryEx(
                handle,
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            break;
        }
        let base = mbi.BaseAddress as u64;
        let size = mbi.RegionSize as u64;
        if size == 0 {
            break;
        }
        if mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && readable_protect(mbi.Protect.0)
            && size <= 512 * 1024 * 1024
        {
            out.push((base, size));
        }
        addr = base.saturating_add(size);
    }
    out
}

fn read_chunk(process: &WindowsProcess, addr: u64, size: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size];
    if process.read(addr, &mut buf).is_ok() {
        return Some(buf);
    }
    // Fall back to smaller chunks.
    let mut out = Vec::with_capacity(size);
    let mut off = 0usize;
    while off < size {
        let len = (size - off).min(0x10000);
        let mut part = vec![0u8; len];
        if process.read(addr + off as u64, &mut part).is_ok() {
            out.extend_from_slice(&part);
        } else {
            return None;
        }
        off += len;
    }
    Some(out)
}

fn entity_plausible(process: &WindowsProcess, ent: u64) -> bool {
    if !is_valid_ptr(ent) || ent & 0x7 != 0 {
        return false;
    }
    let Ok(bitmap) = process.read_t::<[u64; 3]>(ent + 0x110) else {
        return false;
    };
    if bitmap.iter().map(|b| b.count_ones()).sum::<u32>() == 0 {
        return false;
    }
    let Ok(table) = process.read_t::<u64>(ent + 0x80) else {
        return false;
    };
    if !is_valid_ptr(table) {
        return false;
    }
    let Ok(uid) = process.read_t::<u32>(ent + 0x138) else {
        return false;
    };
    uid != 0
}

/// Scans committed private RW heap for long runs of `-1` slot markers.
pub fn find_slot_runs(
    process: &WindowsProcess,
    module: (u64, u64),
    max_bytes: u64,
    verbose: bool,
) -> (Vec<SlotRun>, HeapStats) {
    let handle = process.handle();
    let regions = region_chunks(handle);
    let mut runs: Vec<SlotRun> = Vec::new();
    let mut stats = HeapStats {
        regions: regions.len(),
        scanned: 0,
        runs: 0,
    };
    let mut seen_slots: std::collections::HashSet<u64> = std::collections::HashSet::new();

    for (base, size) in regions {
        if stats.scanned >= max_bytes {
            break;
        }
        if base >= module.0 && base < module.0 + module.1 {
            continue;
        }
        let mut off = 0u64;
        while off < size && stats.scanned < max_bytes {
            let len = (size - off).min(0x10_0000) as usize;
            let addr = base + off;
            let Some(buf) = read_chunk(process, addr, len) else {
                off += len as u64;
                continue;
            };
            stats.scanned += len as u64;
            if verbose && stats.scanned % (256 * 1024 * 1024) < len as u64 {
                println!(
                    "  heap: scanned {} MB, {} runs",
                    stats.scanned / (1024 * 1024),
                    stats.runs
                );
            }

            let mut o = 0usize;
            while o + 0x10 <= buf.len() {
                let marker = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
                let ent = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                if marker != -1 || ent == 0 {
                    o += 0x10;
                    continue;
                }
                let start = o;
                let mut run = 0usize;
                while o + 0x10 <= buf.len() {
                    let m = i32::from_le_bytes(buf[o + 0x0C..o + 0x10].try_into().unwrap());
                    let e = u64::from_le_bytes(buf[o..o + 8].try_into().unwrap());
                    if m != -1 || e == 0 {
                        break;
                    }
                    run += 1;
                    o += 0x10;
                }
                if run < 8 {
                    continue;
                }
                let slots = addr + start as u64;
                if !seen_slots.insert(slots) {
                    continue;
                }

                // Only runs with a plausible header are worth the RPM reads.
                let mut hdr = [0u8; 0x18];
                let mut header = None;
                if process.read(slots.wrapping_sub(0x14), &mut hdr).is_ok() {
                    let cap = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                    let cnt = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                    if cap > 0 && cnt > 0 && cnt <= cap && cap <= 0x20_0000 {
                        header = Some((cap, cnt));
                    }
                }
                if header.is_none() {
                    continue;
                }

                let mut valid_entities = 0usize;
                let mut sample = Vec::new();
                let n = run.min(16);
                for i in 0..n {
                    let e = u64::from_le_bytes(
                        buf[start + i * 0x10..start + i * 0x10 + 8]
                            .try_into()
                            .unwrap(),
                    );
                    if sample.len() < 4 {
                        sample.push((e, -1));
                    }
                    if entity_plausible(process, e) {
                        valid_entities += 1;
                    }
                }
                stats.runs += 1;
                runs.push(SlotRun {
                    slots,
                    run,
                    total_runs: 0,
                    header,
                    valid_entities,
                    sample,
                    rva_pointer: None,
                });
                if runs.len() >= 64 {
                    break;
                }
            }
            off += len as u64;
        }
    }

    // Rank: long runs with plausible entities and a header win.
    runs.sort_by_key(|r| {
        std::cmp::Reverse(
            (r.valid_entities as i64) * 100 + r.run as i64 + r.header.is_some() as i64 * 10,
        )
    });
    runs.truncate(20);
    for r in &mut runs {
        r.total_runs = stats.runs;
    }
    (runs, stats)
}

/// Finds a plain qword in the module that points at `slots` (entity list RVA).
pub fn find_pointer_to(
    process: &WindowsProcess,
    regions: &[crate::scan::Region],
    module: u64,
    slots: u64,
) -> Option<(u64, u64)> {
    let needle = slots.to_le_bytes();
    for region in regions {
        if region.bytes.len() < 8 {
            continue;
        }
        let mut i = 0usize;
        while i + 8 <= region.bytes.len() {
            if region.bytes[i..i + 8] == needle {
                let addr = region.base + i as u64;
                return Some((addr.wrapping_sub(module), addr));
            }
            i += 8;
        }
    }
    let _ = process;
    None
}

#[derive(Debug, Clone)]
pub struct HeapEntity {
    pub addr: u64,
    pub uid: u32,
    pub bitmap: [u64; 3],
    pub table: u64,
    pub table_qwords: usize,
}

/// Finds entity-like objects in committed private heap memory using the
/// stable layout: table @ +0x80, bitmap @ +0x110, index @ +0x130, uid @ +0x138.
pub fn find_heap_entities(
    process: &WindowsProcess,
    module: (u64, u64),
    max_bytes: u64,
    verbose: bool,
) -> (Vec<HeapEntity>, u64) {
    let regions = region_chunks(process.handle());
    let mut out: Vec<HeapEntity> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut scanned = 0u64;

    for (base, size) in regions {
        if scanned >= max_bytes {
            break;
        }
        if base >= module.0 && base < module.0 + module.1 {
            continue;
        }
        let mut off = 0u64;
        while off < size && scanned < max_bytes {
            let len = (size - off).min(0x10_0000) as usize;
            let addr = base + off;
            let Some(buf) = read_chunk(process, addr, len) else {
                off += len as u64;
                continue;
            };
            scanned += len as u64;
            if verbose && scanned % (256 * 1024 * 1024) < len as u64 {
                println!(
                    "  entities: scanned {} MB, {} candidates",
                    scanned / (1024 * 1024),
                    out.len()
                );
            }

            let mut o = 0usize;
            while o + 0x160 <= buf.len() {
                let table = u64::from_le_bytes(buf[o + 0x80..o + 0x88].try_into().unwrap());
                if !is_valid_ptr(table) || table & 0x7 != 0 {
                    o += 8;
                    continue;
                }
                if table >= module.0 && table < module.0 + module.1 {
                    o += 8;
                    continue;
                }
                let mut bitmap = [0u64; 3];
                let mut pc = 0u32;
                for g in 0..3 {
                    let s = o + 0x110 + g * 8;
                    bitmap[g] = u64::from_le_bytes(buf[s..s + 8].try_into().unwrap());
                    pc += bitmap[g].count_ones();
                }
                if !(4..=40).contains(&pc) || bitmap[2] & !0x7F != 0 {
                    o += 8;
                    continue;
                }
                let uid = u32::from_le_bytes(buf[o + 0x138..o + 0x13C].try_into().unwrap());
                if uid == 0 {
                    o += 8;
                    continue;
                }
                let cand = addr + o as u64;
                o += 8;
                if !seen.insert(cand) {
                    continue;
                }
                // Validate with a fresh read (the table must be readable too).
                let Ok(tb) = process.read_t::<u64>(cand + 0x80) else {
                    continue;
                };
                if tb != table {
                    continue;
                }
                let Ok(mut tq) = process.read_t::<[u64; 8]>(table) else {
                    continue;
                };
                let nonzero = tq.iter_mut().filter(|v| **v != 0).count();
                if nonzero < 2 {
                    continue;
                }
                out.push(HeapEntity {
                    addr: cand,
                    uid,
                    bitmap,
                    table,
                    table_qwords: nonzero,
                });
                if out.len() >= 4096 {
                    break;
                }
            }
            off += len as u64;
        }
    }

    out.sort_by_key(|e| e.addr);
    out.dedup_by_key(|e| e.addr);
    (out, scanned)
}

/// Scans the module for qwords equal to one of `needles`; returns (rva, addr, needle).
pub fn find_module_pointers(
    regions: &[crate::scan::Region],
    module: u64,
    needles: &[u64],
) -> Vec<(u64, u64, u64)> {
    use std::collections::HashMap;
    let map: HashMap<u64, u64> = needles.iter().map(|n| (*n, *n)).collect();
    let mut out = Vec::new();
    for region in regions {
        let bytes = &region.bytes;
        let mut i = 0usize;
        while i + 8 <= bytes.len() {
            let q = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
            if map.contains_key(&q) {
                out.push((
                    region.base.wrapping_sub(module) + i as u64,
                    region.base + i as u64,
                    q,
                ));
            }
            i += 8;
        }
    }
    out
}
/// Streams every 8-byte qword in committed private heap through `f`.
pub fn for_each_heap_qword(
    process: &WindowsProcess,
    module: (u64, u64),
    max_bytes: u64,
    mut f: impl FnMut(u64) -> bool,
) -> u64 {
    let regions = region_chunks(process.handle());
    let mut scanned = 0u64;
    for (base, size) in regions {
        if scanned >= max_bytes {
            break;
        }
        if base >= module.0 && base < module.0 + module.1 {
            continue;
        }
        let mut off = 0u64;
        while off < size && scanned < max_bytes {
            let len = (size - off).min(0x10_0000) as usize;
            let addr = base + off;
            let Some(buf) = read_chunk(process, addr, len) else {
                off += len as u64;
                continue;
            };
            scanned += len as u64;
            let mut i = 0usize;
            while i + 8 <= buf.len() {
                let q = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                if !f(q) {
                    return scanned;
                }
                i += 8;
            }
            off += len as u64;
        }
    }
    scanned
}
