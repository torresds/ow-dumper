//! Live Global (2.25.1.0.155284) camera/entity dump.
//!
//! Everything here is hardcoded from the Global dump and read-only:
//!   camera enc 0x39E60D8, add/xor keys, GameManager = *(*(dec+0x20)+0x48)-?
//!   entity array = *(gm+0x388), capacity = *(gm+0x374)
//!
//! It prints the camera matrices and a component summary so a new patch can be
//! validated without scanning.

use anyhow::Result;
use ow_core::win::WindowsProcess;
use ow_core::MemoryReader;

const CAMERA_ENC: u64 = 0x39E6_0D8;
const CAMERA_ADD: u64 = 0xCA29_6338_AF46_F0EE;
const CAMERA_XOR: u64 = 0xDD55_1D50_F1E5_3C4B;
const ENTITY_LIST: u64 = 0x3A4E_998;
const ENTITY_COUNT: u64 = 0x3A4E_984;
const ENTITY_STRIDE: u64 = 0x10;
const ENT_COMP_BASE: u64 = 0x80;
const ENT_BITMAP: u64 = 0x110;
const ENT_INDEX: u64 = 0x130;
const ENT_UID: u64 = 0x138;
const HEALTH_ID: u64 = 0x3A;
const MODEL_ID: u64 = 0x04;
const HERO_ID: u64 = 0x82;

fn q(process: &WindowsProcess, addr: u64) -> u64 {
    process.read_t::<u64>(addr).unwrap_or(0)
}

fn u32_at(process: &WindowsProcess, addr: u64) -> u32 {
    process.read_t::<u32>(addr).unwrap_or(0)
}

fn mat(process: &WindowsProcess, addr: u64) -> Option<[f32; 16]> {
    let m = process.read_t::<[f32; 16]>(addr).ok()?;
    m.iter().all(|v| v.is_finite()).then_some(m)
}

fn printable(m: &[f32; 16]) {
    for row in 0..4 {
        println!(
            "    {:>8.3} {:>8.3} {:>8.3} {:>8.3}",
            m[row * 4],
            m[row * 4 + 1],
            m[row * 4 + 2],
            m[row * 4 + 3]
        );
    }
}

pub fn dump(process: &WindowsProcess, base: u64) -> Result<()> {
    println!("\n== Global 2.25.1.0.155284 camera/entity dump ==");

    let version_ptr = base + 0x41DB528;
    let mut version = [0u8; 32];
    if process.read(version_ptr, &mut version).is_ok() {
        let end = version.iter().position(|b| *b == 0).unwrap_or(version.len());
        println!(
            "version       : {}",
            String::from_utf8_lossy(&version[..end])
        );
    }

    let enc = q(process, base + CAMERA_ENC);
    let dec = enc.wrapping_add(CAMERA_ADD) ^ CAMERA_XOR;
    let p1 = q(process, dec.wrapping_add(0x20));
    let p2 = q(process, p1.wrapping_add(0x48));
    println!(
        "camera enc    : {enc:#x}\n  dec={dec:#x} p1={p1:#x} p2={p2:#x}"
    );
    if p2 != 0 {
        if let Some(v) = mat(process, p2 + 0x140) {
            println!("camera-to-world @ p2+0x140:");
            printable(&v);
        }
        if let Some(p) = mat(process, p2 + 0xB0) {
            println!("projection @ p2+0xB0:");
            printable(&p);
        }
    }

    let capacity = u32_at(process, base + 0x3A4E984);
    let count = u32_at(process, base + 0x3A4E988);
    let list = q(process, base + ENTITY_LIST);
    println!(
        "entity registry: capacity={capacity} count={count} list={list:#x} (rva {ENTITY_LIST:#x})"
    );

    if list != 0 {
        let mut seen = std::collections::HashSet::new();
        let mut health = Vec::new();
        let mut model = 0usize;
        let mut hero = 0usize;
        let mut in_use = 0usize;
        for i in 0..capacity.min(0x4000) as u64 {
            let slot = list + i * ENTITY_STRIDE;
            let marker = process.read_t::<i32>(slot + 0x0C).unwrap_or(0);
            if marker != -1 {
                continue;
            }
            let ent = q(process, slot);
            if ent < 0x1_0000 || ent > 0x7FFF_FFFF_FFFF || ent & 7 != 0 {
                continue;
            }
            let uid = u32_at(process, ent + ENT_UID);
            if uid == 0 || !seen.insert(uid) {
                continue;
            }
            let bm = process
                .read_t::<[u64; 3]>(ent + ENT_BITMAP)
                .unwrap_or([0; 3]);
            if !bm.iter().any(|w| *w != 0) {
                continue;
            }
            in_use += 1;
            if bm[(HEALTH_ID / 64) as usize] & (1u64 << (HEALTH_ID % 64)) != 0 {
                health.push((uid, ent));
            }
            if bm[(MODEL_ID / 64) as usize] & (1u64 << (MODEL_ID % 64)) != 0 {
                model += 1;
            }
            if bm[(HERO_ID / 64) as usize] & (1u64 << (HERO_ID % 64)) != 0 {
                hero += 1;
            }
        }
        println!(
            "  in_use={in_use} health={} model={model} hero={hero}",
            health.len()
        );
        for (uid, ent) in health.iter().take(80) {
            println!("    health uid={uid:#010x} ent={ent:#014x}");
        }
    }
    let Some(_) = Some(()) else { unreachable!() };
    let _ = (ENT_COMP_BASE, ENT_INDEX);
    Ok(())
}
