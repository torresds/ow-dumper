//! Minimal PE image parser for the live process.

use anyhow::{anyhow, Result};
use ow_core::MemoryReader;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub va: u64,
    pub vsize: u64,
    pub raw_size: u64,
    pub characteristics: u32,
}

impl Section {
    pub fn readable(&self) -> bool {
        self.characteristics & 0x4000_0000 != 0 // IMAGE_SCN_MEM_READ
    }

    pub fn writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }

    pub fn executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    pub fn end(&self) -> u64 {
        self.va.saturating_add(self.vsize)
    }
}

#[derive(Debug, Clone)]
pub struct PeImage {
    pub base: u64,
    pub size_of_image: u32,
    pub sections: Vec<Section>,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Reads headers through RPM. Some builds protect `.text`; only the header page
/// is required here.
pub fn parse<R: MemoryReader>(reader: &R, base: u64) -> Result<PeImage> {
    let mut header = vec![0u8; 0x1000];
    if reader.read(base, &mut header).is_err() {
        header.truncate(0x400);
        header.resize(0x400, 0);
        reader
            .read(base, &mut header)
            .map_err(|e| anyhow!("cannot read PE header at {base:#x}: {e}"))?;
    }

    if &header[0..2] != b"MZ" {
        return Err(anyhow!("missing MZ at {base:#x}"));
    }
    let e_lfanew = u32_at(&header, 0x3C) as usize;
    if e_lfanew + 0x108 > header.len() {
        return Err(anyhow!("e_lfanew out of header range: {e_lfanew:#x}"));
    }
    if &header[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(anyhow!("missing PE signature"));
    }

    let coff = e_lfanew + 4;
    let nsections = u16_at(&header, coff + 2) as usize;
    let opt_size = u16_at(&header, coff + 16) as usize;
    let opt = coff + 20;
    let magic = u16_at(&header, opt);
    if magic != 0x20b {
        return Err(anyhow!("not PE32+ (magic {magic:#x})"));
    }
    let size_of_image = u32_at(&header, opt + 56);

    let sec_off = opt + opt_size;
    let mut sections = Vec::with_capacity(nsections);
    for i in 0..nsections {
        let off = sec_off + i * 40;
        if off + 40 > header.len() {
            break;
        }
        let name_bytes = &header[off..off + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();
        sections.push(Section {
            name,
            vsize: u32_at(&header, off + 8) as u64,
            va: u32_at(&header, off + 12) as u64,
            raw_size: u32_at(&header, off + 16) as u64,
            characteristics: u32_at(&header, off + 36),
        });
    }

    Ok(PeImage {
        base,
        size_of_image,
        sections,
    })
}
