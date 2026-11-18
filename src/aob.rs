//! AOB signature scanner with wildcard support and RIP-relative resolution.

use ow_core::reader::MemoryReader;

use crate::scan::Region;

#[derive(Clone)]
pub struct Signature {
    pub name: &'static str,
    pub pattern: &'static str,
    /// Byte index of the RIP-relative disp32 inside the match, if any.
    pub rip_disp_at: Option<usize>,
    /// Instruction end offset (target = match + end + disp).
    pub rip_end: usize,
}

pub fn parse(pattern: &str) -> Vec<Option<u8>> {
    pattern
        .split_whitespace()
        .map(|tok| {
            if tok == "?" || tok == "??" || tok == "*" {
                None
            } else {
                u8::from_str_radix(tok.trim_start_matches("0x"), 16).ok()
            }
        })
        .collect()
}

/// Returns absolute match addresses.
pub fn scan(regions: &[Region], pattern: &str) -> Vec<u64> {
    let sig = parse(pattern);
    if sig.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for region in regions.iter().filter(|r| r.executable) {
        let bytes = &region.bytes;
        if bytes.len() < sig.len() {
            continue;
        }
        let mut i = 0usize;
        while i + sig.len() <= bytes.len() {
            let mut ok = true;
            for (j, expected) in sig.iter().enumerate() {
                if let Some(b) = expected {
                    if bytes[i + j] != *b {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                out.push(region.base + i as u64);
                i += sig.len().max(1);
            } else {
                i += 1;
            }
        }
    }
    out
}

pub fn rip_target(
    reader: &impl MemoryReader,
    addr: u64,
    disp_at: usize,
    end: usize,
) -> Option<u64> {
    let mut buf = [0u8; 4];
    reader.read(addr + disp_at as u64, &mut buf).ok()?;
    let disp = i32::from_le_bytes(buf) as i64;
    Some((addr as i64 + end as i64 + disp) as u64)
}

pub const SIGNATURES: &[Signature] = &[
    Signature {
        name: "EntityAdmin",
        pattern: "48 03 0D ? ? ? ? 74 60",
        rip_disp_at: Some(3),
        rip_end: 7,
    },
    Signature {
        name: "CameraManager",
        pattern: "48 8B 0D ? ? ? ? 45 33 C0 E8 ? ? ? ? 48 8B E8 F6",
        rip_disp_at: Some(3),
        rip_end: 7,
    },
    Signature {
        name: "VM_Base",
        pattern: "48 8B 05 ? ? ? ? 49 BE ? ? ? ? ? ? ? ? 49 33 C6 48 8B D9",
        rip_disp_at: Some(3),
        rip_end: 7,
    },
    Signature {
        name: "VM_Unencrypted",
        pattern: "48 8B 0D ? ? ? ? 45 33 C0 E8 ? ? ? ? 48 8B F0",
        rip_disp_at: Some(3),
        rip_end: 7,
    },
    Signature {
        name: "GetComponent",
        pattern: "40 53 56 57 48 83 EC ? 4C 8B ??",
        rip_disp_at: None,
        rip_end: 0,
    },
    Signature {
        name: "VisibilityCall",
        pattern: "E8 ? ? ? ? 48 89 83 ? ? ? ? 40 88 BB",
        rip_disp_at: None,
        rip_end: 0,
    },
    Signature {
        name: "OutlineCall",
        pattern: "E8 ? ? ? ? 48 33 43 ? 83 7F ? ? 7E",
        rip_disp_at: None,
        rip_end: 0,
    },
];
