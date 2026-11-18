//! Code scanning: finds clusters of random 64-bit immediates (the decrypt
//! chains) and disassembles them for manual/automatic extraction.

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter};

use crate::scan::Region;

#[derive(Debug, Clone, Copy)]
pub struct ImmSite {
    pub addr: u64,
    pub value: u64,
}

#[derive(Debug, Clone)]
pub struct Cluster {
    pub start: u64,
    pub end: u64,
    pub sites: Vec<ImmSite>,
}

/// Collects `movabs r64, imm64` and `alu rax, imm64` sites from executable
/// chunks. Raw pattern matching keeps this independent of decode alignment.
pub fn collect_imm_sites(regions: &[Region]) -> Vec<ImmSite> {
    let mut out = Vec::new();
    for region in regions.iter().filter(|r| r.executable) {
        let b = &region.bytes;
        if b.len() < 10 {
            continue;
        }
        for i in 0..b.len() - 10 {
            let rex = b[i];
            if rex != 0x48 && rex != 0x49 {
                continue;
            }
            let op = b[i + 1];
            let is_movabs = (0xB8..=0xBF).contains(&op);
            let is_alu_rax =
                rex == 0x48 && matches!(op, 0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D);
            if !is_movabs && !is_alu_rax {
                continue;
            }
            let value = u64::from_le_bytes(b[i + 2..i + 10].try_into().unwrap());
            // Random-looking constants: not a small integer, not a canonical
            // user pointer.
            if value < 0x1_0000_0000 || (0x1_0000..0x7FFF_FFFF_FFFF).contains(&value) {
                continue;
            }
            if value.count_ones() < 16 {
                continue;
            }
            out.push(ImmSite {
                addr: region.base + i as u64,
                value,
            });
        }
    }
    out.sort_by_key(|s| s.addr);
    out
}

pub fn clusters(sites: &[ImmSite], window: u64) -> Vec<Cluster> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < sites.len() {
        let start = i;
        let mut j = i + 1;
        while j < sites.len() && sites[j].addr - sites[i].addr <= window {
            j += 1;
        }
        if j - start >= 4 {
            out.push(Cluster {
                start: sites[start].addr,
                end: sites[j - 1].addr,
                sites: sites[start..j].to_vec(),
            });
        }
        i = j;
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.sites.len()));
    out.truncate(24);
    out
}

/// Disassembles around `addr` for `count` instructions.
pub fn disassemble(
    reader: &impl ow_core::MemoryReader,
    base: u64,
    addr: u64,
    count: usize,
) -> Vec<String> {
    disassemble_at(reader, base, addr, count)
}

/// Disassembles starting exactly at `addr` (no alignment guess).
pub fn disassemble_at(
    reader: &impl ow_core::MemoryReader,
    base: u64,
    addr: u64,
    count: usize,
) -> Vec<String> {
    let start = addr;
    let len = 0x600usize;
    let mut bytes = vec![0u8; len];
    if reader.read(start, &mut bytes).is_err() {
        return vec![format!("cannot read code at {start:#x}")];
    }

    let mut decoder = Decoder::with_ip(64, &bytes, start, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut out = Vec::new();
    let mut instr = Instruction::default();
    let mut n = 0usize;
    while decoder.can_decode() && n < count {
        decoder.decode_out(&mut instr);
        let ip = instr.ip();
        let mut text = String::new();
        formatter.format(&instr, &mut text);
        let glob = if instr.is_ip_rel_memory_operand() {
            let target = instr.ip_rel_memory_address();
            if target >= base && target < base + 0x1000_0000 {
                format!("   ; rva={:#x}", target.wrapping_sub(base))
            } else {
                format!("   ; -> {target:#x}")
            }
        } else {
            String::new()
        };
        out.push(format!("{ip:#012x}  {text}{glob}"));
        n += 1;
        if ip >= addr + 0x200 {
            break;
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct FieldXref {
    pub addr: u64,
    pub field: u64,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct XrefCluster {
    pub start: u64,
    pub end: u64,
    pub fields: Vec<u64>,
    pub xrefs: Vec<FieldXref>,
}

const FIELDS: &[u64] = &[0x80, 0x110, 0x130, 0x138, 0x58, 0x98, 0xD4, 0xE0, 0x140, 0xB0];

/// Disassembles executable chunks and records non-RIP memory operands with
/// displacements that belong to the entity layout.
pub fn find_field_xrefs(regions: &[Region]) -> Vec<FieldXref> {
    let mut out = Vec::new();
    let mut formatter = IntelFormatter::new();
    for region in regions.iter().filter(|r| r.executable) {
        if region.bytes.len() < 16 {
            continue;
        }
        let mut decoder = Decoder::with_ip(64, &region.bytes, region.base, DecoderOptions::NONE);
        let mut instr = Instruction::default();
        while decoder.can_decode() {
            let ip = decoder.ip();
            decoder.decode_out(&mut instr);
            if instr.is_ip_rel_memory_operand() || instr.memory_base() == iced_x86::Register::None {
                continue;
            }
            let disp = instr.memory_displacement64();
            if !FIELDS.contains(&disp) {
                continue;
            }
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            out.push(FieldXref {
                addr: ip,
                field: disp,
                text,
            });
        }
    }
    out
}

pub fn cluster_xrefs(xrefs: &[FieldXref]) -> Vec<XrefCluster> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < xrefs.len() {
        let start = i;
        let mut j = i + 1;
        while j < xrefs.len() && xrefs[j].addr - xrefs[i].addr <= 0x400 {
            j += 1;
        }
        let window = &xrefs[start..j];
        let mut fields: Vec<u64> = window.iter().map(|x| x.field).collect();
        fields.sort_unstable();
        fields.dedup();
        if fields.len() >= 2 {
            out.push(XrefCluster {
                start: window[0].addr,
                end: window[window.len() - 1].addr,
                fields,
                xrefs: window.to_vec(),
            });
        }
        i = j;
    }
    out.sort_by_key(|c| std::cmp::Reverse(c.fields.len() * 100 + c.xrefs.len()));
    out.truncate(200);
    out
}
