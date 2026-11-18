//! ow-dump - structural offset discovery against the live process.
//!
//! No AOB signatures: it validates structures instead.
//!
//! 1. parse PE sections and scan readable data for build strings;
//! 2. find the entity registry by validating header + slots + entity bitmaps;
//! 3. find the camera by testing every qword against the 2.25 chain;
//! 4. find the component key pointer + byte key by brute-forcing candidates
//!    against real encrypted component entries;
//! 5. (next) fingerprint component ids and health/bone offsets.
//!
//! Everything is read-only.

#![allow(dead_code)]
#![allow(clippy::all)]

mod aob;
mod buildinfo;
mod features;
mod game;
mod code;
mod heap;
mod live;
mod pe;
mod scan;

use std::time::Instant;

use anyhow::{anyhow, Result};
use ow_core::offsets::is_valid_ptr;
use ow_core::win::{module_base_any, WindowsProcess};
use ow_core::MemoryReader;

use crate::scan::{
    collect_entries, find_build_strings, find_camera, find_headers, find_keys, find_pattern,
    find_registry, find_slot_arrays, read_regions,
};

fn main() -> Result<()> {
    let mut process_name = String::from("Overwatch.exe");
    let mut pid: Option<u32> = None;
    let mut skip_scan = false;
    let mut heap_mb: u64 = 1024;
    let mut code_mode = false;
    let mut build_only = false;
    let mut list_only = false;
    let mut entities_mode = false;
    let mut do_heap = false;
    let mut game_mode = false;
    let mut disasm_rva: Option<u64> = None;
    let mut fov_scan = false;
    let mut fov_set: Option<f32> = None;
    let mut at: Option<u64> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-p" | "--process" => {
                process_name = args
                    .next()
                    .ok_or_else(|| anyhow!("--process needs a value"))?
            }
            "--pid" => {
                pid = args.next().and_then(|v| v.parse().ok());
            }
            "--no-scan" => skip_scan = true,
            "--code" => code_mode = true,
            "--build" => build_only = true,
            "--list" => list_only = true,
            "--entities" => entities_mode = true,
            "--heap" => do_heap = true,
            "--game" => game_mode = true,
            "--fov-scan" => fov_scan = true,
            "--fov-set" => fov_set = args.next().and_then(|v| v.parse().ok()),
            "--disasm" => {
                disasm_rva = args
                    .next()
                    .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok());
            }
            "--at" => {
                at = args
                    .next()
                    .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok());
            }
            "--heap-mb" => {
                heap_mb = args.next().and_then(|v| v.parse().ok()).unwrap_or(1024);
            }
            "-h" | "--help" => {
                println!(
                    "ow-dump -- structural offsets for the running game\n\n\
                     USAGE: ow-dump [OPTIONS]\n\n\
                     OPTIONS:\n  -p, --process <NAME>  exe name (default Overwatch.exe)\n      --pid <PID>        attach by pid\n      --no-scan          only dump PE/module info\n"
                );
                return Ok(());
            }
            other => eprintln!("ignoring unknown argument: {other}"),
        }
    }

    let pid = match pid {
        Some(pid) => pid,
        None => ow_core::win::find_pid(&process_name)?
            .ok_or_else(|| anyhow!("process '{process_name}' not found"))?,
    };
    let process = WindowsProcess::open(pid)?;
    let (module, base) =
        module_base_any(pid, &[process_name.as_str(), "Overwatch.exe", "Game.exe"])?;

    println!("process : {process_name} (pid {pid})");
    let build = buildinfo::detect(&process);
    if let Some(name) = &build.build_name {
        println!("build   : {name}");
    }
    if let (Some(branch), Some(number)) = (&build.build_branch, &build.build_number) {
        println!("branch  : {branch} ({number})");
    }
    if let Some(exe) = &build.exe {
        println!("exe     : {}", exe.display());
    }
    println!("module  : {module} @ {base:#x}");

    let t0 = Instant::now();
    let image = pe::parse(&process, base)?;
    println!(
        "PE      : size_of_image={:#x} sections={} ({:.0} ms)",
        image.size_of_image,
        image.sections.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    for s in &image.sections {
        println!(
            "  {:<8} va={:#010x} vsize={:#010x} raw={:#010x} r={} w={} x={}",
            s.name,
            s.va,
            s.vsize,
            s.raw_size,
            s.readable() as u8,
            s.writable() as u8,
            s.executable() as u8
        );
    }

    if game_mode {
        game::dump(&process, base)?;
        return Ok(());
    }

    if let Some(rva) = disasm_rva {
        println!("== disasm rva {rva:#x} (addr {:#x}) ==", base + rva);
        for line in code::disassemble_at(&process, base, base + rva, 160) {
            println!("{line}");
        }
        return Ok(());
    }

    if std::env::args().any(|a| a == "--features") {
        features::inspect(&process, base)?;
        return Ok(());
    }

    if build_only || skip_scan {
        return Ok(());
    }

    if list_only {
        if let Some(list) = live::read_entity_list(&process, base, 4096) {
            println!("\nentity list @ rva={:#x}", 0x3A4E998u64);
            println!(
                "slots={:#x} count={} capacity={} entities={}",
                list.slots,
                list.count,
                list.capacity,
                list.entities.len()
            );
            for ent in list.entities.iter().take(12) {
                let Ok(bitmap) = process.read_t::<[u64; 3]>(*ent + 0x110) else {
                    continue;
                };
                let Ok(uid) = process.read_t::<u32>(*ent + 0x138) else {
                    continue;
                };
                let Ok(table) = process.read_t::<u64>(*ent + 0x80) else {
                    continue;
                };
                println!(
                    "  ent={ent:#x} uid={uid:#010x} table={table:#x} bitmap={:x?}",
                    bitmap
                );
            }
        } else {
            println!("entity list not found");
        }
        return Ok(());
    }

    let t0 = Instant::now();
    let regions = read_regions(&process, &image);
    let total: usize = regions.iter().map(|r| r.bytes.len()).sum();
    println!(
        "\nread {} readable sections ({} bytes, {:.0} ms)",
        regions.len(),
        total,
        t0.elapsed().as_secs_f64() * 1000.0
    );

    let t0 = Instant::now();
    let strings = find_build_strings(&regions);
    println!(
        "\n── build strings ({} in {:.0} ms) ─────────────────────────",
        strings.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    for s in strings.iter().take(25) {
        println!("  {s}");
    }

    if fov_scan || fov_set.is_some() {
        features::fov_scan(&process, base, &regions, fov_set)?;
        return Ok(());
    }

    let module_range = (base, image.size_of_image as u64);

    println!("\n── AOB signatures ─────────────────────────────────────────");
    for sig in aob::SIGNATURES {
        let hits = aob::scan(&regions, sig.pattern);
        println!("  {:<16} {} hit(s)", sig.name, hits.len());
        for addr in hits.iter().take(4) {
            if let (Some(disp_at), true) = (sig.rip_disp_at, sig.rip_end > 0) {
                if let Some(target) = aob::rip_target(&process, *addr, disp_at, sig.rip_end) {
                    let value = process.read_t::<u64>(target).unwrap_or(0);
                    println!(
                        "      @ rva={:#x} -> global rva={:#x} value={:#x}",
                        addr.wrapping_sub(base),
                        target.wrapping_sub(base),
                        value
                    );
                }
            } else {
                println!("      @ rva={:#x}", addr.wrapping_sub(base));
            }
        }
    }

    if let Some(rva) = at {
        println!("\n── disassembly @ rva={rva:#x} ──────────────────────────────");
        for line in code::disassemble(&process, base, base + rva, 260) {
            println!("  {line}");
        }
        return Ok(());
    }

    if std::env::args().any(|a| a == "--keyobjs") {
        let Some(l) = live::read_entity_list(&process, base, 4096) else {
            return Ok(());
        };
        let entries = live::component_entries(&process, &l.entities);
        let probe: Vec<u64> = entries.iter().take(4).map(|(_, e)| *e).collect();
        println!("entries={} probe={:x?}", entries.len(), probe);
        let mut seen = std::collections::HashSet::new();
        let mut tested = 0usize;
        for region in regions.iter().filter(|r| r.writable && !r.executable) {
            let mut i = 0usize;
            while i + 8 <= region.bytes.len() {
                let p = u64::from_le_bytes(region.bytes[i..i + 8].try_into().unwrap());
                i += 8;
                if !is_valid_ptr(p) || p & 0xF != 0 || p >= module_range.0 {
                    continue;
                }
                if !seen.insert(p) {
                    continue;
                }
                for off in [0x2Cu64, 0x30, 0x32, 0x28] {
                    let Ok(key) = process.read_t::<u64>(p + off) else {
                        continue;
                    };
                    if key == 0 {
                        continue;
                    }
                    tested += 1;
                    for variant in 0..4 {
                        let valid = probe
                            .iter()
                            .filter(|e| {
                                let x = live::chain(**e, key, 0xF2, variant);
                                is_valid_ptr(x) && x & 0xF == 0
                            })
                            .count();
                        if valid >= 2 {
                            println!(
                                "HIT obj={p:#x} off={off:#x} key={key:#018x} variant={variant} valid={valid}"
                            );
                        }
                    }
                }
            }
        }
        println!("tested={tested}");
        return Ok(());
    }

    if std::env::args().any(|a| a == "--bruteheap") {
        let Some(l) = live::read_entity_list(&process, base, 4096) else {
            return Ok(());
        };
        let entries = live::component_entries(&process, &l.entities);
        let probe: Vec<u64> = entries.iter().take(4).map(|(_, e)| *e).collect();
        println!("entries={} probe={:x?}", entries.len(), probe);
        if probe.len() >= 3 {
            let mut hits = 0usize;
            let scanned =
                heap::for_each_heap_qword(&process, module_range, heap_mb * 1024 * 1024, |key| {
                    for variant in 0..2 {
                        let ok = probe.iter().all(|e| {
                            let p = live::chain(*e, key, 0xF2, variant);
                            is_valid_ptr(p) && p & 0xF == 0
                        });
                        if ok {
                            let plain: Vec<u64> = probe
                                .iter()
                                .map(|e| live::chain(*e, key, 0xF2, variant))
                                .collect();
                            println!("HIT variant={variant} key={key:#018x} plain={plain:x?}");
                            hits += 1;
                        }
                    }
                    hits < 8
                });
            println!("scanned={} MB hits={hits}", scanned / (1024 * 1024));
        }
        return Ok(());
    }

    if std::env::args().any(|a| a == "--decrypt") {
        let list = live::read_entity_list(&process, base, 4096);
        if let Some(l) = &list {
            println!(
                "\nentity list global={:#x} slots={:#x} count={} cap={}",
                l.base, l.slots, l.count, l.capacity
            );
            let entries = live::component_entries(&process, &l.entities);
            println!("entries: {}", entries.len());
            for (cid, enc) in entries.iter().take(12) {
                println!("  cid={cid:#04x} enc={enc:#018x}");
            }
            let byte = process.read_t::<u8>(base + 0x387E182).unwrap_or(0);
            println!("byte key: {byte:#04x}");
            let mut keys = live::read_key_candidates(&process, base);
            if let Some(l) = &list {
                if let Some(first) = l.entities.first() {
                    if let Ok(table) = process.read_t::<u64>(*first + 0x80) {
                        for off in [0x2Cu64, 0x32, 0x30] {
                            if let Ok(k) = process.read_t::<u64>(table + off) {
                                keys.push((k, table + off, off));
                            }
                        }
                    }
                }
            }
            for (key, kaddr, koff) in keys {
                for variant in 0..7 {
                    let plain: Vec<u64> = entries
                        .iter()
                        .take(6)
                        .map(|(_, e)| live::chain(*e, key, byte, variant))
                        .collect();
                    let valid = plain
                        .iter()
                        .filter(|p| is_valid_ptr(**p) && **p & 0xF == 0)
                        .count();
                    println!(
                        "  key={key:#018x} @ {kaddr:#x} (off {koff:#x}) variant={variant} valid={valid}/{}",
                        plain.len()
                    );
                    println!("      plain={:x?}", plain);
                }
            }
        }
        return Ok(());
    }

    if std::env::args().any(|a| a == "--brute") {
        let list = live::read_entity_list(&process, base, 4096);
        println!("\n── live entity list ───────────────────────────────────────");
        match &list {
            Some(l) => println!(
                "  global={:#x} slots={:#x} count={} capacity={} entities={}",
                l.base,
                l.slots,
                l.count,
                l.capacity,
                l.entities.len()
            ),
            None => println!("  not found"),
        }
        if let Some(l) = &list {
            let entries = live::component_entries(&process, &l.entities);
            println!("  component entries: {}", entries.len());
            for (cid, enc) in entries.iter().take(8) {
                println!("    cid={cid:#04x} enc={enc:#018x}");
            }
            // Candidate keys: every qword in readable data (skip tiny values).
            let mut cands = Vec::new();
            for region in &regions {
                let mut i = 0usize;
                while i + 8 <= region.bytes.len() {
                    let q = u64::from_le_bytes(region.bytes[i..i + 8].try_into().unwrap());
                    if q > 0xFFFF {
                        cands.push((q, region.base.wrapping_sub(base) + i as u64));
                    }
                    i += 8;
                }
            }
            println!("  candidate keys: {}", cands.len());
            let hits = live::brute_key(&entries, &cands, 5);
            println!("  key hits: {}", hits.len());
            for h in hits.iter().take(8) {
                println!(
                    "    key={:#018x} rva={:#x} variant={} plain={:x?}",
                    h.key, h.key_rva, h.variant, h.plain
                );
            }
        }
        return Ok(());
    }

    if let Some(arg) = std::env::args().find(|a| a.starts_with("--xfoc=")) {
        let field = u64::from_str_radix(arg.trim_start_matches("--xfoc=").trim_start_matches("0x"), 16).unwrap_or(0x140);
        let xrefs = code::find_field_xrefs(&regions);
        let hits: Vec<_> = xrefs.iter().filter(|x| x.field == field).take(30).collect();
        println!("\n── xrefs to field {field:#x} ({}) ─────────────────────────", hits.len());
        for x in hits {
            println!("{}  {}", x.addr, x.text);
            for line in code::disassemble(&process, base, x.addr, 18) {
                println!("    {line}");
            }
        }
        return Ok(());
    }

    if std::env::args().any(|a| a == "--xrefs") {
        let xrefs = code::find_field_xrefs(&regions);
        let clusters = code::cluster_xrefs(&xrefs);
        println!(
            "\n── entity field xref clusters ({} xrefs, {} clusters) ──────",
            xrefs.len(),
            clusters.len()
        );
        for (i, c) in clusters.iter().take(8).enumerate() {
            println!(
                "\ncluster #{i} {:#x}..{:#x} fields={:x?}",
                c.start, c.end, c.fields
            );
            for x in &c.xrefs {
                println!(
                    "  {:#012x}  {:<4} {}",
                    x.addr,
                    format!("{:x}", x.field),
                    x.text
                );
            }
            for line in code::disassemble(&process, base, c.start, 80) {
                println!("    {line}");
            }
        }
        return Ok(());
    }

    if entities_mode {
        println!("\n── heap entity scan ───────────────────────────────────────");
        let (ents, scanned) =
            heap::find_heap_entities(&process, module_range, heap_mb * 1024 * 1024, true);
        println!(
            "  scanned={} MB entities={}",
            scanned / (1024 * 1024),
            ents.len()
        );
        for e in ents.iter().take(12) {
            println!(
                "  ent={:#x} uid={:#010x} table={:#x} bitmap={:x?}",
                e.addr, e.uid, e.table, e.bitmap
            );
        }
        if !ents.is_empty() {
            let needles: Vec<u64> = ents.iter().take(64).map(|e| e.addr).collect();
            let ptrs = heap::find_module_pointers(&regions, base, &needles);
            println!("  module pointers to entities: {}", ptrs.len());
            for (rva, addr, needle) in ptrs.iter().take(20) {
                println!("      rva={rva:#x} addr={addr:#x} -> ent={needle:#x}");
            }
        }
        return Ok(());
    }

    if code_mode {
        let sites = code::collect_imm_sites(&regions);
        let clusters = code::clusters(&sites, 0x200);
        println!(
            "\n── immediate clusters ({} sites, {} clusters) ──────────────",
            sites.len(),
            clusters.len()
        );
        for (i, c) in clusters.iter().take(6).enumerate() {
            println!(
                "\ncluster #{i} {:#x}..{:#x} ({} values)",
                c.start,
                c.end,
                c.sites.len()
            );
            for s in &c.sites {
                println!("  {:#012x}  {:#018x}", s.addr, s.value);
            }
            for line in code::disassemble(&process, base, c.start, 120) {
                println!("    {line}");
            }
        }
        return Ok(());
    }

    // Do the 2.25 chain constants still appear in code? This tells us whether
    // only the RVAs moved or the cipher itself changed.
    let chain_constants: [(&str, u64); 10] = [
        ("comp_add_1", 0x71BB_63C5_EAF7_8BAF),
        ("comp_add_2", 0xE855_E0A8_0EBF_17A4),
        ("comp_add_3", 0xC09F_FEDC_BD53_E5FD),
        ("comp_xor_1", 0xC304_28F8_94B2_7FE8),
        ("comp_add_4", 0x6EAA_12A7_C85C_B2C1),
        ("comp_xor_2", 0x1E1B_D726_0A55_82DC),
        ("cam_add", 0xEAE9_FFFD_FBDB_2C9F),
        ("cam_xor", 0xF0E9_B9E6_0E77_F60D),
        ("cam_sub", 0x2BBB_67E6_D9AB_B5EE),
        ("outline", 0x5925_E33F_101A_57B4),
    ];
    println!("\n── 2.25 chain constants in readable code/data ───────────────");
    for (name, value) in chain_constants {
        let bytes = value.to_le_bytes();
        let found = find_pattern(&regions, &bytes);
        println!(
            "  {:<12} {:#018x}  {} hit(s){}",
            name,
            value,
            found.len(),
            found
                .iter()
                .take(2)
                .map(|addr| format!(" @ rva={:#x}", addr.wrapping_sub(base)))
                .collect::<String>()
        );
    }

    let t0 = Instant::now();
    let registries = find_registry(&process, &regions, module_range);
    println!(
        "\n── entity registry ({} candidates in {:.0} ms) ─────────────",
        registries.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    for (i, r) in registries.iter().enumerate() {
        println!(
            "  #{} rva={:#x} slots={:#x} cap={} count={} valid={} score={}",
            i, r.rva, r.slots, r.capacity, r.count, r.valid, r.score
        );
        for (ent, uid) in &r.sample {
            println!("      ent={ent:#x} uid={uid:#010x}");
        }
    }

    let headers = find_headers(&process, &regions, module_range);
    println!(
        "\n── registry header candidates (top {}) ──────────────────────",
        headers.len()
    );
    for (i, h) in headers.iter().take(15).enumerate() {
        println!(
            "  #{} rva={:#x} slots={:#x} cap={} count={} heap_slots={} module_slots={}",
            i, h.rva, h.slots, h.capacity, h.count, h.heap_slots, h.module_slots
        );
        for (ent, marker) in &h.sample {
            println!("      slot ent={ent:#x} marker={marker}");
        }
    }

    let t0 = Instant::now();
    let cameras = find_camera(&process, &regions, module_range);
    println!(
        "\n── camera candidates ({} in {:.0} ms) ──────────────────────",
        cameras.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    for (i, c) in cameras.iter().enumerate() {
        println!(
            "  #{} rva={:#x} dec={:#x} camera=({:.1},{:.1},{:.1}) proj={}",
            i,
            c.rva,
            c.dec,
            c.camera[0],
            c.camera[1],
            c.camera[2],
            c.proj.is_some()
        );
        println!("      view[0..4]={:?}", &c.view[0..4]);
    }

    if let Some(list) = live::read_entity_list(&process, base, 4096) {
        println!("\n── live 2.25.1 entity list ─────────────────────────────────");
        println!(
            "  global_rva={:#x} slots={:#x} count={} capacity={} entities={}",
            0x3A4E998u64,
            list.slots,
            list.count,
            list.capacity,
            list.entities.len()
        );
        for ent in list.entities.iter().take(8) {
            if let Ok(bitmap) = process.read_t::<[u64; 3]>(*ent + 0x110) {
                let Ok(uid) = process.read_t::<u32>(*ent + 0x138) else {
                    continue;
                };
                let Ok(table) = process.read_t::<u64>(*ent + 0x80) else {
                    continue;
                };
                println!(
                    "  ent={ent:#x} uid={uid:#010x} table={table:#x} bitmap={:x?}",
                    bitmap
                );
            }
        }
    }

    let arrays = find_slot_arrays(&process, &regions, module_range);
    println!(
        "\n── slot arrays from data pointers ({}) ─────────────────────",
        arrays.len()
    );
    for (i, a) in arrays.iter().take(12).enumerate() {
        println!(
            "  #{} ptr_rva={:#x} slots={:#x} run={} header={:?}",
            i, a.rva, a.slots, a.run, a.header
        );
        println!(
            "      header_raw={:02x?} entity_like={}",
            a.header_raw, a.entity_like
        );
        println!("      sample={:x?}", a.sample);
    }

    // If the global pointer is encrypted/relocated, look at the heap directly.
    if do_heap && registries.is_empty() {
        println!("\n── heap slot-array scan ───────────────────────────────────");
        let (runs, stats) =
            heap::find_slot_runs(&process, module_range, heap_mb * 1024 * 1024, true);
        println!(
            "  regions={} scanned={} MB runs={}",
            stats.regions,
            stats.scanned / (1024 * 1024),
            stats.runs
        );
        for (i, r) in runs.iter().take(10).enumerate() {
            println!(
                "  #{} slots={:#x} run={} header={:?} valid_entities={}",
                i, r.slots, r.run, r.header, r.valid_entities
            );
            for (ent, marker) in &r.sample {
                println!("      ent={ent:#x} marker={marker}");
            }
            if let Some((rva, addr)) = heap::find_pointer_to(&process, &regions, base, r.slots) {
                println!("      pointer @ rva={rva:#x} addr={addr:#x}");
            }
        }
    }

    if let Some(best) = registries.first() {
        let entries = collect_entries(&process, best.slots, best.count);
        println!(
            "\nid-coded encrypted entries: {} (from registry #0)",
            entries.len()
        );
        for (cid, enc) in entries.iter().take(12) {
            println!("  cid={cid:#04x} enc={enc:#018x}");
        }

        let t0 = Instant::now();
        let keys = find_keys(&process, &regions, module_range, &entries);
        println!(
            "\n── component keys ({} candidates in {:.0} ms) ─────────────",
            keys.len(),
            t0.elapsed().as_secs_f64() * 1000.0
        );
        for (i, k) in keys.iter().enumerate() {
            println!(
                "  #{} rva={:#x} key_ptr={:#x} qword={:#018x} byte={:#04x} ({}/{})",
                i,
                k.rva,
                k.key_ptr,
                k.keys.component_qword,
                k.keys.component_byte,
                k.hits,
                k.checked
            );
        }
    }

    Ok(())
}
