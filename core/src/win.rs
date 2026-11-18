//! Windows memory backends.
//!
//! Two backends, one trait:
//!
//! * [`SelfProcess`] — the injected DLL reading the game it lives in, through
//!   `GetCurrentProcess()` + `ReadProcessMemory`/`WriteProcessMemory`. Still
//!   RPM/WPM, no direct dereferences.
//! * [`WindowsProcess`] — an external `OpenProcess` handle, for tools that run
//!   outside the game.
//!
//! Both implement `region_size` through `VirtualQueryEx`, which is how the
//! entity array is sized when the registry header is unavailable.

use std::ffi::c_void;
use std::mem::size_of;

use anyhow::{anyhow, Context, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::decryptor::PatchKeys;
use crate::offsets::{is_valid_ptr, patch};
use crate::reader::{MemError, MemoryReader, MemoryWriter};

#[inline]
fn rpm(handle: HANDLE, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
    let mut read = 0usize;
    // SAFETY: `buf` is valid for `buf.len()` bytes; RPM writes at most that.
    let res = unsafe {
        ReadProcessMemory(
            handle,
            addr as *const c_void,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            Some(&mut read),
        )
    };
    if res.is_err() || read != buf.len() {
        return Err(MemError::ReadFailed {
            addr,
            size: buf.len(),
        });
    }
    Ok(())
}

#[inline]
fn wpm(handle: HANDLE, addr: u64, buf: &[u8]) -> Result<(), MemError> {
    let mut written = 0usize;
    // SAFETY: `buf` is valid for `buf.len()` bytes; WPM reads at most that.
    let res = unsafe {
        WriteProcessMemory(
            handle,
            addr as *const c_void,
            buf.as_ptr().cast::<c_void>(),
            buf.len(),
            Some(&mut written),
        )
    };
    if res.is_err() || written != buf.len() {
        return Err(MemError::WriteFailed {
            addr,
            size: buf.len(),
        });
    }
    Ok(())
}

fn region_size_of(handle: HANDLE, addr: u64) -> Option<usize> {
    // SAFETY: valid output struct; VirtualQueryEx writes at most its size.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let written = unsafe {
        VirtualQueryEx(
            handle,
            Some(addr as *const c_void),
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 || mbi.State != MEM_COMMIT || mbi.RegionSize == 0 {
        return None;
    }
    Some(mbi.RegionSize)
}

// ─────────────────────────────────────────────────────────────
// Self process (injected DLL)
// ─────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Copy, Default)]
pub struct SelfProcess;

impl SelfProcess {
    /// Base address of the executable module (the game itself).
    pub fn base() -> Option<u64> {
        // SAFETY: plain Win32 query, no arguments.
        unsafe { GetModuleHandleW(None).ok().map(|h| h.0 as u64) }
    }

    pub fn pid() -> u32 {
        // SAFETY: trivial.
        unsafe { windows::Win32::System::Threading::GetCurrentProcessId() }
    }
}

impl MemoryReader for SelfProcess {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle with full access.
        rpm(unsafe { GetCurrentProcess() }, addr, buf)
    }

    fn region_size(&self, addr: u64) -> Option<usize> {
        region_size_of(unsafe { GetCurrentProcess() }, addr)
    }
}

impl MemoryWriter for SelfProcess {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        wpm(unsafe { GetCurrentProcess() }, addr, buf)
    }
}

// ─────────────────────────────────────────────────────────────
// External process
// ─────────────────────────────────────────────────────────────
pub struct WindowsProcess {
    handle: HANDLE,
}

// SAFETY: RPM/WPM are thread-safe; the handle is only used through them.
unsafe impl Send for WindowsProcess {}
unsafe impl Sync for WindowsProcess {}

impl WindowsProcess {
    pub fn open(pid: u32) -> Result<Self> {
        let access = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION;
        // SAFETY: plain Win32 call, handle checked below.
        let handle = unsafe { OpenProcess(access, false, pid) }
            .with_context(|| format!("OpenProcess(pid={pid})"))?;
        if handle.is_invalid() {
            return Err(anyhow!("OpenProcess returned an invalid handle"));
        }
        Ok(Self { handle })
    }

    pub fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl MemoryReader for WindowsProcess {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        rpm(self.handle, addr, buf)
    }

    fn region_size(&self, addr: u64) -> Option<usize> {
        region_size_of(self.handle, addr)
    }
}

impl MemoryWriter for WindowsProcess {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        wpm(self.handle, addr, buf)
    }
}

impl Drop for WindowsProcess {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Patch keys and local UID
// ─────────────────────────────────────────────────────────────
/// Reads the 2.25 component key pair from the live process.
pub fn read_patch_keys<R: MemoryReader>(reader: &R, base: u64) -> PatchKeys {
    let key_ptr = reader
        .read_t::<u64>(base + patch::KEY_PTR_RVA as u64)
        .unwrap_or(0);
    let component_qword = if is_valid_ptr(key_ptr) {
        reader
            .read_t::<u64>(key_ptr + patch::COMP_KEY_OFF as u64)
            .unwrap_or(0)
    } else {
        0
    };
    let component_byte = reader
        .read_t::<u8>(base + patch::COMPONENT_BYTE_RVA as u64)
        .unwrap_or(0);
    PatchKeys {
        component_qword,
        component_byte,
    }
}

/// Local player UID through the client-game singleton (2.25, #7729).
pub fn read_local_uid<R: MemoryReader>(reader: &R, base: u64) -> Option<u32> {
    let client_game = base + patch::CLIENT_GAME_RVA as u64;
    let mut v: u64 = reader.read_t(client_game + 0x30).ok()?;
    if v == 0 {
        return None;
    }
    v = v.wrapping_sub(0x057C_DD83_3EAB_B80C);
    v ^= 0x18BA_A1FB_79FC_86CE;
    v = v.rotate_right(61);
    v = v.wrapping_add(0x3B8A_21D4_E765_5F41);
    if !is_valid_ptr(v) {
        return None;
    }
    reader
        .read_t::<u32>(v + patch::LOCAL_UID_OFF as u64)
        .ok()
        .filter(|uid| *uid != 0)
}

/// Convenience: base + patch keys for the injected overlay.
pub fn self_patch_keys() -> (Option<u64>, PatchKeys) {
    let base = SelfProcess::base();
    match base {
        Some(base) => (Some(base), read_patch_keys(&SelfProcess, base)),
        None => (None, PatchKeys::default()),
    }
}

// ─────────────────────────────────────────────────────────────
// Process / module discovery (external tools)
// ─────────────────────────────────────────────────────────────
fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

pub fn find_pid(name: &str) -> Result<Option<u32>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .context("CreateToolhelp32Snapshot(processes)")?;

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
    let mut found = None;
    while ok {
        if wide_to_string(&entry.szExeFile).eq_ignore_ascii_case(name) {
            found = Some(entry.th32ProcessID);
            break;
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
    }

    unsafe {
        let _ = CloseHandle(snapshot);
    }
    Ok(found)
}

pub fn module_base(pid: u32, module: &str) -> Result<u64> {
    let flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;
    let snapshot = unsafe { CreateToolhelp32Snapshot(flags, pid) }
        .with_context(|| format!("CreateToolhelp32Snapshot(modules, pid={pid})"))?;

    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

    let mut ok = unsafe { Module32FirstW(snapshot, &mut entry) }.is_ok();
    let mut base = None;
    while ok {
        if wide_to_string(&entry.szModule).eq_ignore_ascii_case(module) {
            base = Some(entry.modBaseAddr as u64);
            break;
        }
        ok = unsafe { Module32NextW(snapshot, &mut entry) }.is_ok();
    }

    unsafe {
        let _ = CloseHandle(snapshot);
    }
    base.ok_or_else(|| anyhow!("module {module} not found in pid {pid}"))
}

pub fn module_base_any(pid: u32, names: &[&str]) -> Result<(String, u64)> {
    let mut last_err = None;
    for name in names {
        match module_base(pid, name) {
            Ok(base) => return Ok(((*name).to_string(), base)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no module candidates given")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_process_reads_its_own_memory() {
        let value = 0x1122_3344_5566_7788u64;
        let addr = &value as *const u64 as u64;
        let read: u64 = SelfProcess.read_t(addr).unwrap();
        assert_eq!(read, value);
        assert!(SelfProcess.region_size(addr).is_some());
    }

    #[test]
    fn self_process_writes_its_own_memory() {
        let mut value = 0u64;
        let addr = &mut value as *mut u64 as u64;
        SelfProcess.write_t(addr, 0xDEAD_BEEFu32).unwrap();
        assert_eq!(SelfProcess.read_t::<u32>(addr).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn patch_keys_read_does_not_panic_on_a_missing_base() {
        // Address 0 cannot be read; the helper must return zeroed keys.
        let keys = read_patch_keys(&SelfProcess, 0);
        assert_eq!(keys, PatchKeys::default());
    }
}
