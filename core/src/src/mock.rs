//! In-process fake of a target process.
//!
//! The whole iterator stack (registry walk, component bitmap decryption,
//! health pools, skill tables, backtrack ring, outline writes...) only needs
//! the two memory traits. `MockMemory` implements both over a flat byte
//! buffer, which gives:
//!
//! * unit/integration tests with zero game or Windows setup,
//! * `cargo run -- --demo`, an end-to-end run of the real code paths,
//! * a reference for what the layouts look like when they are honoured.
//!
//! It is deliberately dumb: a bump allocator plus bounds-checked reads and
//! writes. No paging, no protection bits.

use std::sync::Mutex;

use crate::reader::{MemError, MemoryReader, MemoryWriter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteRecord {
    pub addr: u64,
    pub len: usize,
}

struct Inner {
    bytes: Vec<u8>,
    next: usize,
    writes: Vec<WriteRecord>,
}

pub struct MockMemory {
    base: u64,
    inner: Mutex<Inner>,
}

impl MockMemory {
    pub fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            inner: Mutex::new(Inner {
                bytes: vec![0u8; size],
                next: 0,
                writes: Vec::new(),
            }),
        }
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> usize {
        self.lock().bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn offset(&self, addr: u64, len: usize) -> Result<usize, MemError> {
        let off = addr
            .checked_sub(self.base)
            .ok_or(MemError::ReadFailed { addr, size: len })? as usize;
        let end = off
            .checked_add(len)
            .ok_or(MemError::ReadFailed { addr, size: len })?;
        if end > self.lock().bytes.len() {
            return Err(MemError::ReadFailed { addr, size: len });
        }
        Ok(off)
    }

    /// Bump-allocates `size` bytes with 16-byte alignment, zero-filled.
    pub fn alloc(&self, size: usize) -> u64 {
        self.alloc_aligned(size, 16)
    }

    pub fn alloc_aligned(&self, size: usize, align: usize) -> u64 {
        let align = align.max(1);
        let mut inner = self.lock();
        let start = (inner.next + align - 1) & !(align - 1);
        let end = start + size;
        assert!(
            end <= inner.bytes.len(),
            "mock arena exhausted ({end} > {})",
            inner.bytes.len()
        );
        inner.next = end;
        self.base + start as u64
    }

    /// Raw poke used by the world builder. Panics on out-of-range addresses,
    /// because that is a bug in the test/demo setup, not in the code under test.
    pub fn poke(&self, addr: u64, bytes: &[u8]) {
        let off = self.offset(addr, bytes.len()).expect("poke out of arena");
        let mut inner = self.lock();
        inner.bytes[off..off + bytes.len()].copy_from_slice(bytes);
    }

    pub fn poke_t<T: Copy>(&self, addr: u64, val: T) {
        // SAFETY: test helper; T is a primitive or POD struct at every call site.
        let bytes = unsafe {
            std::slice::from_raw_parts((&val as *const T).cast::<u8>(), std::mem::size_of::<T>())
        };
        self.poke(addr, bytes);
    }

    /// Zeroes a range (used to build "empty"/"not yet cached" states).
    pub fn zero(&self, addr: u64, len: usize) {
        self.poke(addr, &vec![0u8; len]);
    }

    pub fn peek_t<T: Copy>(&self, addr: u64) -> T {
        let mut val = std::mem::MaybeUninit::<T>::uninit();
        // SAFETY: same contract as `read_t`; T is POD at every call site.
        let buf = unsafe {
            std::slice::from_raw_parts_mut(val.as_mut_ptr().cast::<u8>(), std::mem::size_of::<T>())
        };
        self.read(addr, buf).expect("peek out of arena");
        // SAFETY: POD.
        unsafe { val.assume_init() }
    }

    pub fn writes(&self) -> Vec<WriteRecord> {
        self.lock().writes.clone()
    }

    pub fn clear_writes(&self) {
        self.lock().writes.clear();
    }
}

impl MemoryReader for MockMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        let off = self.offset(addr, buf.len())?;
        let inner = self.lock();
        buf.copy_from_slice(&inner.bytes[off..off + buf.len()]);
        Ok(())
    }
}

impl MemoryWriter for MockMemory {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        let off = self.offset(addr, buf.len())?;
        let mut inner = self.lock();
        inner.bytes[off..off + buf.len()].copy_from_slice(buf);
        inner.writes.push(WriteRecord {
            addr,
            len: buf.len(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_roundtrip() {
        let mem = MockMemory::new(0x1000, 0x100);
        let a = mem.alloc(8);
        mem.poke_t::<u64>(a, 0xAABB_CCDD_EEFF_0011);
        assert_eq!(mem.peek_t::<u64>(a), 0xAABB_CCDD_EEFF_0011);
        mem.write_t(a, 7u8).unwrap();
        assert_eq!(mem.peek_t::<u8>(a), 7);
        assert_eq!(mem.writes().len(), 1);
    }

    #[test]
    fn out_of_range_is_an_error_not_a_panic() {
        let mem = MockMemory::new(0x1000, 0x10);
        let mut buf = [0u8; 4];
        assert!(mem.read(0x1000 + 0x0F, &mut buf).is_err());
        assert!(mem.read(0x0FFF, &mut buf).is_err());
    }

    #[test]
    fn allocation_is_aligned() {
        let mem = MockMemory::new(0, 0x1000);
        let _ = mem.alloc(1);
        let a = mem.alloc_aligned(0x10, 0x40);
        assert_eq!(a % 0x40, 0);
    }
}
