//! Memory access abstraction.
//!
//! Every module in this crate talks to the target through these two traits, so
//! swapping `ReadProcessMemory` for a driver, a DMA card or a syscall stub is a
//! one-file change. `MockMemory` (see [`crate::mock`]) implements the same
//! traits, which is what makes the whole crate testable without the game.

use std::fmt;
use std::mem::size_of;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemError {
    ReadFailed {
        addr: u64,
        size: usize,
    },
    WriteFailed {
        addr: u64,
        size: usize,
    },
    ProcessClosed,
    /// Operation cannot be performed by this backend (e.g. no remote executor).
    Unsupported(&'static str),
    /// Address failed the sanity check before touching the process.
    InvalidAddress(u64),
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFailed { addr, size } => write!(f, "read failed @ {addr:#x} ({size} bytes)"),
            Self::WriteFailed { addr, size } => {
                write!(f, "write failed @ {addr:#x} ({size} bytes)")
            }
            Self::ProcessClosed => write!(f, "process handle closed"),
            Self::Unsupported(what) => write!(f, "unsupported operation: {what}"),
            Self::InvalidAddress(addr) => write!(f, "invalid address {addr:#x}"),
        }
    }
}

impl std::error::Error for MemError {}

pub trait MemoryReader: Send + Sync {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError>;

    /// Size of the committed region that contains `addr`, when the backend can
    /// query it (Windows: `VirtualQueryEx`). Used to size the entity array.
    fn region_size(&self, _addr: u64) -> Option<usize> {
        None
    }

    /// Reads a plain-old-data value.
    ///
    /// # Safety contract
    /// `T` must be valid for any bit pattern (integers, floats, arrays of
    /// them, `#[repr(C)]` structs of such fields). This is enforced socially
    /// because the trait cannot express "no padding / no invalid states"; all
    /// call sites in this crate read primitives or `#[repr(C)]` POD structs.
    fn read_t<T: Copy>(&self, addr: u64) -> Result<T, MemError> {
        debug_assert!(size_of::<T>() > 0);
        let mut out = std::mem::MaybeUninit::<T>::uninit();
        // SAFETY: `out` is a valid, properly aligned, uninitialized `T`; the
        // slice only exposes its bytes to the reader.
        let buf = unsafe {
            std::slice::from_raw_parts_mut(out.as_mut_ptr().cast::<u8>(), size_of::<T>())
        };
        self.read(addr, buf)?;
        // SAFETY: caller guarantees `T` is POD, so every bit pattern is valid.
        Ok(unsafe { out.assume_init() })
    }
}

pub trait MemoryWriter: Send + Sync {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError>;

    fn write_t<T: Copy>(&self, addr: u64, val: T) -> Result<(), MemError> {
        debug_assert!(size_of::<T>() > 0);
        // SAFETY: `val` is a live `T`; reading its bytes as `u8` is valid for
        // the duration of the call.
        let buf =
            unsafe { std::slice::from_raw_parts((&val as *const T).cast::<u8>(), size_of::<T>()) };
        self.write(addr, buf)
    }
}

// ─────────────────────────────────────────────────────────────
// Ergonomic forwarding impls: `&reader` is itself a reader.
// ─────────────────────────────────────────────────────────────
impl<T: MemoryReader + ?Sized> MemoryReader for &T {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        (**self).read(addr, buf)
    }

    fn region_size(&self, addr: u64) -> Option<usize> {
        (**self).region_size(addr)
    }
}

impl<T: MemoryWriter + ?Sized> MemoryWriter for &T {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        (**self).write(addr, buf)
    }
}

impl<T: MemoryReader + ?Sized> MemoryReader for std::sync::Arc<T> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemError> {
        (**self).read(addr, buf)
    }

    fn region_size(&self, addr: u64) -> Option<usize> {
        (**self).region_size(addr)
    }
}

impl<T: MemoryWriter + ?Sized> MemoryWriter for std::sync::Arc<T> {
    fn write(&self, addr: u64, buf: &[u8]) -> Result<(), MemError> {
        (**self).write(addr, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Bare;

    impl MemoryReader for Bare {
        fn read(&self, _addr: u64, _buf: &mut [u8]) -> Result<(), MemError> {
            Err(MemError::ProcessClosed)
        }
    }

    #[test]
    fn read_t_propagates_errors() {
        let r = Bare;
        assert_eq!(r.read_t::<u32>(0x10).unwrap_err(), MemError::ProcessClosed);
    }

    #[test]
    fn error_display_is_useful() {
        let msg = MemError::ReadFailed {
            addr: 0xdead,
            size: 8,
        }
        .to_string();
        assert!(msg.contains("0xdead"), "{msg}");
    }
}
