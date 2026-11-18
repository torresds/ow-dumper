//! `ow-core` — reusable, testable core for the Sakura overlay.
//!
//! Layers:
//!
//! ```text
//! MemoryReader / MemoryWriter   (RPM/WPM or MockMemory)
//!         │
//! Decryptor (2.25 component chain + visibility bit)
//!         │
//! EntityIterator  ──►  PlayerEntity (pawn/controller/health/bones/team/ult)
//!         │
//! View (camera view+projection)  ──►  build_scene()  ──►  Scene (screen data)
//!         │
//! Settings (ini) / heroes / outline / math / esp
//! ```
//!
//! Patch data lives in [`offsets::patch`] and [`decryptor`]; everything else is
//! stable logic. The mock ([`mock`], [`mockworld`]) lets the whole pipeline run
//! without the game, including the ESP projection (`MockWorld::scene`).

// Forum dumps spell GUIDs as 0x4000_0000_0002_8B7 (4-4-4-3 groups).
#![allow(clippy::unusual_byte_groupings)]

pub mod backtrack;
pub mod decryptor;
pub mod esp;
pub mod heroes;
pub mod iterator;
pub mod math;
pub mod mock;
pub mod mockworld;
pub mod offsets;
pub mod outline;
pub mod pool_ids;
pub mod raycast;
pub mod raycast_native;
pub mod reader;
pub mod settings;
pub mod skill_cooldowns;
pub mod skills;
pub mod usercmd;
pub mod view;

#[cfg(windows)]
pub mod win;

pub use decryptor::{decrypt_2025_0, identity_decryptor, Decryptor, DecryptorImpl, PatchKeys};
pub use esp::{build_scene, EspOptions, ProjectedPlayer, Scene};
pub use heroes::{Hero, Role};
pub use iterator::{Config, EntityIterator, PlayerEntity};
pub use math::{Mat4, Rect, Vec3};
pub use mock::MockMemory;
pub use offsets::{comp, entity, fields, is_valid_ptr, patch, registry};
pub use outline::{encrypt_outline, OutlineType};
pub use reader::{MemError, MemoryReader, MemoryWriter};
pub use settings::{Colors, EspSettings, Settings, UiSettings};
pub use view::{read_view, View};

#[cfg(windows)]
pub use win::{read_local_uid, read_patch_keys, SelfProcess, WindowsProcess};
