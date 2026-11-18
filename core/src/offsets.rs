//! Stable layout offsets plus the patch-specific RVA table.
//!
//! Target: **2.25.0.0.154088** (2026-10-06), the newest global dump in the
//! archive (`details/01.md` #7729, corroborated by #7735/#7772/#7793/#7796).
//! The RsExternal C++ source in `details/sources` is a July build (pre-2.24
//! component shift); its *structure* is reused, its numbers are not.
//!
//! Updating a patch means touching [`patch`] and the decrypt chain in
//! [`crate::decryptor`] only.

pub mod entity {
    /// Pointer to the component table (array of encrypted `u64` slots).
    pub const COMPONENT_TABLE: u32 = 0x80;
    /// 3 groups x 8 bytes of presence bits.
    pub const COMPONENT_BITMAP: u32 = 0x110;
    /// 3 bytes, one per bitmap group: base index into the component table.
    pub const COMPONENT_INDEX: u32 = 0x130;
    /// Ephemeral `u32` identifier of the entity.
    pub const UID: u32 = 0x138;
    /// Number of bitmap groups (`cid >> 6`).
    pub const BITMAP_GROUPS: u32 = 3;
    /// Stride of the entity array the registry pointer points at.
    pub const ARRAY_STRIDE: usize = 0x10;
}

pub mod registry {
    /// `ENTITY_LIST` points at the slots field; the header is right before it.
    pub const HEADER_BACK: u32 = 0x14;
    pub const HDR_CAPACITY: u32 = 0x00;
    pub const HDR_COUNT: u32 = 0x04;
    pub const HDR_FREE_HEAD: u32 = 0x08;
    pub const HDR_FREE_TAIL: u32 = 0x0C;

    pub const SLOT_ENTITY: u32 = 0x00;
    pub const SLOT_GENERATION: u32 = 0x08;
    pub const SLOT_MARKER: u32 = 0x0C;

    /// `-1` means "slot in use"; anything else is a free-list link.
    pub const MARKER_IN_USE: i32 = -1;
}

/// Component ids for 2.25 (`details/01.md` #7729/#7568/#7562). The 2.24 bump
/// shifted every id below outline by -1; these are the post-shift values.
pub mod comp {
    /// Model / velocity component: world position and bone data.
    pub const MODEL: u8 = 0x04;
    pub const TEAM: u8 = 0x20;
    pub const ROTATION: u8 = 0x2E;
    pub const LINK: u8 = 0x33;
    pub const VISIBILITY: u8 = 0x34;
    pub const SKILL: u8 = 0x36;
    pub const HEALTH: u8 = 0x3A;
    /// Present only on the local player's controller entity.
    pub const CONTROLLER: u8 = 0x42;
    pub const HERO: u8 = 0x53;
    pub const OUTLINE: u8 = 0x5A;
    pub const ABILITY: u8 = 0x86;
}

/// Field offsets inside components.
pub mod fields {
    /// LINK component: UID of the paired pawn. `+0xD0` was reported once
    /// (#7735) but `+0xD4` has far more corroboration; the iterator tries
    /// both.
    pub const LINK_PAWN_UID: u32 = 0xD4;
    pub const LINK_PAWN_UID_ALT: u32 = 0xD0;

    /// HEALTH component: first pool block and its single-field shortcuts.
    pub const HEALTH_POOL_BASE: u32 = 0xD8;
    pub const HEALTH_MAX: u32 = 0xE0;
    pub const HEALTH_CUR: u32 = 0xE4;

    /// TEAM component: `u32` flags, team id in bits 23..27.
    pub const TEAM_FLAGS: u32 = 0x58;
    pub const TEAM_MASK: u32 = 0x0F80_0000;
    pub const TEAM_SHIFT: u32 = 23;

    /// VISIBILITY component: `u64` flags; bit 0x4 = visible (2.25, three
    /// independent confirmations: #7729, #7766, #7777).
    pub const VIS_FLAGS: u32 = 0x98;
    pub const VIS_VISIBLE_BIT: u64 = 0x4;

    /// MODEL component: world position and bone data pointer.
    pub const MODEL_POSITION: u32 = 0x200;
    pub const MODEL_BONE_DATA: u32 = 0x8B0;

    /// Rotation component: `[+0x888] + 0x8EC` is the body yaw (x) per the
    /// Sept correction (#7548); `+0x90C` is the older value (tried second).
    pub const ROTATION_PTR: u32 = 0x888;
    pub const ROTATION_YAW: u32 = 0x8EC;
    pub const ROTATION_YAW_ALT: u32 = 0x90C;

    /// HERO component: `u64 & 0xffff` is the hero id.
    pub const HERO_ID: u32 = 0xD0;

    /// The reference subtracts 1.0 from the projected Y position; newer
    /// reports use the pelvis bone instead. Kept as data, default 0.
    pub const POSITION_Y_BIAS: f32 = 0.0;
}

/// Bone layout (`MODEL + 0x8B0` -> bone data -> bones base).
pub mod bone {
    pub const INNER_PTR_OFF: u32 = 0x00;
    pub const BASE_PTR: u32 = 0x20;
    pub const INNER_TABLE: u32 = 0x38;
    /// Count has been reported at both `+0x64` and `+0x66`.
    pub const INNER_COUNT: u32 = 0x66;
    pub const INNER_COUNT_ALT: u32 = 0x64;
    pub const STRIDE: u32 = 0x30;
    pub const POS: u32 = 0x20;
    pub const MAX_BONES: usize = 256;
    pub const COUNT: usize = 18;

    /// Bone ids in draw order (`g_boneIds` from the reference).
    pub const IDS: [i32; COUNT] = [
        17, 16, 81, 82, 49, 54, 14, 51, 86, 96, 87, 97, 41, 71, 99, 89, 100, 90,
    ];

    /// Skeleton segments as indices into [`IDS`].
    pub const LINES: [(usize, usize); 17] = [
        (0, 1),
        (1, 2),
        (2, 3),
        (1, 4),
        (4, 6),
        (6, 12),
        (1, 5),
        (5, 7),
        (7, 13),
        (3, 8),
        (8, 10),
        (10, 15),
        (3, 9),
        (9, 11),
        (11, 14),
        (15, 17),
        (14, 16),
    ];

    /// Minimum number of resolved ids for a full skeleton.
    pub const MIN_UNIQUE: usize = 12;
    /// Head bone id (first id in [`IDS`]).
    pub const HEAD_ID: i32 = 17;
}

/// Outline: 2.25 writes the encrypted border type at `outline + 0x58`
/// (#7729). Colour resolution happens upstream and is a separate pointer
/// (#7634, `outline_color_ptr_off = 0xF0`), so colours are opt-in/legacy.
pub mod outline {
    pub const BORDER_FLAG: u32 = 0x58;
    pub const COLOR_PTR: u32 = 0xF0;

    // Legacy (153480-era) colour storage, still present in some builds.
    pub const LEGACY_COLOR_PRIMARY: u32 = 0x110;
    pub const LEGACY_COLOR_SECONDARY: u32 = 0x124;
    pub const LEGACY_COLOR_ENABLED: u32 = 0x114;
    pub const LEGACY_THICKNESS: u32 = 0x130;
}

/// Health is a pool array. `2.25` (#7788/#7796):
/// block base + `0x18 * index`, four entries per block, entry stride `0x18`,
/// `{ id @ +0, max @ +4, max_effective @ +8, current @ +0xC,
///    kind @ +0x10, flags @ +0x14 }`, gated on `+0x15` set and `+0x16` clear.
pub mod health_pools {
    /// HP, armor, barrier blocks.
    pub const BANK_OFFSETS: [u32; 3] = [0xD8, 0x258, 0x3D8];
    pub const SLOTS_PER_BANK: u32 = 4;
    pub const SLOT_STRIDE: u32 = 0x18;
    pub const FLAG_A: u32 = 0x15;
    pub const FLAG_B: u32 = 0x16;
    pub const MAX: u32 = 0x08;
    pub const CUR: u32 = 0x0C;
    pub const KIND: u32 = 0x10;
}

/// Patch-specific RVAs and decrypt constants (2.25.0.0.154088).
pub mod patch {
    /// Human-readable patch label for the UI/logs.
    pub const LABEL: &str = "2.25.0.0.154088 · 2026-10-06";

    /// `EntityList` pointer to the registry slots field (#7729).
    pub const ENTITY_LIST_RVA: u32 = 0x3B40E18;
    /// Encrypted camera pointer (#7729).
    pub const CAMERA_RVA: u32 = 0x3AD8F18;
    /// Client-game singleton (for the local UID chain).
    pub const CLIENT_GAME_RVA: u32 = 0x3CA3668;
    /// Global key pointer (component key).
    pub const KEY_PTR_RVA: u32 = 0x3CA3558;
    /// Offset of the component key inside the key object.
    pub const COMP_KEY_OFF: u32 = 0x32;
    /// Component byte key.
    pub const COMPONENT_BYTE_RVA: u32 = 0x3972A3B;
    /// Local UID inside the game-admin object.
    pub const LOCAL_UID_OFF: u32 = 0x2F0;

    /// Camera chain: `dec = ((enc + ADD) ^ XOR) - SUB`; then
    /// `[+0x20] -> [+0x48]`; view matrix at `+0x140`, projection at `+0xB0`.
    pub const CAMERA_CHAIN_ADD: u64 = 0xEAE9_FFFD_FBDB_2C9F;
    pub const CAMERA_CHAIN_XOR: u64 = 0xF0E9_B9E6_0E77_F60D;
    pub const CAMERA_CHAIN_SUB: u64 = 0x2BBB_67E6_D9AB_B5EE;
    pub const CAMERA_VIEW_OFF: u32 = 0x140;
    pub const CAMERA_PROJ_OFF: u32 = 0xB0;

    /// Maximum entries walked in the entity array (region size sanity cap).
    pub const MAX_ENTITIES: usize = 4096;
    /// Region-size sanity cap from #7550 (bad regions produce garbage).
    pub const MAX_REGION_SIZE: usize = 50_000 * 16;
}

/// Sanity bounds for heap pointers of the target process.
pub const PTR_MIN: u64 = 0x1_0000;
pub const PTR_MAX: u64 = 0x7FFF_FFFF_FFFF;

#[inline]
pub const fn is_valid_ptr(p: u64) -> bool {
    p >= PTR_MIN && p <= PTR_MAX
}

/// Offsets found on the live **2.25.1.0.154905** hotfix (build 154905).
///
/// The entity list moved behind an extra indirection: the global points to a
/// manager object and the slot array lives at `+0xD40`. Count sits at
/// `slots - 0x8`; slot stride 0x10, entity object size 0x158. The component
/// cipher also changed (byte key 0x387E182 = 0xF2); the key object/helper sits
/// in an anti-cheat protected page, so these values are documented rather than
/// wired into the 2.25.0 iterator.
pub mod patch_2_25_1 {
    pub const LABEL: &str = "2.25.1.0.154905 · prometheus-2_25_1_0";
    pub const ENTITY_LIST_RVA: u64 = 0x3A4E998;
    /// Slot arrays live at a dynamic offset inside the manager object
    /// (seen at 0xD40, 0xE70 and 0x1800); scan for the array with valid
    /// entity pointers instead of assuming a fixed offset.
    pub const ENTITY_SLOT_STRIDE: u64 = 0x10;
    pub const ENTITY_OBJECT_SIZE: u64 = 0x158;
    pub const ENTITY_TABLE: u64 = 0x80;
    pub const ENTITY_BITMAP: u64 = 0x110;
    pub const ENTITY_INDEX: u64 = 0x130;
    pub const ENTITY_UID: u64 = 0x138;

    pub const BYTE_KEY_RVA: u64 = 0x387E182;
    pub const GKEY_PTR_RVA: u64 = 0x3BB1F98;
    pub const KEY_OFF: u64 = 0x2C;
    pub const GETTER_RVA: u64 = 0x755E00;
    pub const GETTER_ROTATE_BITS: u32 = 31;
    pub const GETTER_ADD: u64 = 0x0613_65BA_9261_3D6E;
    pub const GETTER_ROR_BITS: u32 = 3;
    pub const GETTER_XOR: u64 = 0x0DE3_42D5_317F_56B5;
    /// Stub at this RVA is `mov rax, imm64; add [rcx], rax; ret`.
    /// The immediate is re-patched by the loader each session.
    pub const HELPER_RVA: u64 = 0x5456F0;
    /// New CameraManager global (view/projection link still being mapped).
    pub const CAMERA_MANAGER_RVA: u64 = 0x3BB20A0;

    pub const COMP_MODEL: u8 = 0x04;
    pub const COMP_TEAM: u8 = 0x20;
    pub const COMP_LINK: u8 = 0x33;
    pub const COMP_VISIBILITY: u8 = 0x34;
    pub const COMP_HEALTH: u8 = 0x3A;
    pub const COMP_CONTROLLER: u8 = 0x43;
    pub const COMP_OUTLINE: u8 = 0x5A;

    /// Full component pointer decryption for 2.25.1. `helper_add` is the
    /// immediate read from `HELPER_RVA` (`mov rax, imm64` at +2..+10).
    pub fn decrypt_component(enc: u64, key: u64, byte_key: u8, helper_add: u64) -> u64 {
        let mut v = enc.rotate_left(GETTER_ROTATE_BITS);
        v ^= key;
        v = v.wrapping_add(GETTER_ADD);
        v ^= byte_key as u64;
        v = v.rotate_right(GETTER_ROR_BITS);
        v = v.wrapping_add(helper_add);
        v ^ GETTER_XOR
    }
}
