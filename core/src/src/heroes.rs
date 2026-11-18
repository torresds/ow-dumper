//! Hero ids, names and roles (2026 roster).
//!
//! Ids from the archive table (posts #6001/#6012 and the Sept/Oct 2026 dumps).
//! The id is read as `u16` from `HERO + 0xD0`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hero {
    pub id: u16,
    pub name: &'static str,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Tank,
    Damage,
    Support,
    Unknown,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tank => "Tank",
            Self::Damage => "Damage",
            Self::Support => "Support",
            Self::Unknown => "Unknown",
        }
    }
}

macro_rules! heroes {
    ($(($id:literal, $name:literal, $role:ident)),* $(,)?) => {
        pub const HEROES: &[Hero] = &[
            $(Hero { id: $id, name: $name, role: Role::$role },)*
        ];
    };
}

heroes![
    (0x0002, "Reaper", Damage),
    (0x0003, "Tracer", Damage),
    (0x0004, "Mercy", Support),
    (0x0005, "Hanzo", Damage),
    (0x0006, "Torbjorn", Damage),
    (0x0007, "Reinhardt", Tank),
    (0x0008, "Pharah", Damage),
    (0x0009, "Winston", Tank),
    (0x000A, "Widowmaker", Damage),
    (0x0015, "Bastion", Damage),
    (0x0016, "Symmetra", Damage),
    (0x0020, "Zenyatta", Support),
    (0x0029, "Genji", Damage),
    (0x0040, "Roadhog", Tank),
    (0x0042, "Cassidy", Damage),
    (0x0065, "Junkrat", Damage),
    (0x0068, "Zarya", Tank),
    (0x006E, "Soldier: 76", Damage),
    (0x0079, "Lucio", Support),
    (0x007A, "D.Va", Tank),
    (0x00DD, "Mei", Damage),
    (0x012E, "Sombra", Damage),
    (0x012F, "Doomfist", Tank),
    (0x013B, "Ana", Support),
    (0x013E, "Orisa", Tank),
    (0x0195, "Brigitte", Support),
    (0x01A2, "Moira", Support),
    (0x01CA, "Wrecking Ball", Tank),
    (0x01EC, "Sojourn", Damage),
    (0x0200, "Ashe", Damage),
    (0x0206, "Echo", Damage),
    (0x0221, "Baptiste", Support),
    (0x0231, "Kiriko", Support),
    (0x0236, "Junker Queen", Tank),
    (0x023B, "Sigma", Tank),
    (0x028D, "Ramattra", Tank),
    (0x0291, "Lifeweaver", Support),
    (0x030A, "Mauga", Tank),
    (0x031C, "Illari", Support),
    (0x032B, "Venture", Damage),
    (0x04E7, "Juno", Support),
];

pub fn lookup(id: u16) -> Option<&'static Hero> {
    HEROES.iter().find(|h| h.id == id)
}

pub fn name(id: u16) -> &'static str {
    lookup(id).map_or("Unknown", |h| h.name)
}

pub fn role(id: u16) -> Role {
    lookup(id).map_or(Role::Unknown, |h| h.role)
}

/// Short label used in the ESP (`TRA`, `DPS`, `SUP`).
pub fn role_short(id: u16) -> &'static str {
    match role(id) {
        Role::Tank => "TANK",
        Role::Damage => "DPS",
        Role::Support => "SUP",
        Role::Unknown => "?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_heroes() {
        assert_eq!(name(0x07), "Reinhardt");
        assert_eq!(role(0x07), Role::Tank);
        assert_eq!(role(0x03), Role::Damage);
        assert_eq!(role(0x04), Role::Support);
        assert_eq!(role_short(0x04), "SUP");
        assert_eq!(name(0xFFFF), "Unknown");
        assert_eq!(lookup(0xFFFF), None);
    }
}
