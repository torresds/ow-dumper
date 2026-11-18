//! User settings with plain-INI persistence (no serde, no extra deps).
//!
//! Stored at `%APPDATA%\sakura-ow\settings.ini`. The format is intentionally
//! trivial so it is editable by hand and survives schema additions: unknown
//! keys are ignored, missing keys fall back to defaults.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BoxStyle {
    #[default]
    Corner,
    Full,
}

impl BoxStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Corner => "corner",
            Self::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Self::Full,
            _ => Self::Corner,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EspSettings {
    pub enabled: bool,
    pub boxes: bool,
    pub box_style: BoxStyle,
    pub skeleton: bool,
    pub snaplines: bool,
    pub health_bar: bool,
    pub health_text: bool,
    pub names: bool,
    pub hero_names: bool,
    pub distance: bool,
    pub ult: bool,
    pub ult_panel: bool,
    pub team_check: bool,
    pub vis_check: bool,
    pub max_distance: f32,
}

impl Default for EspSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            boxes: true,
            box_style: BoxStyle::Corner,
            skeleton: true,
            snaplines: false,
            health_bar: true,
            health_text: true,
            names: true,
            hero_names: true,
            distance: true,
            ult: true,
            ult_panel: true,
            team_check: true,
            vis_check: false,
            max_distance: 250.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutlineSettings {
    pub enabled: bool,
    pub kind: u64,
    pub team_check: bool,
}

impl Default for OutlineSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: 2,
            team_check: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct UiSettings {
    /// Virtual-key code toggling the menu (`VK_INSERT` by default).
    pub menu_key: i32,
    pub watermark: bool,
    pub scale: f32,
    pub accent: [f32; 4],
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            menu_key: 0x2D, // VK_INSERT
            watermark: true,
            scale: 1.0,
            accent: [0.13, 0.83, 0.93, 1.0],
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Colors {
    pub enemy_visible: [f32; 4],
    pub enemy_hidden: [f32; 4],
    pub teammate: [f32; 4],
    pub text: [f32; 4],
    pub box_fill: [f32; 4],
}

impl Default for Colors {
    fn default() -> Self {
        Self {
            enemy_visible: [0.20, 1.00, 0.35, 1.0],
            enemy_hidden: [1.00, 0.55, 0.15, 1.0],
            teammate: [0.25, 0.65, 1.00, 1.0],
            text: [0.90, 0.92, 0.96, 1.0],
            box_fill: [0.02, 0.03, 0.05, 0.35],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Settings {
    pub esp: EspSettings,
    pub outlines: OutlineSettings,
    pub ui: UiSettings,
    pub colors: Colors,
}

impl Settings {
    pub fn path() -> Option<PathBuf> {
        let appdata = std::env::var_os("APPDATA")?;
        Some(
            PathBuf::from(appdata)
                .join("sakura-ow")
                .join("settings.ini"),
        )
    }

    pub fn load() -> Self {
        Self::path()
            .and_then(|p| Self::load_from(&p).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = Self::path() else {
            return Ok(());
        };
        self.save_to(&path)
    }

    pub fn load_from(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::parse(&text))
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.to_ini())
    }

    pub fn parse(text: &str) -> Self {
        let mut s = Self::default();
        let mut section = "";

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match section {
                "esp" => {
                    let e = &mut s.esp;
                    match key {
                        "enabled" => e.enabled = parse_bool(value),
                        "boxes" => e.boxes = parse_bool(value),
                        "box_style" => e.box_style = BoxStyle::parse(value),
                        "skeleton" => e.skeleton = parse_bool(value),
                        "snaplines" => e.snaplines = parse_bool(value),
                        "health_bar" => e.health_bar = parse_bool(value),
                        "health_text" => e.health_text = parse_bool(value),
                        "names" => e.names = parse_bool(value),
                        "hero_names" => e.hero_names = parse_bool(value),
                        "distance" => e.distance = parse_bool(value),
                        "ult" => e.ult = parse_bool(value),
                        "ult_panel" => e.ult_panel = parse_bool(value),
                        "team_check" => e.team_check = parse_bool(value),
                        "vis_check" => e.vis_check = parse_bool(value),
                        "max_distance" => e.max_distance = parse_f32(value, e.max_distance),
                        _ => {}
                    }
                }
                "outlines" => {
                    let o = &mut s.outlines;
                    match key {
                        "enabled" => o.enabled = parse_bool(value),
                        "kind" => o.kind = value.parse().unwrap_or(o.kind),
                        "team_check" => o.team_check = parse_bool(value),
                        _ => {}
                    }
                }
                "ui" => {
                    let u = &mut s.ui;
                    match key {
                        "menu_key" => u.menu_key = value.parse().unwrap_or(u.menu_key),
                        "watermark" => u.watermark = parse_bool(value),
                        "scale" => u.scale = parse_f32(value, u.scale),
                        "accent" => u.accent = parse_color(value, u.accent),
                        _ => {}
                    }
                }
                "colors" => {
                    let c = &mut s.colors;
                    match key {
                        "enemy_visible" => c.enemy_visible = parse_color(value, c.enemy_visible),
                        "enemy_hidden" => c.enemy_hidden = parse_color(value, c.enemy_hidden),
                        "teammate" => c.teammate = parse_color(value, c.teammate),
                        "text" => c.text = parse_color(value, c.text),
                        "box_fill" => c.box_fill = parse_color(value, c.box_fill),
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        s
    }

    pub fn to_ini(&self) -> String {
        let mut out = String::new();
        let e = &self.esp;
        out.push_str("[esp]\n");
        let _ = writeln!(out, "enabled={}", b(e.enabled));
        let _ = writeln!(out, "boxes={}", b(e.boxes));
        let _ = writeln!(out, "box_style={}", e.box_style.as_str());
        let _ = writeln!(out, "skeleton={}", b(e.skeleton));
        let _ = writeln!(out, "snaplines={}", b(e.snaplines));
        let _ = writeln!(out, "health_bar={}", b(e.health_bar));
        let _ = writeln!(out, "health_text={}", b(e.health_text));
        let _ = writeln!(out, "names={}", b(e.names));
        let _ = writeln!(out, "hero_names={}", b(e.hero_names));
        let _ = writeln!(out, "distance={}", b(e.distance));
        let _ = writeln!(out, "ult={}", b(e.ult));
        let _ = writeln!(out, "ult_panel={}", b(e.ult_panel));
        let _ = writeln!(out, "team_check={}", b(e.team_check));
        let _ = writeln!(out, "vis_check={}", b(e.vis_check));
        let _ = writeln!(out, "max_distance={:.1}", e.max_distance);

        let o = &self.outlines;
        out.push_str("\n[outlines]\n");
        let _ = writeln!(out, "enabled={}", b(o.enabled));
        let _ = writeln!(out, "kind={}", o.kind);
        let _ = writeln!(out, "team_check={}", b(o.team_check));

        let u = &self.ui;
        out.push_str("\n[ui]\n");
        let _ = writeln!(out, "menu_key={}", u.menu_key);
        let _ = writeln!(out, "watermark={}", b(u.watermark));
        let _ = writeln!(out, "scale={:.2}", u.scale);
        let _ = writeln!(out, "accent={}", color(u.accent));

        let c = &self.colors;
        out.push_str("\n[colors]\n");
        let _ = writeln!(out, "enemy_visible={}", color(c.enemy_visible));
        let _ = writeln!(out, "enemy_hidden={}", color(c.enemy_hidden));
        let _ = writeln!(out, "teammate={}", color(c.teammate));
        let _ = writeln!(out, "text={}", color(c.text));
        let _ = writeln!(out, "box_fill={}", color(c.box_fill));
        out
    }
}

fn b(v: bool) -> u8 {
    v as u8
}

fn parse_bool(v: &str) -> bool {
    matches!(v.trim(), "1" | "true" | "yes" | "on")
}

fn parse_f32(v: &str, fallback: f32) -> f32 {
    v.trim().parse().unwrap_or(fallback)
}

fn parse_color(v: &str, fallback: [f32; 4]) -> [f32; 4] {
    let mut out = fallback;
    for (i, part) in v.split(',').take(4).enumerate() {
        if let Ok(x) = part.trim().parse::<f32>() {
            out[i] = x;
        }
    }
    out
}

fn color(c: [f32; 4]) -> String {
    format!("{:.3},{:.3},{:.3},{:.3}", c[0], c[1], c[2], c[3])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn roundtrip_through_ini() {
        let mut s = Settings::default();
        s.esp.boxes = false;
        s.esp.box_style = BoxStyle::Full;
        s.esp.max_distance = 123.5;
        s.outlines.enabled = true;
        s.outlines.kind = 1;
        s.ui.menu_key = 0x2E;
        s.colors.enemy_visible = [0.1, 0.2, 0.3, 0.4];

        let ini = s.to_ini();
        let back = Settings::parse(&ini);
        assert_eq!(s, back);
    }

    #[test]
    fn unknown_keys_and_missing_sections_are_tolerated() {
        let s = Settings::parse("[esp]\nboxes=0\nnonsense=1\n[unknown]\nx=2\n");
        assert!(!s.esp.boxes);
        assert_eq!(s.ui.menu_key, 0x2D);
    }

    #[test]
    fn file_roundtrip() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("sakura-ow-{unique}.ini"));
        let s = Settings::default();
        s.save_to(&path).unwrap();
        let back = Settings::load_from(&path).unwrap();
        assert_eq!(s, back);
        let _ = std::fs::remove_file(path);
    }
}
