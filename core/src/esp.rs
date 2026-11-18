//! ESP scene construction: pure projection math, no rendering.
//!
//! The renderer receives a [`Scene`] with screen-space geometry already
//! resolved, so the ImGui layer only draws primitives. This keeps the
//! interesting math testable without a graphics device.
//!
//! Boxes follow the 2.25 conventions: project every valid bone, take the
//! screen AABB, and fall back to a head/feet projection when fewer than three
//! bones are usable. Top/bottom margins and the width clamp come from the
//! reference implementation.

use crate::iterator::{PlayerEntity, BONE_COUNT};
use crate::math::{Rect, Vec3};
use crate::settings::EspSettings;
use crate::view::View;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EspOptions {
    pub team_check: bool,
    pub vis_check: bool,
    pub max_distance: f32,
}

impl Default for EspOptions {
    fn default() -> Self {
        Self {
            team_check: true,
            vis_check: false,
            max_distance: 250.0,
        }
    }
}

impl From<&EspSettings> for EspOptions {
    fn from(s: &EspSettings) -> Self {
        Self {
            team_check: s.team_check,
            vis_check: s.vis_check,
            max_distance: s.max_distance,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedPlayer {
    pub uid: u32,
    pub hero_id: u16,
    pub hero_name: &'static str,
    pub team_id: u8,
    pub is_local: bool,
    pub is_teammate: bool,
    pub is_visible: bool,
    pub health: f32,
    pub health_max: f32,
    pub health_pct: f32,
    pub distance: f32,
    pub ult_pct: Option<u8>,
    /// Head/feet screen anchors (used for the ult bar and the head marker).
    pub head: Option<[f32; 2]>,
    pub feet: Option<[f32; 2]>,
    /// Screen box, when projection produced something sane.
    pub box_rect: Option<Rect>,
    /// Projected bones, parallel to [`PlayerEntity::bones`].
    pub bones: [Option<[f32; 2]>; BONE_COUNT],
    pub has_bones: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scene {
    pub view: View,
    pub camera: Vec3,
    pub screen: [f32; 2],
    pub local_team: Option<u8>,
    pub players: Vec<ProjectedPlayer>,
}

impl Scene {
    pub fn enemy_count(&self) -> usize {
        self.players
            .iter()
            .filter(|p| !p.is_local && !p.is_teammate)
            .count()
    }
}

/// Projects and filters the player list into a drawable scene.
pub fn build_scene(
    players: &[PlayerEntity],
    view: &View,
    screen: [f32; 2],
    opts: &EspOptions,
) -> Scene {
    let local = players.iter().find(|p| p.is_local).or_else(|| {
        // Fallback: whoever is closest to the camera, if actually nearby.
        players
            .iter()
            .filter(|p| p.health > 0.5)
            .map(|p| (p, p.position.distance(view.camera)))
            .filter(|(_, d)| *d <= 3.0)
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p)
    });
    let local_team = local.map(|p| p.team_id);

    let mut out = Vec::new();
    for p in players {
        let is_local = local.is_some_and(|l| l.pawn == p.pawn && l.uid == p.uid);
        if is_local {
            continue;
        }

        let distance = p.position.distance(view.camera);
        if opts.max_distance > 0.0 && distance > opts.max_distance {
            continue;
        }
        let is_teammate = opts.team_check && local_team.is_some_and(|t| p.team_id == t);
        if is_teammate {
            continue;
        }
        if opts.vis_check && !p.is_visible {
            continue;
        }

        out.push(project_player(
            p,
            view,
            screen,
            is_local,
            is_teammate,
            distance,
        ));
    }

    Scene {
        view: *view,
        camera: view.camera,
        screen,
        local_team,
        players: out,
    }
}

fn project_player(
    p: &PlayerEntity,
    view: &View,
    screen: [f32; 2],
    is_local: bool,
    is_teammate: bool,
    distance: f32,
) -> ProjectedPlayer {
    let mut bones = [None; BONE_COUNT];
    let mut points: Vec<[f32; 2]> = Vec::with_capacity(BONE_COUNT + 2);

    if p.has_bones {
        for (i, bone) in p.bones.iter().enumerate() {
            if bone.is_zero() || !bone.is_finite() {
                continue;
            }
            if let Some(s) = project_on_screen(view, *bone, screen) {
                bones[i] = Some(s);
                points.push(s);
            }
        }
    }

    let head_world = if p.has_bones && !p.bones[0].is_zero() {
        p.bones[0]
    } else {
        p.position + Vec3::new(0.0, 1.7, 0.0)
    };
    let feet_world = p.position;

    let head = project_on_screen(view, head_world, screen);
    let feet = project_on_screen(view, feet_world, screen);

    let box_rect = build_box(&points, head, feet);

    ProjectedPlayer {
        uid: p.uid,
        hero_id: p.hero_id,
        hero_name: crate::heroes::name(p.hero_id),
        team_id: p.team_id,
        is_local,
        is_teammate,
        is_visible: p.is_visible,
        health: p.health,
        health_max: p.health_max,
        health_pct: p.health_pct(),
        distance,
        ult_pct: p.ult_pct,
        head,
        feet,
        box_rect,
        bones,
        has_bones: p.has_bones,
    }
}

fn project_on_screen(view: &View, world: Vec3, screen: [f32; 2]) -> Option<[f32; 2]> {
    let s = view.world_to_screen(world, screen)?;
    // Accept slightly off-screen points so boxes do not vanish at the border.
    let margin_x = screen[0] * 1.25;
    let margin_y = screen[1] * 1.25;
    (s[0].is_finite()
        && s[1].is_finite()
        && s[0] > -margin_x
        && s[0] < screen[0] + margin_x
        && s[1] > -margin_y
        && s[1] < screen[1] + margin_y)
        .then_some(s)
}

fn build_box(points: &[[f32; 2]], head: Option<[f32; 2]>, feet: Option<[f32; 2]>) -> Option<Rect> {
    let (min_x, max_x, min_y, max_y) = if points.len() >= 3 {
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for p in points {
            min_x = min_x.min(p[0]);
            max_x = max_x.max(p[0]);
            min_y = min_y.min(p[1]);
            max_y = max_y.max(p[1]);
        }
        (min_x, max_x, min_y, max_y)
    } else {
        let (head, feet) = (head?, feet?);
        let height = (feet[1] - head[1]).abs();
        if height < 1.0 {
            return None;
        }
        let half = height * 0.85 * 0.5;
        (head[0] - half, head[0] + half, head[1], feet[1])
    };

    let height = max_y - min_y;
    if !height.is_finite() || height < 8.0 {
        return None;
    }

    let top = min_y - height * 0.08;
    let bottom = max_y + height * 0.05;
    let height = bottom - top;
    let center_x = (min_x + max_x) * 0.5;
    let width = ((max_x - min_x) * 1.20)
        .max(height * 0.55)
        .clamp(height * 0.45, height * 0.95);

    let rect = Rect::new(center_x - width * 0.5, top, center_x + width * 0.5, bottom);
    rect.is_sane().then_some(rect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::math::Mat4;

    fn view() -> View {
        // 0.05 scale, camera at (0, 2, -12): z = 0 is 0.6 units in front.
        let scale = 0.05f32;
        let cam = Vec3::new(0.0, 2.0, -12.0);
        let mut m = [0.0f32; 16];
        m[0] = scale;
        m[5] = scale;
        m[10] = scale;
        m[12] = -cam.x * scale;
        m[13] = -cam.y * scale;
        m[14] = -cam.z * scale;
        m[15] = 1.0;
        let matrix = Mat4::from_cols_array(m);
        View {
            matrix,
            view: matrix,
            projection: None,
            camera: cam,
        }
    }

    fn player(uid: u32, team: u8, x: f32, visible: bool) -> PlayerEntity {
        let mut p = PlayerEntity {
            uid,
            pawn: uid as u64,
            controller: uid as u64 + 1,
            team_id: team,
            health: 100.0,
            health_max: 200.0,
            position: Vec3::new(x, 0.0, 0.0),
            is_visible: visible,
            ult_pct: Some(42),
            ..Default::default()
        };
        for (i, b) in p.bones.iter_mut().enumerate() {
            *b = Vec3::new(x, 1.7 - i as f32 * 0.09, 0.0);
        }
        p.has_bones = true;
        p
    }

    fn opts() -> EspOptions {
        EspOptions {
            team_check: true,
            vis_check: false,
            max_distance: 250.0,
        }
    }

    #[test]
    fn projects_an_enemy_box() {
        let mut p = player(1, 1, 0.0, true);
        p.is_local = true;
        let enemy = player(2, 0, 3.0, true);
        let scene = build_scene(&[p, enemy], &view(), [1920.0, 1080.0], &opts());
        assert_eq!(scene.players.len(), 1);
        let e = &scene.players[0];
        assert!(e.box_rect.is_some(), "{e:?}");
        let r = e.box_rect.unwrap();
        assert!(r.left < r.right && r.top < r.bottom);
        assert!((e.health_pct - 50.0).abs() < 1e-3);
        assert_eq!(e.ult_pct, Some(42));
    }

    #[test]
    fn team_check_hides_teammates() {
        let mut local = player(1, 1, 0.0, true);
        local.is_local = true;
        let mate = player(2, 1, 2.0, true);
        let enemy = player(3, 0, 3.0, true);
        let scene = build_scene(&[local, mate, enemy], &view(), [1920.0, 1080.0], &opts());
        assert_eq!(scene.players.len(), 1);
        assert_eq!(scene.players[0].team_id, 0);

        let no_check = EspOptions {
            team_check: false,
            ..opts()
        };
        let scene = build_scene(
            &[player(1, 1, 0.0, true), player(2, 1, 2.0, true)],
            &view(),
            [1920.0, 1080.0],
            &no_check,
        );
        // No local flag: nobody is filtered by team, both are projected.
        assert_eq!(scene.players.len(), 2);
    }

    #[test]
    fn distance_and_visibility_filters() {
        let mut local = player(1, 1, 0.0, true);
        local.is_local = true;
        let far = player(2, 0, 60.0, true);
        let hidden = player(3, 0, 3.0, false);

        let near_only = EspOptions {
            max_distance: 20.0,
            ..opts()
        };
        let scene = build_scene(
            &[local.clone(), far, hidden.clone()],
            &view(),
            [1920.0, 1080.0],
            &near_only,
        );
        assert!(scene.players.iter().all(|p| p.distance <= 20.0));

        let vis_only = EspOptions {
            vis_check: true,
            ..opts()
        };
        let scene = build_scene(&[local, hidden], &view(), [1920.0, 1080.0], &vis_only);
        assert!(scene.players.is_empty());
    }

    #[test]
    fn local_fallback_is_nearest_to_camera() {
        let mut a = player(1, 1, 0.0, true);
        a.is_local = true;
        let b = player(2, 0, 2.0, true);
        let scene = build_scene(&[a, b], &view(), [1920.0, 1080.0], &opts());
        assert_eq!(scene.local_team, Some(1));
        assert_eq!(scene.enemy_count(), 1);
    }
}
