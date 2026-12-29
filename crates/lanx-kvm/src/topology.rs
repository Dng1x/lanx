//! 2D `ScreenRect` topology and edge-switching engine with edge dwell,
//! corner deadzones, cross-DPI normalized entry scaling, and return-edge detection.

use lanx_proto::rpc::DisplayInfo;
use lanx_proto::{LanxConfig, NodeId, PlatformKind, ScreenEdge, ScreenRect};

/// Maximum pixel gap tolerated when matching adjacent screen edges.
pub const EDGE_SNAP_TOLERANCE_PX: i32 = 4;

/// Dimensions in the coordinate space used by the platform's cursor and display origins.
pub fn display_coord_dimensions(platform: &PlatformKind, display: &DisplayInfo) -> (u32, u32) {
    let (width, height, fallback_width, fallback_height) = if *platform == PlatformKind::Macos {
        (
            display.logical_width,
            display.logical_height,
            display.width,
            display.height,
        )
    } else {
        (
            display.width,
            display.height,
            display.logical_width,
            display.logical_height,
        )
    };
    (
        if width == 0 {
            fallback_width.max(1)
        } else {
            width
        },
        if height == 0 {
            fallback_height.max(1)
        } else {
            height
        },
    )
}

/// Default panic cooldown suppressing accidental immediate re-entry (2000 ms per `ARCHITECTURE.md §7`).
pub const DEFAULT_PANIC_COOLDOWN_US: u64 = 2_000_000;

/// Owner of a virtual screen rectangle in the 2D topology canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScreenOwner {
    Local,
    Remote(NodeId),
}

/// Connected peer descriptor used to resolve `ScreenRect.device` selectors and auto-layout geometry.
#[derive(Clone, Debug, PartialEq)]
pub struct TopologyPeer {
    pub node_id: NodeId,
    pub device_name: String,
    pub platform: PlatformKind,
    pub displays: Vec<DisplayInfo>,
}

/// Concrete resolved screen rectangle on the 2D virtual canvas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedScreen {
    pub owner: ScreenOwner,
    pub display_index: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl ResolvedScreen {
    #[inline]
    pub fn right_exclusive(&self) -> i32 {
        self.x.saturating_add(self.width as i32)
    }

    #[inline]
    pub fn bottom_exclusive(&self) -> i32 {
        self.y.saturating_add(self.height as i32)
    }

    #[inline]
    pub fn right_inclusive(&self) -> i32 {
        self.x
            .saturating_add(self.width.saturating_sub(1) as i32)
    }

    #[inline]
    pub fn bottom_inclusive(&self) -> i32 {
        self.y
            .saturating_add(self.height.saturating_sub(1) as i32)
    }

    #[inline]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.right_exclusive() && py >= self.y && py < self.bottom_exclusive()
    }

    #[inline]
    pub fn clamp(&self, px: i32, py: i32) -> (i32, i32) {
        (
            px.clamp(self.x, self.right_inclusive()),
            py.clamp(self.y, self.bottom_inclusive()),
        )
    }
}

/// Result of crossing a screen edge from one device's screen onto a neighboring device's screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeTransition {
    pub from: ScreenOwner,
    pub to: ScreenOwner,
    pub exit_edge: ScreenEdge,
    pub entry_edge: ScreenEdge,
    /// Cross-DPI normalized coordinate (`0..=65535`) along the shared edge axis.
    pub entry_norm_pos: u16,
    /// Computed target pixel coordinates `(x, y)` on the destination screen.
    pub entry_pixel: (i32, i32),
    pub target_display_idx: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DwellState {
    edge: ScreenEdge,
    started_mono_us: u64,
}

/// Returns the opposite entry edge corresponding to an exit edge.
pub fn opposite_edge(edge: ScreenEdge) -> ScreenEdge {
    match edge {
        ScreenEdge::Left => ScreenEdge::Right,
        ScreenEdge::Right => ScreenEdge::Left,
        ScreenEdge::Top => ScreenEdge::Bottom,
        ScreenEdge::Bottom => ScreenEdge::Top,
        ScreenEdge::Hotkey => ScreenEdge::Hotkey,
    }
}

/// Computes the proportional pixel entry coordinates on a destination rectangle
/// given an `entry_edge` and normalized `pos_norm` (`0..=65535`).
pub fn entry_pixel_coords_for_dimensions(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    entry_edge: ScreenEdge,
    pos_norm: u16,
) -> (i32, i32) {
    let w = width.max(1);
    let h = height.max(1);
    let frac = (pos_norm as f64) / (u16::MAX as f64);
    let scaled_x = (frac * (w.saturating_sub(1) as f64)).round() as i32;
    let scaled_y = (frac * (h.saturating_sub(1) as f64)).round() as i32;
    let inset_x = if w > 8 { 4 } else if w > 2 { 1 } else { 0 };
    let inset_y = if h > 8 { 4 } else if h > 2 { 1 } else { 0 };

    match entry_edge {
        ScreenEdge::Left => (x.saturating_add(inset_x), y.saturating_add(scaled_y)),
        ScreenEdge::Right => (
            x.saturating_add(w.saturating_sub(1) as i32)
                .saturating_sub(inset_x),
            y.saturating_add(scaled_y),
        ),
        ScreenEdge::Top => (x.saturating_add(scaled_x), y.saturating_add(inset_y)),
        ScreenEdge::Bottom => (
            x.saturating_add(scaled_x),
            y.saturating_add(h.saturating_sub(1) as i32)
                .saturating_sub(inset_y),
        ),
        ScreenEdge::Hotkey => (
            x.saturating_add((w as i32) / 2),
            y.saturating_add((h as i32) / 2),
        ),
    }
}

/// Computes the proportional pixel entry coordinates on a `ResolvedScreen`.
pub fn entry_pixel_coords(
    screen: &ResolvedScreen,
    entry_edge: ScreenEdge,
    pos_norm: u16,
) -> (i32, i32) {
    entry_pixel_coords_for_dimensions(
        screen.x,
        screen.y,
        screen.width,
        screen.height,
        entry_edge,
        pos_norm,
    )
}

/// Computes `entry_norm_pos` (`0..=65535`) for a coordinate along an exit edge of `src`.
pub fn compute_norm_edge_pos(src: &ResolvedScreen, exit_edge: ScreenEdge, px: i32, py: i32) -> u16 {
    let frac = match exit_edge {
        ScreenEdge::Left | ScreenEdge::Right => {
            let span = src.height.saturating_sub(1).max(1) as f64;
            ((py - src.y) as f64 / span).clamp(0.0, 1.0)
        }
        ScreenEdge::Top | ScreenEdge::Bottom => {
            let span = src.width.saturating_sub(1).max(1) as f64;
            ((px - src.x) as f64 / span).clamp(0.0, 1.0)
        }
        ScreenEdge::Hotkey => 0.5,
    };
    (frac * (u16::MAX as f64)).round().clamp(0.0, u16::MAX as f64) as u16
}

/// Stateful 2D screen topology and edge-transition tracker.
#[derive(Debug)]
pub struct TopologyEngine {
    screens: Vec<ResolvedScreen>,
    active_owner: ScreenOwner,
    active_display_idx: u32,
    remote_cursor: (i32, i32),
    edge_dwell_ms: u32,
    corner_deadzone_px: u32,
    auto_layout: bool,
    dwell: Option<DwellState>,
    panic_cooldown_until_us: u64,
    local_device_name: String,
    local_node_id: Option<NodeId>,
    local_platform: PlatformKind,
    local_displays: Vec<DisplayInfo>,
    peers: Vec<TopologyPeer>,
}

impl Default for TopologyEngine {
    fn default() -> Self {
        Self::new(&LanxConfig::default())
    }
}

impl TopologyEngine {
    pub fn new(config: &LanxConfig) -> Self {
        let mut engine = Self {
            screens: Vec::new(),
            active_owner: ScreenOwner::Local,
            active_display_idx: 0,
            remote_cursor: (0, 0),
            edge_dwell_ms: config.kvm.edge_dwell_ms,
            corner_deadzone_px: config.kvm.corner_deadzone_px,
            auto_layout: false,
            dwell: None,
            panic_cooldown_until_us: 0,
            local_device_name: config.node.device_name.clone(),
            local_node_id: None,
            local_platform: PlatformKind::current(),
            local_displays: Vec::new(),
            peers: Vec::new(),
        };
        engine.rebuild_from_config(config);
        engine
    }

    /// Enables or disables automatic horizontal fallback layout when no remote screens/neighbors
    /// are explicitly configured in `LanxConfig.kvm.topology`.
    pub fn set_auto_layout(&mut self, enabled: bool) {
        self.auto_layout = enabled;
    }

    pub fn set_local_identity(&mut self, node_id: NodeId, device_name: String) {
        self.local_node_id = Some(node_id);
        self.local_device_name = device_name;
    }

    pub(crate) fn set_local_platform(&mut self, platform: PlatformKind) {
        self.local_platform = platform;
    }

    /// Updates local display geometry and connected peer metadata, then rebuilds the 2D screen map.
    pub fn sync_peers(
        &mut self,
        config: &LanxConfig,
        local_displays: &[DisplayInfo],
        peers: &[TopologyPeer],
    ) {
        self.local_displays = local_displays.to_vec();
        self.peers = peers.to_vec();
        self.rebuild_from_config(config);
    }

    /// Updates timing/deadzone parameters and rebuilds the 2D screen layout from `config`.
    pub fn rebuild_from_config(&mut self, config: &LanxConfig) {
        self.edge_dwell_ms = config.kvm.edge_dwell_ms;
        self.corner_deadzone_px = config.kvm.corner_deadzone_px;
        self.local_device_name = config.node.device_name.clone();
        self.dwell = None;
        let previous_remote = match self.active_owner {
            ScreenOwner::Remote(_) => self.active_screen().cloned(),
            ScreenOwner::Local => None,
        };

        let mut resolved = Vec::new();

        // 1. Resolve explicit `kvm.topology.screens` rectangles.
        for rect in &config.kvm.topology.screens {
            if rect.width == 0 || rect.height == 0 {
                continue;
            }
            if let Some(owner) = self.resolve_selector(&rect.device) {
                resolved.push(ResolvedScreen {
                    owner,
                    display_index: rect.display_index,
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                });
            }
        }

        // 2. Ensure at least one Local screen exists (from local displays or default 1920x1080).
        if !resolved.iter().any(|s| s.owner == ScreenOwner::Local) {
            if self.local_displays.is_empty() {
                resolved.push(ResolvedScreen {
                    owner: ScreenOwner::Local,
                    display_index: 0,
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                });
            } else {
                for d in &self.local_displays {
                    // On macOS, `CGEventGetLocation` and `CGDisplayBounds` operate in logical points;
                    // on Windows (Per-Monitor DPI v2) and Linux, `GetCursorPos` and monitor `x/y`
                    // operate in physical desktop pixels.
                    let (w, h) = display_coord_dimensions(&self.local_platform, d);
                    resolved.push(ResolvedScreen {
                        owner: ScreenOwner::Local,
                        display_index: d.index,
                        x: d.x,
                        y: d.y,
                        width: w,
                        height: h,
                    });
                }
            }
        }

        let primary_index = self
            .local_displays
            .iter()
            .find(|display| display.is_primary)
            .map_or(0, |display| display.index);
        let primary_local = resolved
            .iter()
            .find(|s| s.owner == ScreenOwner::Local && s.display_index == primary_index)
            .or_else(|| resolved.iter().find(|s| s.owner == ScreenOwner::Local))
            .cloned()
            .unwrap_or(ResolvedScreen {
                owner: ScreenOwner::Local,
                display_index: 0,
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            });

        // Horizontal neighbors attach to the outer edges of the local desktop.
        let leftmost_local = resolved
            .iter()
            .filter(|s| s.owner == ScreenOwner::Local)
            .min_by_key(|s| s.x)
            .cloned()
            .unwrap_or_else(|| primary_local.clone());
        let rightmost_local = resolved
            .iter()
            .filter(|s| s.owner == ScreenOwner::Local)
            .max_by_key(|s| s.right_exclusive())
            .cloned()
            .unwrap_or_else(|| primary_local.clone());

        // 3. Resolve shorthand directional `kvm.topology.neighbors` if not already placed.
        for (dir, selector) in &config.kvm.topology.neighbors {
            let Some(ScreenOwner::Remote(peer_id)) = self.resolve_selector(selector) else {
                continue;
            };
            if resolved
                .iter()
                .any(|s| s.owner == ScreenOwner::Remote(peer_id))
            {
                continue;
            }
            let (_, _, pw, ph) = self.peer_desktop_bounds(peer_id);
            let (x, y) = match dir.trim().to_ascii_lowercase().as_str() {
                "left" => (leftmost_local.x.saturating_sub(pw as i32), leftmost_local.y),
                "right" => (rightmost_local.right_exclusive(), rightmost_local.y),
                "top" | "up" => (primary_local.x, primary_local.y.saturating_sub(ph as i32)),
                "bottom" | "down" => (primary_local.x, primary_local.bottom_exclusive()),
                _ => continue,
            };
            resolved.push(ResolvedScreen {
                owner: ScreenOwner::Remote(peer_id),
                display_index: 0,
                x,
                y,
                width: pw,
                height: ph,
            });
        }

        // 4. Optional auto-layout fallback when enabled and no remote screens are placed yet.
        let has_remote = resolved
            .iter()
            .any(|s| matches!(s.owner, ScreenOwner::Remote(_)));
        if self.auto_layout && !has_remote {
            let mut cursor_x = resolved
                .iter()
                .map(|s| s.right_exclusive())
                .max()
                .unwrap_or(primary_local.right_exclusive());
            for peer in &self.peers {
                let (_, _, pw, ph) = peer_desktop_bounds(peer);
                resolved.push(ResolvedScreen {
                    owner: ScreenOwner::Remote(peer.node_id),
                    display_index: 0,
                    x: cursor_x,
                    y: primary_local.y,
                    width: pw,
                    height: ph,
                });
                cursor_x = cursor_x.saturating_add(pw as i32);
            }
        }

        self.screens = resolved;
        if matches!(self.active_owner, ScreenOwner::Remote(_)) {
            if let Some(screen) = self.active_screen() {
                let (mut x, mut y) = self.remote_cursor;
                if let Some(previous) = previous_remote {
                    x = translate_axis(x, previous.x, screen.x);
                    y = translate_axis(y, previous.y, screen.y);
                }
                self.remote_cursor = screen.clamp(x, y);
            } else {
                self.active_owner = ScreenOwner::Local;
                self.active_display_idx = primary_local.display_index;
                self.remote_cursor = (0, 0);
            }
        }
    }

    /// Directly replaces the resolved screen rectangles (convenient for deterministic tests).
    pub fn set_resolved_screens(&mut self, screens: Vec<ResolvedScreen>) {
        self.screens = screens;
        self.dwell = None;
    }

    pub fn screens(&self) -> &[ResolvedScreen] {
        &self.screens
    }

    pub fn active_owner(&self) -> ScreenOwner {
        self.active_owner
    }

    pub fn remote_cursor(&self) -> (i32, i32) {
        self.remote_cursor
    }

    /// Sets a panic cooldown suppressing edge switching until `until_mono_us`.
    pub fn set_panic_cooldown(&mut self, until_mono_us: u64) {
        self.panic_cooldown_until_us = until_mono_us;
        self.dwell = None;
    }

    /// Explicitly updates the active screen owner (e.g. from hotkey, UI focus switch, or panic).
    pub fn set_active_screen(
        &mut self,
        owner: ScreenOwner,
        entry_edge: ScreenEdge,
        entry_norm_pos: u16,
    ) -> Option<(i32, i32)> {
        self.active_owner = owner;
        self.dwell = None;
        let screen = self.primary_screen_for(owner).cloned()?;
        self.active_display_idx = screen.display_index;
        let entry = entry_pixel_coords(&screen, entry_edge, entry_norm_pos);
        if matches!(owner, ScreenOwner::Remote(_)) {
            self.remote_cursor = entry;
        }
        Some(entry)
    }

    /// Synchronizes the tracked remote cursor position from a `TelemetryAck` packet.
    ///
    /// Translate the peer's OS coordinates relative to its virtual desktop origin before
    /// clamping them to the canvas rectangle. A reported clamped edge snaps the tracked cursor
    /// to that canvas boundary.
    pub fn sync_remote_cursor(
        &mut self,
        from: NodeId,
        cursor_x: i32,
        cursor_y: i32,
        clamped_edge: Option<ScreenEdge>,
    ) {
        if self.active_owner == ScreenOwner::Remote(from) {
            if let Some(scr) = self.active_screen() {
                let (origin_x, origin_y, _, _) = self.peer_desktop_bounds(from);
                let mut canvas_x = translate_axis(cursor_x, origin_x, scr.x);
                let mut canvas_y = translate_axis(cursor_y, origin_y, scr.y);
                match clamped_edge {
                    Some(ScreenEdge::Left) => canvas_x = scr.x,
                    Some(ScreenEdge::Right) => canvas_x = scr.right_inclusive(),
                    Some(ScreenEdge::Top) => canvas_y = scr.y,
                    Some(ScreenEdge::Bottom) => canvas_y = scr.bottom_inclusive(),
                    _ => {}
                }
                self.remote_cursor = scr.clamp(canvas_x, canvas_y);
            } else {
                self.remote_cursor = (cursor_x, cursor_y);
            }
        }
    }

    /// Evaluates a local mouse movement event for edge crossing onto a remote neighbor screen.
    pub fn check_local_edge(
        &mut self,
        abs_x: i32,
        abs_y: i32,
        dx: i32,
        dy: i32,
        mono_us: u64,
    ) -> Option<EdgeTransition> {
        if self.active_owner != ScreenOwner::Local {
            return None;
        }
        if mono_us < self.panic_cooldown_until_us {
            self.dwell = None;
            return None;
        }

        let src = self.local_screen_for_point(abs_x, abs_y)?.clone();
        let candidate_edges = detect_pushed_edges(&src, abs_x, abs_y, dx, dy);
        self.evaluate_edge_candidates(&src, abs_x, abs_y, &candidate_edges, mono_us)
    }

    /// Finds a remote neighbor near the local cursor in the direction it is moving.
    pub fn detect_approaching_neighbor(
        &self,
        abs_x: i32,
        abs_y: i32,
        dx: i32,
        dy: i32,
        margin_px: i32,
    ) -> Option<NodeId> {
        if self.active_owner != ScreenOwner::Local {
            return None;
        }

        let margin = u32::try_from(margin_px).ok()?;
        let src = self.local_screen_for_point(abs_x, abs_y)?;
        if !src.contains(abs_x, abs_y) {
            return None;
        }

        [
            (ScreenEdge::Left, dx < 0, abs_x.abs_diff(src.x)),
            (
                ScreenEdge::Right,
                dx > 0,
                abs_x.abs_diff(src.right_inclusive()),
            ),
            (ScreenEdge::Top, dy < 0, abs_y.abs_diff(src.y)),
            (
                ScreenEdge::Bottom,
                dy > 0,
                abs_y.abs_diff(src.bottom_inclusive()),
            ),
        ]
        .into_iter()
        .filter(|&(_, toward_edge, distance)| toward_edge && distance <= margin)
        .find_map(|(edge, _, _)| {
            match self.find_neighbor(src, edge, abs_x, abs_y)?.owner {
                ScreenOwner::Remote(peer_id) => Some(peer_id),
                ScreenOwner::Local => None,
            }
        })
    }

    /// Advances the tracked remote cursor by `(dx, dy)` and detects boundary crossing
    /// back toward `"self"` or onward to another neighboring remote peer.
    pub fn advance_remote_cursor(
        &mut self,
        dx: i32,
        dy: i32,
        mono_us: u64,
    ) -> Option<EdgeTransition> {
        if !matches!(self.active_owner, ScreenOwner::Remote(_)) {
            return None;
        }
        if mono_us < self.panic_cooldown_until_us {
            self.dwell = None;
            return None;
        }

        let src = self.active_screen()?.clone();
        let (cur_x, cur_y) = self.remote_cursor;
        let next_x = cur_x.saturating_add(dx);
        let next_y = cur_y.saturating_add(dy);

        let candidate_edges = detect_pushed_edges(&src, cur_x, cur_y, dx, dy);
        let clamped = src.clamp(next_x, next_y);
        self.remote_cursor = clamped;

        self.evaluate_edge_candidates(&src, clamped.0, clamped.1, &candidate_edges, mono_us)
    }

    fn evaluate_edge_candidates(
        &mut self,
        src: &ResolvedScreen,
        px: i32,
        py: i32,
        candidates: &[ScreenEdge],
        mono_us: u64,
    ) -> Option<EdgeTransition> {
        for &exit_edge in candidates {
            if self.in_corner_deadzone(src, exit_edge, px, py) {
                self.dwell = None;
                return None;
            }
            let Some(dst) = self.find_neighbor(src, exit_edge, px, py).cloned() else {
                continue;
            };

            // Dwell barrier check
            if self.edge_dwell_ms > 0 {
                let required_us = (self.edge_dwell_ms as u64).saturating_mul(1000);
                match self.dwell {
                    Some(d) if d.edge == exit_edge => {
                        if mono_us.saturating_sub(d.started_mono_us) < required_us {
                            return None;
                        }
                    }
                    _ => {
                        self.dwell = Some(DwellState {
                            edge: exit_edge,
                            started_mono_us: mono_us,
                        });
                        return None;
                    }
                }
            }

            self.dwell = None;
            let entry_edge = opposite_edge(exit_edge);
            let entry_norm_pos = compute_norm_edge_pos(src, exit_edge, px, py);
            let entry_pixel = entry_pixel_coords(&dst, entry_edge, entry_norm_pos);

            let from = src.owner;
            self.active_owner = dst.owner;
            self.active_display_idx = dst.display_index;
            if matches!(dst.owner, ScreenOwner::Remote(_)) {
                self.remote_cursor = entry_pixel;
            }

            return Some(EdgeTransition {
                from,
                to: dst.owner,
                exit_edge,
                entry_edge,
                entry_norm_pos,
                entry_pixel,
                target_display_idx: dst.display_index.min(u8::MAX as u32) as u8,
            });
        }

        // Not pushing any valid neighbor edge -> reset dwell timer.
        self.dwell = None;
        None
    }

    fn in_corner_deadzone(&self, src: &ResolvedScreen, edge: ScreenEdge, px: i32, py: i32) -> bool {
        let dz = self.corner_deadzone_px;
        if dz == 0 {
            return false;
        }
        match edge {
            ScreenEdge::Left | ScreenEdge::Right => {
                if src.height <= dz.saturating_mul(2) {
                    return false;
                }
                let local_y = (py - src.y).clamp(0, src.height.saturating_sub(1) as i32) as u32;
                local_y < dz || local_y >= src.height - dz
            }
            ScreenEdge::Top | ScreenEdge::Bottom => {
                if src.width <= dz.saturating_mul(2) {
                    return false;
                }
                let local_x = (px - src.x).clamp(0, src.width.saturating_sub(1) as i32) as u32;
                local_x < dz || local_x >= src.width - dz
            }
            ScreenEdge::Hotkey => false,
        }
    }

    fn find_neighbor(
        &self,
        src: &ResolvedScreen,
        exit_edge: ScreenEdge,
        px: i32,
        py: i32,
    ) -> Option<&ResolvedScreen> {
        let mut candidates: Vec<&ResolvedScreen> = self
            .screens
            .iter()
            .filter(|dst| dst.owner != src.owner)
            .filter(|dst| match exit_edge {
                ScreenEdge::Right => {
                    (dst.x - src.right_exclusive()).abs() <= EDGE_SNAP_TOLERANCE_PX
                        && ranges_overlap(
                            src.y,
                            src.bottom_exclusive(),
                            dst.y,
                            dst.bottom_exclusive(),
                        )
                }
                ScreenEdge::Left => {
                    (dst.right_exclusive() - src.x).abs() <= EDGE_SNAP_TOLERANCE_PX
                        && ranges_overlap(
                            src.y,
                            src.bottom_exclusive(),
                            dst.y,
                            dst.bottom_exclusive(),
                        )
                }
                ScreenEdge::Bottom => {
                    (dst.y - src.bottom_exclusive()).abs() <= EDGE_SNAP_TOLERANCE_PX
                        && ranges_overlap(
                            src.x,
                            src.right_exclusive(),
                            dst.x,
                            dst.right_exclusive(),
                        )
                }
                ScreenEdge::Top => {
                    (dst.bottom_exclusive() - src.y).abs() <= EDGE_SNAP_TOLERANCE_PX
                        && ranges_overlap(
                            src.x,
                            src.right_exclusive(),
                            dst.x,
                            dst.right_exclusive(),
                        )
                }
                ScreenEdge::Hotkey => false,
            })
            .collect();

        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }

        // Multiple screens stacked on the same edge: pick the one containing the perpendicular
        // coordinate, or nearest to it.
        let perp = match exit_edge {
            ScreenEdge::Left | ScreenEdge::Right => py,
            ScreenEdge::Top | ScreenEdge::Bottom => px,
            ScreenEdge::Hotkey => 0,
        };
        candidates.sort_by_key(|dst| {
            let (lo, hi) = match exit_edge {
                ScreenEdge::Left | ScreenEdge::Right => (dst.y, dst.bottom_inclusive()),
                ScreenEdge::Top | ScreenEdge::Bottom => (dst.x, dst.right_inclusive()),
                ScreenEdge::Hotkey => (0, 0),
            };
            if perp < lo {
                (lo - perp).abs()
            } else if perp > hi {
                (perp - hi).abs()
            } else {
                0
            }
        });
        candidates.into_iter().next()
    }

    fn active_screen(&self) -> Option<&ResolvedScreen> {
        self.screens
            .iter()
            .find(|s| s.owner == self.active_owner && s.display_index == self.active_display_idx)
            .or_else(|| self.primary_screen_for(self.active_owner))
    }

    fn primary_screen_for(&self, owner: ScreenOwner) -> Option<&ResolvedScreen> {
        self.screens
            .iter()
            .find(|s| s.owner == owner && s.display_index == 0)
            .or_else(|| self.screens.iter().find(|s| s.owner == owner))
    }

    fn local_screen_for_point(&self, px: i32, py: i32) -> Option<&ResolvedScreen> {
        self.screens
            .iter()
            .find(|s| s.owner == ScreenOwner::Local && s.contains(px, py))
            .or_else(|| self.primary_screen_for(ScreenOwner::Local))
    }

    fn peer_desktop_bounds(&self, peer_id: NodeId) -> (i32, i32, u32, u32) {
        self.peers
            .iter()
            .find(|peer| peer.node_id == peer_id)
            .map_or((0, 0, 1920, 1080), peer_desktop_bounds)
    }

    fn resolve_selector(&self, selector: &str) -> Option<ScreenOwner> {
        let sel = selector.trim();
        if sel.is_empty() || sel.eq_ignore_ascii_case("self") || sel.eq_ignore_ascii_case("local") {
            return Some(ScreenOwner::Local);
        }
        // Saved IDs can outlive a connection or a policy change. Never fall
        // through to name matching when an exact ID is absent.
        if let Ok(id) = sel.parse::<NodeId>() {
            if Some(id) == self.local_node_id {
                return Some(ScreenOwner::Local);
            }
            return self
                .peers
                .iter()
                .find(|peer| peer.node_id == id)
                .map(|peer| ScreenOwner::Remote(peer.node_id));
        }
        if !self.local_device_name.is_empty()
            && self.local_device_name.eq_ignore_ascii_case(sel)
        {
            return Some(ScreenOwner::Local);
        }

        // Case-insensitive exact device_name match
        let name_matches: Vec<&TopologyPeer> = self
            .peers
            .iter()
            .filter(|p| p.device_name.eq_ignore_ascii_case(sel))
            .collect();
        if name_matches.len() == 1 {
            return Some(ScreenOwner::Remote(name_matches[0].node_id));
        }

        // Unique platform alias match
        let plat_matches: Vec<&TopologyPeer> = self
            .peers
            .iter()
            .filter(|p| p.platform.as_str().eq_ignore_ascii_case(sel))
            .collect();
        if plat_matches.len() == 1 {
            return Some(ScreenOwner::Remote(plat_matches[0].node_id));
        }

        None
    }
}

fn peer_desktop_bounds(peer: &TopologyPeer) -> (i32, i32, u32, u32) {
    let bounds = peer.displays.iter().map(|display| {
        let (w, h) = display_coord_dimensions(&peer.platform, display);
        let (x, y) = (i64::from(display.x), i64::from(display.y));
        (x, y, x + i64::from(w), y + i64::from(h))
    });
    let Some((x, y, right, bottom)) =
        bounds.reduce(|a, b| (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3)))
    else {
        return (0, 0, 1920, 1080);
    };
    (
        x as i32,
        y as i32,
        (right - x).min(i64::from(i32::MAX)) as u32,
        (bottom - y).min(i64::from(i32::MAX)) as u32,
    )
}

fn translate_axis(position: i32, source_origin: i32, target_origin: i32) -> i32 {
    (i64::from(position) - i64::from(source_origin) + i64::from(target_origin))
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Converts a `ScreenRect` into a `ResolvedScreen` for a known owner.
pub fn resolved_screen_from_rect(owner: ScreenOwner, rect: &ScreenRect) -> ResolvedScreen {
    ResolvedScreen {
        owner,
        display_index: rect.display_index,
        x: rect.x,
        y: rect.y,
        width: rect.width.max(1),
        height: rect.height.max(1),
    }
}

fn ranges_overlap(a_start: i32, a_end: i32, b_start: i32, b_end: i32) -> bool {
    a_start < b_end && b_start < a_end
}

fn detect_pushed_edges(
    src: &ResolvedScreen,
    px: i32,
    py: i32,
    dx: i32,
    dy: i32,
) -> Vec<ScreenEdge> {
    let mut horiz = None;
    if dx > 0 && (px >= src.right_inclusive() || px.saturating_add(dx) >= src.right_exclusive()) {
        horiz = Some(ScreenEdge::Right);
    } else if dx < 0 && (px <= src.x || px.saturating_add(dx) < src.x) {
        horiz = Some(ScreenEdge::Left);
    }

    let mut vert = None;
    if dy > 0 && (py >= src.bottom_inclusive() || py.saturating_add(dy) >= src.bottom_exclusive()) {
        vert = Some(ScreenEdge::Bottom);
    } else if dy < 0 && (py <= src.y || py.saturating_add(dy) < src.y) {
        vert = Some(ScreenEdge::Top);
    }

    let mut out = Vec::with_capacity(2);
    match (horiz, vert) {
        (Some(h), Some(v)) => {
            if dx.abs() >= dy.abs() {
                out.push(h);
                out.push(v);
            } else {
                out.push(v);
                out.push(h);
            }
        }
        (Some(h), None) => out.push(h),
        (None, Some(v)) => out.push(v),
        (None, None) => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_bottom_peer_lifecycle(mut cfg: LanxConfig, id: NodeId) {
        cfg.kvm.edge_dwell_ms = 0;
        let peer = TopologyPeer {
            node_id: id,
            device_name: "tablet".into(),
            platform: PlatformKind::Android,
            displays: Vec::new(),
        };
        let mut topo = TopologyEngine::new(&cfg);
        let assert_local = |topo: &mut TopologyEngine| {
            assert_eq!(topo.screens().len(), 1);
            assert_eq!(topo.screens()[0].owner, ScreenOwner::Local);
            assert_eq!(topo.active_owner(), ScreenOwner::Local);
            assert_eq!(topo.detect_approaching_neighbor(960, 1079, 0, 8, 180), None);
            assert!(topo.check_local_edge(960, 1079, 0, 8, 100_000).is_none());
            assert_eq!(topo.active_owner(), ScreenOwner::Local);
        };
        assert_local(&mut topo);
        for _ in 0..2 {
            topo.sync_peers(&cfg, &[], std::slice::from_ref(&peer));
            assert_eq!(topo.screens().len(), 2);
            let crossing = topo.check_local_edge(960, 1079, 0, 8, 200_000).unwrap();
            assert_eq!(crossing.to, ScreenOwner::Remote(id));
            assert_eq!(topo.active_owner(), ScreenOwner::Remote(id));

            topo.sync_peers(&cfg, &[], &[]);
            assert_local(&mut topo);
        }
    }

    #[test]
    fn bottom_node_id_neighbor_requires_a_connected_peer() {
        let id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm
            .topology
            .neighbors
            .insert("bottom".into(), id.to_string());
        check_bottom_peer_lifecycle(cfg, id);
    }

    #[test]
    fn explicit_node_id_screen_requires_a_connected_peer() {
        let id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm.topology.screens.push(ScreenRect {
            device: id.to_string(),
            display_index: 0,
            x: 0,
            y: 1080,
            width: 1920,
            height: 1080,
        });
        check_bottom_peer_lifecycle(cfg, id);
    }

    #[test]
    fn approaching_neighbor_requires_local_motion_toward_a_connected_edge() {
        let mac_id = NodeId::new_random();
        let mut config = LanxConfig::default();
        config
            .kvm
            .topology
            .neighbors
            .insert("left".into(), "macos".into());
        let mut topo = TopologyEngine::new(&config);
        topo.sync_peers(
            &config,
            &[],
            &[TopologyPeer {
                node_id: mac_id,
                device_name: "macbook-pro".into(),
                platform: PlatformKind::Macos,
                displays: Vec::new(),
            }],
        );

        assert_eq!(
            topo.detect_approaching_neighbor(120, 500, -5, 0, 180),
            Some(mac_id)
        );
        assert_eq!(
            topo.detect_approaching_neighbor(180, 500, -5, 0, 180),
            Some(mac_id)
        );
        assert_eq!(topo.detect_approaching_neighbor(181, 500, -5, 0, 180), None);
        assert_eq!(topo.detect_approaching_neighbor(120, 500, 5, 0, 180), None);
        assert_eq!(topo.detect_approaching_neighbor(400, 500, -5, 0, 180), None);
        assert_eq!(topo.detect_approaching_neighbor(120, 100, 0, -5, 180), None);

        topo.set_active_screen(ScreenOwner::Remote(mac_id), ScreenEdge::Right, 32768)
            .unwrap();
        assert_eq!(topo.detect_approaching_neighbor(120, 500, -5, 0, 180), None);
    }

    fn display(
        index: u32,
        origin: (i32, i32),
        physical: (u32, u32),
        logical: (u32, u32),
    ) -> DisplayInfo {
        DisplayInfo {
            index,
            name: format!("Display {index}"),
            x: origin.0,
            y: origin.1,
            width: physical.0,
            height: physical.1,
            logical_width: logical.0,
            logical_height: logical.1,
            scale_factor: f64::from(physical.0) / f64::from(logical.0),
            is_primary: index == 0,
        }
    }

    #[test]
    fn bottom_neighbor_anchors_to_primary_with_a_taller_side_monitor() {
        let tablet = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm.edge_dwell_ms = 0;
        cfg.kvm
            .topology
            .neighbors
            .insert("bottom".into(), "Tablet".into());
        let primary = display(0, (0, 0), (2560, 1440), (2560, 1440));
        let side = display(1, (-2560, 0), (2560, 1600), (2560, 1600));
        let mut topology = TopologyEngine::new(&cfg);
        topology.sync_peers(
            &cfg,
            &[side, primary],
            &[TopologyPeer {
                node_id: tablet,
                device_name: "Tablet".into(),
                platform: PlatformKind::Android,
                displays: vec![display(0, (0, 0), (1920, 1080), (1920, 1080))],
            }],
        );

        assert!(topology
            .check_local_edge(-1280, 1599, 0, 8, 100_000)
            .is_none());
        let crossing = topology
            .check_local_edge(1280, 1439, 0, 8, 200_000)
            .expect("primary bottom edge should enter the tablet");
        assert_eq!(crossing.to, ScreenOwner::Remote(tablet));
        assert_eq!(crossing.entry_edge, ScreenEdge::Top);
        assert_eq!(crossing.exit_edge, ScreenEdge::Bottom);
        assert_eq!(
            topology
                .screens()
                .iter()
                .find(|screen| screen.owner == ScreenOwner::Remote(tablet))
                .map(|screen| (screen.x, screen.y)),
            Some((0, 1440))
        );
    }

    #[test]
    fn active_remote_cursor_rebases_and_clamps_after_display_resize() {
        let mac_id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm.edge_dwell_ms = 35;
        cfg.kvm
            .topology
            .neighbors
            .insert("left".into(), "macos".into());
        let mut peer = TopologyPeer {
            node_id: mac_id,
            device_name: "test-mac".into(),
            platform: PlatformKind::Macos,
            displays: vec![display(0, (0, 0), (2816, 1762), (1408, 881))],
        };
        let mut topo = TopologyEngine::new(&cfg);
        topo.sync_peers(&cfg, &[], std::slice::from_ref(&peer));
        topo.set_active_screen(ScreenOwner::Remote(mac_id), ScreenEdge::Right, 32768)
            .unwrap();
        topo.sync_remote_cursor(mac_id, 1000, 600, None);
        assert_eq!(topo.remote_cursor(), (-408, 600));

        peer.displays[0] = display(0, (0, 0), (2560, 1440), (2560, 1440));
        topo.sync_peers(&cfg, &[], std::slice::from_ref(&peer));
        assert_eq!(topo.remote_cursor(), (-1560, 600));
        topo.sync_remote_cursor(mac_id, 1870, 837, None);
        assert!(topo.advance_remote_cursor(10, 0, 100_000).is_none());
        assert_eq!(topo.remote_cursor(), (-680, 837));
        assert_eq!(topo.active_owner(), ScreenOwner::Remote(mac_id));

        topo.sync_remote_cursor(mac_id, 2559, 837, Some(ScreenEdge::Right));
        assert!(topo.advance_remote_cursor(10, 0, 200_000).is_none());
        let back = topo.advance_remote_cursor(10, 0, 235_000).unwrap();
        assert_eq!(back.to, ScreenOwner::Local);
        assert_eq!(back.exit_edge, ScreenEdge::Right);

        topo.set_active_screen(ScreenOwner::Remote(mac_id), ScreenEdge::Right, 32768)
            .unwrap();
        topo.sync_remote_cursor(mac_id, 2300, 1200, None);
        peer.displays[0] = display(0, (0, 0), (2560, 1440), (1600, 900));
        topo.sync_peers(&cfg, &[], &[peer]);
        let screen = topo.active_screen().unwrap();
        assert_eq!(
            (screen.x, screen.y, screen.width, screen.height),
            (-1600, 0, 1600, 900)
        );
        assert_eq!(topo.remote_cursor(), (-1, 899));
        assert!(screen.contains(topo.remote_cursor().0, topo.remote_cursor().1));
    }

    #[test]
    fn remote_desktop_uses_all_displays_and_translates_nonzero_origins() {
        let peer_id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm
            .topology
            .neighbors
            .insert("right".into(), "windows".into());
        let mut peer = TopologyPeer {
            node_id: peer_id,
            device_name: "extended-desktop".into(),
            platform: PlatformKind::Windows,
            displays: vec![
                display(0, (0, 0), (2560, 1440), (1707, 960)),
                display(1, (-1440, 0), (1440, 900), (1440, 900)),
            ],
        };
        let mut topo = TopologyEngine::new(&cfg);
        topo.sync_peers(&cfg, &[], std::slice::from_ref(&peer));
        topo.set_active_screen(ScreenOwner::Remote(peer_id), ScreenEdge::Left, 32768)
            .unwrap();
        let screen = topo.active_screen().unwrap();
        assert_eq!(
            (screen.x, screen.y, screen.width, screen.height),
            (1920, 0, 4000, 1440)
        );

        topo.sync_remote_cursor(peer_id, -1000, 501, None);
        assert_eq!(topo.remote_cursor(), (2360, 501));
        topo.sync_remote_cursor(peer_id, 0, 501, None);
        assert_eq!(topo.remote_cursor(), (3360, 501));
        topo.sync_remote_cursor(peer_id, 2559, 501, Some(ScreenEdge::Right));
        assert_eq!(topo.remote_cursor(), (5919, 501));

        peer.displays = vec![display(0, (100, -300), (2560, 1440), (1600, 900))];
        topo.sync_peers(&cfg, &[], &[peer]);
        topo.sync_remote_cursor(peer_id, 800, -200, None);
        assert_eq!(topo.remote_cursor(), (2620, 100));
    }

    fn make_two_monitor_topology(
        mac_id: NodeId,
        edge_dwell_ms: u32,
        corner_deadzone_px: u32,
    ) -> TopologyEngine {
        let mut cfg = LanxConfig::default();
        cfg.kvm.edge_dwell_ms = edge_dwell_ms;
        cfg.kvm.corner_deadzone_px = corner_deadzone_px;
        cfg.kvm.topology.screens = vec![
            ScreenRect {
                device: "self".to_string(),
                display_index: 0,
                x: 0,
                y: 0,
                width: 2560,
                height: 1440,
            },
            ScreenRect {
                device: "macbook-pro".to_string(),
                display_index: 0,
                x: 2560,
                y: 0,
                width: 1920,
                height: 1080,
            },
        ];

        let mut topo = TopologyEngine::new(&cfg);
        topo.sync_peers(
            &cfg,
            &[],
            &[TopologyPeer {
                node_id: mac_id,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
                displays: Vec::new(),
            }],
        );
        topo
    }

    #[test]
    fn edge_dwell_corner_deadzone_and_cross_dpi_entry_scaling() {
        let mac_id = NodeId::new_random();
        let mut topo = make_two_monitor_topology(mac_id, 35, 32);

        // 1. Corner deadzone: pushing right at y = 10 (< 32) must NOT switch even after 100ms!
        assert!(topo.check_local_edge(2559, 10, 5, 0, 1_000_000).is_none());
        assert!(topo.check_local_edge(2559, 10, 5, 0, 1_100_000).is_none());
        // Bottom corner deadzone: y = 1430 (>= 1440 - 32 = 1408) must NOT switch!
        assert!(topo.check_local_edge(2559, 1430, 5, 0, 1_200_000).is_none());
        assert!(topo.check_local_edge(2559, 1430, 5, 0, 1_300_000).is_none());

        // 2. Edge dwell: at midpoint y = 720 on 2560x1440:
        //    First contact starts dwell timer (t = 2_000_000 us).
        assert!(topo.check_local_edge(2559, 720, 4, 0, 2_000_000).is_none());
        //    20 ms later (< 35 ms): still dwelling.
        assert!(topo.check_local_edge(2559, 720, 4, 0, 2_020_000).is_none());
        //    40 ms later (>= 35 ms): switches to macOS!
        let trans = topo
            .check_local_edge(2559, 720, 4, 0, 2_040_000)
            .expect("should cross right edge onto macbook-pro");
        assert_eq!(trans.from, ScreenOwner::Local);
        assert_eq!(trans.to, ScreenOwner::Remote(mac_id));
        assert_eq!(trans.exit_edge, ScreenEdge::Right);
        assert_eq!(trans.entry_edge, ScreenEdge::Left);
        // Midpoint of 1440 -> ~50% normalized -> ~540 on 1080p monitor!
        assert!(
            (trans.entry_norm_pos as i32 - 32768).abs() <= 40,
            "unexpected norm pos: {}",
            trans.entry_norm_pos
        );
        assert_eq!(trans.entry_pixel.0, 2564);
        assert!(
            (trans.entry_pixel.1 - 540).abs() <= 1,
            "expected proportional Y ~540 on 1080p target, got {}",
            trans.entry_pixel.1
        );

        // 3. Return edge crossing from macOS back to Local!
        //    Remote cursor starts at (2561, ~540). Move left onto left edge (x=2560) and dwell 35ms.
        assert!(topo.advance_remote_cursor(-5, 0, 3_000_000).is_none());
        assert!(topo.advance_remote_cursor(-5, 0, 3_020_000).is_none());
        let back = topo
            .advance_remote_cursor(-5, 0, 3_040_000)
            .expect("should return to local screen");
        assert_eq!(back.from, ScreenOwner::Remote(mac_id));
        assert_eq!(back.to, ScreenOwner::Local);
        assert_eq!(back.exit_edge, ScreenEdge::Left);
        assert_eq!(back.entry_edge, ScreenEdge::Right);
        assert_eq!(back.entry_pixel.0, 2555);
        assert!(
            (back.entry_pixel.1 - 720).abs() <= 2,
            "expected return Y ~720 on 1440p host, got {}",
            back.entry_pixel.1
        );
    }

    #[test]
    fn shorthand_neighbors_and_auto_layout_fallback() {
        let mac_id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm.edge_dwell_ms = 0;
        cfg.kvm.topology.neighbors.insert("left".to_string(), "macos".to_string());

        let mut topo = TopologyEngine::new(&cfg);
        topo.sync_peers(
            &cfg,
            &[],
            &[TopologyPeer {
                node_id: mac_id,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
                displays: Vec::new(),
            }],
        );
        let trans = topo
            .check_local_edge(0, 500, -3, 0, 100_000)
            .expect("shorthand left neighbor should trigger transition");
        assert_eq!(trans.to, ScreenOwner::Remote(mac_id));
        assert_eq!(trans.exit_edge, ScreenEdge::Left);
        assert_eq!(trans.entry_edge, ScreenEdge::Right);

        // Auto-layout fallback when screens & neighbors are empty
        let mut cfg_auto = LanxConfig::default();
        cfg_auto.kvm.edge_dwell_ms = 0;
        let mut topo_auto = TopologyEngine::new(&cfg_auto);
        topo_auto.set_auto_layout(true);
        topo_auto.sync_peers(
            &cfg_auto,
            &[],
            &[TopologyPeer {
                node_id: mac_id,
                device_name: "macbook-pro".to_string(),
                platform: PlatformKind::Macos,
                displays: Vec::new(),
            }],
        );
        let trans_auto = topo_auto
            .check_local_edge(1919, 500, 3, 0, 200_000)
            .expect("auto-layout should place peer on right");
        assert_eq!(trans_auto.to, ScreenOwner::Remote(mac_id));
    }

    #[test]
    fn sync_remote_cursor_translates_local_peer_coords_into_canvas_space() {
        let mac_id = NodeId::new_random();
        let android_id = NodeId::new_random();
        let mut cfg = LanxConfig::default();
        cfg.kvm.edge_dwell_ms = 0;
        cfg.kvm
            .topology
            .neighbors
            .insert("left".to_string(), "test-mac".to_string());
        cfg.kvm
            .topology
            .neighbors
            .insert("bottom".to_string(), "test-phone".to_string());

        let local_displays = vec![DisplayInfo {
            index: 0,
            name: "DISPLAY1".to_string(),
            width: 2560,
            height: 1440,
            logical_width: 1707,
            logical_height: 960,
            scale_factor: 1.5,
            x: 0,
            y: 0,
            is_primary: true,
        }];
        let peers = vec![
            TopologyPeer {
                node_id: mac_id,
                device_name: "test-mac".to_string(),
                platform: PlatformKind::Macos,
                displays: vec![DisplayInfo {
                    index: 0,
                    name: "Display 1".to_string(),
                    width: 2816,
                    height: 1762,
                    logical_width: 1408,
                    logical_height: 881,
                    scale_factor: 2.0,
                    x: 0,
                    y: 0,
                    is_primary: true,
                }],
            },
            TopologyPeer {
                node_id: android_id,
                device_name: "test-phone".to_string(),
                platform: PlatformKind::Android,
                displays: vec![DisplayInfo {
                    index: 0,
                    name: "Internal".to_string(),
                    width: 1200,
                    height: 2670,
                    logical_width: 400,
                    logical_height: 890,
                    scale_factor: 3.0,
                    x: 0,
                    y: 0,
                    is_primary: true,
                }],
            },
        ];

        let mut topo = TopologyEngine::new(&cfg);
        topo.set_local_platform(PlatformKind::Windows);
        topo.sync_peers(&cfg, &local_displays, &peers);

        // Cross left into test-mac (canvas rect x = -1408..0, y = 0..881)
        let t_mac = topo.check_local_edge(0, 720, -4, 0, 100_000).unwrap();
        assert_eq!(t_mac.to, ScreenOwner::Remote(mac_id));
        topo.sync_remote_cursor(mac_id, 700, 400, None);
        assert_eq!(topo.remote_cursor(), (-1408 + 700, 400));
        // Moving right inside MacBook must NOT falsely bounce back to Windows!
        assert!(topo.advance_remote_cursor(10, 0, 110_000).is_none());

        // Authoritative clamped_edge = Right snaps to canvas right_inclusive even if width differed
        topo.sync_remote_cursor(mac_id, 900, 400, Some(ScreenEdge::Right));
        assert_eq!(topo.remote_cursor(), (-1, 400));
        let back_from_mac = topo
            .advance_remote_cursor(10, 0, 120_000)
            .expect("pushing right from clamped_edge=Right must return to Local");
        assert_eq!(back_from_mac.to, ScreenOwner::Local);

        // Switch back to Local, then cross bottom into test-phone (canvas rect y = 1440..4110)
        topo.set_active_screen(ScreenOwner::Local, ScreenEdge::Hotkey, 32768);
        let t_and = topo.check_local_edge(600, 1439, 0, 4, 200_000).unwrap();
        assert_eq!(t_and.to, ScreenOwner::Remote(android_id));
        // Android reports local cursor (102, 541) -> canvas (102, 1440 + 541 = 1981)
        topo.sync_remote_cursor(android_id, 102, 541, None);
        assert_eq!(topo.remote_cursor(), (102, 1981));
        // Moving slightly upward inside Android must NOT snap back to Windows!
        assert!(topo.advance_remote_cursor(-5, -3, 210_000).is_none());
    }
}
