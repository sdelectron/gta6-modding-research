#![forbid(unsafe_code)]
//! Clean-room offline mod manifest validator, deterministic load-order planner,
//! and streaming-override foundation.
//!
//! Supports:
//! - `format 1` (compact Tidegrid-style relative prop arrangement manifests)
//! - `format 2` (extended manifests with reviewed script declarations, prop grid
//!   arrangements, typed config patches, and virtual streamable asset overrides)
//!
//! Offline only: produces a deterministic [`LoadPlan`] without mutating any game
//! installation. Disabling the planner (`enabled = false`) always yields an empty
//! baseline plan so the off-switch restores a clean state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub type Cell = (i16, i16);

pub const MAX_PACKAGES: usize = 32;
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
pub const MAX_SCENE_CELLS: usize = 180;
pub const MAX_COORD: i16 = 32;

const ALLOWED_SCRIPTS: [&str; 4] = [
    "tidegrid.v1",
    "prop_layout.v2",
    "weather_preset.v1",
    "stream_overlay.v1",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoadPhase {
    Early,
    PostInit,
    Streaming,
}

impl LoadPhase {
    fn parse(s: &str) -> Result<Self, PlanError> {
        match s {
            "early" => Ok(Self::Early),
            "post-init" => Ok(Self::PostInit),
            "streaming" => Ok(Self::Streaming),
            _ => Err(PlanError::InvalidDirective(format!("unknown load phase '{s}'"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptDecl {
    pub script_id: String,
    pub phase: LoadPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropArrangement {
    pub route: (i16, i16, i16, i16),
    pub tiles: BTreeSet<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOverride {
    pub virtual_path: String,
    pub asset_kind: String,
    pub sha256: String,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifest {
    pub format_version: u8,
    pub id: String,
    pub priority: u16,
    pub scripts: Vec<ScriptDecl>,
    pub props: Option<PropArrangement>,
    pub config_patches: BTreeMap<String, String>,
    pub stream_overrides: Vec<StreamOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoadPlan {
    pub enabled: bool,
    pub ordered_mods: Vec<String>,
    pub scripts_by_phase: BTreeMap<LoadPhase, Vec<(String, String)>>,
    pub occupied_cells: BTreeSet<Cell>,
    pub merged_config: BTreeMap<String, String>,
    pub stream_table: BTreeMap<String, (String, StreamOverride)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    PackageLimitExceeded,
    EncodingOrSize(String),
    SchemaError(String),
    BadOrDuplicateId(String),
    UnknownScript(String),
    InvalidDirective(String),
    InvalidCoordinate(String),
    InvalidRoute(String),
    DisconnectedLayout(String),
    CellConflict { cell: Cell, existing_mod: String, new_mod: String },
    SceneCapExceeded,
    ConfigConflict { key: String, existing_mod: String, new_mod: String },
    StreamOverrideConflict { virtual_path: String, existing_mod: String, new_mod: String },
    UnsafePath(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PlanError {}

fn parse_coord(s: &str) -> Result<i16, PlanError> {
    s.parse::<i16>()
        .ok()
        .filter(|n| (-MAX_COORD..=MAX_COORD).contains(n))
        .ok_or_else(|| PlanError::InvalidCoordinate(s.to_owned()))
}

fn validate_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

fn validate_virtual_path(vp: &str) -> bool {
    !vp.is_empty()
        && vp.len() <= 160
        && !vp.starts_with('/')
        && !vp.starts_with('\\')
        && !vp.contains("..")
        && !vp.contains('\\')
        && !vp.contains(':')
        && vp
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
}

fn validate_prop_arrangement(id: &str, route: (i16, i16, i16, i16), tiles: &BTreeSet<Cell>) -> Result<(), PlanError> {
    let (x, y, u, v) = route;
    if x != u || v - y < 2 || tiles.len() < 15 {
        return Err(PlanError::InvalidRoute(id.to_owned()));
    }
    for i in x - 1..=x + 1 {
        for j in y - 1..=v + 1 {
            if !tiles.contains(&(i, j)) {
                return Err(PlanError::InvalidRoute(format!("{id}: corridor gap at ({i},{j})")));
            }
        }
    }
    let mut remaining = tiles.clone();
    let mut stack = vec![(x, y)];
    while let Some((i, j)) = stack.pop() {
        if remaining.remove(&(i, j)) {
            stack.extend([(i - 1, j), (i + 1, j), (i, j - 1), (i, j + 1)]);
        }
    }
    if !remaining.is_empty() {
        return Err(PlanError::DisconnectedLayout(id.to_owned()));
    }
    Ok(())
}

/// Parse and validate a single `format 1` or `format 2` mod manifest.
pub fn parse_manifest(text: &str) -> Result<ModManifest, PlanError> {
    if !text.is_ascii() || text.len() > MAX_MANIFEST_BYTES {
        return Err(PlanError::EncodingOrSize("must be ASCII and <= 16 KiB".into()));
    }
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.len() < 2 {
        return Err(PlanError::SchemaError("manifest too short".into()));
    }
    let format_version = match lines[0] {
        "format 1" => 1u8,
        "format 2" => 2u8,
        other => return Err(PlanError::SchemaError(format!("unsupported header '{other}'"))),
    };
    let id = lines[1]
        .strip_prefix("id ")
        .ok_or_else(|| PlanError::SchemaError("second line must be 'id <name>'".into()))?;
    if !validate_id(id) {
        return Err(PlanError::BadOrDuplicateId(id.to_owned()));
    }

    let mut priority: u16 = 100;
    let mut scripts = Vec::new();
    let mut tiles = BTreeSet::new();
    let mut route: Option<(i16, i16, i16, i16)> = None;
    let mut config_patches = BTreeMap::new();
    let mut stream_overrides = Vec::new();
    let mut seen_stream_paths = BTreeSet::new();

    for line in &lines[2..] {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        match parts.as_slice() {
            ["priority", p] if format_version == 2 => {
                priority = p
                    .parse::<u16>()
                    .map_err(|_| PlanError::InvalidDirective(format!("bad priority '{p}'")))?;
            }
            ["script", sid] => {
                if !ALLOWED_SCRIPTS.contains(sid) {
                    return Err(PlanError::UnknownScript((*sid).to_owned()));
                }
                scripts.push(ScriptDecl {
                    script_id: (*sid).to_owned(),
                    phase: LoadPhase::PostInit,
                });
            }
            ["script", sid, phase] if format_version == 2 => {
                if !ALLOWED_SCRIPTS.contains(sid) {
                    return Err(PlanError::UnknownScript((*sid).to_owned()));
                }
                scripts.push(ScriptDecl {
                    script_id: (*sid).to_owned(),
                    phase: LoadPhase::parse(phase)?,
                });
            }
            ["route", x, y, u, v] if route.is_none() => {
                route = Some((parse_coord(x)?, parse_coord(y)?, parse_coord(u)?, parse_coord(v)?));
            }
            ["tile", x, y] => {
                let c = (parse_coord(x)?, parse_coord(y)?);
                if !tiles.insert(c) {
                    return Err(PlanError::CellConflict {
                        cell: c,
                        existing_mod: id.to_owned(),
                        new_mod: id.to_owned(),
                    });
                }
            }
            ["config", key, val] => {
                if format_version == 1 {
                    if *key != "hints" || !matches!(*val, "true" | "false") {
                        return Err(PlanError::InvalidDirective(
                            "format 1 only allows 'config hints true|false'".into(),
                        ));
                    }
                } else if !validate_id(key) {
                    return Err(PlanError::InvalidDirective(format!("bad config key '{key}'")));
                }
                if config_patches.insert((*key).to_owned(), (*val).to_owned()).is_some() {
                    return Err(PlanError::ConfigConflict {
                        key: (*key).to_owned(),
                        existing_mod: id.to_owned(),
                        new_mod: id.to_owned(),
                    });
                }
            }
            ["stream", vpath, kind, sha] if format_version == 2 => {
                if !validate_virtual_path(vpath) {
                    return Err(PlanError::UnsafePath((*vpath).to_owned()));
                }
                if !matches!(*kind, "meta" | "script" | "layout" | "audio" | "drawable") {
                    return Err(PlanError::InvalidDirective(format!("unsupported stream kind '{kind}'")));
                }
                let digest = sha.to_ascii_lowercase();
                if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(PlanError::InvalidDirective(format!("bad stream sha256 '{sha}'")));
                }
                if !seen_stream_paths.insert((*vpath).to_owned()) {
                    return Err(PlanError::StreamOverrideConflict {
                        virtual_path: (*vpath).to_owned(),
                        existing_mod: id.to_owned(),
                        new_mod: id.to_owned(),
                    });
                }
                stream_overrides.push(StreamOverride {
                    virtual_path: (*vpath).to_owned(),
                    asset_kind: (*kind).to_owned(),
                    sha256: digest,
                    priority,
                });
            }
            _ => return Err(PlanError::InvalidDirective((*line).to_owned())),
        }
    }

    if format_version == 1 && scripts.len() != 1 {
        return Err(PlanError::SchemaError("format 1 requires exactly one script directive".into()));
    }

    let props = match (route, tiles.is_empty()) {
        (Some(r), false) => {
            validate_prop_arrangement(id, r, &tiles)?;
            Some(PropArrangement { route: r, tiles })
        }
        (None, true) if format_version == 2 => None,
        _ => return Err(PlanError::InvalidRoute(id.to_owned())),
    };

    if scripts.is_empty() && props.is_none() && config_patches.is_empty() && stream_overrides.is_empty() {
        return Err(PlanError::SchemaError(format!("{id}: manifest declares no actions")));
    }

    Ok(ModManifest {
        format_version,
        id: id.to_owned(),
        priority,
        scripts,
        props,
        config_patches,
        stream_overrides,
    })
}

/// Build a deterministic pre-launch load plan from a set of manifest strings.
/// When `enabled == false` (the off-switch), returns an empty clean baseline plan.
pub fn build_load_plan(enabled: bool, raw_manifests: &[String]) -> Result<LoadPlan, PlanError> {
    if !enabled {
        return Ok(LoadPlan {
            enabled: false,
            ..LoadPlan::default()
        });
    }
    if raw_manifests.len() > MAX_PACKAGES {
        return Err(PlanError::PackageLimitExceeded);
    }

    let mut parsed = Vec::with_capacity(raw_manifests.len());
    let mut seen_ids = BTreeSet::new();
    for raw in raw_manifests {
        let m = parse_manifest(raw)?;
        if !seen_ids.insert(m.id.clone()) {
            return Err(PlanError::BadOrDuplicateId(m.id));
        }
        parsed.push(m);
    }

    // Deterministic order: ascending (priority, id)
    parsed.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let mut plan = LoadPlan {
        enabled: true,
        ..LoadPlan::default()
    };
    let mut cell_owner: BTreeMap<Cell, String> = BTreeMap::new();
    let mut config_owner: BTreeMap<String, String> = BTreeMap::new();
    let mut stream_owner: BTreeMap<String, String> = BTreeMap::new();

    for m in parsed {
        plan.ordered_mods.push(m.id.clone());

        for s in m.scripts {
            plan.scripts_by_phase
                .entry(s.phase)
                .or_default()
                .push((m.id.clone(), s.script_id));
        }

        if let Some(props) = m.props {
            for cell in props.tiles {
                if let Some(prev) = cell_owner.insert(cell, m.id.clone()) {
                    return Err(PlanError::CellConflict {
                        cell,
                        existing_mod: prev,
                        new_mod: m.id,
                    });
                }
                plan.occupied_cells.insert(cell);
                if plan.occupied_cells.len() > MAX_SCENE_CELLS {
                    return Err(PlanError::SceneCapExceeded);
                }
            }
        }

        for (k, v) in m.config_patches {
            if let Some(prev) = config_owner.insert(k.clone(), m.id.clone()) {
                return Err(PlanError::ConfigConflict {
                    key: k,
                    existing_mod: prev,
                    new_mod: m.id,
                });
            }
            plan.merged_config.insert(k, v);
        }

        for ov in m.stream_overrides {
            if let Some(prev) = stream_owner.insert(ov.virtual_path.clone(), m.id.clone()) {
                return Err(PlanError::StreamOverrideConflict {
                    virtual_path: ov.virtual_path,
                    existing_mod: prev,
                    new_mod: m.id,
                });
            }
            plan.stream_table
                .insert(ov.virtual_path.clone(), (m.id.clone(), ov));
        }
    }

    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tidegrid_v1_demo(id: &str) -> String {
        let mut s = format!("format 1\nid {id}\nscript tidegrid.v1\nroute 0 0 0 2\n");
        for i in -1..=1 {
            for j in -1..=3 {
                s.push_str(&format!("tile {i} {j}\n"));
            }
        }
        s
    }

    fn streaming_v2_demo(id: &str, vpath: &str) -> String {
        format!(
            "format 2\nid {id}\npriority 50\nscript stream_overlay.v1 streaming\n\
             config weather_bias warm\n\
             stream {vpath} meta 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        )
    }

    #[test]
    fn off_switch_restores_empty_clean_baseline() {
        let plan = build_load_plan(false, &[tidegrid_v1_demo("demo")]).unwrap();
        assert!(!plan.enabled);
        assert!(plan.ordered_mods.is_empty());
        assert!(plan.occupied_cells.is_empty());
        assert!(plan.stream_table.is_empty());
    }

    #[test]
    fn deterministic_ordering_and_combined_v1_v2_plan() {
        let p1 = build_load_plan(
            true,
            &[
                tidegrid_v1_demo("harbor_strip"),
                streaming_v2_demo("sunset_weather", "virtual/weather/sunset.meta"),
            ],
        )
        .unwrap();
        let p2 = build_load_plan(
            true,
            &[
                streaming_v2_demo("sunset_weather", "virtual/weather/sunset.meta"),
                tidegrid_v1_demo("harbor_strip"),
            ],
        )
        .unwrap();
        assert_eq!(p1, p2);
        // priority 50 sorts before default priority 100
        assert_eq!(p1.ordered_mods, vec!["sunset_weather", "harbor_strip"]);
        assert_eq!(p1.occupied_cells.len(), 15);
        assert_eq!(p1.stream_table.len(), 1);
    }

    #[test]
    fn rejects_cell_config_stream_path_traversal_and_unknown_script() {
        assert!(matches!(
            build_load_plan(true, &[tidegrid_v1_demo("a"), tidegrid_v1_demo("b")]),
            Err(PlanError::CellConflict { .. })
        ));
        assert!(matches!(
            build_load_plan(
                true,
                &[
                    streaming_v2_demo("a", "virtual/a.meta"),
                    streaming_v2_demo("b", "virtual/a.meta"),
                ]
            ),
            Err(PlanError::ConfigConflict { .. })
        ));
        assert!(matches!(
            parse_manifest(&streaming_v2_demo("bad", "../escape.meta")),
            Err(PlanError::UnsafePath(_))
        ));
        assert!(matches!(
            parse_manifest(&tidegrid_v1_demo("bad").replace("tidegrid.v1", "../plugin.dll")),
            Err(PlanError::UnknownScript(_))
        ));
    }
}
