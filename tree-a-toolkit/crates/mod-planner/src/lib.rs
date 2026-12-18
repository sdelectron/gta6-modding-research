#![forbid(unsafe_code)]
//! Clean-room offline mod manifest validator, deterministic load-order planner,
//! file verifier, and dry-run install/uninstall planner.
//!
//! Supports:
//! - `format 1` (the legacy compact prop-arrangement manifests: one script, a
//!   connected three-wide tile corridor, and an optional `hints` flag)
//! - `format 2` (priorities, phased scripts, declared files, prop placements
//!   in world coordinates plus opt-in tile occupancy, typed config, virtual
//!   stream overrides, and explicit overrides)
//!
//! ## Convention, not runtime fact
//!
//! Nothing in this crate talks to a game or a runtime, and none of its
//! vocabulary was measured from one. Script IDs, load phases, model names,
//! config keys, virtual stream paths, tile cells, and prop coordinates are
//! **planner conventions**: the planner checks that they are well formed and
//! that two mods do not claim the same thing by accident, but it cannot know
//! whether a runtime recognises a given script ID or what one world unit
//! means. The numeric caps below are resource guards against absurd inputs,
//! not claims about any world's size. Treat a clean plan as "these manifests
//! agree with each other and their files check out", never as "this will
//! load".
//!
//! ## What the planner does
//!
//! - Parses manifests strictly and rejects malformed or self-contradictory
//!   ones outright.
//! - Verifies that every declared file exists relative to the mod, refuses
//!   symlinks and paths that escape the mod directory, and hashes the actual
//!   contents against a declared SHA-256 when one is present
//!   ([`verify_mod_files`]). A stream override with no source file is
//!   reported as unverified rather than counted as checked.
//! - Reports *every* conflict between mods in one deterministic report —
//!   cells, config keys, file destinations, script IDs, and virtual stream
//!   paths — instead of stopping at the first one ([`analyze_conflicts`]).
//!   Load order only decides an overlap when every later claimant declared
//!   an explicit `override` for it; undeclared overlaps stay conflicts, and
//!   cells and script IDs cannot be overridden at all.
//! - Produces a dry-run install plan for a target directory the caller
//!   chooses, with backups for files it would replace and the exact reversal
//!   ([`plan_install`], [`plan_uninstall`]). It writes nothing.
//!
//! Disabling the planner (`enabled = false`) always yields an empty baseline
//! plan so the off-switch restores a clean state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// An abstract grid cell a mod claims to occupy. The planner does not know
/// how large a cell is in any runtime; claiming a cell is how a mod opts
/// into spatial conflict detection.
pub type Cell = (i32, i32);

pub const MAX_PACKAGES: usize = 256;
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SCENE_CELLS: usize = 100_000;
/// Sanity bound for tile/route coordinates, so corridor arithmetic cannot
/// overflow. Not a statement about any game's world.
pub const MAX_COORD: i32 = 1_000_000;
/// Sanity bound for prop placement coordinates, in whatever units the
/// eventual runtime uses.
pub const MAX_WORLD_COORD: f64 = 10_000_000.0;
/// Files larger than this are refused rather than loaded into memory to
/// hash. The SHA-256 implementation in `parity-verify` takes a byte slice,
/// so incremental hashing has to land before this cap can go away.
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Directory, inside the install target, that replacement backups go to.
/// Manifests cannot declare destinations inside it.
pub const BACKUP_DIR: &str = ".mod-planner-backups";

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
            _ => Err(PlanError::InvalidDirective(format!(
                "unknown load phase '{s}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptDecl {
    pub script_id: String,
    pub phase: LoadPhase,
    /// Script source file, relative to the mod directory, when declared.
    /// Verified for existence like any other declared file; the planner
    /// never reads or runs it beyond hashing.
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropArrangement {
    /// Route endpoints `(x1, y1, x2, y2)` in tile coordinates. Required by
    /// format 1, where it defines the corridor; optional in format 2, where
    /// it is just a declared pair of endpoints.
    pub route: Option<(i32, i32, i32, i32)>,
    pub tiles: BTreeSet<Cell>,
}

/// One prop placed at world coordinates. `model` is an opaque planner-side
/// name: this crate ships no asset catalog and cannot tell a real model name
/// from an invented one, so it only checks the shape of the token.
/// Placements do not conflict with each other, because stacking props is
/// often the point; a mod that wants exclusive space claims tiles instead.
#[derive(Debug, Clone, PartialEq)]
pub struct PropPlacement {
    pub local_id: String,
    pub model: String,
    pub position: (f64, f64, f64),
    pub heading_deg: f64,
}

/// A typed config value. Manifests write `bool:true`, `int:-3`,
/// `float:1.25`, or `string:warm_amber`; a bare token with no prefix is a
/// string, which keeps older format-2 manifests readable. Values are single
/// whitespace-free tokens, because the line format has no quoting.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
}

impl ConfigValue {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::String(_) => "string",
        }
    }

    /// The `type:value` spelling a manifest would use for this value.
    pub fn to_wire(&self) -> String {
        match self {
            Self::Bool(v) => format!("bool:{v}"),
            Self::Int(v) => format!("int:{v}"),
            Self::Float(v) => format!("float:{v}"),
            Self::String(v) => format!("string:{v}"),
        }
    }
}

impl fmt::Display for ConfigValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_wire())
    }
}

/// A real file the mod ships, and where an install would put it.
/// `source` is relative to the mod directory; `destination` is relative to
/// whatever target directory the caller later chooses. Neither may escape
/// its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDecl {
    pub source: String,
    pub destination: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOverride {
    pub virtual_path: String,
    pub asset_kind: String,
    pub sha256: String,
    /// File in the mod that would back this virtual path, when declared.
    /// Without one the digest is only well-formed hex, and verification
    /// reports the override as unverified.
    pub source: Option<String>,
    pub priority: u16,
}

/// Something two mods can both claim. The variant order is also the sort
/// order of conflict reports, so reports do not depend on input order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    Cell(Cell),
    Config(String),
    File(String),
    Script(String),
    Stream(String),
}

impl Resource {
    /// Config keys, file destinations, and virtual stream paths can be won
    /// by a later mod that says so. Two mods occupying one cell, or both
    /// providing one script ID, cannot be merged by fiat.
    pub fn is_overridable(&self) -> bool {
        matches!(self, Self::Config(_) | Self::File(_) | Self::Stream(_))
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cell((x, y)) => write!(f, "cell ({x},{y})"),
            Self::Config(k) => write!(f, "config key '{k}'"),
            Self::File(d) => write!(f, "file destination '{d}'"),
            Self::Script(s) => write!(f, "script id '{s}'"),
            Self::Stream(p) => write!(f, "virtual stream path '{p}'"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModManifest {
    pub format_version: u8,
    pub id: String,
    pub priority: u16,
    pub scripts: Vec<ScriptDecl>,
    pub props: Option<PropArrangement>,
    pub placements: Vec<PropPlacement>,
    pub config_patches: BTreeMap<String, ConfigValue>,
    pub files: Vec<FileDecl>,
    pub stream_overrides: Vec<StreamOverride>,
    /// Resources this mod explicitly declares it overrides when an earlier
    /// mod in load order claims them too. Only overridable resources this
    /// mod itself claims may appear here; the parser enforces both.
    pub overrides: BTreeSet<Resource>,
}

impl ModManifest {
    /// Every file this manifest declares, as source path to declared digest,
    /// merged across `file`, `stream`, and `script` directives. The parser
    /// has already rejected sources declared with two different digests.
    pub fn declared_sources(&self) -> BTreeMap<String, Option<String>> {
        let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut add = |source: &str, sha: Option<&str>| {
            let slot = out.entry(source.to_owned()).or_insert(None);
            if slot.is_none() {
                *slot = sha.map(str::to_owned);
            }
        };
        for f in &self.files {
            add(&f.source, f.sha256.as_deref());
        }
        for s in &self.stream_overrides {
            if let Some(source) = &s.source {
                add(source, Some(&s.sha256));
            }
        }
        for s in &self.scripts {
            if let Some(source) = &s.source {
                add(source, None);
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub resource: Resource,
    /// Every mod claiming the resource, in load order.
    pub claimants: Vec<String>,
    /// Claimants that declared an explicit override, in load order. An
    /// overlap is only resolved when this holds every claimant after the
    /// first, so this field is what explains a conflict that *looks*
    /// overridden.
    pub override_declared_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOverride {
    pub resource: Resource,
    /// The last claimant in load order, whose version the plan keeps.
    pub winner: String,
    /// The earlier claimants it replaces, in load order.
    pub overridden: Vec<String>,
}

/// Every overlap in a set of mods, split into the ones that block a plan and
/// the ones explicit overrides settled. Both lists are sorted by resource,
/// so shuffling the input cannot shuffle the report.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConflictReport {
    pub conflicts: Vec<Conflict>,
    pub resolved_overrides: Vec<ResolvedOverride>,
}

impl ConflictReport {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

impl fmt::Display for ConflictReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in &self.conflicts {
            write!(
                f,
                "conflict: {} claimed by {} (load order)",
                c.resource,
                c.claimants.join(", ")
            )?;
            if !c.resource.is_overridable() {
                writeln!(f, "; this kind of overlap cannot be overridden")?;
            } else if c.override_declared_by.is_empty() {
                writeln!(f, "; no later mod declared an override")?;
            } else {
                writeln!(
                    f,
                    "; only {} declared an override, which does not cover every later claimant",
                    c.override_declared_by.join(", ")
                )?;
            }
        }
        for r in &self.resolved_overrides {
            writeln!(
                f,
                "resolved: {} won by {} over {} (explicit override)",
                r.resource,
                r.winner,
                r.overridden.join(", ")
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct LoadPlan {
    pub enabled: bool,
    pub ordered_mods: Vec<String>,
    pub scripts_by_phase: BTreeMap<LoadPhase, Vec<(String, String)>>,
    pub occupied_cells: BTreeSet<Cell>,
    pub cell_owners: BTreeMap<Cell, String>,
    /// `(mod id, placement)` in load order, placements sorted by local ID
    /// within each mod.
    pub placements: Vec<(String, PropPlacement)>,
    pub merged_config: BTreeMap<String, ConfigValue>,
    /// Winning file per destination: `destination -> (mod id, declaration)`.
    pub files: BTreeMap<String, (String, FileDecl)>,
    pub stream_table: BTreeMap<String, (String, StreamOverride)>,
    pub resolved_overrides: Vec<ResolvedOverride>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PlanError {
    PackageLimitExceeded,
    EncodingOrSize(String),
    SchemaError(String),
    BadOrDuplicateId(String),
    InvalidScriptId(String),
    InvalidDirective(String),
    InvalidCoordinate(String),
    InvalidRoute(String),
    DisconnectedLayout(String),
    SceneCapExceeded,
    UnsafePath(String),
    /// The full conflict report, never just the first overlap found.
    Conflicts(ConflictReport),
    FileIssues(Vec<FileIssue>),
    InstallRefused(String),
    Io(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflicts(report) => {
                write!(
                    f,
                    "{} conflict(s) block this plan:\n{report}",
                    report.conflicts.len()
                )
            }
            Self::FileIssues(issues) => {
                writeln!(f, "{} declared file(s) did not verify:", issues.len())?;
                for issue in issues {
                    writeln!(f, "  {issue}")?;
                }
                Ok(())
            }
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for PlanError {}

// ============================================================================
// Manifest parsing
// ============================================================================

fn parse_coord(s: &str) -> Result<i32, PlanError> {
    s.parse::<i32>()
        .ok()
        .filter(|n| (-MAX_COORD..=MAX_COORD).contains(n))
        .ok_or_else(|| PlanError::InvalidCoordinate(s.to_owned()))
}

fn parse_world_coord(s: &str) -> Result<f64, PlanError> {
    s.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && n.abs() <= MAX_WORLD_COORD)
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

/// A dotted lowercase name such as `tidegrid.v1` or `weather.sky-tint`.
/// Script IDs used to be checked against a list of four names the demo
/// happened to use, which meant no real mod could declare its own script.
/// The planner now checks the shape and leaves existence to a runtime it
/// does not have.
fn validate_dotted_name(name: &str, max_len: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_len
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

fn validate_script_id(id: &str) -> bool {
    // A script ID is an identifier, not a file. Requiring a namespace and
    // refusing native-code suffixes keeps `plugin.dll` from dressing up as
    // one; the actual source file goes in the directive's source field.
    validate_dotted_name(id, 80)
        && id.contains('.')
        && !matches!(
            id.rsplit('.').next(),
            Some("dll" | "exe" | "asi" | "so" | "dylib" | "bin")
        )
}

fn validate_model_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !name.contains("..")
        && !name.ends_with('.')
}

/// A relative path that stays under whatever root it is later joined to:
/// forward slashes, no drive or root prefix, and no empty, `.`, `..`, or
/// dotfile components. Refusing dotfile components is what keeps manifest
/// destinations out of the installer's own backup directory.
fn validate_relative_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 255
        && !p.contains('\\')
        && !p.contains(':')
        && p.split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
}

fn parse_sha256(s: &str) -> Result<String, PlanError> {
    let digest = s.to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PlanError::InvalidDirective(format!("bad sha256 '{s}'")));
    }
    Ok(digest)
}

fn parse_config_value(raw: &str) -> Result<ConfigValue, PlanError> {
    let bad = || PlanError::InvalidDirective(format!("bad config value '{raw}'"));
    match raw.split_once(':') {
        Some(("bool", "true")) => Ok(ConfigValue::Bool(true)),
        Some(("bool", "false")) => Ok(ConfigValue::Bool(false)),
        Some(("bool", _)) => Err(bad()),
        Some(("int", v)) => v.parse::<i64>().map(ConfigValue::Int).map_err(|_| bad()),
        Some(("float", v)) => v
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .map(ConfigValue::Float)
            .ok_or_else(bad),
        Some(("string", v)) if !v.is_empty() => Ok(ConfigValue::String(v.to_owned())),
        Some(("string", _)) => Err(bad()),
        // A colon in some other position is more likely a typo'd type than a
        // string, so refuse it instead of guessing.
        Some(_) => Err(bad()),
        None => Ok(ConfigValue::String(raw.to_owned())),
    }
}

/// Format 1's corridor rules, kept exactly as they were: that format exists
/// for the compact arrangements already written in it, and loosening it
/// would silently change what those manifests mean. Format 2 is where the
/// general shapes live.
fn validate_format1_corridor(
    id: &str,
    route: (i32, i32, i32, i32),
    tiles: &BTreeSet<Cell>,
) -> Result<(), PlanError> {
    let (x, y, u, v) = route;
    if x != u || v - y < 2 || tiles.len() < 15 {
        return Err(PlanError::InvalidRoute(id.to_owned()));
    }
    for i in x - 1..=x + 1 {
        for j in y - 1..=v + 1 {
            if !tiles.contains(&(i, j)) {
                return Err(PlanError::InvalidRoute(format!(
                    "{id}: corridor gap at ({i},{j})"
                )));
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
///
/// Format 2 directives, one per line:
///
/// ```text
/// format 2
/// id sunset_weather
/// priority 50
/// script weather_preset.v1 post-init scripts/weather.lua
/// config weather.sky_tint string:warm_amber
/// config weather.intensity float:1.25
/// file files/sunset.meta mods/sunset_weather/sunset.meta <sha256>
/// stream virtual/weather/sunset.meta meta <sha256> files/sunset.meta
/// prop lamp_1 street_lamp 1200.5 -340.25 12.0 90
/// tile 1200 -340
/// route 1200 -340 1250 -340
/// override config weather.sky_tint
/// ```
///
/// The script source, the file digest, and the stream source are optional;
/// leaving them out means the planner has less it can verify, and its
/// reports say so. `override` takes `config <key>`, `file <destination>`,
/// or `stream <virtual path>`, and only for something the same manifest
/// claims.
pub fn parse_manifest(text: &str) -> Result<ModManifest, PlanError> {
    if !text.is_ascii() || text.len() > MAX_MANIFEST_BYTES {
        return Err(PlanError::EncodingOrSize(format!(
            "must be ASCII and <= {MAX_MANIFEST_BYTES} bytes"
        )));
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
        other => {
            return Err(PlanError::SchemaError(format!(
                "unsupported header '{other}'"
            )));
        }
    };
    let id = lines[1]
        .strip_prefix("id ")
        .ok_or_else(|| PlanError::SchemaError("second line must be 'id <name>'".into()))?;
    if !validate_id(id) {
        return Err(PlanError::BadOrDuplicateId(id.to_owned()));
    }
    let v2_only = |directive: &str| -> Result<(), PlanError> {
        if format_version == 2 {
            Ok(())
        } else {
            Err(PlanError::InvalidDirective(format!(
                "'{directive}' needs format 2"
            )))
        }
    };

    let mut priority: Option<u16> = None;
    let mut scripts: Vec<ScriptDecl> = Vec::new();
    let mut tiles = BTreeSet::new();
    let mut route: Option<(i32, i32, i32, i32)> = None;
    let mut placements: Vec<PropPlacement> = Vec::new();
    let mut config_patches = BTreeMap::new();
    let mut files: Vec<FileDecl> = Vec::new();
    let mut stream_overrides: Vec<StreamOverride> = Vec::new();
    let mut overrides = BTreeSet::new();

    for line in &lines[2..] {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        let bad = || PlanError::InvalidDirective((*line).to_owned());
        match parts[0] {
            "priority" => {
                v2_only("priority")?;
                let ["priority", p] = parts.as_slice() else {
                    return Err(bad());
                };
                if priority.is_some() {
                    return Err(PlanError::SchemaError(format!("{id}: duplicate priority")));
                }
                priority = Some(
                    p.parse::<u16>()
                        .map_err(|_| PlanError::InvalidDirective(format!("bad priority '{p}'")))?,
                );
            }
            "script" => {
                let (sid, phase, source) = match parts.as_slice() {
                    ["script", sid] => (*sid, LoadPhase::PostInit, None),
                    ["script", sid, phase] => {
                        v2_only("script <id> <phase>")?;
                        (*sid, LoadPhase::parse(phase)?, None)
                    }
                    ["script", sid, phase, source] => {
                        v2_only("script <id> <phase> <source>")?;
                        (*sid, LoadPhase::parse(phase)?, Some(*source))
                    }
                    _ => return Err(bad()),
                };
                if !validate_script_id(sid) {
                    return Err(PlanError::InvalidScriptId(sid.to_owned()));
                }
                if let Some(source) = source
                    && !validate_relative_path(source)
                {
                    return Err(PlanError::UnsafePath(source.to_owned()));
                }
                if scripts.iter().any(|s| s.script_id == sid) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: script id '{sid}' declared twice"
                    )));
                }
                scripts.push(ScriptDecl {
                    script_id: sid.to_owned(),
                    phase,
                    source: source.map(str::to_owned),
                });
            }
            "route" => {
                let ["route", x, y, u, v] = parts.as_slice() else {
                    return Err(bad());
                };
                if route.is_some() {
                    return Err(PlanError::SchemaError(format!("{id}: duplicate route")));
                }
                route = Some((
                    parse_coord(x)?,
                    parse_coord(y)?,
                    parse_coord(u)?,
                    parse_coord(v)?,
                ));
            }
            "tile" => {
                let ["tile", x, y] = parts.as_slice() else {
                    return Err(bad());
                };
                let cell = (parse_coord(x)?, parse_coord(y)?);
                if !tiles.insert(cell) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: cell ({},{}) claimed twice",
                        cell.0, cell.1
                    )));
                }
            }
            "prop" => {
                v2_only("prop")?;
                let ["prop", local_id, model, x, y, z, heading] = parts.as_slice() else {
                    return Err(bad());
                };
                if !validate_id(local_id) {
                    return Err(PlanError::InvalidDirective(format!(
                        "bad prop local id '{local_id}'"
                    )));
                }
                if !validate_model_name(model) {
                    return Err(PlanError::InvalidDirective(format!(
                        "bad prop model name '{model}'"
                    )));
                }
                let heading_deg = heading
                    .parse::<f64>()
                    .ok()
                    .filter(|h| h.is_finite() && (0.0..360.0).contains(h))
                    .ok_or_else(|| {
                        PlanError::InvalidCoordinate(format!(
                            "heading '{heading}' is not in [0, 360)"
                        ))
                    })?;
                if placements.iter().any(|p| p.local_id == *local_id) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: prop '{local_id}' placed twice"
                    )));
                }
                placements.push(PropPlacement {
                    local_id: (*local_id).to_owned(),
                    model: (*model).to_owned(),
                    position: (
                        parse_world_coord(x)?,
                        parse_world_coord(y)?,
                        parse_world_coord(z)?,
                    ),
                    heading_deg,
                });
            }
            "config" => {
                let ["config", key, val] = parts.as_slice() else {
                    return Err(bad());
                };
                let value = if format_version == 1 {
                    if *key != "hints" || !matches!(*val, "true" | "false") {
                        return Err(PlanError::InvalidDirective(
                            "format 1 only allows 'config hints true|false'".into(),
                        ));
                    }
                    ConfigValue::Bool(*val == "true")
                } else {
                    if !validate_dotted_name(key, 80) {
                        return Err(PlanError::InvalidDirective(format!(
                            "bad config key '{key}'"
                        )));
                    }
                    parse_config_value(val)?
                };
                if config_patches.insert((*key).to_owned(), value).is_some() {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: config key '{key}' set twice"
                    )));
                }
            }
            "file" => {
                v2_only("file")?;
                let (source, destination, sha) = match parts.as_slice() {
                    ["file", s, d] => (*s, *d, None),
                    ["file", s, d, sha] => (*s, *d, Some(parse_sha256(sha)?)),
                    _ => return Err(bad()),
                };
                for p in [source, destination] {
                    if !validate_relative_path(p) {
                        return Err(PlanError::UnsafePath(p.to_owned()));
                    }
                }
                if files.iter().any(|f| f.destination == destination) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: file destination '{destination}' declared twice"
                    )));
                }
                files.push(FileDecl {
                    source: source.to_owned(),
                    destination: destination.to_owned(),
                    sha256: sha,
                });
            }
            "stream" => {
                v2_only("stream")?;
                let (vpath, kind, sha, source) = match parts.as_slice() {
                    ["stream", v, k, sha] => (*v, *k, *sha, None),
                    ["stream", v, k, sha, s] => (*v, *k, *sha, Some(*s)),
                    _ => return Err(bad()),
                };
                if !validate_relative_path(vpath) {
                    return Err(PlanError::UnsafePath(vpath.to_owned()));
                }
                if let Some(source) = source
                    && !validate_relative_path(source)
                {
                    return Err(PlanError::UnsafePath(source.to_owned()));
                }
                // A planner-side vocabulary, not a runtime's asset types.
                if !matches!(kind, "meta" | "script" | "layout" | "audio" | "drawable") {
                    return Err(PlanError::InvalidDirective(format!(
                        "unsupported stream kind '{kind}'"
                    )));
                }
                if stream_overrides.iter().any(|s| s.virtual_path == vpath) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: virtual stream path '{vpath}' declared twice"
                    )));
                }
                stream_overrides.push(StreamOverride {
                    virtual_path: vpath.to_owned(),
                    asset_kind: kind.to_owned(),
                    sha256: parse_sha256(sha)?,
                    source: source.map(str::to_owned),
                    // Filled in after the loop: a `priority` line may legally
                    // come after a `stream` line, and capturing it here used
                    // to record the default instead.
                    priority: 0,
                });
            }
            "override" => {
                v2_only("override")?;
                let resource = match parts.as_slice() {
                    ["override", "config", key] => Resource::Config((*key).to_owned()),
                    ["override", "file", dest] => Resource::File((*dest).to_owned()),
                    ["override", "stream", vpath] => Resource::Stream((*vpath).to_owned()),
                    ["override", kind, _] => {
                        return Err(PlanError::InvalidDirective(format!(
                            "'{kind}' overlaps cannot be overridden; \
                             override takes config, file, or stream"
                        )));
                    }
                    _ => return Err(bad()),
                };
                if !overrides.insert(resource.clone()) {
                    return Err(PlanError::SchemaError(format!(
                        "{id}: override for {resource} declared twice"
                    )));
                }
            }
            _ => return Err(bad()),
        }
    }

    let priority = priority.unwrap_or(100);
    for s in &mut stream_overrides {
        s.priority = priority;
    }
    placements.sort_by(|a, b| a.local_id.cmp(&b.local_id));
    files.sort_by(|a, b| a.destination.cmp(&b.destination));
    stream_overrides.sort_by(|a, b| a.virtual_path.cmp(&b.virtual_path));

    if format_version == 1 && scripts.len() != 1 {
        return Err(PlanError::SchemaError(
            "format 1 requires exactly one script directive".into(),
        ));
    }

    let props = if format_version == 1 {
        match route {
            Some(r) if !tiles.is_empty() => {
                validate_format1_corridor(id, r, &tiles)?;
                Some(PropArrangement {
                    route: Some(r),
                    tiles,
                })
            }
            _ => return Err(PlanError::InvalidRoute(id.to_owned())),
        }
    } else if route.is_none() && tiles.is_empty() {
        None
    } else {
        // Format 2 tiles are an occupancy claim, nothing more: no corridor,
        // no connectivity, no minimum count. A route, when present, only
        // has to go somewhere.
        if let Some((x, y, u, v)) = route
            && (x, y) == (u, v)
        {
            return Err(PlanError::InvalidRoute(format!(
                "{id}: route starts and ends at ({x},{y})"
            )));
        }
        Some(PropArrangement { route, tiles })
    };

    // An override for something this mod does not claim is either a typo or
    // an attempt to pre-win a fight it is not in.
    for resource in &overrides {
        let claimed = match resource {
            Resource::Config(k) => config_patches.contains_key(k),
            Resource::File(d) => files.iter().any(|f| &f.destination == d),
            Resource::Stream(p) => stream_overrides.iter().any(|s| &s.virtual_path == p),
            Resource::Cell(_) | Resource::Script(_) => false,
        };
        if !claimed {
            return Err(PlanError::SchemaError(format!(
                "{id}: override declared for {resource}, which this mod does not claim"
            )));
        }
    }

    let manifest = ModManifest {
        format_version,
        id: id.to_owned(),
        priority,
        scripts,
        props,
        placements,
        config_patches,
        files,
        stream_overrides,
        overrides,
    };

    // The same source file may back a stream path and an installed file, but
    // it cannot have two digests.
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    let mut check_digest = |source: &str, sha: &str| -> Result<(), PlanError> {
        match digests.insert(source.to_owned(), sha.to_owned()) {
            Some(prev) if prev != sha => Err(PlanError::SchemaError(format!(
                "{}: '{source}' declared with two different sha256 digests",
                manifest.id
            ))),
            _ => Ok(()),
        }
    };
    for f in &manifest.files {
        if let Some(sha) = &f.sha256 {
            check_digest(&f.source, sha)?;
        }
    }
    for s in &manifest.stream_overrides {
        if let Some(source) = &s.source {
            check_digest(source, &s.sha256)?;
        }
    }

    if manifest.scripts.is_empty()
        && manifest.props.is_none()
        && manifest.placements.is_empty()
        && manifest.config_patches.is_empty()
        && manifest.files.is_empty()
        && manifest.stream_overrides.is_empty()
    {
        return Err(PlanError::SchemaError(format!(
            "{id}: manifest declares no actions"
        )));
    }

    Ok(manifest)
}

// ============================================================================
// Load order, conflicts, and the load plan
// ============================================================================

/// Sort into load order — ascending `(priority, id)` — after refusing
/// duplicate IDs and absurd package counts.
fn sorted_manifests(manifests: &[ModManifest]) -> Result<Vec<&ModManifest>, PlanError> {
    if manifests.len() > MAX_PACKAGES {
        return Err(PlanError::PackageLimitExceeded);
    }
    let mut seen = BTreeSet::new();
    for m in manifests {
        if !seen.insert(m.id.clone()) {
            return Err(PlanError::BadOrDuplicateId(m.id.clone()));
        }
    }
    let mut ordered: Vec<&ModManifest> = manifests.iter().collect();
    ordered.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    Ok(ordered)
}

fn claims_of(m: &ModManifest) -> Vec<Resource> {
    let mut out = Vec::new();
    if let Some(props) = &m.props {
        out.extend(props.tiles.iter().map(|c| Resource::Cell(*c)));
    }
    out.extend(m.config_patches.keys().map(|k| Resource::Config(k.clone())));
    out.extend(
        m.files
            .iter()
            .map(|f| Resource::File(f.destination.clone())),
    );
    out.extend(
        m.scripts
            .iter()
            .map(|s| Resource::Script(s.script_id.clone())),
    );
    out.extend(
        m.stream_overrides
            .iter()
            .map(|s| Resource::Stream(s.virtual_path.clone())),
    );
    out
}

fn analyze_sorted(ordered: &[&ModManifest]) -> ConflictReport {
    // Resource -> claimant positions in load order. BTreeMap iteration is
    // what makes the report independent of input and declaration order.
    let mut claims: BTreeMap<Resource, Vec<usize>> = BTreeMap::new();
    for (pos, m) in ordered.iter().enumerate() {
        for resource in claims_of(m) {
            claims.entry(resource).or_default().push(pos);
        }
    }

    let mut report = ConflictReport::default();
    for (resource, positions) in claims {
        if positions.len() < 2 {
            continue;
        }
        let declared: Vec<usize> = positions
            .iter()
            .copied()
            .filter(|p| ordered[*p].overrides.contains(&resource))
            .collect();
        // Load order decides only when every claimant after the first said
        // it meant to replace what came before. A middle mod that stayed
        // silent keeps the whole overlap a conflict, even if the last mod
        // declared an override: nobody asked the middle one.
        let resolved =
            resource.is_overridable() && positions[1..].iter().all(|p| declared.contains(p));
        if resolved {
            let (winner, rest) = positions.split_last().expect("at least two claimants");
            report.resolved_overrides.push(ResolvedOverride {
                resource,
                winner: ordered[*winner].id.clone(),
                overridden: rest.iter().map(|p| ordered[*p].id.clone()).collect(),
            });
        } else {
            report.conflicts.push(Conflict {
                resource,
                claimants: positions.iter().map(|p| ordered[*p].id.clone()).collect(),
                override_declared_by: declared.iter().map(|p| ordered[*p].id.clone()).collect(),
            });
        }
    }
    report
}

/// Report every overlap in a set of mods, without building a plan.
///
/// Identical values still conflict: two mods setting one config key to the
/// same thing today will disagree after the next update, and the planner
/// would rather say so now than guess at intent. A mod that really means to
/// win declares `override`, and the report then names the winner and who it
/// replaced.
pub fn analyze_conflicts(manifests: &[ModManifest]) -> Result<ConflictReport, PlanError> {
    Ok(analyze_sorted(&sorted_manifests(manifests)?))
}

/// Build a deterministic load plan from parsed manifests. When
/// `enabled == false` (the off-switch), returns an empty clean baseline
/// plan without even looking at the manifests.
///
/// This checks manifests against each other only. Callers who have the mods
/// on disk should also run [`verify_mod_files`] — [`plan_install`] does it
/// for you — because a manifest can agree with every other manifest while
/// describing files that are not there.
pub fn build_load_plan_from_manifests(
    enabled: bool,
    manifests: &[ModManifest],
) -> Result<LoadPlan, PlanError> {
    if !enabled {
        return Ok(LoadPlan {
            enabled: false,
            ..LoadPlan::default()
        });
    }
    let ordered = sorted_manifests(manifests)?;
    let report = analyze_sorted(&ordered);
    if !report.is_clean() {
        return Err(PlanError::Conflicts(report));
    }

    let mut plan = LoadPlan {
        enabled: true,
        resolved_overrides: report.resolved_overrides,
        ..LoadPlan::default()
    };
    for m in ordered {
        plan.ordered_mods.push(m.id.clone());
        for s in &m.scripts {
            plan.scripts_by_phase
                .entry(s.phase)
                .or_default()
                .push((m.id.clone(), s.script_id.clone()));
        }
        if let Some(props) = &m.props {
            for cell in &props.tiles {
                plan.occupied_cells.insert(*cell);
                plan.cell_owners.insert(*cell, m.id.clone());
            }
            if plan.occupied_cells.len() > MAX_SCENE_CELLS {
                return Err(PlanError::SceneCapExceeded);
            }
        }
        plan.placements
            .extend(m.placements.iter().map(|p| (m.id.clone(), p.clone())));
        // Overlaps reaching this point are declared overrides, so applying
        // mods in load order and letting later ones replace earlier ones is
        // exactly what those declarations asked for.
        for (k, v) in &m.config_patches {
            plan.merged_config.insert(k.clone(), v.clone());
        }
        for f in &m.files {
            plan.files
                .insert(f.destination.clone(), (m.id.clone(), f.clone()));
        }
        for s in &m.stream_overrides {
            plan.stream_table
                .insert(s.virtual_path.clone(), (m.id.clone(), s.clone()));
        }
    }
    Ok(plan)
}

/// Build a deterministic load plan from manifest strings.
pub fn build_load_plan(enabled: bool, raw_manifests: &[String]) -> Result<LoadPlan, PlanError> {
    if !enabled {
        return Ok(LoadPlan {
            enabled: false,
            ..LoadPlan::default()
        });
    }
    let parsed: Vec<ModManifest> = raw_manifests
        .iter()
        .map(|raw| parse_manifest(raw))
        .collect::<Result<_, _>>()?;
    build_load_plan_from_manifests(true, &parsed)
}

// ============================================================================
// Declared-file verification
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileIssue {
    Missing {
        mod_id: String,
        source: String,
    },
    NotAFile {
        mod_id: String,
        source: String,
    },
    SymlinkRefused {
        mod_id: String,
        source: String,
    },
    EscapesRoot {
        mod_id: String,
        source: String,
    },
    TooLarge {
        mod_id: String,
        source: String,
        bytes: u64,
    },
    HashMismatch {
        mod_id: String,
        source: String,
        declared: String,
        computed: String,
    },
    Io {
        mod_id: String,
        source: String,
        message: String,
    },
}

impl fmt::Display for FileIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { mod_id, source } => {
                write!(f, "{mod_id}: declared file '{source}' does not exist")
            }
            Self::NotAFile { mod_id, source } => {
                write!(
                    f,
                    "{mod_id}: declared file '{source}' is not a regular file"
                )
            }
            Self::SymlinkRefused { mod_id, source } => {
                write!(
                    f,
                    "{mod_id}: declared file '{source}' is a symlink, which the planner refuses"
                )
            }
            Self::EscapesRoot { mod_id, source } => {
                write!(
                    f,
                    "{mod_id}: declared file '{source}' resolves outside the mod directory"
                )
            }
            Self::TooLarge {
                mod_id,
                source,
                bytes,
            } => write!(
                f,
                "{mod_id}: declared file '{source}' is {bytes} bytes, over the {MAX_FILE_BYTES}-byte hashing cap"
            ),
            Self::HashMismatch {
                mod_id,
                source,
                declared,
                computed,
            } => write!(
                f,
                "{mod_id}: '{source}' hashes to {computed}, not the declared {declared}"
            ),
            Self::Io {
                mod_id,
                source,
                message,
            } => {
                write!(f, "{mod_id}: could not read '{source}': {message}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFile {
    pub mod_id: String,
    pub source: String,
    pub bytes: u64,
    /// Digest of the actual contents, whether or not one was declared.
    pub sha256: String,
    /// True when the manifest declared a digest and it matched. False means
    /// the file exists and this is what it hashes to, which is weaker.
    pub hash_declared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileReport {
    pub mod_id: String,
    pub verified: Vec<VerifiedFile>,
    pub issues: Vec<FileIssue>,
    /// Virtual stream paths declared with a digest but no source file. The
    /// digest was only checked for shape, so these are named rather than
    /// quietly counted as verified.
    pub unverified_streams: Vec<String>,
}

impl FileReport {
    /// Every declared file exists and matches its declared digest.
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }

    /// `is_ok`, and nothing was left unverified either.
    pub fn is_fully_verified(&self) -> bool {
        self.is_ok() && self.unverified_streams.is_empty()
    }
}

fn hash_file(path: &Path) -> Result<(u64, String), std::io::Error> {
    let bytes = fs::read(path)?;
    Ok((bytes.len() as u64, parity_verify::sha256_hex(&bytes)))
}

/// Check every file a manifest declares against the mod directory at `root`.
///
/// Sources come from `file`, `stream`, and `script` directives. Each one
/// must exist as a regular file, must not be a symlink, must still be inside
/// `root` after resolution (which catches a symlinked directory in the
/// middle of the path), and must hash to its declared SHA-256 when the
/// manifest gives one. Files present in the directory but not declared are
/// not reported: mods do not yet have a required one-directory-per-mod
/// layout, so the planner cannot tell an undeclared payload from a
/// neighbouring mod's files.
pub fn verify_mod_files(manifest: &ModManifest, root: &Path) -> FileReport {
    let mut report = FileReport {
        mod_id: manifest.id.clone(),
        unverified_streams: manifest
            .stream_overrides
            .iter()
            .filter(|s| s.source.is_none())
            .map(|s| s.virtual_path.clone())
            .collect(),
        ..FileReport::default()
    };
    let canonical_root = fs::canonicalize(root).ok();

    for (source, declared) in manifest.declared_sources() {
        let issue =
            |make: &dyn Fn(String, String) -> FileIssue| make(manifest.id.clone(), source.clone());
        let path = root.join(&source);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                report
                    .issues
                    .push(issue(&|mod_id, source| FileIssue::Missing {
                        mod_id,
                        source,
                    }));
                continue;
            }
            Err(e) => {
                report.issues.push(FileIssue::Io {
                    mod_id: manifest.id.clone(),
                    source: source.clone(),
                    message: e.to_string(),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            report
                .issues
                .push(issue(&|mod_id, source| FileIssue::SymlinkRefused {
                    mod_id,
                    source,
                }));
            continue;
        }
        if !meta.is_file() {
            report
                .issues
                .push(issue(&|mod_id, source| FileIssue::NotAFile {
                    mod_id,
                    source,
                }));
            continue;
        }
        if let (Some(root), Ok(real)) = (&canonical_root, fs::canonicalize(&path))
            && !real.starts_with(root)
        {
            report
                .issues
                .push(issue(&|mod_id, source| FileIssue::EscapesRoot {
                    mod_id,
                    source,
                }));
            continue;
        }
        if meta.len() > MAX_FILE_BYTES {
            report.issues.push(FileIssue::TooLarge {
                mod_id: manifest.id.clone(),
                source: source.clone(),
                bytes: meta.len(),
            });
            continue;
        }
        match hash_file(&path) {
            Ok((bytes, computed)) => match &declared {
                Some(want) if *want != computed => {
                    report.issues.push(FileIssue::HashMismatch {
                        mod_id: manifest.id.clone(),
                        source: source.clone(),
                        declared: want.clone(),
                        computed,
                    });
                }
                _ => report.verified.push(VerifiedFile {
                    mod_id: manifest.id.clone(),
                    source: source.clone(),
                    bytes,
                    sha256: computed,
                    hash_declared: declared.is_some(),
                }),
            },
            Err(e) => report.issues.push(FileIssue::Io {
                mod_id: manifest.id.clone(),
                source: source.clone(),
                message: e.to_string(),
            }),
        }
    }
    report
}

/// A manifest plus the directory its declared files are relative to.
#[derive(Debug, Clone, PartialEq)]
pub struct ModPackage {
    pub manifest: ModManifest,
    pub root: PathBuf,
}

/// Read a manifest from disk; its declared files resolve relative to the
/// directory the manifest sits in.
pub fn load_package(manifest_path: &Path) -> Result<ModPackage, PlanError> {
    let text = fs::read_to_string(manifest_path)
        .map_err(|e| PlanError::Io(format!("{}: {e}", manifest_path.display())))?;
    let manifest = parse_manifest(&text)?;
    let root = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    Ok(ModPackage { manifest, root })
}

// ============================================================================
// Dry-run install and uninstall planning
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallAction {
    /// Nothing is at the destination yet.
    Create,
    /// A different file is there. It moves to `backup` first, and the
    /// uninstall puts it back.
    Replace {
        existing_sha256: String,
        existing_bytes: u64,
        backup: String,
    },
    /// The destination already holds exactly these bytes. The install
    /// touches nothing and the uninstall leaves it alone, because the
    /// planner did not put it there.
    AlreadyPresent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOp {
    pub mod_id: String,
    /// Directory `source` is relative to, so the plan stays usable after
    /// the packages it came from are gone.
    pub source_root: PathBuf,
    pub source: String,
    /// Relative to the install target.
    pub destination: String,
    pub sha256: String,
    pub bytes: u64,
    pub action: InstallAction,
}

/// A complete dry run: what an install into `target_root` would do, and
/// nothing it has done. Operations are sorted by destination and directories
/// by depth, so two runs over the same inputs produce the same plan.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct InstallPlan {
    pub enabled: bool,
    pub target_root: PathBuf,
    pub ordered_mods: Vec<String>,
    /// Relative directories that do not exist yet, shallowest first.
    pub directories_to_create: Vec<String>,
    pub operations: Vec<InstallOp>,
    pub resolved_overrides: Vec<ResolvedOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallStep {
    /// Delete a file the install created. `expected_sha256` is what the
    /// install put there; an executor should refuse to delete anything else.
    Remove {
        destination: String,
        expected_sha256: String,
    },
    /// Delete the installed file and move the backup back over it.
    RestoreBackup {
        destination: String,
        backup: String,
        expected_installed_sha256: String,
        backup_sha256: String,
    },
    /// The file predated the install with identical contents, so it stays.
    LeaveUntouched { destination: String, sha256: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UninstallPlan {
    /// Reversal of the install operations, in the opposite order.
    pub steps: Vec<UninstallStep>,
    /// Directories the install would create, deepest first. Remove each
    /// only if it is empty by then; somebody may have put their own files in
    /// one since.
    pub directories_to_remove_if_empty: Vec<String>,
}

fn ancestor_dirs(rel: &str) -> Vec<String> {
    let parts: Vec<&str> = rel.split('/').collect();
    (1..parts.len()).map(|n| parts[..n].join("/")).collect()
}

fn sort_by_depth(dirs: &mut [String]) {
    dirs.sort_by(|a, b| {
        a.matches('/')
            .count()
            .cmp(&b.matches('/').count())
            .then_with(|| a.cmp(b))
    });
}

/// Plan an install of the mods' declared `file` destinations into
/// `target_root`, without writing anything.
///
/// The plan is refused, with the reason, when the manifests conflict, when
/// any declared file fails verification (including a mod whose file lost an
/// override — a broken package is broken even where it does not win), when a
/// destination is a directory or a symlink, when a directory the plan needs
/// is occupied by a file, or when a backup the plan wants already exists.
/// That last one matters most: an existing backup means an earlier install
/// was never uninstalled, and overwriting it would destroy the only copy of
/// the original.
///
/// Only `file` destinations are installed. Virtual stream paths are names in
/// a runtime that does not exist yet, and scripts and prop placements are
/// data for that runtime, so copying them somewhere invented would be
/// theatre.
///
/// A plan is a snapshot of the target as it was when planned. Anything that
/// later executes one has to re-check the digests it carries before it
/// touches a file, and write a receipt, because this crate does neither.
pub fn plan_install(
    enabled: bool,
    packages: &[ModPackage],
    target_root: &Path,
) -> Result<InstallPlan, PlanError> {
    if !enabled {
        return Ok(InstallPlan {
            enabled: false,
            target_root: target_root.to_path_buf(),
            ..InstallPlan::default()
        });
    }
    if !target_root.is_dir() {
        return Err(PlanError::InstallRefused(format!(
            "target '{}' is not an existing directory",
            target_root.display()
        )));
    }

    let manifests: Vec<ModManifest> = packages.iter().map(|p| p.manifest.clone()).collect();
    let plan = build_load_plan_from_manifests(true, &manifests)?;

    let mut issues = Vec::new();
    let mut verified: BTreeMap<(String, String), VerifiedFile> = BTreeMap::new();
    for pkg in packages {
        let report = verify_mod_files(&pkg.manifest, &pkg.root);
        issues.extend(report.issues);
        for v in report.verified {
            verified.insert((v.mod_id.clone(), v.source.clone()), v);
        }
    }
    if !issues.is_empty() {
        return Err(PlanError::FileIssues(issues));
    }
    let roots: BTreeMap<&str, &Path> = packages
        .iter()
        .map(|p| (p.manifest.id.as_str(), p.root.as_path()))
        .collect();

    let mut operations = Vec::new();
    let mut needed_dirs: BTreeSet<String> = BTreeSet::new();
    // plan.files is keyed by destination, so this walk is already sorted.
    for (destination, (mod_id, decl)) in &plan.files {
        let file = verified
            .get(&(mod_id.clone(), decl.source.clone()))
            .expect("every declared source verified above");
        let dest_path = target_root.join(destination);
        let action = match fs::symlink_metadata(&dest_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => InstallAction::Create,
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
                return Err(PlanError::InstallRefused(format!(
                    "a directory on the way to '{destination}' is a file"
                )));
            }
            Err(e) => {
                return Err(PlanError::Io(format!("{}: {e}", dest_path.display())));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(PlanError::InstallRefused(format!(
                    "destination '{destination}' is a symlink; refusing to write through it"
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(PlanError::InstallRefused(format!(
                    "destination '{destination}' exists and is not a regular file"
                )));
            }
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                return Err(PlanError::InstallRefused(format!(
                    "destination '{destination}' is {} bytes, over the hashing cap, \
                     so the planner cannot tell what it would be replacing",
                    meta.len()
                )));
            }
            Ok(_) => {
                let (existing_bytes, existing_sha256) = hash_file(&dest_path)
                    .map_err(|e| PlanError::Io(format!("{}: {e}", dest_path.display())))?;
                if existing_sha256 == file.sha256 {
                    InstallAction::AlreadyPresent
                } else {
                    let backup = format!("{BACKUP_DIR}/{destination}.orig");
                    if target_root.join(&backup).exists() {
                        return Err(PlanError::InstallRefused(format!(
                            "backup '{backup}' already exists, so an earlier install \
                             was probably never uninstalled; refusing to overwrite it"
                        )));
                    }
                    InstallAction::Replace {
                        existing_sha256,
                        existing_bytes,
                        backup,
                    }
                }
            }
        };
        if action != InstallAction::AlreadyPresent {
            needed_dirs.extend(ancestor_dirs(destination));
            if let InstallAction::Replace { backup, .. } = &action {
                needed_dirs.extend(ancestor_dirs(backup));
            }
        }
        operations.push(InstallOp {
            mod_id: mod_id.clone(),
            source_root: roots[mod_id.as_str()].to_path_buf(),
            source: decl.source.clone(),
            destination: destination.clone(),
            sha256: file.sha256.clone(),
            bytes: file.bytes,
            action,
        });
    }

    let mut directories_to_create = Vec::new();
    for dir in needed_dirs {
        let path = target_root.join(&dir);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(PlanError::InstallRefused(format!(
                    "'{dir}' exists in the target and is not a plain directory"
                )));
            }
            Err(_) => directories_to_create.push(dir),
        }
    }
    sort_by_depth(&mut directories_to_create);

    Ok(InstallPlan {
        enabled: true,
        target_root: target_root.to_path_buf(),
        ordered_mods: plan.ordered_mods,
        directories_to_create,
        operations,
        resolved_overrides: plan.resolved_overrides,
    })
}

/// The exact reversal of an install plan: created files removed, replaced
/// files restored from their backups, pre-existing identical files left
/// where they were, and created directories removed deepest-first if they
/// are empty by then.
pub fn plan_uninstall(install: &InstallPlan) -> UninstallPlan {
    let steps = install
        .operations
        .iter()
        .rev()
        .map(|op| match &op.action {
            InstallAction::Create => UninstallStep::Remove {
                destination: op.destination.clone(),
                expected_sha256: op.sha256.clone(),
            },
            InstallAction::Replace {
                existing_sha256,
                backup,
                ..
            } => UninstallStep::RestoreBackup {
                destination: op.destination.clone(),
                backup: backup.clone(),
                expected_installed_sha256: op.sha256.clone(),
                backup_sha256: existing_sha256.clone(),
            },
            InstallAction::AlreadyPresent => UninstallStep::LeaveUntouched {
                destination: op.destination.clone(),
                sha256: op.sha256.clone(),
            },
        })
        .collect();
    let mut dirs = install.directories_to_create.clone();
    dirs.reverse();
    UninstallPlan {
        steps,
        directories_to_remove_if_empty: dirs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// NIST's digest for "abc", so the hashing tests do not merely agree
    /// with the implementation they are testing.
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const FAKE_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "mod-planner-test-{}-{label}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, rel: &str, contents: &str) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn corridor_v1(id: &str, x: i32, y: i32) -> String {
        let mut s = format!(
            "format 1\nid {id}\nscript tidegrid.v1\nroute {x} {y} {x} {}\n",
            y + 2
        );
        for i in x - 1..=x + 1 {
            for j in y - 1..=y + 3 {
                s.push_str(&format!("tile {i} {j}\n"));
            }
        }
        s
    }

    fn parse_all(raws: &[String]) -> Vec<ModManifest> {
        raws.iter().map(|r| parse_manifest(r).unwrap()).collect()
    }

    #[test]
    fn off_switch_restores_empty_clean_baseline() {
        let plan = build_load_plan(false, &[corridor_v1("demo", 0, 0)]).unwrap();
        assert!(!plan.enabled);
        assert!(plan.ordered_mods.is_empty());
        assert!(plan.occupied_cells.is_empty());
        assert!(plan.stream_table.is_empty());
        // The off-switch does not even parse, so a broken mod cannot stop
        // somebody from turning mods off.
        assert!(build_load_plan(false, &["not a manifest".to_owned()]).is_ok());
        let install = plan_install(false, &[], Path::new("/nonexistent")).unwrap();
        assert!(!install.enabled && install.operations.is_empty());
    }

    #[test]
    fn deterministic_ordering_and_combined_v1_v2_plan() {
        let v2 = format!(
            "format 2\nid sunset_weather\npriority 50\n\
             script stream_overlay.v1 streaming\nconfig weather.bias string:warm\n\
             stream virtual/weather/sunset.meta meta {FAKE_SHA256}\n"
        );
        let v1 = corridor_v1("harbor_strip", 0, 0);
        let p1 = build_load_plan(true, &[v1.clone(), v2.clone()]).unwrap();
        let p2 = build_load_plan(true, &[v2, v1]).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.ordered_mods, vec!["sunset_weather", "harbor_strip"]);
        assert_eq!(p1.occupied_cells.len(), 15);
        assert_eq!(p1.cell_owners[&(0, 0)], "harbor_strip");
        assert_eq!(p1.stream_table.len(), 1);
    }

    #[test]
    fn any_well_formed_script_id_is_accepted_and_paths_are_not() {
        let m = parse_manifest(
            "format 2\nid my_mod\nscript my_mod.main post-init\n\
             script somebody-elses.dependency.v3 early\n",
        )
        .unwrap();
        assert_eq!(m.scripts.len(), 2);
        // Format 1 keeps its corridor rules but no longer insists on one of
        // four script names either.
        assert!(
            parse_manifest(&corridor_v1("x", 0, 0).replace("tidegrid.v1", "my_road.v2")).is_ok()
        );

        for bad in [
            "../plugin.dll",
            "plugin.dll",
            "nonamespace",
            "Upper.case",
            "a..b",
            "a.",
        ] {
            let raw = format!("format 2\nid m\nscript {bad}\n");
            assert!(
                matches!(parse_manifest(&raw), Err(PlanError::InvalidScriptId(_))),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn coordinates_reach_past_the_demo_grid() {
        // A format-1 corridor far from the origin, plus format-2 tiles and
        // a prop placement at world-scale coordinates.
        let far = parse_manifest(&corridor_v1("far_road", 480_000, -320_000)).unwrap();
        assert!(far.props.unwrap().tiles.contains(&(480_000, -320_000)));

        let m = parse_manifest(
            "format 2\nid marina\ntile 999999 -999999\ntile -5 7\n\
             prop lamp_1 street_lamp 12345.5 -6789.25 31.0 270\n\
             prop crate_1 crate.wooden 0 0 0 0\n",
        )
        .unwrap();
        assert_eq!(m.props.as_ref().unwrap().tiles.len(), 2);
        // Placements come back sorted by local ID, not declaration order.
        assert_eq!(m.placements[0].local_id, "crate_1");
        assert_eq!(m.placements[1].position, (12345.5, -6789.25, 31.0));

        for bad in [
            "format 2\nid m\ntile 1000001 0\n",
            "format 2\nid m\nprop p model NaN 0 0 0\n",
            "format 2\nid m\nprop p model inf 0 0 0\n",
            "format 2\nid m\nprop p model 0 0 0 360\n",
            "format 2\nid m\nprop p model 0 0 0 -1\n",
            "format 2\nid m\nprop p ../evil 0 0 0 0\n",
        ] {
            assert!(parse_manifest(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn format2_tiles_need_no_corridor_and_format1_still_does() {
        // Two scattered tiles and no route: a real mod claiming two spots.
        let m = parse_manifest("format 2\nid spots\ntile 0 0\ntile 500 500\n").unwrap();
        assert_eq!(m.props.unwrap().route, None);
        // A horizontal route, which format 1 never allowed.
        assert!(parse_manifest("format 2\nid r\nroute 0 0 40 0\ntile 0 0\n").is_ok());
        assert!(matches!(
            parse_manifest("format 2\nid r\nroute 3 3 3 3\n"),
            Err(PlanError::InvalidRoute(_))
        ));

        let mut disconnected = corridor_v1("d", 0, 0);
        disconnected.push_str("tile 20 20\n");
        assert!(matches!(
            parse_manifest(&disconnected),
            Err(PlanError::DisconnectedLayout(_))
        ));
    }

    #[test]
    fn config_values_are_typed_and_bad_types_are_refused() {
        let m = parse_manifest(
            "format 2\nid c\nconfig a.flag bool:true\nconfig a.count int:-3\n\
             config a.gain float:1.25\nconfig a.name string:warm_amber\nconfig legacy bare_token\n",
        )
        .unwrap();
        assert_eq!(m.config_patches["a.flag"], ConfigValue::Bool(true));
        assert_eq!(m.config_patches["a.count"], ConfigValue::Int(-3));
        assert_eq!(m.config_patches["a.gain"], ConfigValue::Float(1.25));
        assert_eq!(
            m.config_patches["a.name"],
            ConfigValue::String("warm_amber".into())
        );
        assert_eq!(
            m.config_patches["legacy"],
            ConfigValue::String("bare_token".into())
        );
        assert_eq!(m.config_patches["a.gain"].to_wire(), "float:1.25");
        assert_eq!(m.config_patches["a.count"].type_name(), "int");

        for bad in [
            "bool:yes",
            "int:1.5",
            "float:NaN",
            "float:inf",
            "string:",
            "colour:red",
        ] {
            let raw = format!("format 2\nid c\nconfig k {bad}\n");
            assert!(parse_manifest(&raw).is_err(), "{bad} should be refused");
        }
        // Format 1's flag is a real bool now, not the string "true".
        let v1 = parse_manifest(&format!("{}config hints true\n", corridor_v1("h", 0, 0))).unwrap();
        assert_eq!(v1.config_patches["hints"], ConfigValue::Bool(true));
    }

    /// Two mods that collide on everything at once. The old planner stopped
    /// at the first overlap, and its stream-conflict test never reached the
    /// stream check because a config conflict fired first.
    fn colliding_pair() -> (String, String) {
        let make = |id: &str, priority: u16| {
            format!(
                "format 2\nid {id}\npriority {priority}\n\
                 script shared.main post-init\n\
                 config weather.bias string:warm\n\
                 tile 10 10\n\
                 file files/a.meta mods/shared/a.meta\n\
                 stream virtual/shared/a.meta meta {FAKE_SHA256}\n"
            )
        };
        (make("alpha", 10), make("beta", 20))
    }

    #[test]
    fn every_conflict_kind_is_reported_once_in_a_stable_order() {
        let (alpha, beta) = colliding_pair();
        let forward = analyze_conflicts(&parse_all(&[alpha.clone(), beta.clone()])).unwrap();
        let backward = analyze_conflicts(&parse_all(&[beta, alpha])).unwrap();
        assert_eq!(forward, backward);
        assert!(!forward.is_clean());
        assert_eq!(
            forward
                .conflicts
                .iter()
                .map(|c| c.resource.clone())
                .collect::<Vec<_>>(),
            vec![
                Resource::Cell((10, 10)),
                Resource::Config("weather.bias".into()),
                Resource::File("mods/shared/a.meta".into()),
                Resource::Script("shared.main".into()),
                Resource::Stream("virtual/shared/a.meta".into()),
            ]
        );
        // Claimants read in load order, and identical config values still
        // conflict because nobody declared an intent.
        assert!(
            forward
                .conflicts
                .iter()
                .all(|c| c.claimants == ["alpha", "beta"])
        );
        let text = forward.to_string();
        assert!(text.contains("config key 'weather.bias' claimed by alpha, beta"));
        assert!(text.contains("cannot be overridden"));

        let (alpha, beta) = colliding_pair();
        match build_load_plan(true, &[alpha, beta]) {
            Err(PlanError::Conflicts(report)) => assert_eq!(report.conflicts.len(), 5),
            other => panic!("expected the full report, got {other:?}"),
        }
    }

    #[test]
    fn a_declared_override_lets_load_order_decide_and_names_the_winner() {
        let alpha = format!(
            "format 2\nid alpha\npriority 10\nconfig weather.bias string:cold\n\
             file files/a.meta mods/shared/a.meta\n\
             stream virtual/shared/a.meta meta {FAKE_SHA256}\n"
        );
        let beta = format!(
            "format 2\nid beta\npriority 20\nconfig weather.bias string:warm\n\
             file files/b.meta mods/shared/a.meta\n\
             stream virtual/shared/a.meta meta {ABC_SHA256}\n\
             override config weather.bias\noverride file mods/shared/a.meta\n\
             override stream virtual/shared/a.meta\n"
        );
        let plan = build_load_plan(true, &[beta, alpha]).unwrap();
        assert_eq!(
            plan.merged_config["weather.bias"],
            ConfigValue::String("warm".into())
        );
        assert_eq!(plan.files["mods/shared/a.meta"].0, "beta");
        assert_eq!(plan.stream_table["virtual/shared/a.meta"].0, "beta");
        assert_eq!(plan.resolved_overrides.len(), 3);
        assert!(
            plan.resolved_overrides
                .iter()
                .all(|r| r.winner == "beta" && r.overridden == ["alpha"])
        );
    }

    #[test]
    fn partial_or_backwards_overrides_stay_conflicts() {
        let config = |id: &str, priority: u16, extra: &str| {
            format!("format 2\nid {id}\npriority {priority}\nconfig k string:{id}\n{extra}")
        };
        // The earlier mod declaring an override wins nothing.
        let report = analyze_conflicts(&parse_all(&[
            config("alpha", 10, "override config k\n"),
            config("beta", 20, ""),
        ]))
        .unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].override_declared_by, ["alpha"]);

        // Three claimants, silent middle: the last mod's override does not
        // speak for it.
        let report = analyze_conflicts(&parse_all(&[
            config("alpha", 10, ""),
            config("beta", 20, ""),
            config("gamma", 30, "override config k\n"),
        ]))
        .unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].claimants, ["alpha", "beta", "gamma"]);
        assert!(
            report
                .to_string()
                .contains("does not cover every later claimant")
        );

        // Every later claimant declaring one does resolve it.
        let plan = build_load_plan(
            true,
            &[
                config("alpha", 10, ""),
                config("beta", 20, "override config k\n"),
                config("gamma", 30, "override config k\n"),
            ],
        )
        .unwrap();
        assert_eq!(plan.merged_config["k"], ConfigValue::String("gamma".into()));
        assert_eq!(plan.resolved_overrides[0].overridden, ["alpha", "beta"]);
    }

    #[test]
    fn cells_and_scripts_cannot_be_overridden_and_overrides_must_be_claimed() {
        assert!(parse_manifest("format 2\nid m\ntile 0 0\noverride cell 0\n").is_err());
        assert!(parse_manifest("format 2\nid m\nscript a.b\noverride script a.b\n").is_err());
        assert!(matches!(
            parse_manifest("format 2\nid m\nconfig k int:1\noverride config other\n"),
            Err(PlanError::SchemaError(_))
        ));
    }

    #[test]
    fn declared_files_are_found_and_hashed_for_real() {
        let dir = TempDir::new("verify");
        dir.write("files/a.meta", "abc");
        dir.write("scripts/main.lua", "-- synthetic\n");
        let raw = format!(
            "format 2\nid m\nscript m.main post-init scripts/main.lua\n\
             file files/a.meta mods/m/a.meta {ABC_SHA256}\n\
             stream virtual/a.meta meta {ABC_SHA256} files/a.meta\n"
        );
        let report = verify_mod_files(&parse_manifest(&raw).unwrap(), &dir.0);
        assert!(report.is_fully_verified(), "{report:?}");
        // One source backing both a file and a stream path is checked once.
        assert_eq!(report.verified.len(), 2);
        let a = report
            .verified
            .iter()
            .find(|v| v.source == "files/a.meta")
            .unwrap();
        assert_eq!(
            (a.bytes, a.sha256.as_str(), a.hash_declared),
            (3, ABC_SHA256, true)
        );
        let script = report
            .verified
            .iter()
            .find(|v| v.source == "scripts/main.lua")
            .unwrap();
        assert!(!script.hash_declared);
    }

    #[test]
    fn missing_tampered_and_unverifiable_files_are_named_not_counted() {
        let dir = TempDir::new("bad-files");
        dir.write("files/tampered.meta", "abc");
        fs::create_dir_all(dir.0.join("files/a_directory")).unwrap();
        let raw = format!(
            "format 2\nid m\n\
             file files/gone.meta mods/m/gone.meta\n\
             file files/tampered.meta mods/m/t.meta {FAKE_SHA256}\n\
             file files/a_directory mods/m/d\n\
             stream virtual/sourceless.meta meta {FAKE_SHA256}\n"
        );
        let report = verify_mod_files(&parse_manifest(&raw).unwrap(), &dir.0);
        assert!(!report.is_ok());
        assert_eq!(report.issues.len(), 3);
        assert!(report.issues.iter().any(
            |i| matches!(i, FileIssue::Missing { source, .. } if source == "files/gone.meta")
        ));
        assert!(report.issues.iter().any(|i| matches!(
            i,
            FileIssue::HashMismatch { declared, computed, .. }
                if declared == FAKE_SHA256 && computed == ABC_SHA256
        )));
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, FileIssue::NotAFile { .. }))
        );
        // The digest with no file behind it is reported, not verified.
        assert_eq!(report.unverified_streams, ["virtual/sourceless.meta"]);
        assert!(report.verified.is_empty());

        // A stream source gets hashed like anything else: well-formed hex
        // that does not match the bytes is a failure now.
        let raw = format!(
            "format 2\nid m\nstream virtual/a.meta meta {FAKE_SHA256} files/tampered.meta\n"
        );
        let report = verify_mod_files(&parse_manifest(&raw).unwrap(), &dir.0);
        assert!(matches!(report.issues[0], FileIssue::HashMismatch { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_escaping_paths_are_refused() {
        let dir = TempDir::new("links");
        let outside = TempDir::new("outside");
        outside.write("secret.meta", "abc");
        fs::create_dir_all(dir.0.join("files")).unwrap();
        std::os::unix::fs::symlink(outside.0.join("secret.meta"), dir.0.join("files/link.meta"))
            .unwrap();
        std::os::unix::fs::symlink(&outside.0, dir.0.join("sneaky")).unwrap();

        let m = parse_manifest(
            "format 2\nid m\nfile files/link.meta mods/m/a\nfile sneaky/secret.meta mods/m/b\n",
        )
        .unwrap();
        let report = verify_mod_files(&m, &dir.0);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, FileIssue::SymlinkRefused { .. }))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, FileIssue::EscapesRoot { .. }))
        );
        assert!(report.verified.is_empty());
    }

    #[test]
    fn unsafe_and_self_contradictory_manifests_are_refused() {
        for raw in [
            "format 2\nid m\nfile ../x mods/m/x\n".to_owned(),
            "format 2\nid m\nfile files/x /absolute/x\n".to_owned(),
            "format 2\nid m\nfile files/x .mod-planner-backups/x\n".to_owned(),
            "format 2\nid m\nfile files/x mods//x\n".to_owned(),
            "format 2\nid m\npriority 1\npriority 2\nconfig k int:1\n".to_owned(),
            "format 2\nid m\nscript a.b\nscript a.b early\n".to_owned(),
            format!("format 2\nid m\nstream ../escape.meta meta {FAKE_SHA256}\n"),
            format!(
                "format 2\nid m\nfile files/a mods/m/a {ABC_SHA256}\n\
                 stream virtual/a meta {FAKE_SHA256} files/a\n"
            ),
        ] {
            assert!(parse_manifest(&raw).is_err(), "{raw:?} should be refused");
        }
        // A priority line after a stream line still sets the stream's priority.
        let m = parse_manifest(&format!(
            "format 2\nid m\nstream virtual/a meta {FAKE_SHA256}\npriority 7\n"
        ))
        .unwrap();
        assert_eq!(m.stream_overrides[0].priority, 7);
    }

    /// A mod on disk with three files: one new, one that will replace an
    /// existing target file, and one the target already has byte for byte.
    fn install_fixture() -> (TempDir, TempDir, ModPackage) {
        let mods = TempDir::new("mods");
        let target = TempDir::new("target");
        mods.write("files/new.meta", "brand new");
        mods.write("files/replaced.meta", "abc");
        mods.write("files/same.meta", "identical");
        target.write("mods/m/replaced.meta", "the original");
        target.write("mods/m/same.meta", "identical");
        let raw = format!(
            "format 2\nid m\n\
             file files/new.meta mods/m/deep/nested/new.meta\n\
             file files/replaced.meta mods/m/replaced.meta {ABC_SHA256}\n\
             file files/same.meta mods/m/same.meta\n"
        );
        let pkg = ModPackage {
            manifest: parse_manifest(&raw).unwrap(),
            root: mods.0.clone(),
        };
        (mods, target, pkg)
    }

    #[test]
    fn install_plan_backs_up_replacements_and_touches_nothing() {
        let (_mods, target, pkg) = install_fixture();
        let plan = plan_install(true, &[pkg], &target.0).unwrap();
        assert_eq!(plan.ordered_mods, ["m"]);
        assert_eq!(
            plan.operations
                .iter()
                .map(|o| o.destination.as_str())
                .collect::<Vec<_>>(),
            [
                "mods/m/deep/nested/new.meta",
                "mods/m/replaced.meta",
                "mods/m/same.meta"
            ]
        );
        assert_eq!(plan.operations[0].action, InstallAction::Create);
        match &plan.operations[1].action {
            InstallAction::Replace {
                backup,
                existing_bytes,
                existing_sha256,
            } => {
                assert_eq!(backup, ".mod-planner-backups/mods/m/replaced.meta.orig");
                assert_eq!(*existing_bytes, 12);
                assert_ne!(existing_sha256, ABC_SHA256);
            }
            other => panic!("expected a replacement, got {other:?}"),
        }
        assert_eq!(plan.operations[1].sha256, ABC_SHA256);
        assert_eq!(plan.operations[2].action, InstallAction::AlreadyPresent);
        assert_eq!(
            plan.directories_to_create,
            [
                ".mod-planner-backups",
                ".mod-planner-backups/mods",
                ".mod-planner-backups/mods/m",
                "mods/m/deep",
                "mods/m/deep/nested",
            ]
        );
        // A dry run is a dry run.
        assert!(!target.0.join("mods/m/deep").exists());
        assert!(!target.0.join(BACKUP_DIR).exists());
        assert_eq!(
            fs::read_to_string(target.0.join("mods/m/replaced.meta")).unwrap(),
            "the original"
        );
    }

    #[test]
    fn uninstall_plan_is_the_exact_reversal() {
        let (_mods, target, pkg) = install_fixture();
        let install = plan_install(true, &[pkg], &target.0).unwrap();
        let uninstall = plan_uninstall(&install);
        assert_eq!(uninstall.steps.len(), 3);
        // Reverse order, and the file that predated the install stays.
        assert!(
            matches!(&uninstall.steps[0], UninstallStep::LeaveUntouched { destination, .. } if destination == "mods/m/same.meta")
        );
        match &uninstall.steps[1] {
            UninstallStep::RestoreBackup {
                destination,
                backup,
                expected_installed_sha256,
                backup_sha256,
            } => {
                assert_eq!(destination, "mods/m/replaced.meta");
                assert_eq!(backup, ".mod-planner-backups/mods/m/replaced.meta.orig");
                assert_eq!(expected_installed_sha256, ABC_SHA256);
                assert_ne!(backup_sha256, ABC_SHA256);
            }
            other => panic!("expected a restore, got {other:?}"),
        }
        assert!(
            matches!(&uninstall.steps[2], UninstallStep::Remove { destination, .. } if destination == "mods/m/deep/nested/new.meta")
        );
        let mut expected = install.directories_to_create.clone();
        expected.reverse();
        assert_eq!(uninstall.directories_to_remove_if_empty, expected);
    }

    #[test]
    fn install_refuses_broken_packages_and_occupied_targets() {
        let (_mods, target, pkg) = install_fixture();

        // A backup already sitting there means an earlier install was never
        // uninstalled; overwriting it would lose the original for good.
        target.write(
            ".mod-planner-backups/mods/m/replaced.meta.orig",
            "older original",
        );
        let err = plan_install(true, std::slice::from_ref(&pkg), &target.0).unwrap_err();
        assert!(
            matches!(&err, PlanError::InstallRefused(m) if m.contains("already exists")),
            "{err}"
        );
        fs::remove_dir_all(target.0.join(BACKUP_DIR)).unwrap();

        // Destination occupied by a directory, and a needed directory
        // occupied by a file.
        fs::create_dir_all(target.0.join("mods/m/deep/nested/new.meta")).unwrap();
        assert!(matches!(
            plan_install(true, std::slice::from_ref(&pkg), &target.0),
            Err(PlanError::InstallRefused(_))
        ));
        fs::remove_dir_all(target.0.join("mods/m/deep")).unwrap();
        target.write("mods/m/deep", "a file where a directory has to go");
        assert!(matches!(
            plan_install(true, std::slice::from_ref(&pkg), &target.0),
            Err(PlanError::InstallRefused(_))
        ));

        // A target that is not there, and a package whose files are not.
        assert!(matches!(
            plan_install(true, std::slice::from_ref(&pkg), &target.0.join("nope")),
            Err(PlanError::InstallRefused(_))
        ));
        let broken = ModPackage {
            manifest: parse_manifest("format 2\nid b\nfile files/gone mods/b/gone\n").unwrap(),
            root: pkg.root.clone(),
        };
        assert!(matches!(
            plan_install(true, &[broken], &target.0),
            Err(PlanError::FileIssues(_))
        ));
    }

    #[test]
    fn install_installs_only_the_override_winner() {
        let mods = TempDir::new("override-mods");
        let target = TempDir::new("override-target");
        mods.write("alpha/a.meta", "alpha bytes");
        mods.write("beta/b.meta", "abc");
        let alpha = ModPackage {
            manifest: parse_manifest(
                "format 2\nid alpha\npriority 10\nfile alpha/a.meta mods/shared/a.meta\n",
            )
            .unwrap(),
            root: mods.0.clone(),
        };
        let beta = ModPackage {
            manifest: parse_manifest(&format!(
                "format 2\nid beta\npriority 20\nfile beta/b.meta mods/shared/a.meta {ABC_SHA256}\n\
                 override file mods/shared/a.meta\n"
            ))
            .unwrap(),
            root: mods.0.clone(),
        };
        let plan = plan_install(true, &[beta, alpha], &target.0).unwrap();
        assert_eq!(plan.ordered_mods, ["alpha", "beta"]);
        assert_eq!(plan.operations.len(), 1);
        assert_eq!(plan.operations[0].mod_id, "beta");
        assert_eq!(plan.operations[0].sha256, ABC_SHA256);
        assert_eq!(plan.resolved_overrides.len(), 1);
    }

    #[test]
    fn caps_and_duplicate_ids_still_hold() {
        let one = "format 2\nid m\nconfig k int:1\n".to_owned();
        assert!(matches!(
            build_load_plan(true, &[one.clone(), one]),
            Err(PlanError::BadOrDuplicateId(_))
        ));
        let many: Vec<String> = (0..=MAX_PACKAGES)
            .map(|i| format!("format 2\nid m{i}\nconfig k{i} int:1\n"))
            .collect();
        assert!(matches!(
            build_load_plan(true, &many),
            Err(PlanError::PackageLimitExceeded)
        ));
        assert!(parse_manifest("format 2\nid m\n").is_err());
        assert!(parse_manifest("format 3\nid m\nconfig k int:1\n").is_err());
    }
}
