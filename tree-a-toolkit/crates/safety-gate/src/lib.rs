#![forbid(unsafe_code)]
//! Tree A public-repository safety gate.
//!
//! Scans a repository root to catch accidental leakage of:
//! - Forbidden binary/archive/database/dump extensions (`.exe`, `.dll`, `.asi`, `.rpf`, `.rds`, `.sqlite`, `.gpr`, etc.)
//! - Oversized files (> 512 KiB default)
//! - High-entropy payloads (Shannon entropy >= 7.2 bits/byte on files >= 256 bytes)
//! - Explicit forbidden content patterns (decompiler headers, Ghidra symbol dumps,
//!   generic decompiler headers, plus private deny terms loaded from a local unpublished file).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 512 * 1024;
pub const DEFAULT_MAX_ENTROPY: f64 = 7.2;
pub const MIN_ENTROPY_BYTES: usize = 256;

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "exe", "dll", "asi", "sys", "rpf", "rds", "rpf9", "rds5", "sqlite", "sqlite3", "db", "wal",
    "shm", "gpr", "rep", "bin", "dmp", "pdb", "lib", "obj", "o", "so", "dylib", "pak", "ysc",
    "ydr", "ytd", "yft", "ymap", "ytyp", "ybn", "ycd", "ydd", "ymt", "pso",
];

const IGNORED_DIRS: &[&str] = &[".git", "target", ".cargo", "node_modules"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    ForbiddenExtension,
    OversizedFile,
    HighEntropy,
    ForbiddenPattern,
    IoError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub line: Option<usize>,
    pub kind: FindingKind,
    pub detail: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(l) => write!(
                f,
                "[{:?}] {}:{l}: {}",
                self.kind,
                self.path.display(),
                self.detail
            ),
            None => write!(
                f,
                "[{:?}] {}: {}",
                self.kind,
                self.path.display(),
                self.detail
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_file_bytes: u64,
    pub max_entropy: f64,
    pub extra_forbidden_patterns: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entropy: DEFAULT_MAX_ENTROPY,
            extra_forbidden_patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn format_human_report(&self) -> String {
        let mut out = String::new();
        out.push_str("=== Tree A Safety Gate Report ===\n");
        out.push_str(&format!(
            "Files scanned: {} | Bytes scanned: {} | Findings: {} | Verdict: {}\n",
            self.files_scanned,
            self.bytes_scanned,
            self.findings.len(),
            if self.passed() { "PASS" } else { "FAIL" }
        ));
        for f in &self.findings {
            out.push_str(&format!("  - {f}\n"));
        }
        out
    }
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Generic forbidden markers only. Project-private deny terms (local paths,
/// binary names, digests) must NEVER live in source, not even as string
/// fragments — fragments reconstruct the secret for any reader. Load them
/// at runtime from a gitignored local file via [`load_deny_patterns`];
/// see `deny-patterns.example.txt` at the repo root.
fn builtin_patterns() -> Vec<(&'static str, String)> {
    vec![
        ("decompiler_export_header", ["=== FUNC", "TION "].concat()),
        (
            "local_only_marker",
            ["LOCAL_ONLY_DO_NOT_", "DISTRIBUTE"].concat(),
        ),
    ]
}

/// Load private deny terms from a local, unpublished file: one term per
/// line, `#` comments and blank lines ignored. Missing file = empty list,
/// so public CI still runs the generic checks.
pub fn load_deny_patterns(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(text) => text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>, findings: &mut Vec<Finding>) {
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(err) => {
            findings.push(Finding {
                path: root.to_path_buf(),
                line: None,
                kind: FindingKind::IoError,
                detail: err.to_string(),
            });
            return;
        }
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for p in sorted {
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if IGNORED_DIRS.contains(&name) {
                    continue;
                }
            }
            collect_files(&p, out, findings);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

pub fn scan_directory(root: &Path, cfg: &ScanConfig) -> ScanReport {
    let mut files = Vec::new();
    let mut findings = Vec::new();
    collect_files(root, &mut files, &mut findings);

    let mut patterns = builtin_patterns();
    for extra in &cfg.extra_forbidden_patterns {
        if !extra.is_empty() {
            patterns.push(("custom_forbidden_pattern", extra.clone()));
        }
    }

    let mut bytes_scanned = 0u64;
    for path in &files {
        let rel = path.strip_prefix(root).unwrap_or(path).to_path_buf();

        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_low = ext.to_ascii_lowercase();
            if FORBIDDEN_EXTENSIONS.contains(&ext_low.as_str()) {
                findings.push(Finding {
                    path: rel.clone(),
                    line: None,
                    kind: FindingKind::ForbiddenExtension,
                    detail: format!("forbidden extension '.{ext_low}'"),
                });
            }
        }

        let data = match fs::read(path) {
            Ok(d) => d,
            Err(err) => {
                findings.push(Finding {
                    path: rel,
                    line: None,
                    kind: FindingKind::IoError,
                    detail: err.to_string(),
                });
                continue;
            }
        };
        let len = data.len() as u64;
        bytes_scanned += len;

        if len > cfg.max_file_bytes {
            findings.push(Finding {
                path: rel.clone(),
                line: None,
                kind: FindingKind::OversizedFile,
                detail: format!("size {len} bytes exceeds limit {}", cfg.max_file_bytes),
            });
        }

        if data.len() >= MIN_ENTROPY_BYTES {
            let ent = shannon_entropy(&data);
            if ent >= cfg.max_entropy {
                findings.push(Finding {
                    path: rel.clone(),
                    line: None,
                    kind: FindingKind::HighEntropy,
                    detail: format!(
                        "Shannon entropy {ent:.2} bits/byte >= {:.2}",
                        cfg.max_entropy
                    ),
                });
            }
        }

        if let Ok(text) = std::str::from_utf8(&data) {
            for (idx, line) in text.lines().enumerate() {
                for (rule_name, pat) in &patterns {
                    if line.contains(pat.as_str()) {
                        findings.push(Finding {
                            path: rel.clone(),
                            line: Some(idx + 1),
                            kind: FindingKind::ForbiddenPattern,
                            detail: format!("matched rule '{rule_name}'"),
                        });
                    }
                }
            }
        }
    }

    ScanReport {
        files_scanned: files.len(),
        bytes_scanned,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("safety_gate_{tag}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn clean_directory_passes() {
        let dir = temp_dir("clean");
        fs::write(dir.join("README.md"), "# Clean Room Tool\nBYOF only.\n").unwrap();
        let rep = scan_directory(&dir, &ScanConfig::default());
        assert!(rep.passed(), "unexpected findings: {:?}", rep.findings);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catches_forbidden_extension_pattern_and_high_entropy_fixtures() {
        let dir = temp_dir("dirty");
        fs::write(dir.join("bad.dll"), b"mz-stub").unwrap();
        let leaked_line = format!("{}example ===\n", ["=== FUNC", "TION "].concat());
        fs::write(dir.join("leaked.rs"), leaked_line).unwrap();
        // High entropy synthetic payload: all 256 byte values repeated uniformly (8.0 bits/byte)
        let mut blob = Vec::with_capacity(512);
        for _ in 0..2 {
            for b in 0u8..=255 {
                blob.push(b);
            }
        }
        fs::write(dir.join("opaque.txt"), &blob).unwrap();

        let rep = scan_directory(&dir, &ScanConfig::default());
        assert!(!rep.passed());
        assert!(
            rep.findings
                .iter()
                .any(|f| f.kind == FindingKind::ForbiddenExtension)
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.kind == FindingKind::ForbiddenPattern)
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.kind == FindingKind::HighEntropy)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
