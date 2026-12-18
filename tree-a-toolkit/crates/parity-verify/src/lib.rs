#![forbid(unsafe_code)]
//! Game-agnostic deterministic verification checkers:
//! 1. Pure-Rust FIPS 180-4 SHA-256 and file-manifest digest verification.
//! 2. Exact byte-range accounting (detects overlaps, gaps, and out-of-bounds spans).
//! 3. Claim checking against an immutable fact store.
//! 4. Denominator reconciliation separating decompiled, reviewed, understood, and parity-verified counts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

// ============================================================================
// 1. Pure-Rust FIPS 180-4 SHA-256 & File Manifest Verifier
// ============================================================================

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in sha256_bytes(data) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub expected_bytes: u64,
    pub expected_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestIssue {
    MissingFile(String),
    UnsafePath(String),
    SizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    DuplicateEntry(String),
    IoError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestReport {
    pub checked_files: usize,
    pub passed_files: usize,
    pub issues: Vec<ManifestIssue>,
}

impl ManifestReport {
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty() && self.checked_files == self.passed_files
    }
}

/// Parse TSV manifest rows: `rel_path\tbytes\tsha256` (optional header line).
pub fn parse_manifest_tsv(text: &str) -> Result<Vec<ManifestEntry>, String> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.starts_with("rel_path\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 3 {
            return Err(format!(
                "line {}: expected 3 tab-separated columns",
                idx + 1
            ));
        }
        let expected_bytes = cols[1]
            .parse::<u64>()
            .map_err(|_| format!("line {}: invalid byte length '{}'", idx + 1, cols[1]))?;
        let digest = cols[2].to_ascii_lowercase();
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: invalid sha256 '{}'", idx + 1, cols[2]));
        }
        out.push(ManifestEntry {
            rel_path: cols[0].to_owned(),
            expected_bytes,
            expected_sha256: digest,
        });
    }
    Ok(out)
}

pub fn verify_manifest(root: &Path, entries: &[ManifestEntry]) -> ManifestReport {
    let mut issues = Vec::new();
    let mut seen = BTreeSet::new();
    let mut passed = 0usize;

    for e in entries {
        if !seen.insert(e.rel_path.clone()) {
            issues.push(ManifestIssue::DuplicateEntry(e.rel_path.clone()));
            continue;
        }
        if e.rel_path.contains("..")
            || e.rel_path.starts_with('/')
            || e.rel_path.starts_with('\\')
            || e.rel_path.contains(':')
        {
            issues.push(ManifestIssue::UnsafePath(e.rel_path.clone()));
            continue;
        }
        let full = root.join(&e.rel_path);
        if !full.is_file() {
            issues.push(ManifestIssue::MissingFile(e.rel_path.clone()));
            continue;
        }
        match fs::read(&full) {
            Ok(bytes) => {
                let actual_len = bytes.len() as u64;
                let mut ok = true;
                if actual_len != e.expected_bytes {
                    issues.push(ManifestIssue::SizeMismatch {
                        path: e.rel_path.clone(),
                        expected: e.expected_bytes,
                        actual: actual_len,
                    });
                    ok = false;
                }
                let actual_sha = sha256_hex(&bytes);
                if actual_sha != e.expected_sha256 {
                    issues.push(ManifestIssue::DigestMismatch {
                        path: e.rel_path.clone(),
                        expected: e.expected_sha256.clone(),
                        actual: actual_sha,
                    });
                    ok = false;
                }
                if ok {
                    passed += 1;
                }
            }
            Err(err) => issues.push(ManifestIssue::IoError(format!("{}: {err}", e.rel_path))),
        }
    }

    ManifestReport {
        checked_files: entries.len(),
        passed_files: passed,
        issues,
    }
}

// ============================================================================
// 2. Exact Byte-Range Accounting (Overlaps, Gaps, Out-of-Bounds)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteSpan {
    pub start: u64,
    pub end_excl: u64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteAccountingReport {
    pub expected_start: u64,
    pub expected_end_excl: u64,
    pub expected_bytes: u64,
    pub covered_unique_bytes: u64,
    pub gap_bytes: u64,
    pub overlap_bytes: u64,
    pub out_of_bounds_spans: Vec<ByteSpan>,
    pub gaps: Vec<(u64, u64)>,
    pub overlaps: Vec<(u64, u64)>,
    pub invalid_spans: Vec<ByteSpan>,
}

impl ByteAccountingReport {
    /// Complete ONLY if zero gaps, zero overlaps, zero OOB/invalid spans, and exact total match.
    pub fn is_complete(&self) -> bool {
        self.expected_bytes > 0
            && self.gap_bytes == 0
            && self.overlap_bytes == 0
            && self.out_of_bounds_spans.is_empty()
            && self.invalid_spans.is_empty()
            && self.covered_unique_bytes == self.expected_bytes
    }
}

pub fn check_byte_ranges(
    expected_start: u64,
    expected_end_excl: u64,
    spans: &[ByteSpan],
) -> ByteAccountingReport {
    let expected_bytes = expected_end_excl.saturating_sub(expected_start);
    let mut valid = Vec::new();
    let mut invalid_spans = Vec::new();
    let mut out_of_bounds_spans = Vec::new();

    for sp in spans {
        if sp.end_excl <= sp.start {
            invalid_spans.push(sp.clone());
        } else if sp.start < expected_start || sp.end_excl > expected_end_excl {
            out_of_bounds_spans.push(sp.clone());
        } else {
            valid.push(sp.clone());
        }
    }
    valid.sort_by_key(|s| (s.start, s.end_excl));

    let mut gaps = Vec::new();
    let mut overlaps = Vec::new();
    let mut covered_unique_bytes = 0u64;
    let mut overlap_bytes = 0u64;
    let mut cursor = expected_start;

    for sp in &valid {
        if sp.start > cursor {
            gaps.push((cursor, sp.start));
            covered_unique_bytes += sp.end_excl - sp.start;
            cursor = sp.end_excl;
        } else if sp.start < cursor {
            let ov_end = cursor.min(sp.end_excl);
            overlaps.push((sp.start, ov_end));
            overlap_bytes += ov_end - sp.start;
            if sp.end_excl > cursor {
                covered_unique_bytes += sp.end_excl - cursor;
                cursor = sp.end_excl;
            }
        } else {
            covered_unique_bytes += sp.end_excl - sp.start;
            cursor = sp.end_excl;
        }
    }
    if cursor < expected_end_excl {
        gaps.push((cursor, expected_end_excl));
    }
    let gap_bytes: u64 = gaps.iter().map(|(a, b)| b - a).sum();

    ByteAccountingReport {
        expected_start,
        expected_end_excl,
        expected_bytes,
        covered_unique_bytes,
        gap_bytes,
        overlap_bytes,
        out_of_bounds_spans,
        gaps,
        overlaps,
        invalid_spans,
    }
}

/// Parse TSV spans: `start_hex_or_dec\tend_excl_hex_or_dec\tlabel`
pub fn parse_byte_spans_tsv(text: &str) -> Result<Vec<ByteSpan>, String> {
    fn parse_num(s: &str) -> Result<u64, String> {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex '{t}'"))
        } else {
            t.parse::<u64>()
                .map_err(|_| format!("invalid number '{t}'"))
        }
    }
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.starts_with("start\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            return Err(format!(
                "line {}: expected start\\tend_excl\\tlabel",
                idx + 1
            ));
        }
        out.push(ByteSpan {
            start: parse_num(cols[0])?,
            end_excl: parse_num(cols[1])?,
            label: cols[2].to_owned(),
        });
    }
    Ok(out)
}

// ============================================================================
// 3. Fact-Store Claim Checker
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FactRecord {
    pub scope_id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimInput {
    pub scope_id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimGrade {
    Grounded,
    Ungrounded,
    StaleScope,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCheckReport {
    pub total_claims: usize,
    pub grounded: usize,
    pub ungrounded: usize,
    pub stale_scope: usize,
    pub malformed: usize,
    pub per_claim: Vec<(ClaimInput, ClaimGrade)>,
}

impl ClaimCheckReport {
    pub fn all_grounded(&self) -> bool {
        self.total_claims > 0 && self.grounded == self.total_claims
    }
}

pub fn check_claims_against_facts(facts: &[FactRecord], claims: &[ClaimInput]) -> ClaimCheckReport {
    let mut exact = BTreeSet::new();
    let mut by_triple: BTreeMap<(&str, &str, &str), BTreeSet<&str>> = BTreeMap::new();
    for f in facts {
        exact.insert((
            f.scope_id.as_str(),
            f.subject.as_str(),
            f.predicate.as_str(),
            f.object.as_str(),
        ));
        by_triple
            .entry((f.subject.as_str(), f.predicate.as_str(), f.object.as_str()))
            .or_default()
            .insert(f.scope_id.as_str());
    }

    let mut per_claim = Vec::with_capacity(claims.len());
    let mut grounded = 0;
    let mut ungrounded = 0;
    let mut stale_scope = 0;
    let mut malformed = 0;

    for c in claims {
        let grade = if c.scope_id.trim().is_empty()
            || c.subject.trim().is_empty()
            || c.predicate.trim().is_empty()
            || c.object.trim().is_empty()
        {
            malformed += 1;
            ClaimGrade::Malformed
        } else if exact.contains(&(
            c.scope_id.as_str(),
            c.subject.as_str(),
            c.predicate.as_str(),
            c.object.as_str(),
        )) {
            grounded += 1;
            ClaimGrade::Grounded
        } else if by_triple.contains_key(&(
            c.subject.as_str(),
            c.predicate.as_str(),
            c.object.as_str(),
        )) {
            stale_scope += 1;
            ClaimGrade::StaleScope
        } else {
            ungrounded += 1;
            ClaimGrade::Ungrounded
        };
        per_claim.push((c.clone(), grade));
    }

    ClaimCheckReport {
        total_claims: claims.len(),
        grounded,
        ungrounded,
        stale_scope,
        malformed,
        per_claim,
    }
}

pub fn parse_quads_tsv(text: &str) -> Result<Vec<FactRecord>, String> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.starts_with("scope_id\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 4 {
            return Err(format!(
                "line {}: expected 4 columns (scope_id\\tsubject\\tpredicate\\tobject)",
                idx + 1
            ));
        }
        out.push(FactRecord {
            scope_id: cols[0].to_owned(),
            subject: cols[1].to_owned(),
            predicate: cols[2].to_owned(),
            object: cols[3].to_owned(),
        });
    }
    Ok(out)
}

// ============================================================================
// 4. Denominator Reconciliation (Refuses "complete" on Any Disagreement)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDenominators {
    pub declared_total: u64,
    pub category_counts: BTreeMap<String, u64>,
    pub decompiled: u64,
    pub reviewed: u64,
    pub understood: u64,
    pub parity_verified: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationResult {
    pub category_sum: u64,
    pub contradictions: Vec<String>,
    pub can_claim_complete: bool,
}

pub fn reconcile_denominators(d: &AuditDenominators) -> ReconciliationResult {
    let mut contradictions = Vec::new();
    let mut category_sum = 0u64;
    for (k, &v) in &d.category_counts {
        match category_sum.checked_add(v) {
            Some(s) => category_sum = s,
            None => contradictions.push(format!("overflow summing category '{k}'")),
        }
    }
    if d.declared_total == 0 {
        contradictions.push("declared_total is zero".into());
    }
    if category_sum != d.declared_total {
        contradictions.push(format!(
            "category sum ({category_sum}) disagrees with declared_total ({})",
            d.declared_total
        ));
    }
    if d.decompiled > d.declared_total {
        contradictions.push(format!(
            "decompiled ({}) exceeds declared_total ({})",
            d.decompiled, d.declared_total
        ));
    }
    if d.reviewed > d.decompiled {
        contradictions.push(format!(
            "reviewed ({}) exceeds decompiled ({})",
            d.reviewed, d.decompiled
        ));
    }
    if d.understood > d.reviewed {
        contradictions.push(format!(
            "understood ({}) exceeds reviewed ({})",
            d.understood, d.reviewed
        ));
    }
    if d.parity_verified > d.decompiled {
        contradictions.push(format!(
            "parity_verified ({}) exceeds decompiled ({})",
            d.parity_verified, d.decompiled
        ));
    }

    // Complete ONLY if zero contradictions AND all four distinct stages reach declared_total.
    let can_claim_complete = contradictions.is_empty()
        && d.decompiled == d.declared_total
        && d.reviewed == d.declared_total
        && d.understood == d.declared_total
        && d.parity_verified == d.declared_total;

    ReconciliationResult {
        category_sum,
        contradictions,
        can_claim_complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("parity_verify_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn byte_accounting_passes_exact_and_catches_gap_overlap_and_oob_fixtures() {
        let exact = vec![
            ByteSpan {
                start: 0x1000,
                end_excl: 0x1040,
                label: "fn_a".into(),
            },
            ByteSpan {
                start: 0x1040,
                end_excl: 0x1100,
                label: "fn_b".into(),
            },
        ];
        assert!(check_byte_ranges(0x1000, 0x1100, &exact).is_complete());

        // Failing fixture 1: 16-byte gap
        let with_gap = vec![
            ByteSpan {
                start: 0x1000,
                end_excl: 0x1030,
                label: "fn_a".into(),
            },
            ByteSpan {
                start: 0x1040,
                end_excl: 0x1100,
                label: "fn_b".into(),
            },
        ];
        let rep = check_byte_ranges(0x1000, 0x1100, &with_gap);
        assert!(!rep.is_complete());
        assert_eq!(rep.gap_bytes, 16);

        // Failing fixture 2: 8-byte overlap
        let with_overlap = vec![
            ByteSpan {
                start: 0x1000,
                end_excl: 0x1048,
                label: "fn_a".into(),
            },
            ByteSpan {
                start: 0x1040,
                end_excl: 0x1100,
                label: "fn_b".into(),
            },
        ];
        let rep = check_byte_ranges(0x1000, 0x1100, &with_overlap);
        assert!(!rep.is_complete());
        assert_eq!(rep.overlap_bytes, 8);

        // Failing fixture 3: out-of-bounds span
        let oob = vec![ByteSpan {
            start: 0x1000,
            end_excl: 0x1104,
            label: "fn_oob".into(),
        }];
        let rep = check_byte_ranges(0x1000, 0x1100, &oob);
        assert!(!rep.is_complete());
        assert_eq!(rep.out_of_bounds_spans.len(), 1);
    }

    #[test]
    fn manifest_verifier_catches_tampered_digest_and_missing_file_fixtures() {
        let dir = temp_dir("manifest");
        fs::write(dir.join("good.txt"), b"synthetic-ok").unwrap();
        fs::write(dir.join("tampered.txt"), b"synthetic-mutated").unwrap();

        let entries = vec![
            ManifestEntry {
                rel_path: "good.txt".into(),
                expected_bytes: 12,
                expected_sha256: sha256_hex(b"synthetic-ok"),
            },
            ManifestEntry {
                rel_path: "tampered.txt".into(),
                expected_bytes: 17,
                expected_sha256: sha256_hex(b"synthetic-original"),
            },
            ManifestEntry {
                rel_path: "missing.txt".into(),
                expected_bytes: 5,
                expected_sha256: sha256_hex(b"hello"),
            },
        ];
        let rep = verify_manifest(&dir, &entries);
        assert!(!rep.is_ok());
        assert_eq!(rep.passed_files, 1);
        assert!(
            rep.issues
                .iter()
                .any(|i| matches!(i, ManifestIssue::DigestMismatch { .. }))
        );
        assert!(
            rep.issues
                .iter()
                .any(|i| matches!(i, ManifestIssue::MissingFile(_)))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn claim_checker_catches_ungrounded_and_stale_scope_fixtures() {
        let facts = vec![FactRecord {
            scope_id: "run-1".into(),
            subject: "fn_demo".into(),
            predicate: "calls".into(),
            object: "helper_a".into(),
        }];
        let claims = vec![
            ClaimInput {
                scope_id: "run-1".into(),
                subject: "fn_demo".into(),
                predicate: "calls".into(),
                object: "helper_a".into(),
            },
            ClaimInput {
                scope_id: "run-2".into(), // stale scope
                subject: "fn_demo".into(),
                predicate: "calls".into(),
                object: "helper_a".into(),
            },
            ClaimInput {
                scope_id: "run-1".into(),
                subject: "fn_demo".into(),
                predicate: "calls".into(),
                object: "fabricated_fn".into(), // ungrounded
            },
        ];
        let rep = check_claims_against_facts(&facts, &claims);
        assert!(!rep.all_grounded());
        assert_eq!(rep.grounded, 1);
        assert_eq!(rep.stale_scope, 1);
        assert_eq!(rep.ungrounded, 1);
    }

    #[test]
    fn denominator_reconciliation_refuses_complete_on_disagreement_or_partial_stages() {
        let mut cats = BTreeMap::new();
        cats.insert("baseline".into(), 90);
        cats.insert("recovered".into(), 5); // sums to 95 != 100
        let bad = AuditDenominators {
            declared_total: 100,
            category_counts: cats.clone(),
            decompiled: 100,
            reviewed: 10,
            understood: 12, // impossible: understood > reviewed
            parity_verified: 0,
        };
        let r = reconcile_denominators(&bad);
        assert!(!r.can_claim_complete);
        assert_eq!(r.contradictions.len(), 2);

        // Even with consistent denominators, 100% decompiled != complete if reviewed/understood/parity < total!
        cats.insert("recovered".into(), 10);
        let partial = AuditDenominators {
            declared_total: 100,
            category_counts: cats,
            decompiled: 100,
            reviewed: 20,
            understood: 5,
            parity_verified: 0,
        };
        let r2 = reconcile_denominators(&partial);
        assert!(r2.contradictions.is_empty());
        assert!(!r2.can_claim_complete);
    }
}
