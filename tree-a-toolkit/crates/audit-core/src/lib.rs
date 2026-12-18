#![forbid(unsafe_code)]
//! Type-enforced audit state machine for static-analysis review pipelines.
//!
//! Core invariants enforced by Rust's type system and private constructors:
//! - A [`Candidate`] cannot be coerced into [`Coverage`].
//! - A [`Verdict`] cannot exist without verified delivery receipts ([`Delivered`])
//!   covering every address judged by the verdict.
//! - A [`Claim`] cannot become [`Checked`] without a unique matching `GROUNDED`
//!   fact-store row in the exact same [`Scope`].
//! - [`Parked::Unreadable`] (`"escalated-unreadable"`) and [`Parked::Concern`]
//!   (`"escalated-suspicious"`) are distinct types and distinct wire tags that
//!   round-trip without collapsing into one another or into [`Verdict`]/[`Coverage`].
//!
//! Compile-time rejection checks (must fail to compile):
//! ```compile_fail
//! use audit_core::*;
//! fn wrong(c: Candidate) { let _: Coverage = c; }
//! ```
//! ```compile_fail
//! use audit_core::*;
//! fn wrong(c: Candidate) { c.finish(vec![], Outcome::Clean); }
//! ```
//! ```compile_fail
//! use audit_core::*;
//! fn wrong(c: Claim) { let _: Checked = c; }
//! ```
//! ```compile_fail
//! use audit_core::*;
//! fn wrong() { let _: Suspicion = Unreadable::new("truncated").unwrap(); }
//! ```
//! ```compile_fail
//! use audit_core::*;
//! // Cannot construct Coverage directly outside this crate (private fields).
//! fn forge(v: Verdict) -> Coverage { Coverage { verdict: v, review_id: 1 } }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Immutable scope binding a review attempt to one build, job, attempt,
/// target entry, request digest, and fact-store run.
#[derive(Debug, PartialEq, Eq, Clone, PartialOrd, Ord)]
pub struct Scope {
    pub build: [u8; 32],
    pub job: u64,
    pub attempt: u32,
    pub entry: u64,
    pub request: [u8; 32],
    pub fact_run: u64,
}

impl Scope {
    pub fn is_valid(&self) -> bool {
        self.job != 0
            && self.attempt != 0
            && self.entry != 0
            && self.fact_run != 0
            && self.build != [0; 32]
            && self.request != [0; 32]
    }
}

/// An unreviewed candidate entering the pipeline. Never represents coverage.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Candidate {
    pub scope: Scope,
    pub judged_addresses: BTreeSet<u64>,
}

impl Candidate {
    pub fn single(scope: Scope) -> Result<Self, Error> {
        if !scope.is_valid() {
            return Err(Error::InvalidScope);
        }
        let mut judged_addresses = BTreeSet::new();
        judged_addresses.insert(scope.entry);
        Ok(Self {
            scope,
            judged_addresses,
        })
    }

    pub fn batch(scope: Scope, addresses: impl IntoIterator<Item = u64>) -> Result<Self, Error> {
        if !scope.is_valid() {
            return Err(Error::InvalidScope);
        }
        let judged_addresses: BTreeSet<u64> = addresses.into_iter().collect();
        if judged_addresses.is_empty()
            || judged_addresses.contains(&0)
            || !judged_addresses.contains(&scope.entry)
        {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            scope,
            judged_addresses,
        })
    }
}

/// A factual claim emitted by a reviewer before warehouse verification.
#[derive(Debug, PartialEq, Eq, Clone, Ord, PartialOrd)]
pub struct Claim(pub String);

/// Non-empty reason explaining why an entry could not be read reliably.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Unreadable(String);

impl Unreadable {
    pub fn new(reason: impl Into<String>) -> Result<Self, Error> {
        let s = reason.into();
        if s.trim().is_empty() {
            return Err(Error::EmptyReason);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Non-empty reason explaining why an entry was flagged as suspicious.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Suspicion(String);

impl Suspicion {
    pub fn new(reason: impl Into<String>) -> Result<Self, Error> {
        let s = reason.into();
        if s.trim().is_empty() {
            return Err(Error::EmptyReason);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Final judgment attached to a [`Verdict`].
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Outcome {
    Clean,
    Suspicious(Suspicion),
}

/// Escalated / parked outcomes that never produce a [`Verdict`] or [`Coverage`].
/// `Unreadable` and `Concern` stay strictly distinct in memory and on the wire.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Parked {
    Unreadable(Unreadable),
    Concern(Suspicion),
}

impl Parked {
    pub const TAG_UNREADABLE: &'static str = "escalated-unreadable";
    pub const TAG_SUSPICIOUS: &'static str = "escalated-suspicious";

    pub fn wire_tag(&self) -> &'static str {
        match self {
            Self::Unreadable(_) => Self::TAG_UNREADABLE,
            Self::Concern(_) => Self::TAG_SUSPICIOUS,
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::Unreadable(u) => u.as_str(),
            Self::Concern(s) => s.as_str(),
        }
    }

    /// Serialize to a deterministic single-line tagged record (`<tag>\t<escaped_reason>`).
    pub fn to_wire(&self) -> String {
        format!("{}\t{}", self.wire_tag(), escape_wire(self.reason()))
    }

    /// Parse a wire record back into [`Parked`]. Rejects unknown tags, empty reasons,
    /// or any attempt to smuggle `clean`, `verdict`, or `coverage` through the parked channel.
    pub fn from_wire(line: &str) -> Result<Self, Error> {
        let (tag, raw_reason) = line.split_once('\t').ok_or(Error::MalformedWire)?;
        let reason = unescape_wire(raw_reason)?;
        match tag {
            Self::TAG_UNREADABLE => Ok(Self::Unreadable(Unreadable::new(reason)?)),
            Self::TAG_SUSPICIOUS => Ok(Self::Concern(Suspicion::new(reason)?)),
            _ => Err(Error::SmuggledWireTag(tag.to_owned())),
        }
    }
}

fn escape_wire(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_wire(s: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err(Error::MalformedWire),
            }
        } else if ch == '\t' || ch == '\n' || ch == '\r' {
            return Err(Error::MalformedWire);
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Proof that a [`Claim`] matched a unique `GROUNDED` warehouse row in the same [`Scope`].
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Checked {
    claim: Claim,
    row: u64,
}

impl Checked {
    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    pub fn row(&self) -> u64 {
        self.row
    }
}

/// One paginated delivery receipt recorded by the trusted host adapter.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Page {
    pub scope: Scope,
    pub address: u64,
    pub offset: u64,
    pub chars: u64,
    pub total: u64,
    pub next: Option<u64>,
}

/// Proof that every judged address in a [`Candidate`] was delivered in full without
/// gaps, overlaps, truncation, or cross-scope replay.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Delivered {
    scope: Scope,
    judged_addresses: BTreeSet<u64>,
    pages_by_address: BTreeMap<u64, Vec<Page>>,
}

impl Delivered {
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn judged_addresses(&self) -> &BTreeSet<u64> {
        &self.judged_addresses
    }

    pub fn total_pages(&self) -> usize {
        self.pages_by_address.values().map(Vec::len).sum()
    }
}

/// One fact-store verification row supplied by the trusted host adapter.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Fact {
    pub scope: Scope,
    pub row: u64,
    pub claim: Claim,
    pub outcome: String,
}

/// A verdict backed by complete delivery receipts for every judged address
/// and unique grounded warehouse checks for every claim.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Verdict {
    proof: Delivered,
    checks: Vec<Checked>,
    outcome: Outcome,
}

/// Committed review coverage backed by a [`Verdict`] and a non-zero adapter commit ID.
/// Deliberately has private fields and no `FromStr` / wire deserializer so untrusted
/// input can never smuggle a `Coverage` value into memory.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Coverage {
    verdict: Verdict,
    review_id: u64,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Error {
    InvalidScope,
    MissingReceipt,
    InvalidPage,
    MissingClaims,
    Unchecked,
    BadCommit,
    EmptyReason,
    MalformedWire,
    SmuggledWireTag(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope => write!(f, "invalid or mismatched review scope"),
            Self::MissingReceipt => write!(f, "missing or incomplete delivery receipt"),
            Self::InvalidPage => write!(f, "invalid page offset, length, or continuation"),
            Self::MissingClaims => write!(f, "verdict requires at least one grounded claim"),
            Self::Unchecked => write!(f, "claim is missing, duplicate, or not GROUNDED"),
            Self::BadCommit => write!(f, "commit scope mismatch or zero review_id"),
            Self::EmptyReason => write!(f, "escalation reason must be non-empty"),
            Self::MalformedWire => write!(f, "malformed wire record"),
            Self::SmuggledWireTag(t) => write!(f, "rejected non-parked or unknown wire tag: {t}"),
        }
    }
}

impl std::error::Error for Error {}

/// Trusted adapter snapshot containing expected byte/char totals per address,
/// observed delivery pages, and persisted fact-store check rows.
/// Never deserialized from model output.
#[derive(Debug, Clone)]
pub struct Snapshot {
    scope: Scope,
    expected_totals: BTreeMap<u64, u64>,
    pages: Vec<Page>,
    facts: Vec<Fact>,
}

impl Snapshot {
    /// Convenience constructor for a single-entry review snapshot.
    pub fn from_adapter(
        scope: Scope,
        total: u64,
        pages: Vec<Page>,
        facts: Vec<Fact>,
    ) -> Result<Self, Error> {
        let mut expected_totals = BTreeMap::new();
        expected_totals.insert(scope.entry, total);
        Self::from_adapter_batch(scope, expected_totals, pages, facts)
    }

    /// Constructor for a multi-address batch snapshot. Every judged address must have
    /// an independent non-zero expected character total recorded by the adapter.
    pub fn from_adapter_batch(
        scope: Scope,
        expected_totals: BTreeMap<u64, u64>,
        pages: Vec<Page>,
        facts: Vec<Fact>,
    ) -> Result<Self, Error> {
        if !scope.is_valid() || expected_totals.is_empty() {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            scope,
            expected_totals,
            pages,
            facts,
        })
    }

    /// Verify that every address in `candidate.judged_addresses` has complete,
    /// contiguous, in-scope delivery receipts starting at offset 0.
    pub fn deliver(self, candidate: Candidate) -> Result<Review, Error> {
        if candidate.scope != self.scope {
            return Err(Error::InvalidScope);
        }
        if self.pages.is_empty() {
            return Err(Error::MissingReceipt);
        }

        let mut pages_by_address: BTreeMap<u64, Vec<Page>> = BTreeMap::new();
        for page in self.pages {
            if page.scope != self.scope || !candidate.judged_addresses.contains(&page.address) {
                return Err(Error::InvalidPage);
            }
            pages_by_address.entry(page.address).or_default().push(page);
        }

        for &addr in &candidate.judged_addresses {
            let total = *self
                .expected_totals
                .get(&addr)
                .ok_or(Error::MissingReceipt)?;
            if total == 0 {
                return Err(Error::MissingReceipt);
            }
            let addr_pages = pages_by_address.get(&addr).ok_or(Error::MissingReceipt)?;
            let mut cursor: u64 = 0;
            for p in addr_pages {
                if p.offset != cursor || p.chars == 0 || p.total != total {
                    return Err(Error::InvalidPage);
                }
                cursor = cursor.checked_add(p.chars).ok_or(Error::InvalidPage)?;
                if cursor > total || p.next != (cursor < total).then_some(cursor) {
                    return Err(Error::InvalidPage);
                }
            }
            if cursor != total {
                return Err(Error::MissingReceipt);
            }
        }

        Ok(Review {
            proof: Delivered {
                scope: self.scope,
                judged_addresses: candidate.judged_addresses,
                pages_by_address,
            },
            facts: self.facts,
        })
    }
}

/// Active review holding verified delivery proof and adapter fact rows.
#[derive(Debug, Clone)]
pub struct Review {
    proof: Delivered,
    facts: Vec<Fact>,
}

impl Review {
    pub fn finish(self, claims: Vec<Claim>, outcome: Outcome) -> Result<Verdict, Error> {
        if claims.is_empty() {
            return Err(Error::MissingClaims);
        }
        let mut checks = Vec::with_capacity(claims.len());
        let mut seen_rows = BTreeSet::new();
        for claim in claims {
            if claim.0.trim().is_empty() {
                return Err(Error::Unchecked);
            }
            let mut hits = self
                .facts
                .iter()
                .filter(|f| f.scope == self.proof.scope && f.claim == claim);
            let fact = hits.next().ok_or(Error::Unchecked)?;
            if hits.next().is_some()
                || fact.row == 0
                || fact.outcome != "GROUNDED"
                || !seen_rows.insert(fact.row)
            {
                return Err(Error::Unchecked);
            }
            checks.push(Checked {
                claim,
                row: fact.row,
            });
        }
        Ok(Verdict {
            proof: self.proof,
            checks,
            outcome,
        })
    }

    /// Park a review without producing a Verdict or Coverage.
    pub fn park_unreadable(self, reason: impl Into<String>) -> Result<Parked, Error> {
        Ok(Parked::Unreadable(Unreadable::new(reason)?))
    }

    /// Park a review with a security/behavioral concern without counting it as clean coverage.
    pub fn park_concern(self, reason: impl Into<String>) -> Result<Parked, Error> {
        Ok(Parked::Concern(Suspicion::new(reason)?))
    }
}

impl Verdict {
    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    pub fn delivered(&self) -> &Delivered {
        &self.proof
    }

    pub fn checks(&self) -> &[Checked] {
        &self.checks
    }

    /// Explicit adapter acknowledgement after the persistence transaction commits.
    pub fn committed(self, scope: &Scope, review_id: u64) -> Result<Coverage, Error> {
        if self.proof.scope != *scope || review_id == 0 {
            return Err(Error::BadCommit);
        }
        Ok(Coverage {
            verdict: self,
            review_id,
        })
    }
}

impl Coverage {
    pub fn review_id(&self) -> u64 {
        self.review_id
    }

    pub fn judged_addresses(&self) -> &BTreeSet<u64> {
        &self.verdict.proof.judged_addresses
    }

    pub fn evidence(&self) -> (&Scope, &Outcome, usize, Vec<(&Claim, u64)>) {
        let v = &self.verdict;
        (
            &v.proof.scope,
            &v.outcome,
            v.proof.total_pages(),
            v.checks.iter().map(|c| (&c.claim, c.row)).collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            build: [1; 32],
            job: 1,
            attempt: 1,
            entry: 0x1000,
            request: [2; 32],
            fact_run: 5,
        }
    }

    fn single_fixture() -> Snapshot {
        let pages = [0, 4].map(|offset| Page {
            scope: scope(),
            address: 0x1000,
            offset,
            chars: 4,
            total: 8,
            next: if offset == 0 { Some(4) } else { None },
        });
        Snapshot::from_adapter(
            scope(),
            8,
            pages.into(),
            vec![Fact {
                scope: scope(),
                row: 7,
                claim: Claim("edge:0x1000->0x2000".into()),
                outcome: "GROUNDED".into(),
            }],
        )
        .unwrap()
    }

    fn run_single(s: Snapshot) -> Result<Verdict, Error> {
        s.deliver(Candidate::single(scope())?)?
            .finish(vec![Claim("edge:0x1000->0x2000".into())], Outcome::Clean)
    }

    #[test]
    fn valid_single_commits_coverage() {
        let cov = run_single(single_fixture())
            .unwrap()
            .committed(&scope(), 9)
            .unwrap();
        assert_eq!(cov.review_id(), 9);
        assert_eq!(cov.evidence().2, 2);
    }

    #[test]
    fn batch_requires_receipts_for_every_judged_address() {
        let mut totals = BTreeMap::new();
        totals.insert(0x1000, 4);
        totals.insert(0x2000, 6);
        let pages = vec![Page {
            scope: scope(),
            address: 0x1000,
            offset: 0,
            chars: 4,
            total: 4,
            next: None,
        }];
        let snap = Snapshot::from_adapter_batch(
            scope(),
            totals,
            pages,
            vec![Fact {
                scope: scope(),
                row: 11,
                claim: Claim("edge".into()),
                outcome: "GROUNDED".into(),
            }],
        )
        .unwrap();
        let cand = Candidate::batch(scope(), [0x1000, 0x2000]).unwrap();
        // Missing receipt for 0x2000 MUST be rejected.
        assert_eq!(snap.deliver(cand).unwrap_err(), Error::MissingReceipt);
    }

    #[test]
    fn batch_succeeds_when_all_addresses_delivered() {
        let mut totals = BTreeMap::new();
        totals.insert(0x1000, 4);
        totals.insert(0x2000, 6);
        let pages = vec![
            Page {
                scope: scope(),
                address: 0x1000,
                offset: 0,
                chars: 4,
                total: 4,
                next: None,
            },
            Page {
                scope: scope(),
                address: 0x2000,
                offset: 0,
                chars: 6,
                total: 6,
                next: None,
            },
        ];
        let snap = Snapshot::from_adapter_batch(
            scope(),
            totals,
            pages,
            vec![Fact {
                scope: scope(),
                row: 12,
                claim: Claim("edge".into()),
                outcome: "GROUNDED".into(),
            }],
        )
        .unwrap();
        let cand = Candidate::batch(scope(), [0x1000, 0x2000]).unwrap();
        let verdict = snap
            .deliver(cand)
            .unwrap()
            .finish(vec![Claim("edge".into())], Outcome::Clean)
            .unwrap();
        let cov = verdict.committed(&scope(), 42).unwrap();
        assert_eq!(cov.judged_addresses().len(), 2);
    }

    #[test]
    fn rejects_missing_truncated_gap_overflow_and_replay_pages() {
        let mut s = single_fixture();
        s.pages.clear();
        assert_eq!(run_single(s).unwrap_err(), Error::MissingReceipt);

        let mut s = single_fixture();
        s.pages.pop();
        assert_eq!(run_single(s).unwrap_err(), Error::MissingReceipt);

        let mut s = single_fixture();
        s.pages[1].offset += 1;
        assert_eq!(run_single(s).unwrap_err(), Error::InvalidPage);

        let mut s = single_fixture();
        s.pages[1].chars = u64::MAX;
        assert_eq!(run_single(s).unwrap_err(), Error::InvalidPage);

        let mut s = single_fixture();
        s.pages[1].scope.attempt += 1;
        assert_eq!(run_single(s).unwrap_err(), Error::InvalidPage);
    }

    #[test]
    fn rejects_ungrounded_stale_empty_and_bad_commit() {
        let mut s = single_fixture();
        s.facts[0].outcome = "PARTIAL".into();
        assert_eq!(run_single(s).unwrap_err(), Error::Unchecked);

        let mut s = single_fixture();
        s.facts[0].scope.fact_run += 1;
        assert_eq!(run_single(s).unwrap_err(), Error::Unchecked);

        assert_eq!(
            single_fixture()
                .deliver(Candidate::single(scope()).unwrap())
                .unwrap()
                .finish(vec![], Outcome::Clean)
                .unwrap_err(),
            Error::MissingClaims
        );

        let mut wrong = scope();
        wrong.entry += 1;
        assert_eq!(
            run_single(single_fixture())
                .unwrap()
                .committed(&wrong, 1)
                .unwrap_err(),
            Error::BadCommit
        );
    }

    #[test]
    fn parked_variants_round_trip_distinctly_and_block_deserialization_smuggling() {
        let u = Parked::Unreadable(Unreadable::new("truncated\tpage\nmissing").unwrap());
        let s = Parked::Concern(Suspicion::new("unexpected network socket call").unwrap());

        let u_wire = u.to_wire();
        let s_wire = s.to_wire();
        assert!(u_wire.starts_with("escalated-unreadable\t"));
        assert!(s_wire.starts_with("escalated-suspicious\t"));
        assert_eq!(Parked::from_wire(&u_wire).unwrap(), u);
        assert_eq!(Parked::from_wire(&s_wire).unwrap(), s);
        assert_ne!(
            Parked::from_wire(&u_wire).unwrap(),
            Parked::from_wire(&s_wire).unwrap()
        );

        // Deserialization smuggling attempts must ALL be rejected:
        for smuggled in [
            "clean\tforged clean verdict",
            "coverage\treview_id=99",
            "verdict\tapproved",
            "escalated\tuntyped generic escalation",
            "escalated-unreadable\t   ",
            "escalated-suspicious\t",
            "escalated-unreadable\tbad\textra-tab",
            "no-tab-at-all",
        ] {
            assert!(
                Parked::from_wire(smuggled).is_err(),
                "expected smuggling rejection for: {smuggled:?}"
            );
        }
    }
}
