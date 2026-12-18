# BYOF Static Audit, Verification & Mod-Planning Toolkit

A zero-dependency, clean-room Rust workspace for:
1. **Type-enforced static-audit pipelines** (`audit-core`)
2. **Deterministic offline verification checkers** (`parity-verify`)
3. **Offline mod manifest validation, conflict detection, and streaming load-order planning** (`mod-planner`)
4. **Public-repo anti-leak safety scanning** (`safety-gate`)
5. **A unified script-friendly CLI** (`audit-cli`)

## What This Repo Is — and What It Isn't
- **Bring Your Own Files (BYOF):** This repository contains **only** original clean-room Rust code, invented synthetic test fixtures, and methodology documentation.
- **Zero proprietary material:** No game binaries, no decompiled code, no Ghidra pseudocode, no archive contents, no keys, no dumps, and no game-specific function catalogs or addresses are included or accepted.
- **Honest status separation:** Every tool in this workspace keeps *measured facts* separate from *planned roadmap work*, and separates `decompiled`, `reviewed`, `understood`, and `parity_verified` as distinct counts that never collapse into a single "complete" number when totals disagree.

## Quick Start (One Command, Offline)
Requires Rust `1.88+` (zero external crates required):

```bash
cargo test --offline
```

Try the CLI on the included synthetic example mods and run the safety gate on the repo itself:

```bash
cargo run --offline -p audit-cli -- --help
cargo run --offline -p audit-cli -- validate-mod examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod
cargo run --offline -p audit-cli -- plan-mods --enabled examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod
cargo run --offline -p audit-cli -- plan-mods --disabled examples/mods/harbor_strip.mod
cargo run --offline -p audit-cli -- safety-scan .
```

## What Works Today (Measured)
- `audit-core`: Compile-time and runtime enforcement separating `Candidate`, `Page`/`Delivered` receipts (including multi-address batches), `Claim`/`Checked` fact-store proofs, `Verdict`, `Coverage`, and distinct `Parked::Unreadable` (`escalated-unreadable`) vs `Parked::Concern` (`escalated-suspicious`) wire formats with deserialization-smuggling rejection tests.
- `parity-verify`: Pure-Rust FIPS 180-4 SHA-256 file-manifest verifier, exact byte-range overlap/gap/OOB checker, scoped fact-store claim checker, and denominator reconciler — each paired with failing synthetic fixtures.
- `mod-planner`: Versioned (`format 1` and `format 2`) ASCII manifest validator and deterministic load-order planner supporting reviewed scripts, relative prop grid arrangements, typed config patches, virtual streamable asset overrides, pre-launch conflict detection, and an explicit off-switch (`--disabled`) restoring an empty baseline.
- `safety-gate`: Scans repositories for forbidden extensions, oversized files, high-entropy blobs, and explicit forbidden patterns.

## Roadmap (Planned, Not Yet Implemented Here)
- Native runtime streaming bridge and handle-tracked live prop/asset unload verification (requires controlled local runtime measurement; no runtime performance or frame-time claims are made today).
- Independent blind calibration runners for local review models (protocol documented in the companion pickup package).
- Archive container format decoders once supported, non-bypass local interfaces are established.

See [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SHIP_CHECKLIST.md](SHIP_CHECKLIST.md), and [docs/STARTER_ISSUES.md](docs/STARTER_ISSUES.md).
