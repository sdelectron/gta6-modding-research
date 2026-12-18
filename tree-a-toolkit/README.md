# BYOF Static Audit, Verification & Mod-Planning Toolkit

A zero-dependency, clean-room Rust workspace for:
1. **Type-enforced static-audit pipelines** (`audit-core`)
2. **Deterministic offline verification checkers** (`parity-verify`)
3. **Offline mod manifest validation, file verification, conflict detection, and dry-run install planning** (`mod-planner`)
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
cargo run --offline -p audit-cli -- validate-mod examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod examples/mods/marina_props.mod
cargo run --offline -p audit-cli -- plan-mods --enabled examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod examples/mods/marina_props.mod
cargo run --offline -p audit-cli -- plan-mods --disabled examples/mods/harbor_strip.mod
mkdir -p /tmp/mod-target
cargo run --offline -p audit-cli -- plan-install /tmp/mod-target examples/mods/sunset_weather.mod examples/mods/marina_props.mod
cargo run --offline -p audit-cli -- safety-scan .
```

`validate-mod` hashes the example mods' declared files, so editing one of them makes the command fail. `plan-install` prints what an install into `/tmp/mod-target` would create, replace, and back up, plus the uninstall that reverses it. It writes nothing there.

## What Works Today (Measured)
- `audit-core`: Compile-time and runtime enforcement separating `Candidate`, `Page`/`Delivered` receipts (including multi-address batches), `Claim`/`Checked` fact-store proofs, `Verdict`, `Coverage`, and distinct `Parked::Unreadable` (`escalated-unreadable`) vs `Parked::Concern` (`escalated-suspicious`) wire formats with deserialization-smuggling rejection tests.
- `parity-verify`: Pure-Rust FIPS 180-4 SHA-256 file-manifest verifier, exact byte-range overlap/gap/OOB checker, scoped fact-store claim checker, and denominator reconciler — each paired with failing synthetic fixtures.
- `mod-planner`: Versioned (`format 1` and `format 2`) ASCII manifest validator and deterministic planner. Format 2 covers phased scripts, declared files, prop placements in world coordinates plus opt-in tile occupancy, typed config (`bool:`, `int:`, `float:`, `string:`), virtual stream overrides, and explicit overrides. The planner verifies that declared files exist and hash to their declared SHA-256, reports every conflict between mods in one stable report, and produces a dry-run install plan with backups and its exact reversal. An explicit off-switch (`--disabled`) always restores an empty baseline, without parsing anything first.

### What the planner still isn't

It's an offline planner, not a mod manager, and the difference is worth stating plainly. Nothing in it talks to a game or a runtime, so script IDs, model names, config keys, virtual stream paths, and coordinates are planner conventions: it checks that they're well formed and that two mods don't claim the same one by accident, and it can't know whether a runtime recognises any of them. A clean plan means the manifests agree with each other and their files check out. It doesn't mean anything will load.

It also doesn't install anything. `plan-install` is a dry run, and the plan it prints is a snapshot of the target as it was at planning time; an executor still has to re-check digests before touching a file and write a receipt so an uninstall can happen in a later session. There's no GUI, no dependency graph, no archive handling, and no report of undeclared files in a mod directory, because mods don't yet have a required one-directory-per-mod layout. Files over 512 MiB are refused rather than loaded into memory to hash.
- `safety-gate`: Scans repositories for forbidden extensions, oversized files, high-entropy blobs, and explicit forbidden patterns.

## Roadmap (Planned, Not Yet Implemented Here)
- Next real steps for the planner, in order: a receipt format for install plans and an executor that re-verifies digests and refuses to delete anything it didn't put there; a one-directory-per-mod layout so undeclared files can be reported; explicit dependencies with cycle detection; incremental SHA-256 so large files stop hitting a cap; and machine-readable plan output. Each is ordinary engineering and none needs a runtime.
- Native runtime streaming bridge and handle-tracked live prop/asset unload verification (requires controlled local runtime measurement; no runtime performance or frame-time claims are made today).
- Independent blind calibration runners for local review models (protocol documented in the companion pickup package).
- Archive container format decoders once supported, non-bypass local interfaces are established.

See [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SHIP_CHECKLIST.md](SHIP_CHECKLIST.md), and [docs/STARTER_ISSUES.md](docs/STARTER_ISSUES.md).
