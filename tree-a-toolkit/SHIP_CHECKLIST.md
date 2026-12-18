# Pre-Publication Ship Checklist (`SHIP_CHECKLIST.md`)

Run the automated safety gate and full test suite before every `git push` or public release:

```bash
cargo test --offline
cargo run --offline -p audit-cli -- safety-scan .
```

Both commands **must** exit `0` (`Verdict: PASS`, `Findings: 0`).

---

## 1. File Category & Origin Inventory

| Path / Category | Origin / Provenance | Clean-Room Status |
|---|---|---|
| `Cargo.toml` | Original workspace manifest (zero external crate dependencies, `#![forbid(unsafe_code)]`) | Original clean-room |
| `crates/audit-core/` | Grown from Astra's zero-dependency Rust `audit_core` prototype; expanded with multi-address batch delivery receipts, distinct wire tags (`escalated-unreadable` vs `escalated-suspicious`), 5 compile-fail doctests, and deserialization-smuggling tests | Grown from internal prototype; original clean-room |
| `crates/parity-verify/` | Original pure-Rust FIPS 180-4 SHA-256, file-manifest verifier, exact byte-range overlap/gap checker, fact-store claim checker, and denominator reconciler with failing synthetic fixtures | Original clean-room |
| `crates/mod-planner/` | Grown from Astra's `layout_plan` prototype; extended to format-2 manifests (scripts, relative prop arrangements, config patches, virtual stream overrides, deterministic load ordering, off-switch baseline restoration). **Conceptually informed** by reading `larp-more-better`'s GPL-3.0 mod-loading phase architecture (early vs post-init separation, explicit off-switch), with **zero code copied or derived** | Grown from internal prototype + independent clean-room design (see License note below) |
| `crates/safety-gate/` | Original static repository scanner (forbidden extensions, file size cap, Shannon entropy check, dynamic pattern rules) | Original clean-room |
| `crates/audit-cli/` | Original CLI tying all four crates together with `--help` and script-friendly exit codes | Original clean-room |
| `examples/mods/` | 100% invented synthetic example mods (`harbor_strip`, `sunset_weather`, `marina_props`, including the small text files their manifests declare and hash) with zero game assets or real coordinates | Original synthetic fixtures |
| `README.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `.github/ISSUE_TEMPLATE/*.md`, `docs/STARTER_ISSUES.md` | Original documentation written in our own words; methods only, zero game material | Original documentation |
| `licenses/` | MIT and Apache-2.0 texts | Standard license templates |

---

## 2. Provenance & GPL Boundary Review (Flagged for Maintainer Decision)

- **Did anything in this repository copy code from `larp-more-better` (GPL-3.0)?**
  **No.** All Rust code in this workspace is 100% original clean-room code using only the Rust standard library (`std`).
- **What was informed by reading `larp-more-better`?**
  Only high-level architectural concepts in `crates/mod-planner/` and `ARCHITECTURE.md`: separating early vs post-init/streaming load phases, providing an explicit off-switch that restores a clean baseline, and documenting how a clean-room manifest planner can sit beside existing plugin hosts.
- **License:** MIT OR Apache-2.0, set in `Cargo.toml` and the repository root.

---

## 3. Manual Pre-Push Verification Items

- [ ] `cargo test --offline` passes with zero warnings and zero skipped tests.
- [ ] `cargo run --offline -p audit-cli -- safety-scan .` prints `Findings: 0 | Verdict: PASS`.
- [ ] `git status --ignored` confirms no binaries, dumps, archives, SQLite files, or local workspaces are staged.
- [ ] Spot-check `README.md`, `ARCHITECTURE.md`, to confirm zero game-specific function addresses, decompiled code snippets, archive internals, or local machine paths exist anywhere.
- [ ] Install the pre-commit hook guidance from `CONTRIBUTING.md` (`cargo run --offline -p audit-cli -- safety-scan .`).
