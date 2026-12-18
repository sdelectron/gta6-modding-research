# Architecture

All crates in this workspace use `#![forbid(unsafe_code)]` and use no external crates: the Rust standard library, plus path dependencies on each other where that avoids a second copy of something.

## 1. Crate Boundaries

```text
+---------------------------------------------------------------+
|                         audit-cli                             |
|  Subcommands: validate-mod | plan-mods | plan-install |    |
|  verify-manifest | verify-bytes | check-claims | summary |   |
|  check-parked | safety-scan                                   |
+--------+------------------+------------------+----------------+
         |                  |                  |
         v                  v                  v
  +------------+    +---------------+   +--------------+   +-------------+
  | audit-core |    | parity-verify |   | mod-planner  |   | safety-gate |
  +------------+    +---------------+   +--------------+   +-------------+
```

- **`audit-core`**: Pure state machine with private constructors.
  - `Candidate -> Snapshot::deliver() -> Review -> Review::finish() -> Verdict -> Verdict::committed() -> Coverage`.
  - No public constructor lets untrusted wire data fabricate `Delivered`, `Checked`, `Verdict`, or `Coverage`.
  - `Parked::Unreadable` (`escalated-unreadable`) and `Parked::Concern` (`escalated-suspicious`) are separate types and separate wire tags; neither can produce `Verdict` or `Coverage`.
- **`parity-verify`**: Stateless, deterministic checkers over TSV/file inputs.
  - `check_byte_ranges`: sweeps sorted `[start, end_excl)` intervals and reports exact unique covered bytes, gaps, overlaps, and out-of-bounds spans.
  - `verify_manifest`: checks relative path safety, file presence, exact byte length, and pure-Rust SHA-256 digest.
  - `check_claims_against_facts`: grades `(scope_id, subject, predicate, object)` claims into `Grounded`, `StaleScope`, `Ungrounded`, or `Malformed`.
  - `reconcile_denominators`: verifies category sums against `declared_total` and enforces `understood <= reviewed <= decompiled <= declared_total` and `parity_verified <= decompiled`, refusing `can_claim_complete = true` unless all stages agree and reach `declared_total`.
- **`mod-planner`**: Offline manifest parser, file verifier, and deterministic load-order and install planner. It depends on `parity-verify` for SHA-256, so there's one hash implementation in the workspace.
  - Parses `format 1` (compact prop arrangements with corridor rules, kept as they were) and `format 2` (priorities, phased scripts `early`/`post-init`/`streaming`, declared files, prop placements in world coordinates plus opt-in tile occupancy, typed config, virtual stream overrides, and explicit overrides). Script IDs, model names, and coordinates are planner conventions, not measured runtime facts, and the crate docs say so.
  - Verifies declared files against the mod directory: existence, regular-file and symlink checks, containment after resolution, and a real SHA-256 over the contents. Stream overrides with no source file are reported as unverified.
  - Reports every conflict in one deterministic report — cells, config keys, file destinations, script IDs, virtual stream paths — instead of returning the first one. Load order settles an overlap only when every later claimant declared an `override`, and cells and script IDs can't be overridden.
  - Plans installs as a dry run over a caller-chosen target, with backups, refusals for occupied destinations and pre-existing backups, and an exact reversal. It writes nothing, and a plan is a snapshot: an executor still has to re-check digests and leave a receipt.
  - Turning the planner off (`enabled = false`) always returns an empty plan without parsing anything, so a broken mod can't stop somebody from turning mods off.
- **`safety-gate`**: Pre-publication repository scanner checking forbidden extensions, size limits, Shannon entropy, and explicit forbidden content rules.

## 2. Evolution from Offline Planner to Native Streaming Mod Loader

Hook-based script loaders (such as plugin hosts that inject `.asi` libraries into a running process) and boot-time archive rebuilders hit two structural ceilings:
1. **Fragile hook surfaces** that break across builds and struggle to coordinate multiple independent mods touching overlapping resources.
2. **All-or-nothing boot-time archive packing**, which forces multi-gigabyte rebuilds and prevents clean per-session teardown.

The planned architecture separates concerns cleanly across two stages:
1. **Offline Stage (implemented today in `mod-planner`):** Validate manifests, verify declared files and hash their contents, resolve load order deterministically by `(priority, id)`, report every cell/config/file/script/virtual-path conflict at once, plan installs and their reversals as a dry run, and enforce an explicit off-switch. An executor with receipts, dependencies, and a mod directory layout are the next offline steps; none of them needs a runtime.
2. **Runtime Streaming Bridge (planned, out of scope for offline builds):** A thin runtime adapter consumes the validated `LoadPlan` and maps `stream_table` virtual paths directly into the host's asset streaming layer alongside existing runtimes or plugin hosts, tracking every spawned handle with an ownership token so teardown removes only owned objects and verifies zero residual handles before declaring a clean unload.
