# Architecture

All crates in this workspace use `#![forbid(unsafe_code)]` and depend solely on the Rust standard library (`std`).

## 1. Crate Boundaries

```text
+---------------------------------------------------------------+
|                         audit-cli                             |
|  Subcommands: validate-mod | plan-mods | verify-manifest |    |
|  verify-bytes | check-claims | summary | check-parked |       |
|  safety-scan                                                  |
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
- **`mod-planner`**: Offline manifest parser and deterministic load-order planner.
  - Parses `format 1` (compact relative grid prop arrangements) and `format 2` (priorities, phased scripts `early`/`post-init`/`streaming`, prop layouts, typed config patches, and virtual streamable asset overrides).
  - Enforces strict pre-launch conflict rejection (duplicate IDs, overlapping cells, duplicate config keys, duplicate virtual stream paths, path traversal, non-ASCII, and size/count caps).
  - Turning the planner off (`enabled = false`) always returns an empty `LoadPlan`, guaranteeing a clean baseline before any runtime bridge exists.
- **`safety-gate`**: Pre-publication repository scanner checking forbidden extensions, size limits, Shannon entropy, and explicit forbidden content rules.

## 2. Evolution from Offline Planner to Native Streaming Mod Loader

Hook-based script loaders (such as plugin hosts that inject `.asi` libraries into a running process) and boot-time archive rebuilders hit two structural ceilings:
1. **Fragile hook surfaces** that break across builds and struggle to coordinate multiple independent mods touching overlapping resources.
2. **All-or-nothing boot-time archive packing**, which forces multi-gigabyte rebuilds and prevents clean per-session teardown.

The planned architecture separates concerns cleanly across two stages:
1. **Offline Stage (implemented today in `mod-planner`):** Validate manifests, check SHA-256 digests, resolve load order deterministically by `(priority, id)`, detect every cell/config/virtual-path conflict before launch, and enforce an explicit off-switch.
2. **Runtime Streaming Bridge (planned, out of scope for offline builds):** A thin runtime adapter consumes the validated `LoadPlan` and maps `stream_table` virtual paths directly into the host's asset streaming layer alongside existing runtimes or plugin hosts, tracking every spawned handle with an ownership token so teardown removes only owned objects and verifies zero residual handles before declaring a clean unload.
