# Starter Issues (All Completable Offline Without Any Private Files)

Every issue below is 100% self-contained in this repository and requires only Rust (`cargo test --offline`).

## Good First Issues (Single Crate)

1. **`parity-verify`: Add duplicate-label and unsorted-input fuzz tests for `check_byte_ranges`**
   - *Scope:* `crates/parity-verify/src/lib.rs`
   - *Acceptance criteria:* Add tests verifying that shuffled spans, adjacent touching spans, and duplicate identical spans produce deterministic overlap/gap totals.
2. **`mod-planner`: Add `--json` output format to `audit-cli plan-mods`**
   - *Scope:* `crates/audit-cli/src/main.rs`
   - *Acceptance criteria:* Emit valid deterministic JSON (using `std` formatting, zero external crates) with `enabled`, `ordered_mods`, `occupied_cells`, `merged_config`, and `stream_table`, plus a unit test verifying round-trip structure.
3. **`safety-gate`: Support `.safetyignore` allowlist for synthetic test files**
   - *Scope:* `crates/safety-gate/src/lib.rs`
   - *Acceptance criteria:* Allow explicitly allowlisting a relative path for entropy checks only (never bypassing forbidden extensions or forbidden patterns), with passing and failing unit tests.

## Medium Issues (With Acceptance Criteria)

4. **`audit-core`: Add multi-claim conflict detector for contradictory claims on the same subject**
   - *Scope:* `crates/audit-core/src/lib.rs`
   - *Acceptance criteria:* Reject a `Review::finish` call if two claims in the same verdict assert mutually exclusive predicates on the same address, and add both a passing and failing test.
5. **`mod-planner`: Add `format 2` explicit dependency graph (`requires <mod_id>`) with cycle detection**
   - *Scope:* `crates/mod-planner/src/lib.rs`
   - *Acceptance criteria:* Topological sort honoring `(priority, id)` tie-breaking, deterministic rejection of missing dependencies and dependency cycles, and synthetic tests for diamond DAGs and 2-node/3-node cycles.
6. **`parity-verify`: Add streaming line-by-line SHA-256 manifest verifier for large files**
   - *Scope:* `crates/parity-verify/src/lib.rs`
   - *Acceptance criteria:* Refactor `sha256` into an incremental `Sha256Hasher { update(&[u8]), finalize() }` so multi-gigabyte BYOF files can be hashed in 64 KiB chunks without loading into RAM; verify against NIST vectors.

## Hard Open Problems

7. **Deterministic Replay Diff Engine for Shadow-Mode Audit Adapters**
   - *Problem:* Given two frozen audit-run logs (e.g., an existing Python pipeline and an `audit-core` Rust shadow checker), classify every disagreement by root cause (scope drift, pagination mismatch, ungrounded claim, or serialization mismatch) and emit a minimal reproducer fixture.
8. **Clean-Room Virtual Stream Layer Specification & Mock Runtime Harness**
   - *Problem:* Design and test an in-memory mock streaming host in Rust that executes `mod-planner::LoadPlan` virtual path overrides, tracks owned handles with generation tokens, simulates interrupted loads and partial failures, and proves clean rollback (`0` residual handles) before any real runtime bridge is written.
