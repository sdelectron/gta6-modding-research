# Quickstart

You don't need any game files for anything on this page. The toolkit and probe have zero external crates, so they build offline; the harness tests use invented fixtures.

Requirements: Rust 1.88 or newer for `tree-a-toolkit/` (the probe needs less), Python 3.10 or newer for the harness and tools.

## The toolkit and mod planner

```sh
git clone https://github.com/sdelectron/gta6-modding-research
cd gta6-modding-research/tree-a-toolkit
cargo test --offline
cargo run --offline -p audit-cli -- validate-mod examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod examples/mods/marina_props.mod
cargo run --offline -p audit-cli -- plan-mods --enabled examples/mods/harbor_strip.mod examples/mods/sunset_weather.mod examples/mods/marina_props.mod
cargo run --offline -p audit-cli -- plan-install /tmp/mod-target examples/mods/sunset_weather.mod examples/mods/marina_props.mod
```

Real output from a clean copy, December 18, 2026:

```text
OK  examples/mods/sunset_weather.mod  id=sunset_weather  format=2  priority=50  scripts=2  cells=0  props=0  files_verified=2
PLAN  enabled=true  mods=3  cells=18  props=3  config_keys=5  files=2  stream_overrides=1
ORDER  sunset_weather,marina_props,harbor_strip
DRY_RUN  enabled=true  mods=2  directories=3  operations=2
UNINSTALL  steps=2
```

`validate-mod` hashes the example mods' declared files, so editing one makes the command fail. `plan-install` writes nothing; the target stays empty, which we checked. The toolkit's tests include 19 planner tests and 5 compile-fail doctests that prove invalid audit states don't compile.

## The differential probe

```sh
cd ../probe
cargo build -p synthetic-reference
cargo build --example probe_synthetic
./target/debug/examples/probe_synthetic ./target/debug/libsynthetic_reference.so
./target/debug/examples/probe_synthetic ./target/debug/libsynthetic_reference.so --buggy
```

On Windows the library is `target\debug\synthetic_reference.dll`. The clean run agrees on 14,189 and 5,027 cases and says "clean on these cases (that is all it means)." The buggy run exits nonzero and counts nine discrepancies and names five counterexamples at the top of the range — the boundary grid finds the overflow, the random cases mostly don't.

## The audit harness

```sh
cd ../harness
python3 tests/test_claims_records.py      # 82 passed, 0 failed
python3 tests/test_export_reconcile.py
python3 tests/test_traps_planted.py       # 107/107 checks passed
```

Running the harness for real needs more: Ghidra headless, a local OpenAI-compatible model server, and your own config copied from `audit.config.example.json`. The harness README says plainly which parts only ran in the original environment.

## What was verified, and what wasn't

A clean-copy run on December 18, 2026 passed the toolkit tests and CLI examples offline, the probe build and both synthetic runs, the harness suites, and the Python tool tests. A GitHub Actions workflow for the same checks is prepared but not yet enabled, because the publishing credential lacks the workflow scope. No automated run can cover Ghidra scripts against a real project, the queue against a live model, Tidegrid in a game, or the Windows memory tests on Windows. Those limits are stated where the tools live, not buried here.

One thing a curious reader will find, so it's stated here first: pointing `safety-scan` at the repository root reports 11 findings and fails. Every one is the decompiler-export header rule matching the harness code that defines, writes, or parses that header, plus synthetic fixtures. The gate is scoped to the toolkit; we didn't weaken the rule, because that header in a data file is exactly what it should catch.
