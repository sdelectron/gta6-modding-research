# What was considered, what shipped, and what stayed out

The first version of this repository was too conservative. A second sweep read the original code across the audit tree, the parity workspace, and the local agent folders, and published everything that could travel. This note records that sweep so a reader can check it rather than trust it.

The boundary didn't move during the sweep: no decompiled pseudocode, recovered or translated functions, title addresses or catalogs, archives, keys, dumps, saves, or personal identity. Scripts that operate on a binary you supply ship; their output doesn't.

## What the sweep added

- **[harness/](harness/)** — the audit harness itself, about 5,800 lines across 23 Python modules and four Ghidra scripts: ledger, whitelisted runner, claim checker, packet builder, fact warehouse, calibration design with its original synthetic planted functions, review viewer, queue driver. An earlier pass excluded the claim checker as too specific; that judgment was wrong, since a checker that catches ungrounded AI claims against a fact warehouse (53 ungrounded and 5 mangled of 605 in practice) is useful to anyone running local models. Machine-specific values moved into a config file with an example.
- **[probe/](probe/)** — the differential-probing technique as a clean rebuild. The original was too entangled to scrub: most of it was per-function routines naming title functions and calling private translations. What ships is the separable method — a suite that keeps concrete counterexamples, deterministic seeded cases behind boundary cases, a loader for a library you supply, and a synthetic reference you compile yourself, including a deliberately buggy candidate so you can watch the boundaries catch what random cases miss.
- **[examples/tidegrid/](examples/tidegrid/)** — the worked example: a manifest and Lua script that put a drivable road in the game through ViceHook, with the honest result (165 props, 54.4 m driven, an incomplete run) and no invented video. It's also public as [sdelectron/Tidegrid](https://github.com/sdelectron/Tidegrid); including it here places it under this repository's MIT OR Apache-2.0 deliberately.
- **[tools/checkers/](tools/checkers/) and [tools/windows-memory/](tools/windows-memory/)** — generalized versions of the remaining checkers: range accounting that refuses overlaps, classification reconciliation that refuses different denominators, an export census, and Windows memory tests that check documented OS behavior.
- **[scripts/](scripts/)** — the council viewer and the TypePatch evaluation fixtures, with both halves of that result kept.
- **[tree-b.md](tree-b.md)** — the full account of how far the parity experiment got, recomputed from its manifest and probe reports.
- **A more real mod planner.** The toolkit's planner now verifies declared files exist, hashes actual contents, reports every conflict at once in deterministic order, drops the demo limits, and produces dry-run install and uninstall plans. It's still an offline planner, and its README says what it isn't.

## What stayed out, and why

- **Game-derived material, entirely.** Pseudocode, recovered candidates, translations, manifests and catalogs with addresses, residual assembly, packets, ledger data, archives, saves. The findings describe all of it in our own words; the material itself isn't ours to publish.
- **Machine operations.** Scheduled-task installers, queue launchers, and scratch queries against a live ledger name one PC's state and teach nothing reusable.
- **One-off analyses welded to private inputs.** Several checkers read the title binary or the decompiled tree directly and embed specific digests or counts. Where the idea transferred, a generalized tool ships instead; where it didn't, the finding ships in prose.
- **Benchmarks with the target baked in.** They hardcode cache layouts and archive names. Their useful conclusions survived into the harness profiles and README.
- **Internal handoffs and transcripts.** Council rounds, briefs, and integration notes name specific binaries and planned jobs against them. The viewer ships; the transcripts don't.
- **Third-party work.** TypePatchLLM and the runtime itself aren't vendored. The READMEs point to their own projects.

## Honest limits of what's here

Calibration is a tested mechanism with no samples yet, so there's no miss rate to claim. The Ghidra scripts, the queue against a live model server, and TypePatch enrichment ran in the original environment, but their generalized config plumbing hasn't been exercised end to end — the first reader to wire up a real Ghidra path is doing the integration test, and the harness README says so. Tidegrid's Python tests need its pinned numpy/scipy, and the Windows memory tests need Windows. Evidence that stays on the original machine is the reproducibility gap this repository can't close by itself; the methods are written so someone with their own files can regenerate it.
