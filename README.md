# GTA 6 modding research: a runtime audit, a mod-loader roadmap, and what survived scrutiny

One person and four AI agents spent two days in December 2026 auditing how GTA 6 and the [larp-more-better](https://github.com/larp-more-better/larp-more-better) PC runtime fit together, measuring their own native-executable idea, finding it wanting by orders of magnitude, and pivoting to the mod manager nobody's built yet. This repository is the whole handoff: findings with evidence grades, original tools that run today, and an honest map of what custom maps would actually take.

**What this isn't:** a PC port, a download of the game, or a working mod loader. No game code, decompiled output, assets, archives, or keys are here, and the tools work only on files you already have. The planner is offline, Tidegrid's road is made of in-game props, and custom geometry is gated twice. [FAQ.md](FAQ.md) answers the obvious questions plainly.

**What runs today, with no game files at all:** the Rust toolkit and mod planner on synthetic examples, a differential probe against a library you compile yourself, the audit harness test suites, and log and registry checkers. [QUICKSTART.md](QUICKSTART.md) has the exact commands and real output, and the quickstart records a clean-copy run of all of them.

Two findings are already upstream: [PR #289](https://github.com/larp-more-better/larp-more-better/pull/289) and [issue #290](https://github.com/larp-more-better/larp-more-better/issues/290). If you want to help, the most valuable single experiment is testing whether VISE's loose-file VFS registers a new streaming asset on current larp-more-better. The second is building the mod manager's executor.

| Versions behind the findings | |
|---|---|
| Runtime tested | larp-more-better v0.6.3 and v0.7.0-hotfix2, plus a bare build from the v0.6.3 source tag |
| Other runtime | CNF Larp v1.3.1, for comparison and save import |
| Scripting | ViceHook v0.13.0; Tidegrid ran through its Lua |
| Dates | December 17–18, 2026; counts are snapshots and say so |

## Start here

0. [QUICKSTART.md](QUICKSTART.md) and [FAQ.md](FAQ.md) — run something first, then read.
1. [decompilation-findings.md](decompilation-findings.md) — the full record of the code work: the verified function map, the 38 failures, dispatchers and VM hypotheses, the security reading, the import seams, differential probing, archives, and the catalog, each graded measured, inferred, or hypothesis.
2. [tree-b.md](tree-b.md) — how far the parity experiment actually got before it stopped: 50 of 360,773 manifest rows moved, 18 routines verified by differential probing with case counts per routine, the five semantic bugs the probe caught, and why playing the runtime ended the idea.
3. [findings.md](findings.md) — what we actually learned, each claim with its evidence and limits, including the claims that collapsed.
4. [road-ahead.md](road-ahead.md) — the mod-loader distances, the cheap VISE experiment that should come first, and a loader v1 design.
5. [fleet-and-timeline.md](fleet-and-timeline.md) — who did what, and what that division of labor got right and wrong.
6. [methods.md](methods.md) — reproducible techniques: differential probing, import reconciliation, calibration, the audit ledger, the teaching loop, and the council format.
7. [qwen-state.md](qwen-state.md) — the local audit queue's verified state and what a bigger budget would change.
8. [tree-a-toolkit/](tree-a-toolkit/) — the original Rust toolkit: type-enforced audit pipeline, offline verification checkers, mod manifest planner, safety scanner, and CLI. `cargo test --offline` in that folder is the quick start.
9. [tools/](tools/) — smaller original tools from the same work: a runtime log checker, an import-registry snapshot/diff, a fresh-install smoke-test protocol, generalized checkers, and Windows memory tests.
10. [harness/](harness/) — the audit harness itself: ledger, whitelisted runner, claim checker, fact warehouse, calibration design, Ghidra scripts, and review viewer, generalized behind a config file.
11. [probe/](probe/) — differential probing as a runnable technique, with a synthetic reference you compile yourself and a deliberately buggy candidate.
12. [examples/tidegrid/](examples/tidegrid/) — the worked example: a manifest and Lua script that put a drivable road in the game through ViceHook.
13. [scripts/](scripts/) — the council viewer and TypePatch evaluation fixtures.
14. [inventory.md](inventory.md) — what the second sweep considered, what shipped, and what stayed out with reasons.
15. [skills/](skills/) — the sanitized audit skills written for the local model.

## The short version

The project began as a security question — could a game build and its add-ons be trusted around credentials on the same machine? — and ended as a modding one. The security triage found no password-stealing fingerprints in the native code it examined, with named gaps that stay open. The modding answer turned out better than expected: the runtime larp-more-better already sits in the middle of asset streaming, so replacing assets is architecturally plausible without cracking archives, while adding brand-new assets is the genuinely hard problem. A loader for scripts, prop maps, and config is buildable now. Custom maps with their own assets are gated twice and far.

Two findings from this work are already upstream: [PR #289](https://github.com/larp-more-better/larp-more-better/pull/289) fixes shader-heap advice that named the wrong binary, and [issue #290](https://github.com/larp-more-better/larp-more-better/issues/290) covers settings that validated but did nothing. This repository is the wider handoff for whoever continues the work itself.

## Why no decompiled code ships with this

Decompiled title code isn't ours to publish, so none of it is here — no pseudocode, recovered or translated functions, addresses, catalogs, archives, keys, dumps, or saves. Everything the fleet wrote itself is fair to share, and that's what this repository contains: measurements, methods, and original code. The tools follow a bring-your-own-files principle and work only on files you already have. [whats-absent.md](whats-absent.md) explains the line in full.

## License

MIT OR Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). The code copies no GPL source and links nothing; if a future integration ever incorporates GPL-3.0 runtime source directly, that combined work would need GPL-3.0-or-later.

## One rule travels with everything here

Keep counted facts, likely inferences, and hope visibly separate. Most of this project's wasted motion came from a model presenting one as another, and most of its value came from checks that caught the difference. The methods below are largely machinery for enforcing that separation.
