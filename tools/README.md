# Tooling candidates, ranked by whether a maintainer would want them

Three tools survived the cut, and they aren't equal. This file ranks them
by mergeability rather than by how interesting they were to build, because
those orderings genuinely differ here: the most valuable evidence came
from the tool that's hardest for upstream to adopt.

Nothing in this folder has been submitted anywhere. Everything is
original tooling written for the maintainer's own measurements — Astra (Codex) wrote
the checkers and the observation protocol on 2026-12-18, and the log
checker here is a Python port of its Rust original so it can sit beside
`tools/frame-report` without dragging a crate behind it. Their rules
don't ban AI-assisted code; they demand evidence, honest verification,
and one focused change per PR. That last rule matters for sequencing:
these are three possible PRs, not one bundle, and the right first move
for at least two of them is asking before building the PR.

## 1. `log-check/` — offer first, easiest yes

`log_check.py` reads one run's stdout and stderr, parses the `bound`
lines strictly, surfaces every WARN and ERROR, counts present windows,
and flags swap-chain window recreation. It refuses a log where an image
is bound twice, because that log mixes runs and every number in it is
quietly wrong.

Why it ranks first: their stated pain is logless and duplicate issues,
and triage is the first rung of their contributor ladder. A tool that
turns a submitted log into a strict summary — and that says "binding
counts are routing counts, not coverage" in its own output — reduces
work they already have. It needs no title, no hardware, and no CI
changes. Python standard library only, like `tools/frame-report`, with
unittests in the same shape.

What it caught today: run against the real reference log with
`--strict-shutdown`, it fails on exactly the shutdown symptom the
accompanying issue reports — one window recreation, 17 present windows,
9 warnings, 0 missing bindings across 5 images. The stricter binding
parse also carries the lesson that cost us the most time: the main
image's 587 symbols and the five-image 924 are different denominators,
and the tool prints images separately so nobody has to learn that twice.

Honest limit: it checks that a log is one coherent run and pulls out
what the runtime already said. It can't tell you gameplay state, whether
a handler behaved, or whether a warning matters.

## 2. `import-registry/` — good CI idea, ask before proposing the parser

`registry_snapshot.py` reads the HLE registry out of source —
registration order from `mod.rs`, claimed libraries, and every export
form the tree uses today, with exports inside an `if` marked
conditional. `route_diff.rs` compares two route tables and, with
`--fail-on-change`, exits nonzero when a symbol moves.

The useful version needs no title at all. Commit the source snapshot,
regenerate it in CI, and a handler that silently stops registering
becomes a diff someone explains instead of a user report. Against the
reference checkout it found 17 modules and 167 registered symbols, with
exactly the 6 conditional ones the code actually gates (four file-extent
handlers, two wait-spin handlers) — that distinction is the whole ball
game, because a snapshot that flattens it disagrees with every default
binding log. With a title supplied locally, it claimed 98 of 587 normal
imports, which matches the run's own `98 hle` line exactly. That's the
validation worth quoting; the per-symbol table itself tells the authors
nothing they didn't design.

Why it isn't first: the parser is snapshot-shaped, not a Rust parser. It
refuses a module it can't read rather than skipping it, but a new
registration idiom still needs a matching change. A maintainer may
reasonably prefer larp printing its own registry, which can't drift. So
propose the *check*, show this as evidence it works, and let them pick
the mechanism. Arriving with the parser as a fait accompli would be the
wrong shape.

## 3. `fresh-install-smoke/` — best evidence, hardest adoption

The paired-run protocol: empty data and cache, `LARP_NO_MODS=1`, a fixed
90-second budget, a close request with 10 seconds of grace, and a plain
record of how the process ended. The observer half adds one-time
first-entry logging to named handlers in a copy of the tree, then proves
by stripping the markers that nothing else changed — 701 Rust sources
compared in today's run, two files changed, 13 markers, byte equality
restored. Six of 13 handlers were entered before the account picker;
the other seven stay `not_observed`, which means not reached inside the
budget and nothing more.

This is the tool that caught the shutdown bug, twice, in two independent
runs. It's also the one upstream can't put in CI: it needs a title,
Windows, and a GPU, and a cold-cache run to the account picker is a
smoke test rather than a benchmark. Offer it as a repeatable
fresh-install check for people testing builds by hand, attached to the
shutdown issue where its value is already demonstrated, rather than as
infrastructure they have to maintain.

One provenance caveat, stated in the script itself too: Astra's original
launch commands weren't saved. `smoke_run.ps1` is a reconstruction from
the written protocol and the artifacts that run left, and it has been
dry-run tested, not live-tested. The Python tools beside it are the
originals, generalized. The maintainer should run the PowerShell once for real
before anyone offers it as proven — that's a two-minute job at the PC
and it's the difference between "we used this" and "we used something
like this."

## What's not in here, and why

Padding this folder would cost more credibility than any of these tools
earn, so the rest stayed out:

- **The parity report checker** (`report_check.rs`) is genuinely good —
  it caught seven zero-case rows masquerading as coverage — but it
  checks a manifest of title function addresses from private
  audit. There's no upstream version of that input, and genericizing it
  would produce a TSV validator nobody asked for.
- **The claim checker and the private audit verifier** solve audit problems:
  grounding a model's assertions against a fact store, byte-range
  accounting, denominator reconciliation. Strong engineering, wrong
  project. They now ship in `../harness/` as evidence of how the work was done, not as an upstream contribution.
- **`binding_review.rs`** compares a larp binding log against a private
  local runtime's log format. Half of its input doesn't exist upstream,
  and `log_check.py` supersedes the half that does.
- **The Windows memory tests** (`shared_views.rs`, `memory_test.rs`)
  verify that file mappings and virtual memory behave the way Windows
  documents. They test no larp code — the runtime's own xmem tests
  already cover its side — so they'd arrive as tests of the operating
  system.
- **The safety scanner, checkpoint and census scripts, loader and
  direct-launch reviews** all belong to the private audit trees. Some
  reconstruct private markers from string fragments; none of them
  checks anything a larp maintainer owns.
- **Frame timing analysis** already exists upstream as
  `tools/frame-report`, and it handles the percentiles more carefully
  than our summary does. Our summarizer says so and defers to it.

## Sanitization decisions

- **No title addresses, offsets, hashes, or decompilation-derived
  tables.** The original scripts hardcoded the title's SHA-256 and local
  paths; those are gone. `log_check.py` accepts an expected digest from
  whoever runs it and won't print the title's digest unless asked,
  because a digest identifies someone's dump and a bug report rarely
  needs it.
- **Import symbol names stay, in the few places they appear.** Names
  like `XMemAlloc` or `CreateFileW` are interface names that the
  registry itself spells out in source, and the example observation
  table is meaningless without them. What doesn't appear is a per-symbol
  table of the title's imports: the tools generate that locally for
  whoever supplies their own title, and this package ships only counts.
- **No machine details.** Local drive paths, process IDs, cache
  directory names, companion image filenames, and the bare-build
  warnings about a missing Agility runtime and SDL3 are all stripped or
  flagged. Those last two deserve emphasis: they came from launching a
  bare compiled executable, both packaged installs ship the files, and
  quoting them as product findings would be exactly the mistake the
  contributions report warns against.
- **Fixtures are synthetic.** Every test uses demo handlers and invented
  logs. The real logs were used to verify the tools on the test machine, and
  only the resulting counts are quoted here.

## What was actually tested

| Tool | Synthetic | Real |
|---|---|---|
| `log_check.py` | 7 unittests | Reference log: 5 images, 0 missing, 17 windows, strict shutdown fails as it should |
| `registry_snapshot.py` | 4 unittests | Reference checkout: 17 modules, 167 symbols, 6 conditional; 98 of 587 imports claimed, matching the run's `98 hle` |
| `route_diff.rs` | 4 Rust tests | Identical tables pass; a simulated dropped handler is named and fails under `--fail-on-change` |
| `first_entry.py` / verifier | 6 unittests with the summarizer | All 13 of today's targets instrument cleanly in the real `xmem.rs` and `dstorage.rs` |
| `summarize_runs.py` | (above) | Reproduces today's observation table exactly: 6 of 13 entered, both runs recreated the window |
| `smoke_run.ps1` | Dry run on Windows PowerShell | **Not live-tested.** Reconstruction; needs one real run |

All contributions to that project are GPL-3.0-or-later, and their rules
ban binaries and copyrighted assets outright. This folder is source,
tests, and prose only — no executables, no logs from the title, no
game files. Cache impact for every tool here is `NONE`; none of them
touches the shader crates, and the observer's markers live only in a
throwaway copy.
