# Audit harness: a local model reviews binaries, scripts keep it honest

This is the harness we built to statically audit a large untrusted build with a
local model (Qwen via llama.cpp) without executing anything from it and without
trusting the model's word for facts a script can settle. It works on binaries
**you** supply. No target data ships with it: no decompiled code, addresses,
hashes, format magics, named questions, ledger rows, or packets. Those were
findings about a build we don't distribute, so they live in your config, not
here.

Copy `audit.config.example.json` to `audit.config.json` and fill in your paths,
input roots, deny rules, named questions, and any target-specific magics.
`AUDIT_CONFIG` points elsewhere if you'd rather. Python 3.10+, standard library
except optional NumPy in the scanner; Ghidra headless for decompilation; an
OpenAI-compatible local model server for the queue.

## The pieces

**Ledger and path policy (`audit_common.py`).** SQLite schema for files,
objects, regions, jobs, reviews, residuals, functions, and a command log.
Inputs must sit under a configured root, deny rules win over the allow-list,
and output stays under the audit root. Closure queries keep physical, decoded,
and unique bytes separate and never sum them; a residual is an accounted-for
gap that contributes zero validation.

**Deterministic pass (`scanner.py`, `pe_meta.py`).** Every file read once for
SHA-256, magic, windowed entropy, and validated structural carving. Resumable.
PE metadata comes from bytes only. Nothing is executed, loaded, or
extracted-to-run.

**Whitelisted runner (`runner.py`).** The model sends `{"command": name,
"params": {...}}` and nothing else — no shell strings, ever. The runner builds
argv itself, validates every path, caps time and output, hashes inputs before
and after, and logs refusals too. Early on, silent truncation here let batches
close unread; the fix (explicit offsets, a receipt that says whether all code
was delivered, and a driver that refuses a verdict while code remains unread)
is the kind of lesson this repo exists to pass on.

**Fact warehouse (`facts.py`, `ghidra_scripts/AuditFacts.java`).** Ghidra
exports edges, refs, strings, roots, and imports as TSVs; this loads them into
the ledger and answers callers/callees/path/reachability queries without
touching the binary. Provenance stays in the data: graph facts are derived
from Ghidra's recovery, indirect sites have no target on purpose, and every
label carries a source and confidence. The warehouse once stored wrong import
addresses — caught in review, fixed, and covered by tests, which is exactly
why the tests ship.

**Claim checker (`claims.py`).** The piece we'd keep if we kept one. Verdicts
carry typed claims (calls, caller counts, strings present or referenced,
reachability, capability), and scripts re-derive each one against the
warehouse: GROUNDED, MANGLED (returned with the real value), PARTIAL,
UNGROUNDED, or an honest INCONCLUSIVE/UNCHECKED that never reads as verified.
Refuted claims become known-false memory for later packets. In our run it
caught 53 ungrounded and 5 mangled claims out of 605 — not a model being
useless, just a model being a model, with a gate that notices. It checks
edges, refs, and counts. It doesn't judge intent, and a grounded address with
an invented purpose still passes here.

**Calibration (`planted.py`, `traps.py`).** Synthetic functions we wrote
ourselves, shaped like Ghidra pseudocode with known behavior — credential
theft, quiet upload, persistence, clean-but-capable lookalikes, injection
strings. One rides along in an ordinary batch at a low rate and a deterministic
scorer grades the verdict, so "the model said CLEAN" can eventually come with a
measured miss rate. Plants never touch the ledger's functions table and a
contaminated verdict never closes anything. `traps.py` scans untrusted strings
for prompt-injection shapes and fences binary-derived content as data. Honest
status: the mechanism is tested end to end on fixtures, but our own run hadn't
accumulated samples when this was published, so there's no miss rate to report
yet. Rates under 20 samples print with a warning, because they're anecdotes
wearing a percent sign.

**Queue, packets, verdicts (`jobs.py`, `queue_driver.py`, `verdict.py`,
`codeindex.py`).** One job, one packet, one verdict. Packets carry verified
type, size, and hash from the ledger, cohort baselines, and class-only trap
warnings. Signal scoring orders review scary-first without substituting for it.
The verdict schema requires a falsifiable hypothesis, counterevidence,
limitations, and per-function records; rejections go back in plain language
the model can act on. Escalations park and the queue moves on; only an urgent
finding halts everything.

**Export reconciliation (`export_reconcile.py`, `title_check.py`).** An export
doesn't count as coverage until index, files, and completion marker agree —
written after we found a resume path that could count an interrupted write as
a successful decompilation. `title_check.py` cross-checks recovered functions
against the binary's own x64 exception table; unwind ranges include fragments
and omit leaf functions, so it measures overlap only.

**Reading and review (`review_viewer.py`, `review_tree.py`, `reading_*.py`,
`readability.py`, `reading_guide.md`).** A localhost viewer where the ledger is
the index and evidence is read on demand, plus a static tree. The annotation
pass lets a model suggest names and side notes only — source bytes never come
from a model, aliases must be eligible tokens with clear roles, and a second
pass reviews the draft. The viewer serves decompiled code from your audit
root, so it binds localhost unless you explicitly add an address. Don't expose
it publicly.

**Wrapper boundary (`larp_boundary.py`).** Seeds the warehouse with names from
a compatibility wrapper's own strings (module paths, hook names, admitted
gaps), always as asserted, never proven. Written for a Rust wrapper; adjust
the patterns for yours.

**TypePatch (`typepatch_enrich.py`).** Advisory struct-label sidecar, never a
replacement for the original pseudocode. On our benign fixture it cleared 92
raw offset derefs to 2 and also mistyped one float parameter as a struct
pointer — both halves of that sentence matter. See `../scripts/typepatch-eval/`.

**Server profiles (`profiles.py`).** llama.cpp configurations one 16 GB card
earned in benchmarking. Measure your own card first.

## Tests

Run them directly — `python3 tests/test_claims_records.py`, `python3 tests/test_export_reconcile.py`, `python3 tests/test_traps_planted.py`. Don't use unittest discovery; the suites run at import and discovery reports a failure that isn't real. `tests/` runs on invented fixtures only — no build files, no GPU, no live
ledger. All three suites pass (82 claim/record checks, export reconciliation
fixtures, 107 trap/calibration checks). What isn't tested here: Ghidra scripts
against a real project (no Ghidra on the publishing machine), the queue against
a live model server, and TypePatch enrichment (needs its model and venv). Those
ran in the original environment; the generalized config plumbing around them
is compile-checked, not exercised end to end.

Design credit, reimplemented with no copying: re-ground and reverify (MIT) for
claim vocabulary, typed graph claims, and known-false memory; the REWiki for
the fact-warehouse pattern.
