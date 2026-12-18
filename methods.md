# Methods worth reusing

These are general techniques for auditing a large native program and building trustworthy tooling around one. None of them needs this game's code, and none is a recipe for rebuilding it.

## Differential probing

The strongest verification idea in the project, and it generalizes to any reimplementation or replacement component. Take a leaf function — pure, no I/O, no globals that matter — and run the original and your version on identical inputs, comparing outputs exactly, including edge cases you'd rather not think about: zero, maximum, already-sorted, empty, values at type boundaries.

It earns its keep immediately. Our first run produced 112 discrepancies across a handful of functions and caught two real bugs that reading hadn't: edge-case divergences that only appeared on boundary inputs, the kind reading tends to wave past (function-level detail stays local with the rest of the parity work). After fixes, 18 functions passed 3,202 cases. Three were smoke-test scale, and we said so, because case count is part of the claim.

Rules that made it trustworthy: probe before translating more, since a bug pattern found early is probably repeated; count cases per function rather than reporting a total; treat "compiled" and "verified" as different columns that never merge; and pick inputs adversarially rather than randomly, because random inputs mostly test the happy path.

## Import reconciliation

Compare a classifier's guesses against the runtime's own source registry, symbol by symbol, and publish the per-symbol table rather than the summary. Ours turned "924/924 resolved" into 417 shared host, 60 overridden, 38 pending, 72 companion — and the interesting part wasn't the numbers, it was the seams. Nineteen file I/O overrides clustered exactly where a loader would expect, with file opening and reading intercepted while writing, sizing, and closing weren't. That pattern tells you what a layer cares about. As a reproducible script it also makes a decent CI check: a handler that silently stops registering should fail a build, not surprise users.

## Calibration, designed and never run

You can't quote a reviewer's clean verdicts without knowing its miss rate. The design: plant functions with known behavior — some benign, some carrying the exact patterns the audit hunts, like credential-path access or a silent upload — into the review stream blind, indistinguishable from real batches. Score detection and false alarms. Keep blind and coached tests separate, and never let the reviewer learn which jobs were plants, or you'll measure test-taking instead.

Ours was built (planted-function generator, trap scanner, a calibration database) and never armed; the tables are empty. That's the single biggest epistemic debt in the audit. A successor should run calibration before reading another thousand functions, because it prices everything else.

## The audit ledger and harness

One SQLite ledger holds files, child objects, byte regions, reviews, residuals, jobs, and a command log. Dispositions come from a closed vocabulary and only the operator side assigns them. A residual is an accounted-for gap contributing zero validation, with a measured extent, a reason, and a reopening condition. Physical, decoded, and unique bytes get reported separately and never summed, because adding them manufactures coverage. The audit is done when a query says so — file count and byte sum equal an independent filesystem walk, zero pending rows, every residual explained — which makes an early stop mechanically impossible rather than discouraged.

The worker model never gets a shell. It sends JSON command requests; a runner builds argv itself from a whitelist, validates paths against approved roots, caps time and output, hashes inputs before and after, and logs refusals in plain language. Nothing on the whitelist can execute anything from the target. Reading is receipted: a verdict is rejected if the model didn't actually read all the code it requested, which killed silent truncation as a way to close batches unread.

The claim checker deserves its own sentence. It re-derives mechanical claims — this function calls that import, this string exists, this address appeared in what you saw — from a fact warehouse of call edges, references, strings, and imports. Across the run it judged 761 claims: 642 grounded, 89 ungrounded, 5 mangled, the rest partial or inconclusive. An 11% ungrounded rate from a careful local model is the argument for never skipping this layer.

## The teaching loop

Cloud agents reviewed reports; the local model did the reading; for a day, nothing flowed back. The fix had two parts. First, skill sections: durable, specific instructions appended to the worker's own skills with backups kept, written from observed failures rather than general advice. Second, sourced hint labels in the ledger — 103 imported in one pass, each carrying its source and confidence, explicitly hints rather than coverage. Sanitized general versions of the skills are in [skills/](skills/).

## Phase 0 security triage

Static only, and cheap: inventory every file with hashes and magic-byte formats, check signatures, scan imports and strings for credential and upload fingerprints, read the scripts and configs as text, check what the operating system already knows (defender detections, prefetch, run keys, scheduled tasks), and diff cached images against originals. Analysis ran on the target machine and only JSON evidence traveled. No password file was opened, no hash was sent anywhere. Triage answers "is there a reason to be afraid right now," and it should never be dressed up as a full audit.

## The council format

Independent plans written before anyone reads the others, cross-examination by name, then one synthesis that records which decisions arrived too late for reviewers to have endorsed. Round one's estimates ranged from 4–6 machine hours to 182, and both authors withdrew their extremes in round two — that convergence only happens when the first round is genuinely blind. sdelectron steered between rounds, and the synthesis adjusted openly rather than pretending consensus.
