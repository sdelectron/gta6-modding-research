# The local audit queue: verified state

Counts below come from a read-only ledger query on 2026-12-18, aggregates only. The ledger itself, the packets, and all decompiled output stay on the test machine and aren't in this package.

## Where it stands

- **233,289 files** header-checked by magic bytes (the 46 PE files were hashed and examined in depth); 1 dispositioned as code-reviewed, the rest pending. That ratio is honest, not alarming — most files are cache and data cohorts that close in bulk once their cohort job runs.
- **6,600 jobs**: 19 done, 1 escalated, 6,580 queued. The queue is dominated by 6,387 queued review batches, then archives (84), scripts, vendor and Xbox DLLs, loose files, and cohorts. A daily scheduled task runs it overnight, refuses to run while a game is up, and stops by morning. It's resumable, and a stop file halts it between jobs.
- **Functions**: 353,010 across four binaries, decompiled locally with 39 failures in total, 67 actually reviewed. The title's ledger row count is 345,805 — 345,767 decompiled plus 38 failures; adding the 14,202 skipped thunks and externals gives Ghidra's 360,007, and functions Ghidra missed bring the reconciled manifest to 360,773 starts (see decompilation-findings.md). Of the title's functions, of which **114 carry any signal score and 19 have been reviewed**. Across everything, 328 functions score above zero and 94 score 50 or more. Risk-ordered reading means the scariest functions went first, so 19/114 is better than it sounds and still nowhere near done.
- **Verdicts so far**: 19 accepted reviews, 42 function reviews (32 signal-explained, 10 ordinary), everything clean with named limits. The escalated job is parked as "unreadable for now," not failed.
- **Claim checker**: 761 claims judged as of 2026-12-18: 642 grounded, 89 ungrounded, 5 mangled, and the remaining 25 in the checker's partial/inconclusive/unchecked categories, which never read as verified. An earlier snapshot quoted elsewhere (53 ungrounded and 5 mangled of 605) predates this one.
- **Hint labels**: 132 in total — 29 the ledger inferred itself, plus 103 imported hints: 38 decompile-failure recoveries, 63 jump-table reviews, and 2 VM-stub hypotheses that review didn't support at the confidence originally claimed.
- **Calibration**: built, never armed. Both tables are empty. Qwen's miss rate is unknown.
- **Archives**: 79 files, 223.52 GB, header-checked, never opened. One named residual: the missing earlier wrapper, which survives only as a published hash. Neighbors being clean is context, not closure.

Priorities carry the last deliberate redirect: the title first, scary-first within it, with the graphics add-on's upload consent gate and the Downloads-listing plugin queued intact behind it. Don't restore older priorities without a reason; the redirect was deliberate.

## What a bigger budget actually changes

Less than you'd hope, in one specific way: decompilation is already done, and reading 6,387 batches with a cloud model mostly buys speed on the boring 95%. What money genuinely buys is the parts we skipped. Run calibration first, because it prices every verdict. Put a stronger model on the 114 signal functions and the escalated job rather than the tail. Close the upload consent gate, which is one focused question that kept losing to bigger ones. And if you touch archives at all, remember the first milestone is a table of contents, not extraction — encrypted interiors without a legitimately available reader become named residuals, not cracking targets.

The realistic reprioritization, proposed and never approved here: finish scary-first reading, then point the queue at streaming, archive, and rendering questions that serve the mod loader, with calibration running throughout. Audit for safety first; audit for understanding second; don't confuse the queues.
