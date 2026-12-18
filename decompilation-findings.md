# What the decompilation work actually found

This chapter is the record the rest of the package leaned on without showing. Over about a day, a local model, two cloud models sdelectron ran himself, and a lot of deterministic checking produced a verified map of a 100 MB console executable, diagnosed every place the decompiler failed, and read the riskiest code first. None of that makes a PC port, and this package doesn't pretend otherwise. But a successor shouldn't have to rediscover any of it.

Grades travel with every claim. **Measured** means a count, hash, log, or independent check settles it. **Inferred** means the evidence points there and something named could change it. **Hypothesis** means it's a lead worth testing, not a finding yet.

No decompiled code, recovered functions, translations, title addresses, or catalog tables appear here. The code stays on the test machine; what travels is what we learned, how we learned it, and how much to trust it.

## 1. The map itself (measured)

The title's Ghidra export finished cleanly on the night of December 17: **345,767 functions decompiled, 38 failures, and 14,202 thunks or external functions skipped**, accounting for all 360,007 functions Ghidra recovered. Two independent reconciliations agreed exactly on those numbers. That agreement wasn't decorative. The first version of the pipeline had real bugs — wrong import slot addresses in the fact warehouse, possible label contamination, and an exporter restart hazard where a failure marker or half-written file could count as success — and Astra caught them by reviewing the harness rather than trusting its output. Its checkpoint tool became the reconciliation gate, and everything after that passed through it.

Gemini then found functions Ghidra had missed, including 16 starts that needed explicit review apart from the live queue, and the reconciled index settled at **360,773 distinct starts**. Astra re-derived the code section's byte accounting from the original executable: all 99,875,328 raw `.text` bytes fall into named categories, with zero truncated exports and zero residual disagreements after repairs. Along the way it caught 212 individual exports missing 2,048 trailing bytes each, restored the verified tails, and fixed the generator.

Say the limit plainly, because the reports themselves do: byte accounting is range accounting. Every byte got a category, categories like padding are heuristic, and leftovers became residual islands, so "unaccounted = 0" is partly true by construction. It covers `.text` only. Decompiled, reviewed, and understood are three different words, and this map is completely accounted for and nearly completely decompiled (38 failures diagnosed but uninspected), reviewed barely,, and the third one not at all yet. The fact warehouse behind the reading is substantial in its own right: 1,667,532 call edges, 2,749,181 references, 6,110 strings, and 508 imports loaded for the title alone. That warehouse count isn't the 587 in the import reconciliation later: the warehouse loaded what Ghidra recovered for the title, while the reconciliation counts every normal import in the executable's own table against the runtime's registry. Different denominators, both named where they're used.

## 2. The 38 failures (measured diagnoses, uninspected candidates)

Gemini diagnosed all 38 decompile failures rather than leaving them as a shrug. The reconciled framing is **18 recovered C candidates and 20 cases where Ghidra itself has an upstream bug**, handled as reconstructions from disassembly or disassembly-only records. Astra audited the 20 reconstructions mechanically: all 17,585 instruction addresses stay in order, 299 extension tags match, and 648 numeric annotations preserve the checked bits. Operand widths, flags, and branch semantics remain unproved by that check.

The security-relevant fact is simple and measured: **across all 38, there are zero network, file, registry, process, crypto, or credential imports.** That's real triage, not proof: indirect calls and dynamic resolution mean an import list alone can't clear a function.

Astra also retried the three huge functions that had timed out, and this is where "two distinct groups of three" matters, because the fleet briefly conflated them. The long retries are large registration functions; the candidates matched their recorded hashes, and ordered low-32-bit arguments matched an existing registration table for 95 of 109, 173 of 186, and 49 of 49 calls, leaving 27 missing references open. That table is correlated static evidence — it doesn't prove callback pointers or execution order. The other three are the switch alternates in the next section. Candidates aren't coverage until someone inspects them semantically, and nobody has.

## 3. Dispatchers and the VM hypotheses (measured maps, hypothesis identities)

Three switch dispatchers have checked local selector maps, and getting there required correcting the fleet's own work. One dispatcher was attached to the wrong function: the indexed bytes end in a register jump, three trap bytes separate a new dispatch block, and the old export included other code. The corrected maps cover 25, 8, and 10 stored slots, with graph spans of 133, 1,899, and 2,500 bytes checked against unwind records where they exist. A second parser independently re-encoded 43 signed offsets into 172 matching bytes, and 299 selector comparisons covered boundary inputs. That's a lossless round trip of recovered table data, not a compiler result, and graph reachability permits infeasible paths.

The warning review is the part a successor should copy. Astra examined **63 flagged entries and 115 jump warnings** — 114 distinct instructions, both decoders agreeing on jump form. Most warnings fall inside their attributed ranges; twelve didn't. Gemini settled those twelve against unwind intervals: six were the same owner all along (the original export predated the recovery work), three were genuine cross-function bleed now marked as mixed attribution and omitted by the safe resolver, and three remain unattributed frameless tail-calls in a function that stays open. One lesson deserves quoting in spirit: a readable switch table never closes unrelated indirect-jump warnings in the same function, and a register jump alone can't establish virtual dispatch, a return, or a switch.

Then the two threaded-dispatch stubs. Ghidra saw tiny functions of a few hundred bytes; disassembly lifting found dispatch tables behind them. The larger one has a 256-slot table with 226 unique handler entry points and roughly 30 KB of handler code, reached only indirectly. The smaller has 42 slots and about 16.5 KB, with heavy vector math in its handlers. **Hypothesis:** the larger is very likely the engine's script interpreter, and the smaller an expression evaluator. The shape fits — threaded dispatch, a value stack, indirect entry — but no script file was ever read, nothing was run to confirm it, and tidy opcode counts in early reports oversold the confidence. One indexed domain elsewhere admits 65,536 indices of which only 31,409 even look like code pointers, which is a good reminder that table-shaped data isn't automatically a table. A loader doesn't need the title's VM while ViceHook's Lua exists, so this thread matters for understanding, not for modding momentum.

## 4. The security reading (measured triage, open gaps)

The project started as a credential-safety question about a build that had already run on the test machine. Phase 0 header-checked every file by magic bytes — 233,179 in the runtime folder, 110 in the game folder — then hashed and examined all 46 PE files, including the December 11 backup mods that actually ran during the period in question. **Nothing referenced password managers, browser credential stores, DPAPI, Discord or Telegram webhooks, persistence, or credential-file harvesting.** The wrapper matched the hash in its own build file and actively blocks the title's network connections and name lookups; cached game images differ from the originals by only 7 to 20 header bytes, so no code was injected into the title. Defender never flagged either folder.

Scoring the title's functions for security signal produced the most useful number in the audit: **only 114 of 345,805 carry any signal at all**, 50 of them at 50 or more. The security question is days of reading, not a winter, as long as nobody confuses the zero-score tail with proof. Qwen judged 19 of the 114, scary-first, all clean with named limits — mostly WinHttp helpers and initializers — and "clean" always means this reviewer, this depth, these limits. The claim checker earned its keep here: across attempts it flagged dozens of ungrounded claims and a handful of mangled ones, which is exactly the failure mode a local model reading pseudocode will have.

Named gaps, in the order a successor should care:

- **RenoDX can upload.** The graphics add-on builds a diagnostic zip and can send it to a public file host. Strings describe a user-gated flow — you review every file, nothing leaves until you press Upload — but nobody confirmed the consent gate from code. It's one focused question that kept losing to bigger ones.
- **ViceMenu lists Downloads, and timing saves it.** The December 17 build enumerates zip files there so users can install Lua mods from the menu. The version that ran during the period in question has no Downloads code at all. Both halves are measured.
- **The unsigned 166 MB neural-rendering model** turned out to be the community-patched DLSS model; patching breaks NVIDIA's signature. Mystery closed, patch unaudited.
- **The earlier wrapper sdelectron ran on December 10–11 isn't on disk.** Its published hash survives, so an official re-download could close it. Neighbors being clean is context, not closure.
- **Calibration never ran.** Twelve planted functions exist, both calibration tables are empty, and Qwen's miss rate is unknown. Even catching all five positives wouldn't establish a low general miss rate by itself.

Every Microsoft DLL in the Xbox folder also reports a signature hash mismatch, uniformly. Inferred: repacking touched everything, rather than someone surgically backdooring the C runtime. Comparing against clean GDK copies would settle it.

## 5. The platform seams (measured)

Astra reconciled all **587 normal imports** individually against the original executable and the runtime's default source configuration, and this is the most useful map the fleet produced. Delay loads and late-bound calls sit outside that denominator.

| Classification | Count |
|---|---:|
| Shared Windows host imports | 417 |
| Windows imports the runtime overrides | 60 |
| Xbox-specific imports pending locally | 38 |
| Companion DLL imports | 72 |

The 60 overrides are the interesting row. They aren't console calls needing invention; they're ordinary Windows functions where the game's expectations differ from what Windows does by default, so they mark where a translation layer earns its keep. By module: 19 kernel, **19 file I/O**, 8 network, 5 lifecycle, 4 placement, 3 system, and a few waits and media. For modding, the file seam is the headline: `CreateFileW` and `ReadFile` are intercepted while `WriteFile` and `CloseHandle` aren't, and reads are currently anonymous because handles don't carry paths. A loader lives at exactly that seam, which is why the road-ahead chapter asks for path tracking before anything grander.

The 38 pending console imports break down by family: 12 memory (XMem), 9 audio hardware, 5 DSP, 5 audio queue, 3 D3D12, 2 texture layout, 1 storage factory, 1 GameInput. Astra reviewed all 12 XMem functions, found a genuine alignment overflow in the fleet's own offline allocator — the same three tests went from 2/3 to 3/3 after the fix — and then left all twelve pending anyway, because a Windows shared-memory test passing 65,536 bytes across two views doesn't establish console behavior. An isolated instrumented run later observed entry into five XMem handlers plus the DirectStorage factory. Entry isn't a contract: caller, return values, ownership, and failure semantics all remain open, and zero of 13 contracts were promoted.

Companion DLLs load and bind recursively — BVH building, FidelityFX, HTTP client, Bink — contributing 337 more bindings across five images, which is where the oft-quoted 924 comes from. Neither binding count measures behavior. Static TLS initialization covers 20,931 thunks with about 69 MB of copy-on-write saved, one DLL is refused by policy outright, and the runtime's own logs show clean binds with zero missing imports. Registered can still mean stub or approximation; the reconciliation says so itself.

## 6. What differential probing taught (measured, small)

Gemini built a probe that maps the original executable and calls real machine code beside Rust translations on identical inputs. Its first run caught **112 discrepancies** that self-written unit tests had missed completely, and the specific catches are the lesson:

- A prime lookup returns the **strictly greater** prime, not greater-or-equal, and returns zero past its table instead of clamping. Pseudocode reading glosses exactly this kind of edge.
- A chained hash map treats an all-ones node value as a **tombstone** and returns the default.
- An open hash map has a **dual mode** — direct single-entry when the table flag is off, linear probing when it's on — and the first translation only had one of them.
- A shader parameter lookup must **continue to later tables** when an earlier entry fails flag or sentinel checks.
- A streaming residency bitset wasn't a flat array at all, but a 503-bucket layout with a sentinel that sets a flag elsewhere.

Eighteen functions ended up verified across 3,202 cases, and the case counts vary enough that the label flattens real differences: hashes and lookups got 150 to 692 cases each, while nine functions got fewer than ten, including a one-case zero stub. Those are smoke tests wearing the same badge. The verified set is leaf routines totaling 1,695 bytes against 99.9 MB of code, and the 32 compiled-but-unprobed functions remain unprobed precisely because they touch TLS, allocators, or globals. The method transfers — probing a runtime's handlers against documented contracts is a real technique — while the milestone doesn't. Record case counts beside status, always.

## 7. Archives and streaming (measured inventory, unopened interiors)

The title ships **79 archives totaling 223.52 GB**: 22 RPF9 files at 161.3 GB and 57 RDS5 files at 62.2 GB, every header checked, no exceptions, plus an encrypted-looking system volume with no magic. Nobody hashed them in full, scanned interiors for embedded code, or opened a single one. Terrain and maps alone run about 41 GB.

What makes that less fatal than it sounds came from reading the runtime's open source, not the archives. The runtime doesn't parse archives at all. The title reads directories itself through ordinary file calls, decides offsets, then asks the runtime's DirectStorage emulation to fetch and decompress ranges; the runtime caches decoded results keyed by archive, offset, and size. So replacing an existing streamed asset is architecturally plausible where cache bytes get served, while adding a new asset needs the title's streaming database to learn about it. Current logs don't show what an asset request looks like — no names, no archive paths, no queue entries — and nobody knows what fraction of streaming bypasses DirectStorage for plain reads. One opt-in log answers both. The road-ahead chapter carries the consequences; the point here is that the gate sits at registration and authoring formats, not at cracking a container.

## 8. The catalog attempt, fairly (inferred labels, measured weaknesses)

Gemini built an engine subsystem catalog over all 360,773 starts, and Astra's bookkeeping around it was honest: it escaped corrupted rows, verified every label against the expanded index, and downgraded an overclaimed verification label to one saying only what was checked. The catalog itself can't carry weight yet. **210,502 starts — 58% — are unclassified.** Only 1,401 labeled starts carry high confidence, 739 of those are CRT initializers, and most labels come from call-graph propagation resting on roughly one edge. One subsystem claims 24,041 functions because calling the page committer once was enough. There's no engine RTTI to check against: 165 type descriptors, all standard library and Xbox services, and the apparent engine-namespace hits were substrings inside an unrelated name.

That's a scaffold, not a failure to discard. What would make it usable: seed labels only from independent evidence (imports, strings with provenance, unwind and section structure, differential or runtime observation), require multiple agreeing edges before propagation, keep an explicit unclassified bucket instead of forcing borders, and spot-check a random sample by hand to price the error rate before anyone builds on it. A bigger budget finishes that properly; restarting from zero would waste the one thing the catalog proved, which is where the evidence runs out.

## What a successor should do next, in order

1. **Run calibration before trusting any reading at scale.** It prices every verdict Qwen has issued and every one a successor will.
2. **Finish the 114 signal functions, then close the RenoDX consent gate.** Days of work, and it retires the original security question as far as static reading can.
3. **Test whether VISE registers a new streaming asset on current larp-more-better.** One evening, and it decides whether the loader builds hooks or builds the layer above them.
4. **Ask for the two small runtime hooks** — an opt-in overlay check where paths get translated, and path tracking for file handles — once contributions have earned the name. Log asset requests first; nobody can design replacement blind.
5. **Inspect the 18 recovered candidates and resolve the 27 missing registration references** if understanding, rather than modding, is the goal. Confirm the VM hypothesis only with evidence that doesn't require running anything you shouldn't.
6. **Rebuild the catalog's confidence, not the catalog.** Independent seeds, multiple edges, sampled error rate.
7. **Treat archives as a table-of-contents question first.** Encrypted interiors without a legitimately available reader become named residuals, not cracking targets.

The fleet's day produced a verified map, a short security worklist, an exact picture of the platform seams, and a testing method that catches what reading misses. That's a real inheritance. It just isn't a game, and nobody should spend the next budget pretending the distance is smaller than the counts say.
