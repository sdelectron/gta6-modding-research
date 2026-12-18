# Findings, with evidence and limits

Every claim here carries its grade. "Measured" means a file, log, or count settles it. "Inferred" means the evidence points there and something named could change it. "Collapsed" means we believed it once and it didn't survive a check — those stay in, because a successor who doesn't know them will re-derive them.

The decompilation work gets its own full chapter in [decompilation-findings.md](decompilation-findings.md) — the verified map, the failures, the dispatchers, the seams, and the probe catches, before the limits. This file keeps the short version and the claims that collapsed.

## The two facts that changed the roadmap (measured)

**The runtime sits inside streaming without understanding it.** Reading larp-more-better's open source end to end: the runtime doesn't parse game archives at all. The title reads archive directories itself through ordinary file calls, decides offsets, then asks the runtime's DirectStorage emulation to fetch and decompress ranges. The runtime owns every path, pools handles, inflates zlib itself, and caches decoded results keyed by archive, offset, and size. Replacing an existing streamed asset is therefore architecturally plausible at the point where cache bytes get served. Adding a new asset is a different problem, because the title will never request an offset it doesn't know about. Limits: we don't know whether the DirectStorage name field is ever populated usefully, or what fraction of streaming bypasses DirectStorage for plain reads. Both are answerable with one opt-in log.

**A loose-file VFS may already exist.** VISE's own README claims streaming add-ons including map overrides, by hooking the title's device and streamer from a plugin. We verified the claim exists. We did not verify it works, or that it works on larp-more-better, where plugins have a documented habit of breaking because the title image doesn't look the way they expect. Testing it is the cheapest valuable experiment available.

## Runtime defects worth reporting (measured; detail in PR #289 and issue #290)

- Settings that validate but do nothing, three instances with file and line for both halves: a precompile option whose subcommand the launch script omits, DLSS 5 controls shown while the script disables it, and a shader-heap advisor that tells Zen 5 users to run a command against the wrong binary name, so following the advice does nothing. The last one survived across versions.
- A shutdown that recreates its window: in both isolated 90-second observer runs, the close request didn't exit gracefully and the harness had to force-stop. Reproducible, with clean method.
- Second-tier items needing one more measurement: pipeline creation stalls during gameplay, a prewarm counter that misleads users about progress, commit headroom walking to 148 MiB on a 32 GB machine during first-run compile, and VRAM budget collapse that needs other running applications named before it means anything.

## Modding state of the art (measured)

The runtime's own mod support is a careful narrow native-code loader: DLL and ASI files only, filename dedupe as the entire conflict story, no manifests, no load order beyond alphabetical, no API. Its two-phase loading is genuinely smart, and plugin-host delegation shows the authors' posture — they host other ecosystems rather than building their own. Shader replacement by hash, validated and refused cleanly, is the model for how this team likes extensions to behave.

ViceHook's Lua scripting is where modders actually live, and Tidegrid proved the floor is real: a manifest, a Lua script, and a declarative plan put a drivable road in the game that a car drove 54 meters on. Prop-based maps are a shippable category today. The recurring cost is breakage from title-image pattern matching — an outfit pool check that works elsewhere fails here because the runtime already patched the image.

## Security audit (measured, with open gaps)

Phase 0 found no password-stealing fingerprints in 46 native files. That's triage, not proof of safety, and the gaps are named: an upload path in a graphics add-on whose consent gate was never fully closed, a plugin that lists the Downloads folder, roughly 224 GB of archives that were header-checked and never opened, and a missing earlier wrapper version that survives only as a published hash. Qwen's function reviews so far — see [qwen-state.md](qwen-state.md) — all came back clean with named limits, mostly WinHttp helpers and initializers in the riskiest batches. No calibration pass ever ran, so Qwen's miss rate is unknown, and "clean" means "this reviewer, this depth, these limits," nothing more.

## What collapsed or was oversold

- **Most layer-map priorities.** A missing Agility SDK, missing SDL3/DLSS/FSR — all ship in the package, and both logs record the device features present. Every one came from launching a bare self-compiled executable and treating "not found" lines as findings about the product. One directory listing killed the lot.
- **"924/924 imports resolved, 0 unimplemented."** Labels a classifier assigned by library name. Honest accounting, after Astra reconciled all 587 imports against the runtime's registry: 417 shared host, 60 Windows functions the runtime overrides, 38 Xbox functions pending, 72 companion DLL. At the correction, implemented host handlers in the parity experiment were zero; a later crate added nine Windows-backed handlers that nothing ever called (see [tree-b.md](tree-b.md)). Retire the original claim permanently.
- **Bytecode VMs with tidy opcode counts.** Review doesn't support that confidence; one indexed domain elsewhere admits 65,536 indices of which only 31,409 even look like code pointers, the larger dispatch stub has a 256-slot table, and no script file was ever read. A loader doesn't need the title's VM anyway.
- **The engine catalog.** Roughly 58% unclassified, most labels resting on a single call-graph edge, nothing to check against. Not evidence for anything downstream.
- **18 verified leaf functions as runtime progress.** It's a fine demonstration that differential probing works — 3,202 cases, five semantic bugs caught in total (two on the first run) — and verified bytes are 0.0018% of manifest bytes, 0.0093% counting everything touched,, with archives untouched. The method transfers; the milestone doesn't.
- **"100% byte coverage" of the code section.** Range accounting only: every byte got a category, and categories like padding are inferred. The report itself says so. Decompiled, reviewed, and understood are three different words, and this number is about none of them.
