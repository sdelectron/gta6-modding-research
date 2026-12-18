# The road ahead: a mod loader, with distances

## First, the VISE experiment

Before designing anything, test whether VISE's loose-file VFS actually registers a new streaming asset on current larp-more-better. If it works, your loader shouldn't compete with its hooks; it should be the layer VISE doesn't have — manifests, conflicts, safety, uninstall. If it doesn't work there, you have a concrete bounded problem with a named cause, which beats a grand proposal either way. One evening settles the most valuable open question in this package.

## Loader v1 — buildable now, nobody's permission needed

Manifests, scripts, prop arrangements, config patches, conflict detection, load order, clean install and uninstall, and an off switch that really turns everything off. Tidegrid proved the floor: a manifest, a Lua script, and a declarative plan put a drivable road in the game through ViceHook. Prop maps are shippable today; what's missing is ordinary engineering.

Design notes from the findings:

- **Schema from real mods, not demos.** The planner started demo-shaped; the second sweep rewrote it. Format 2 covers phased scripts, declared files verified by content hash, prop placements in world coordinates, typed config, and explicit overrides, with every conflict reported at once and dry-run install/uninstall plans. What's still missing is the executor and receipt format, a one-directory-per-mod layout, and dependencies — ordinary engineering, in that order.
- **Conflicts are the product.** The runtime's whole story is filename dedupe. A loader that can say "these two mods want the same prop area, the same config key, the same script name — here's who wins and why" is already better than what exists.
- **Safety from the audit.** Mods are code and data from strangers. Hash everything, declare capabilities in the manifest, refuse undeclared native code, log what loaded, and make uninstall provably complete. The audit harness's habits — closed vocabularies, residuals that aren't passes, receipts — transfer directly.
- **Companion tool first.** The runtime's authors want small well-tested PRs and accurate triage, not a mod system dropped on them. A loader that reduces their pain arrives as a companion; hooks come after the name is earned.

## Asset replacement — gated on an interface, not effort

The runtime already replaces shaders by hash from a folder, validated and refused cleanly. The ask, when it's earned, is the same treatment one layer up, as two small testable hooks: an opt-in overlay check where paths get translated, so a loose file can win over a whole file opened by name, off by default and logged when it fires; and path tracking for file handles, since reads are currently anonymous. Possibly a third later: a mod-bytes source beside the DirectStorage decoded-result store, keyed the way the cache already keys things. Nothing in current logs shows what an asset request looks like, so this can't be built from outside. Until a hook exists, streaming work is waiting, and more fleet time doesn't change that.

## Custom maps with their own assets — gated twice, furthest

Even with perfect injection, someone must produce valid map, drawable, texture, collision, and navmesh files with correct hashes, LODs, and streaming budgets. Terrain and maps alone run about 41 GB; there's no encoder we could find, and the runtime's format code is decode-side. Name it as a direction, never a deliverable. The hard part was never cracking the archive — it's making the title ask for something new, in formats it accepts, without blowing its budgets. Nobody has a good authoring pipeline yet, and the loader, safety layer, and verification are the part that decides whether map mods are usable by normal people or only by their authors.

## Sequencing that respects the authors

Their rules reward evidence: search issues first, exact version and hardware and logs, one focused change per PR, before/after numbers, honest cache statements, only check boxes you actually ran. Precise bug reports are the rarest currency in a days-old project flooded with logless issues. Earn the name with those, then propose hooks, then build the loader in the open. The opening moves are already upstream: [PR #289](https://github.com/larp-more-better/larp-more-better/pull/289) and [issue #290](https://github.com/larp-more-better/larp-more-better/issues/290).
