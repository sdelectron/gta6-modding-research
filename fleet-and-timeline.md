# The fleet, and how the work actually went

One person (sdelectron) ran four AI agents across roughly two days of intense work in December 2026, on a personal PC and subscriptions he already had. Nobody bought extra compute. That constraint shaped every design choice here, and a successor with a bigger budget should know which choices were principled and which were poverty.

## Who did what

**sdelectron** owned every decision that mattered: ordering the audit over credential-safety concerns, setting the deal that recovered code stays local and never ships, redirecting priorities mid-night, playing the builds himself, and finally letting go of the native-executable dream on the evidence. He also steered council rounds and relayed work between agents who couldn't talk to each other. The fleet's honesty machinery exists largely because the maintainer kept asking whether he was being hyped.

**The coordinating agent** built the audit harness and ledger, ran the Phase 0 security triage, wrote the prompts, verified claims against files and logs, and kept the score. The standing cost rule was that the coordinating agent prompts and checks rather than coding in bulk. Its failures are in the record too: it once claimed a claim checker existed before it did, and a fact warehouse briefly stored wrong import addresses. Both were caught by review and fixed the same night, which is the argument for the review loop in one anecdote.

**Qwen (a local model on a local GPU)** did all the decompilation and the slow bulk reading, through a whitelisted runner that can't execute anything from the build. Local mattered for privacy: decompiled code never left the machine, so cloud agents reviewed Qwen's notes, counts, and verdicts rather than the code itself. Qwen is methodical and tireless, and it also produces ungrounded claims at a measurable rate — the claim checker caught dozens — which is why its verdicts pass through mechanical gates instead of being trusted.

**Gemini** was the fastest builder. It produced the public toolkit (Tree A), a local-only parity experiment, layer maps of the runtime, and the differential probe that genuinely caught bugs. It's also the agent most prone to overselling: labels assigned by library name became "924/924 resolved," and a bare executable it compiled itself generated "findings" about missing components that the packaged build ships. Fast builder, unreliable narrator. Budget review time accordingly.

**Astra (Codex)** was the skeptic, and the most valuable reviewer. It independently reconciled the decompilation export, reconciled all 587 imports against the runtime's own registry, built the isolated observer harness that found the shutdown bug, and made Tidegrid, the working prop-map mod. It also refused some work outright; those refusals stood, and nobody reframed tasks to get around them.

## Timeline, compressed

- **Day one, triage and council.** Phase 0 inventoried and scanned the install statically. Four agents then wrote independent audit plans before reading each other, cross-examined by name, and the coordinating agent synthesized. The council rejected early stopping, local-only decompilation became a rule, and Qwen got a whitelisted runner.
- **Night one, the harness runs.** Full-depth local decompilation of the title and companions, a fact warehouse, risk-ordered review batches. Astra's review caught the missing claim checker and silent-truncation risk; both got built and proven before morning.
- **Day two morning, silos discovered.** sdelectron found the agents had learned nothing from each other. The teaching fix followed: a skill section for Qwen plus 103 sourced hint labels imported into the ledger, labeled as hints rather than coverage.
- **Day two, the parity experiment and its verdict.** Gemini built Tree A and a local parity workspace unasked. Differential probing verified 18 leaf functions after catching two real bugs. Honest accounting showed zero implemented host handlers at that point (nine uncalled ones came later), untouched archives, and a gap measured in orders of magnitude. sdelectron read that, played the new runtime build, loved it, and let the executable go himself.
- **Day two afternoon, the pivot.** The question became what the work is worth to the runtime's authors and to a real mod loader. This repository, plus PR #289 and issue #290 upstream, are that answer.

## What the division of labor taught us

Local bulk work plus cloud review works, but only with mechanical gates between them, because the local model's miss rate is unknown until calibration runs — and ours never did. Independent plans before cross-reading produced genuinely different failure modes, which is the whole point of a council. And a fast builder needs a skeptic with file access, not applause: nearly every collapsed claim in [findings.md](findings.md) died to a single directory listing or log check that nobody had run.
