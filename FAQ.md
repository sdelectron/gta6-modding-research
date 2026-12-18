# FAQ

## Is this a GTA 6 PC port?

No. [larp-more-better](https://github.com/larp-more-better/larp-more-better) is the runtime that makes the game playable on PC, and it isn't ours. This repository is research and original tooling from two days spent auditing how that kind of runtime and the game fit together, plus a plan for the mod manager nobody's built yet. We measured our own native-executable idea along the way, found it wanting by orders of magnitude, and [tree-b.md](tree-b.md) shows the numbers rather than asking you to take that on faith.

## Does it include game files? Where do I get the game?

No game files are here, and this repo won't help you find any. No binaries, archives, assets, saves, keys, dumps, or decompiled code. The tools follow a bring-your-own-files principle: they work on files you already have, or on synthetic examples included in the repo.

## Can it load custom maps today?

No, and the distinction matters. What exists today:

- An offline mod planner that validates manifests, hashes real file contents, reports conflicts, and produces dry-run install and uninstall plans. It doesn't talk to a game, so a clean plan means mods agree with each other, not that anything will load.
- Tidegrid, a worked example that put a drivable road made of in-game props into the game through ViceHook's Lua scripting. Prop-based maps are real today; they aren't custom geometry.

Custom maps with their own assets need two things nobody has openly: a way to register new streaming cells so the game asks for them, and encoders that produce valid map, drawable, collision, and navmesh files. [road-ahead.md](road-ahead.md) marks those distances honestly. If you can test whether VISE's loose-file VFS actually registers a new asset on current larp-more-better, that's the single most valuable experiment anyone could run right now.

## What did the AI actually do?

Most of the labor, under checks designed to catch it lying to itself. One person directed four agents: a local model did slow bulk review through a whitelisted runner, cloud models took bounded hard problems and verification, and a coordinator kept score. Scripts settled anything a script could settle — the claim checker in [harness/](harness/) caught 53 ungrounded and 5 mangled claims out of 605, and the differential probe caught real semantic bugs that self-written tests missed. [fleet-and-timeline.md](fleet-and-timeline.md) says who did what, including the claims that collapsed. Upstream submissions disclosed the AI assistance, as that project's rules ask.

## Why aren't the decompiled code and translations here?

Because that code isn't ours to publish, however it was generated. A GPL runtime couldn't accept it anyway, so posting it would poison the project this work hopes to help. What travels instead is everything checkable about the work: counts, methods, evidence grades, the bugs the probe caught described in our own words, and original tools you can run on your own files. [whats-absent.md](whats-absent.md) explains the line in full.

## Did the security audit prove the game build is safe?

No. Triage found no password-stealing fingerprints in the native code examined, and the functions reviewed so far came back clean with named limits. The archives were header-checked and never opened, one upload path's consent gate was never fully closed, and the calibration pass that would measure the local model's miss rate never accumulated samples. "Clean" here means this reviewer, this depth, these limits.

## What can I run right now, without any game files?

The toolkit tests and CLI on synthetic example mods, the differential probe against a library you compile yourself, the harness test suites on invented fixtures, and the log and registry checkers on their synthetic tests. [QUICKSTART.md](QUICKSTART.md) has the exact commands and what passing looks like.

## How can I help?

Three concrete ways, in order of value:

1. Test VISE on current larp-more-better and report whether a new streaming asset actually registers. One evening settles the biggest open question here.
2. Build the mod manager's executor and receipt format, which turns the planner's dry-run plans into real installs with provably complete uninstalls.
3. Review the methods. If a claim in the findings doesn't follow from its evidence, an issue saying so is a genuine contribution.
