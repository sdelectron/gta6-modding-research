# What's deliberately absent, and why

No decompiled pseudocode, recovered functions, translations, title addresses or catalogs, game archives, keys, dumps, saves, or personal paths. No step-by-step for reconstructing the game into an executable, and no decompilation recipe aimed at rebuilding it. The methods here serve auditing and mod-loader work.

Three reasons, in order. Rockstar's code isn't ours to hand around, and the rule from the start was that recovered code stays on the test machine and never ships — the maintainer publishes only original documentation and tooling, nothing else. A GPL runtime couldn't accept decompiled title code anyway, so including it would poison the very project this package hopes to help. And it isn't needed: everything a successor requires is expressible as measurements, black-box observations, original tooling, or clean-room interface descriptions.

The local parity experiment isn't here either, beyond the differential-probing method it demonstrated. Its translations are exactly the kind of material the deal excludes, and its honest numbers — 18 verified leaf functions, zero implemented host handlers, archives untouched — are in [findings.md](findings.md) so nobody mistakes it for a foundation.

If you pick this up, the line travels with the work: audit your own copy locally if you must, keep recovered code local, publish measurements and lessons, and let the loader be yours.
