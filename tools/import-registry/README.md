# Snapshot the HLE registry, and notice when a handler moves

```sh
python registry_snapshot.py --source ~/larp --out registry.tsv
python registry_snapshot.py --source ~/larp --out registry.tsv \
    --exe /path/to/your/title.exe --routes-out routes.tsv
rustc --edition 2021 route_diff.rs
./route_diff --fail-on-change routes-before.tsv routes.tsv
```

## The idea worth proposing

The first command needs no title, no binary, and nothing copyrighted.
It reads registration order from `crates/larp-hle/src/modules/mod.rs`,
then each module's claimed libraries and exports, and writes a TSV of
module, libraries, symbol, and whether registration is conditional.
Commit that file, regenerate it in CI, and a handler that silently stops
registering — a module dropped from `mod.rs`, an export lost in a
refactor, a condition that grew a clause — becomes a diff someone has to
explain in the PR that caused it, rather than a user report a few
releases later.

Against the reference checkout on 2026-12-18 it found 17 modules and 167
registered symbols. Exactly six are conditional, and they're the six
the code actually gates: the four file-extent handlers and the two
wait-spin handlers. Keeping that distinction is most of the value. A
snapshot that flattens it disagrees with every default binding log, and
a check that always disagrees gets deleted within a month.

Ask before proposing the parser, though. It knows the registration forms
the tree uses today — `hle_export!`, literal `HleExport` names, ordinal
aliases, names in `&str` constants — and it refuses a module it can't
read instead of skipping it. But it's still a snapshot-shaped parser,
not a Rust parser, and a maintainer may reasonably prefer larp printing
its own registry, which can't drift from reality. This script is good
evidence that the check is useful. It shouldn't arrive as a fait
accompli about the mechanism.

## With a title you supply

`--exe` reads the normal imports of your own executable as data and
writes one route per import: the module that claims it under the default
configuration, or `unregistered`. Delay loads and late-bound calls are
outside that denominator, and the tool says so.

`unregistered` is not missing. Most such symbols come from the host or a
companion library, and only a run can say which. Today's numbers make
the point cleanly: 98 of 587 normal imports claimed by the registry,
matching the run's own `98 hle` line exactly, while the run reported 0
missing. That agreement between a source reconstruction and a live
binding log is the validation worth quoting. The per-symbol table itself
is generated locally and isn't part of this package — it describes the
authors' own design back to them, and it has no business travelling.

`--include-conditional` routes as if the optional handlers were enabled,
which is the right comparison for a log from someone who turned them on.

## route_diff

Astra's Rust checker, standalone, with `--fail-on-change` added for CI.
It refuses two tables that don't cover exactly the same symbols, because
a table that quietly lost rows would otherwise read as a clean bill of
health. Library names compare case-insensitively and symbols don't,
since that's how the loader treats them, and an ordinal (`#1`) isn't the
symbol `1`.

Without the flag it prints transition counts and exits zero, which is
what you want while investigating. With it, any symbol that moved route
exits nonzero and gets named. We verified both halves: identical tables
pass, and a simulated dropped handler shows up as one named move to
`unregistered` and fails. A handler that changes hands between modules
shows up the same way, and both cases deserve a human saying the move
was on purpose.

## Limits

A source reconstruction that agrees with the totals still doesn't prove
which handlers a running build selected, and a registered export may be
a stub. Registration is routing, never behavior. Symbol names here are
interface names the registry spells out in its own source; the tools
record no addresses, no offsets, and no title digest. Cache impact:
`NONE`.
