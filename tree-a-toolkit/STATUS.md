# Status of this copy

Original clean-room Rust, `std` only, five crates: audit-core, audit-cli,
mod-planner, parity-verify, safety-gate. The verifier is the strongest part —
compile-fail doctests prove a candidate can't become coverage. The planner
was demo-shaped; a later pass closed the small honest gaps in it (below), and
../road-ahead.md still describes the distance from here to a real loader.

## Fixed in this copy

- **Safety scanner no longer embeds private markers.** The original
  reconstructed local paths, a binary name, and a build digest from string
  fragments, which hides them from grep, not from readers. Built-ins are now
  generic only; private deny terms load at runtime from a gitignored local
  file (`deny-patterns.example.txt` shows the shape, with no real terms).
  The test fixture that relied on a removed marker now uses a generic one.
- **Research docs removed.** The runtime layer map's priorities mostly
  collapsed against the packaged build (see ../findings.md), so shipping it
  would mislead. Methodology lives in ../methods.md instead.
- **Apache-2.0 text is complete.** The original was abridged, missing
  sections 5, 6, and 9 among others; this copy carries the full standard
  text.

## The planner pass

A review called `mod-planner` an offline prototype rather than a functional
mod manager, and the review was right. This pass closed the gaps that didn't
need a runtime, and left the rest named rather than stubbed.

- **Files are real now.** `file`, `stream`, and `script` directives can name
  a file in the mod, and the planner checks it exists as a regular file,
  refuses symlinks and paths that resolve outside the mod directory, and
  hashes the actual contents against a declared SHA-256. Before this, the
  digest check counted 64 hex digits and stopped, so the example mod shipped
  a made-up digest and passed. A stream override with no source file is now
  reported as unverified instead of quietly counted.
- **Conflicts come back all at once.** Cells, config keys, file destinations,
  script IDs, and virtual stream paths, sorted so input order can't shuffle
  the report, with claimants in load order. The old code returned the first
  overlap it tripped over, and its stream-conflict test never reached the
  stream check because a config conflict fired first. Load order decides an
  overlap only when every later claimant declared an explicit `override`;
  the report then names the winner. Cells and script IDs can't be overridden.
- **The demo limits are gone.** Script IDs are checked for shape instead of
  against four hardcoded names, coordinates reach ±1,000,000 tiles with prop
  placements at world coordinates, format-2 tiles need no corridor, and config
  is actually typed, which the README had claimed before it was true. Format 1
  keeps its corridor rules, because loosening it would change what manifests
  already written in it mean.
- **Install and uninstall are planned, not performed.** `plan-install` is a
  dry run over a target the caller picks: directories to create, files to
  copy, backups for anything it would replace, and the exact reversal. It
  refuses when a backup already exists, because that's an earlier install
  nobody uninstalled, and it leaves pre-existing identical files alone on both
  legs. Only `file` destinations get installed; virtual stream paths are names
  in a runtime that doesn't exist yet, so copying them somewhere invented
  would be theatre.

What it still isn't: no runtime integration, no GUI, no executor or receipt,
no dependencies, no archive handling, and no undeclared-file report until mods
have a required directory layout. The planner's vocabulary is convention, not
measured runtime fact, and the crate docs say so at the top. Nineteen planner
tests cover the above, up from three.

## Publication state

Licensed MIT OR Apache-2.0 (see the repository root). The toolkit was
published after a fresh-clone `cargo test --offline` and a safety scan of
the whole repository; the README's quick start is the same check you can run.
