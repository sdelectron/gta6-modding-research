# Status of this copy

Original clean-room Rust, `std` only, five crates: audit-core, audit-cli,
mod-planner, parity-verify, safety-gate. The verifier is the strongest part —
compile-fail doctests prove a candidate can't become coverage. The planner's
schema is demo-shaped and needs rewriting around real mods (see ../road-ahead.md).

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

## Publication state

Licensed MIT OR Apache-2.0 (see the repository root). The toolkit was
published after a fresh-clone `cargo test --offline` and a safety scan of
the whole repository; the README's quick start is the same check you can run.
