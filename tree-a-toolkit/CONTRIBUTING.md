# Contributing

Thank you for contributing to this clean-room BYOF toolkit.

## 1. Hard BYOF / No-Game-Material Rule

This repository is strictly **Bring Your Own Files (BYOF)**. Contributions **must never** contain:
- Game executables, libraries, archives, scripts, textures, models, or audio files (`.exe`, `.dll`, `.asi`, `.rpf`, `.rds`, etc.).
- Decompiled code, Ghidra pseudocode, disassembly dumps, or reconstructed game functions.
- Game-specific function addresses, symbol catalogs, memory offsets, or proprietary string/hash dumps.
- Encryption keys, bypasses, or instructions for circumventing platform protections.
- Local machine paths or private audit logs.

**Good example:** Adding a synthetic unit test in `crates/parity-verify` with invented offsets `0x1000..0x1100` proving that a 4-byte overlap is rejected.
**Bad example:** Pasting a real binary's address list, `.rdata` table, or decompiled snippet into an issue or test fixture.

## 2. Build, Test, and Safety Gate

```bash
cargo test --offline
cargo run --offline -p audit-cli -- safety-scan .
```

Both commands must pass with zero warnings and zero safety-gate findings before opening a pull request.

### Recommended Local Git Pre-Commit Hook
Save the following as `.git/hooks/pre-commit` (and `chmod +x` on Unix):

```sh
#!/bin/sh
set -e
cargo test --offline --quiet
cargo run --offline --quiet -p audit-cli -- safety-scan .
```

## 3. Code Style & Standards
- Keep `#![forbid(unsafe_code)]` enabled across all crates.
- Keep core crates zero-dependency (`std` only) unless a strong justification is approved.
- Every new verification checker or manifest rule must ship with **both** a passing synthetic fixture and a failing synthetic fixture proving it catches the exact error it targets.
- Keep measured facts, static inference, and planned roadmap features clearly separated in documentation.
