#!/usr/bin/env python3
"""Add one-time first-entry logging to named HLE handlers, in a copy.

The original checkout is never modified. Each named handler gets exactly
one ``std::sync::Once`` that logs ``FIRST_ENTRY <symbol>`` the first time
the function is entered, and nothing else changes. No arguments or return
values are recorded, which is deliberate: this answers "was this handler
reached at all, and when", not "what did it do".

``verify_instrumentation.py`` proves the "nothing else changes" half by
stripping the markers back out and demanding byte equality with the
original sources. Run it before you trust a build made from the copy.

Targets come from the command line as ``module:Symbol`` pairs, where the
module names a file under ``crates/larp-hle/src/modules/`` (``xmem`` means
``xmem.rs``, or ``xmem/mod.rs`` if that is what exists). The handler must
be a ``pub extern "system" fn`` or ``pub unsafe extern "system" fn`` in
that file. A target that is missing, or that matches twice, is an error,
not a warning -- silently instrumenting 12 of 13 handlers is exactly the
kind of quiet shortfall this tool exists to prevent.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

MARKER = (
    "\n    static ENTRY_OBSERVED: std::sync::Once = std::sync::Once::new();"
    '\n    ENTRY_OBSERVED.call_once(|| tracing::info!("FIRST_ENTRY {symbol}"));\n'
)

MODULES = Path("crates/larp-hle/src/modules")


def module_file(root: Path, module: str) -> Path:
    flat = root / MODULES / f"{module}.rs"
    if flat.exists():
        return flat
    nested = root / MODULES / module / "mod.rs"
    if nested.exists():
        return nested
    raise SystemExit(f"no module file for {module!r} under {root / MODULES}")


def instrument(text: str, symbol: str) -> str:
    """Insert one marker at the top of ``symbol``'s body, or refuse."""
    pattern = re.compile(
        r'pub (?:unsafe )?extern "system" fn ' + re.escape(symbol) + r"\([^{}]*?\{"
    )
    matches = list(pattern.finditer(text))
    if not matches:
        raise SystemExit(f"{symbol}: no pub extern \"system\" fn definition found")
    if len(matches) > 1:
        raise SystemExit(f"{symbol}: {len(matches)} definitions match; refusing to guess")
    if f"FIRST_ENTRY {symbol}" in text:
        raise SystemExit(f"{symbol}: already instrumented")
    end = matches[0].end()
    return text[:end] + MARKER.format(symbol=symbol) + text[end:]


def parse_targets(values: list[str]) -> dict[str, list[str]]:
    targets: dict[str, list[str]] = {}
    seen: set[str] = set()
    for value in values:
        module, sep, symbol = value.partition(":")
        if not sep or not module or not symbol:
            raise SystemExit(f"target {value!r} is not module:Symbol")
        if symbol in seen:
            raise SystemExit(f"{symbol} named twice")
        seen.add(symbol)
        targets.setdefault(module, []).append(symbol)
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, required=True, help="larp checkout (read only)")
    parser.add_argument("--out", type=Path, required=True, help="new directory for the instrumented copy")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        metavar="MODULE:SYMBOL",
        help="handler to log on first entry; repeat as needed",
    )
    args = parser.parse_args(argv)

    targets = parse_targets(args.target)
    if args.out.exists():
        raise SystemExit(f"{args.out} already exists; pick a new directory")
    if not (args.source / MODULES).is_dir():
        raise SystemExit(f"{args.source} does not look like a larp checkout")

    # Validate every target against the original before copying anything,
    # so a typo costs a second rather than a full tree copy.
    planned: dict[Path, str] = {}
    for module, symbols in targets.items():
        path = module_file(args.source, module)
        text = path.read_bytes().decode("utf-8")
        for symbol in symbols:
            text = instrument(text, symbol)
        planned[path.relative_to(args.source)] = text

    shutil.copytree(
        args.source,
        args.out,
        ignore=shutil.ignore_patterns(".git", "target", "node_modules"),
    )
    for relative, text in planned.items():
        (args.out / relative).write_bytes(text.encode("utf-8"))

    total = sum(len(v) for v in targets.values())
    print(f"instrumented {total} handler(s) in {len(planned)} file(s) -> {args.out}")
    for module, symbols in sorted(targets.items()):
        print(f"  {module}: {', '.join(sorted(symbols))}")
    print("next: verify_instrumentation.py, then build the copy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
