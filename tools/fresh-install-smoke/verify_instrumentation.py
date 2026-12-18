#!/usr/bin/env python3
"""Prove an instrumented copy differs from its source only by the markers.

Every ``.rs`` file in the original must exist in the copy. Files that
differ must become byte-identical again once the first-entry markers are
stripped, and the copy must not contain Rust sources the original lacks.
Anything else fails loudly.

This is the check that lets you say "the observer build is the release
plus logging" instead of hoping it. In the run this package came from, it
covered 701 Rust sources and found exactly two changed files holding 13
markers, with source equality restored after stripping.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MARKER = re.compile(
    r"\n    static ENTRY_OBSERVED: std::sync::Once = std::sync::Once::new\(\);"
    r'\n    ENTRY_OBSERVED\.call_once\(\|\| tracing::info!\("FIRST_ENTRY (\w+)"\)\);\n'
)
SKIP = {".git", "target", "node_modules"}


def rust_sources(root: Path) -> dict[Path, Path]:
    return {
        path.relative_to(root): path
        for path in root.rglob("*.rs")
        if not SKIP.intersection(path.relative_to(root).parts)
    }


def verify(source: Path, instrumented: Path) -> dict[str, list[str]]:
    originals = rust_sources(source)
    copies = rust_sources(instrumented)
    if not originals:
        raise SystemExit(f"no Rust sources under {source}")
    missing = sorted(str(p) for p in originals.keys() - copies.keys())
    extra = sorted(str(p) for p in copies.keys() - originals.keys())
    if missing or extra:
        raise SystemExit(f"file sets differ; missing={missing} extra={extra}")

    changed: dict[str, list[str]] = {}
    for relative, original in sorted(originals.items()):
        before = original.read_bytes()
        after = copies[relative].read_bytes()
        if before == after:
            continue
        text = after.decode("utf-8")
        symbols = MARKER.findall(text)
        if not symbols:
            raise SystemExit(f"{relative}: changed, but holds no first-entry marker")
        if MARKER.sub("", text).encode("utf-8") != before:
            raise SystemExit(
                f"{relative}: stripping the markers does not restore the original; "
                "something else was edited"
            )
        changed[str(relative)] = symbols
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--instrumented", type=Path, required=True)
    parser.add_argument(
        "--expect-markers",
        type=int,
        help="fail unless exactly this many markers exist across the copy",
    )
    args = parser.parse_args(argv)

    changed = verify(args.source, args.instrumented)
    total = sum(len(v) for v in changed.values())
    count = len(rust_sources(args.source))
    print(f"{count} Rust sources compared; {len(changed)} file(s) changed; {total} marker(s)")
    for path, symbols in changed.items():
        print(f"  {path}: {', '.join(symbols)}")
    if args.expect_markers is not None and total != args.expect_markers:
        print(f"expected {args.expect_markers} markers, found {total}", file=sys.stderr)
        return 1
    if total == 0:
        print("no markers at all -- this copy observes nothing", file=sys.stderr)
        return 1
    print("stripping the markers restores the original sources byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
