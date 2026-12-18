#!/usr/bin/env python3
"""Summarize a paired reference/observer run without overstating it.

Both run directories need a ``stderr.log``. The reference must contain no
first-entry markers -- if it does, the two runs have been mixed up, and
the script refuses to produce a table from them. The observer's markers
must all belong to the targets you named, and a symbol may appear only
once, because a ``Once`` that logs twice means you are reading two runs.

The output keeps three kinds of statement separate, because conflating
them is how smoke tests turn into folklore:

* *observed* -- a handler was entered at least once, at this time. This
  includes calls the runtime makes to itself, so it is not proof the
  title called it, and it says nothing about whether the handler worked.
* *not observed* -- the handler was not reached inside this run's budget.
  A 90-second run to the account picker reaches very little. Unobserved
  is not unused, and it is certainly not dead code.
* *timing* -- medians across the present windows the runtime reported. A
  median of window p95s is not a pooled p95. For real frame analysis use
  ``tools/frame-report``; the numbers here only tell you the two runs
  were roughly the same shape.

``contract`` stays ``unverified`` for every row. Nothing in a first-entry
log can promote it.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from pathlib import Path

ANSI = re.compile(r"\x1b\[[\d;]*m")
MARKER = re.compile(r"FIRST_ENTRY (\w+)")
PRESENT = re.compile(
    r"times between presents over (\d+) frames: shortest [\d.]+ ms, "
    r"median ([\d.]+), 95th percentile ([\d.]+)"
)
RECREATED = "swap chain: its window was destroyed; making it again"


def read_log(directory: Path) -> list[str]:
    path = directory / "stderr.log"
    if not path.exists():
        raise SystemExit(f"{path} does not exist")
    raw = path.read_bytes().decode("utf-8", "replace")
    return ANSI.sub("", raw).splitlines()


def summarize(directory: Path) -> dict:
    lines = read_log(directory)
    marks: dict[str, str] = {}
    for line in lines:
        match = MARKER.search(line)
        if not match:
            continue
        symbol = match.group(1)
        if symbol in marks:
            raise SystemExit(
                f"{directory}: {symbol} logged first entry twice; "
                "this log mixes runs or processes"
            )
        marks[symbol] = line.split()[0] if line.split() else "unknown"
    windows = [tuple(map(float, m.groups())) for m in map(PRESENT.search, lines) if m]
    levels = [line.split()[1] for line in lines if len(line.split()) > 1]
    return {
        "marks": marks,
        "present_windows": len(windows),
        "median_of_window_medians_ms": (
            statistics.median(w[1] for w in windows) if windows else None
        ),
        "median_of_window_p95_ms": (
            statistics.median(w[2] for w in windows) if windows else None
        ),
        "warnings": levels.count("WARN"),
        "errors": levels.count("ERROR"),
        "window_recreations": sum(RECREATED in line for line in lines),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reference", type=Path, required=True, help="uninstrumented run directory")
    parser.add_argument("--observer", type=Path, required=True, help="instrumented run directory")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        metavar="MODULE:SYMBOL",
        help="the same targets given to first_entry.py",
    )
    parser.add_argument("--out", type=Path, required=True, help="directory for observation.tsv and summary.json")
    args = parser.parse_args(argv)

    targets = []
    for value in args.target:
        module, sep, symbol = value.partition(":")
        if not sep or not module or not symbol:
            raise SystemExit(f"target {value!r} is not module:Symbol")
        targets.append((module, symbol))

    reference = summarize(args.reference)
    observer = summarize(args.observer)
    if reference["marks"]:
        raise SystemExit(
            "the reference log contains first-entry markers; the runs are "
            "swapped or the reference was built from the instrumented copy"
        )
    unknown = set(observer["marks"]) - {symbol for _, symbol in targets}
    if unknown:
        raise SystemExit(f"observer logged symbols nobody instrumented: {sorted(unknown)}")

    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "observation.tsv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(["module", "symbol", "first_entry_utc", "contract"])
        for module, symbol in sorted(targets):
            writer.writerow(
                [module, symbol, observer["marks"].get(symbol, "not_observed"), "unverified"]
            )
    (args.out / "summary.json").write_text(
        json.dumps({"reference": reference, "observer": observer}, indent=2) + "\n",
        encoding="utf-8",
    )

    seen = len(observer["marks"])
    print(f"{seen} of {len(targets)} handler(s) entered at least once in the observer run")
    for label, run in (("reference", reference), ("observer", observer)):
        print(
            f"  {label}: {run['present_windows']} present windows, "
            f"{run['warnings']} warnings, {run['errors']} errors, "
            f"{run['window_recreations']} window recreation(s)"
        )
    print("not_observed means not reached inside this run's budget, nothing more")
    return 0


if __name__ == "__main__":
    sys.exit(main())
