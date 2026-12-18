#!/usr/bin/env python3
"""Check one run's logs, and refuse the readings they cannot support.

The runtime prints a ``bound <image>: N hle, N host, N title, N missing``
line per image. Those lines are the most quotable numbers in a log and
the easiest to misuse, so this tool is strict about them and explicit
about what they mean:

* A binding count is a routing count. ``98 hle`` says 98 symbols were
  routed to a registered handler. A registered handler may be a stub or
  an approximation, so the count is not coverage, and ``0 missing`` is
  not "everything works".
* Images stay separate. The main image and its companions are different
  denominators; adding them together produces a bigger, less meaningful
  number. The summary prints both and labels the sum as a sum.
* A repeated image means two runs share a log. That is an error here,
  because every number after it would be quietly wrong.

Beyond the bindings, the tool surfaces every WARN and ERROR line, counts
the present windows the runtime reported, and flags swap-chain window
recreation -- the shutdown symptom where the window is destroyed by a
close request and made again instead of the process exiting.

The title is optional. With ``--image`` the tool checks that the main
image in the log is the file you think it is, and with
``--expected-sha256`` it verifies the digest you supply. It does not
print the title's digest unless you ask with ``--print-image-sha256``:
a digest identifies someone's dump, and a bug report rarely needs it.
You supply your own title; the tool reads it as data and runs nothing.

Exit codes: 0 clean, 1 a check failed (missing bindings, or window
recreation under ``--strict-shutdown``), 2 the logs could not be read
as one run.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from pathlib import Path

ANSI = re.compile(r"\x1b\[[\d;]*m")
BOUND = re.compile(
    r"^bound\s+(?P<image>\S+):\s+(?P<hle>\d+) hle,\s+(?P<host>\d+) host,\s+"
    r"(?P<title>\d+) title,\s+(?P<missing>\d+) missing\s*$"
)
RECREATED = "swap chain: its window was destroyed; making it again"


class LogError(Exception):
    """The logs are not one readable run."""


def parse_bindings(text: str) -> dict[str, dict[str, int]]:
    bindings: dict[str, dict[str, int]] = {}
    for line in text.splitlines():
        if not line.startswith("bound"):
            continue
        match = BOUND.match(line)
        if not match:
            raise LogError(f"unknown binding record: {line!r}")
        image = match.group("image").lower()
        if image in bindings:
            raise LogError(
                f"{image} is bound twice; this log mixes runs, so no count in it can be trusted"
            )
        bindings[image] = {
            key: int(match.group(key)) for key in ("hle", "host", "title", "missing")
        }
    if not bindings:
        raise LogError("no binding lines at all; the run did not get as far as loading images")
    return bindings


def diagnostics(lines: list[str]) -> list[str]:
    out = []
    for line in lines:
        parts = line.split()
        if len(parts) > 1 and parts[1] in ("ERROR", "WARN"):
            out.append(line)
    return out


def inventory_mentions(path: Path, lines: list[str]) -> list[tuple[str, str, int]]:
    """Count log lines that literally name each symbol. Nothing more.

    A mention is not a call and silence is not disuse -- most handlers
    never log their own name. The column is named ``literal_log_lines``
    so it cannot be quoted as anything else, and every row keeps
    ``contract=unverified``.
    """
    rows = []
    tokenized = [set(re.split(r"[^A-Za-z0-9_]+", line)) for line in lines]
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        if not reader.fieldnames or not {"library", "symbol"} <= set(reader.fieldnames):
            raise LogError("inventory needs at least library and symbol columns")
        for row in reader:
            symbol = row["symbol"]
            rows.append(
                (row["library"], symbol, sum(symbol in tokens for tokens in tokenized))
            )
    if not rows:
        raise LogError("inventory is empty")
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stdout", type=Path, required=True)
    parser.add_argument("--stderr", type=Path, required=True)
    parser.add_argument("--image", type=Path, help="your own title executable, read as data only")
    parser.add_argument("--expected-sha256", help="digest you expect for --image")
    parser.add_argument("--print-image-sha256", action="store_true")
    parser.add_argument("--inventory", type=Path, help="optional TSV with library and symbol columns")
    parser.add_argument("--allow-missing", action="store_true", help="do not fail on missing bindings")
    parser.add_argument(
        "--strict-shutdown",
        action="store_true",
        help="fail if the swap chain recreated its window",
    )
    args = parser.parse_args(argv)

    try:
        stdout = args.stdout.read_bytes()
        stderr = args.stderr.read_bytes()
        bindings = parse_bindings(stdout.decode("utf-8", "replace"))
        lines = ANSI.sub("", stderr.decode("utf-8", "replace")).splitlines()

        main_image = None
        if args.image:
            data = args.image.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if args.expected_sha256 and digest.lower() != args.expected_sha256.lower():
                raise LogError("the title on disk is not the one the expected digest names")
            main_image = args.image.name.lower()
            if main_image not in bindings:
                raise LogError(
                    f"{args.image.name} does not appear in the binding lines; "
                    "these logs belong to a different title or build"
                )
            print(f"image={'sha256:' + digest if args.print_image_sha256 else 'checked, digest not printed'}")
        elif args.expected_sha256:
            raise LogError("--expected-sha256 needs --image")

        print(f"stdout_sha256={hashlib.sha256(stdout).hexdigest()}")
        print(f"stderr_sha256={hashlib.sha256(stderr).hexdigest()}")
        for image in sorted(bindings):
            row = bindings[image]
            label = "main" if image == main_image else "image"
            print(
                f"{label} {image}: {row['hle']} hle, {row['host']} host, "
                f"{row['title']} title, {row['missing']} missing "
                f"(total {sum(row.values())})"
            )
        missing = sum(row["missing"] for row in bindings.values())
        print(f"images={len(bindings)} missing={missing}")
        print("binding counts are routing counts, not coverage; a registered handler may be a stub")

        for line in diagnostics(lines):
            print(f"diagnostic {line}")
        windows = sum("times between presents over " in line for line in lines)
        recreated = sum(RECREATED in line for line in lines)
        print(f"present_windows={windows}")
        print(f"window_recreations={recreated}")

        if args.inventory:
            for library, symbol, mentions in inventory_mentions(args.inventory, lines):
                print(f"{library} {symbol} literal_log_lines={mentions} contract=unverified")
    except (LogError, OSError) as error:
        print(f"log check could not read this as one run: {error}", file=sys.stderr)
        return 2

    failed = False
    if missing and not args.allow_missing:
        print(f"FAIL {missing} binding(s) missing", file=sys.stderr)
        failed = True
    if recreated and args.strict_shutdown:
        print(
            "FAIL the swap chain recreated its window; check stop.txt before "
            "calling this run a graceful shutdown",
            file=sys.stderr,
        )
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
