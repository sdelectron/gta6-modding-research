#!/usr/bin/env python3
"""Snapshot the HLE registry from source, so a dropped handler shows up.

This reads ``crates/larp-hle/src/modules/mod.rs`` for registration order,
then each module's ``module()`` for the libraries it claims and the
symbols it registers -- ``hle_export!(Name)``, literal ``HleExport``
names, ordinal aliases, and names held in ``&str`` constants. Exports
that only appear inside an ``if`` are marked conditional, because the
default configuration does not install them: the wait-spin handlers and
the file-extent handlers are both real code that a default run never
registers, and a snapshot that flattens that distinction will disagree
with every binding log you compare it to.

Two modes, and the first is the one worth putting in CI:

* Source only (default). No title, no binary, nothing copyrighted. The
  TSV lists module, claimed libraries, symbol, and whether registration
  is conditional. Commit it, regenerate it in CI, and a handler that
  silently stops registering -- a module dropped from ``mod.rs``, an
  export lost in a refactor, a condition that grew -- becomes a diff
  someone has to explain instead of a user report three releases later.
* With ``--exe``, it also reads the normal imports of a title you
  supply and writes one route per import: the module that claims it, or
  ``unregistered``. Unregistered is not missing. Most such symbols come
  from the host or a companion library, and only a run can say which.
  Delay loads and late-bound calls are outside this denominator.

The parser is deliberately snapshot-shaped, not a Rust parser. It knows
the registration forms the tree uses today and refuses a module it
cannot read rather than skipping it, but a new registration idiom needs
a matching change here. That fragility is the honest cost of checking
source instead of asking the binary, and it's worth saying out loud in
any PR that proposes this: if the maintainers would rather have larp
itself print its registry, that version cannot drift, and this script
is then just the evidence that the idea is useful.

Symbol names here are interface names -- Windows and console API names
the registry itself spells out in source. The tool records no addresses,
no offsets, and no title digest.
"""

from __future__ import annotations

import argparse
import csv
import re
import struct
import sys
from pathlib import Path

MODULES = Path("crates/larp-hle/src/modules")


def module_body(text: str, module: str) -> str:
    start = text.find("fn module(")
    if start < 0:
        raise SystemExit(f"{module}: no fn module() found")
    end = text.find("\n}", start)
    if end < 0:
        raise SystemExit(f"{module}: fn module() never closes at column zero")
    return text[start:end]


def conditional_spans(body: str) -> list[tuple[int, int]]:
    """Character ranges that sit inside an ``if`` block in ``module()``."""
    spans = []
    for match in re.finditer(r"\bif\b[^{;]*\{", body):
        depth = 0
        for index in range(match.end() - 1, len(body)):
            if body[index] == "{":
                depth += 1
            elif body[index] == "}":
                depth -= 1
                if depth == 0:
                    spans.append((match.end(), index))
                    break
    return spans


def read_registry(source: Path) -> list[dict]:
    modules_dir = source / MODULES
    index = modules_dir / "mod.rs"
    if not index.exists():
        raise SystemExit(f"{index} does not exist; is this a larp checkout?")
    order = re.findall(r"^\s*(\w+)::module\(\),", index.read_bytes().decode("utf-8"), re.M)
    if not order:
        raise SystemExit("mod.rs registers no modules in a form this parser knows")

    registry = []
    for module in order:
        path = modules_dir / f"{module}.rs"
        if not path.exists():
            path = modules_dir / module / "mod.rs"
        if not path.exists():
            raise SystemExit(f"{module} is registered in mod.rs but has no source file")
        text = path.read_bytes().decode("utf-8")
        body = module_body(text, module)
        libraries = re.search(r"dlls:\s*&\[(.*?)\]", body, re.S)
        if not libraries:
            raise SystemExit(f"{module}: module() claims no libraries in a known form")
        dlls = re.findall(r'"([^"]+)"', libraries.group(1))
        spans = conditional_spans(body)

        found: dict[str, bool] = {}

        def record(symbol: str, position: int) -> None:
            conditional = any(start <= position < end for start, end in spans)
            # A symbol registered unconditionally anywhere is unconditional,
            # even if a conditional branch also names it.
            found[symbol] = found.get(symbol, True) and conditional

        for match in re.finditer(r"hle_export!\((\w+)\)", body):
            record(match.group(1), match.start())
        for match in re.finditer(r'HleExport\s*\{\s*name:\s*"([^"]+)"', body):
            record(match.group(1), match.start())
        for match in re.finditer(r'ordinal\("(#\d+)"', body):
            record(match.group(1), match.start())
        constants = dict(re.findall(r'const (\w+): &str = "([^"]+)"', text))
        for match in re.finditer(r"name:\s*(\w+),", body):
            if match.group(1) in constants:
                record(constants[match.group(1)], match.start())

        if not found:
            raise SystemExit(
                f"{module}: no exports recognized. Either the module changed "
                "idiom and this parser needs updating, or it registers nothing."
            )
        registry.append(
            {
                "module": module,
                "dlls": [d.lower() for d in dlls],
                "symbols": found,
            }
        )
    return registry


def claims(patterns: list[str], library: str) -> bool:
    return any(
        library.startswith(p[:-1]) if p.endswith("*") else library == p for p in patterns
    )


def route(registry: list[dict], library: str, symbol: str, include_conditional: bool) -> str:
    for entry in registry:  # registration order decides, as it does at runtime
        conditional = entry["symbols"].get(symbol)
        if conditional is None or (conditional and not include_conditional):
            continue
        if claims(entry["dlls"], library):
            return entry["module"]
    return "unregistered"


# --- minimal PE import reader: names only, no addresses kept -------------


def pe_imports(data: bytes) -> dict[str, list[str]]:
    if data[:2] != b"MZ":
        raise SystemExit("the supplied executable is not a PE file")
    pe = struct.unpack_from("<I", data, 60)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise SystemExit("the supplied executable has no PE signature")
    sections_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    is64 = struct.unpack_from("<H", data, optional)[0] == 0x20B
    directories = optional + (112 if is64 else 96)
    import_rva = struct.unpack_from("<I", data, directories + 8)[0]
    if not import_rva:
        return {}

    sections = []
    for i in range(sections_count):
        offset = optional + optional_size + i * 40
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, offset + 8)
        sections.append((vaddr, max(vsize, rawsize), rawptr))

    def to_offset(rva: int) -> int | None:
        for vaddr, size, rawptr in sections:
            if vaddr <= rva < vaddr + size:
                return rawptr + (rva - vaddr)
        return None

    def cstring(offset: int | None) -> str:
        if offset is None or offset >= len(data):
            return ""
        end = data.find(b"\0", offset)
        return data[offset : end if end != -1 else offset + 200].decode("ascii", "replace")

    result: dict[str, list[str]] = {}
    offset = to_offset(import_rva)
    if offset is None:
        raise SystemExit("the import directory does not map into the file")
    for _ in range(512):
        if offset + 20 > len(data):
            break
        original_first, _, _, name_rva, first = struct.unpack_from("<IIIII", data, offset)
        offset += 20
        if not (name_rva or original_first or first):
            break
        library = cstring(to_offset(name_rva)).lower()
        symbols = []
        thunk = to_offset(original_first or first) if (original_first or first) else None
        step, mask = (8, 1 << 63) if is64 else (4, 1 << 31)
        while thunk is not None and thunk + step <= len(data):
            value = int.from_bytes(data[thunk : thunk + step], "little")
            thunk += step
            if not value:
                break
            if value & mask:
                symbols.append(f"#{value & 0xFFFF}")
            else:
                name_at = to_offset(value & 0x7FFFFFFF)
                symbols.append(cstring(name_at + 2) if name_at is not None else "?")
        if library:
            result.setdefault(library, []).extend(symbols)
    return result


def write_tsv(path: Path, header: list[str], rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, required=True, help="larp checkout")
    parser.add_argument("--out", type=Path, required=True, help="registry snapshot TSV")
    parser.add_argument("--exe", type=Path, help="optional title you supply, read as data only")
    parser.add_argument("--routes-out", type=Path, help="route TSV for route_diff (needs --exe)")
    parser.add_argument(
        "--include-conditional",
        action="store_true",
        help="route as if the optional handlers were enabled",
    )
    args = parser.parse_args(argv)
    if bool(args.exe) != bool(args.routes_out):
        raise SystemExit("--exe and --routes-out go together")

    registry = read_registry(args.source)
    rows = []
    for entry in registry:
        for symbol, conditional in sorted(entry["symbols"].items()):
            rows.append(
                [
                    entry["module"],
                    ";".join(entry["dlls"]),
                    symbol,
                    "conditional" if conditional else "always",
                ]
            )
    write_tsv(args.out, ["module", "libraries", "symbol", "registration"], rows)
    conditional_count = sum(row[3] == "conditional" for row in rows)
    print(
        f"{len(registry)} modules, {len(rows)} registered symbols "
        f"({conditional_count} conditional) -> {args.out}"
    )
    for entry in registry:
        conditional = sum(entry["symbols"].values())
        suffix = f", {conditional} conditional" if conditional else ""
        print(f"  {entry['module']}: {len(entry['symbols'])} symbols{suffix}")

    if args.exe:
        imports = pe_imports(args.exe.read_bytes())
        routes = []
        seen = set()
        for library, symbols in sorted(imports.items()):
            for symbol in symbols:
                if (library, symbol) in seen:
                    continue
                seen.add((library, symbol))
                routes.append(
                    [library, symbol, route(registry, library, symbol, args.include_conditional)]
                )
        if not routes:
            raise SystemExit("the supplied executable has no normal imports")
        write_tsv(args.routes_out, ["library", "symbol", "route"], sorted(routes))
        claimed = sum(r[2] != "unregistered" for r in routes)
        print(
            f"{len(routes)} distinct normal imports from {len(imports)} libraries; "
            f"{claimed} claimed by the registry, {len(routes) - claimed} unregistered "
            f"-> {args.routes_out}"
        )
        print("unregistered is not missing: the host or a companion may provide it, and only a run can say")
    return 0


if __name__ == "__main__":
    sys.exit(main())
