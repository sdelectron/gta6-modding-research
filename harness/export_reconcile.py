# Post-export reconciliation: an export doesn't count as coverage until its
# index, its files, and its completion marker agree with each other.
#
# Credit where it's due: Astra (Codex) wrote the original checkpoint tool
# (2026-12-17) and
# flagged the hazard this guards against - AuditDecompileAll.java used to
# reuse any nonempty file with a fresh success flag, so a prior failure or
# an interrupted write could be counted as a successful decompilation on a
# restart. This module generalizes Astra's per-row checks from the title to
# any evidence directory, and codeindex.index_file runs it before indexing.
#
# What reconciliation proves: files exist, lengths match the index, headers
# name the right address, failure markers agree with failure flags, bodies
# aren't empty or truncated mid-line, addresses don't repeat. What it does
# NOT prove: that the pseudocode is a correct reading of the binary. That's
# review's job, with the claim checker behind it.
import os, sys, json, hashlib
from collections import Counter

USABLE = ("present", "reported_failure")
HEADER = b"address\tname\tbytes\tcallers\tdata_refs\tchars\tfailed"


def inspect_output(folder, row):
    """One index row against its file. Returns (address_int_or_None, category).
    Astra's checks, kept as written because they were right."""
    parts = row.split(b"\t")
    if len(parts) != 7 or parts[-1] not in (b"0", b"1"):
        return None, "malformed_row"
    addr = parts[0]
    try:
        number = int(addr, 16)
        length = int(parts[5])
        if not addr.isalnum():
            return None, "bad_address"
        with open(os.path.join(folder, "functions", addr.decode("ascii") + ".txt"), "rb") as fh:
            raw = fh.read()
    except (ValueError, OSError):
        return None, "missing_or_invalid"
    if len(raw) != length:
        return number, "length_mismatch"
    head, _, rest = raw.partition(b"\n")
    if not head.startswith(b"=== FUNCTION " + addr + b" "):
        return number, "wrong_header"
    while rest.startswith(b"CALLER "):
        rest = rest.partition(b"\n")[2]
    failed = rest.lstrip().startswith(b"DECOMPILE_FAILED:")
    if failed != (parts[-1] == b"1"):
        return number, "flag_disagreement"
    if failed:
        return number, "reported_failure"
    if not rest.strip() or not raw.endswith(b"\n"):
        return number, "incomplete"
    return number, "present"


def reconcile(folder):
    """Whole evidence directory. Read-only; returns counts, the usable
    addresses (present + honestly-reported failures), and every discrepancy
    category with a capped address sample. A missing decompile-all.json
    means the export didn't finish, and the result says so instead of
    treating a partial index as coverage."""
    idx = os.path.join(folder, "index.tsv")
    marker = os.path.join(folder, "decompile-all.json")
    out = {"folder": folder, "completion_marker": os.path.isfile(marker),
           "counts": {}, "usable": {}, "discrepancies": {}, "complete_rows": 0,
           "partial_tail_bytes": 0, "marker_counts": None, "marker_agrees": None}
    if not os.path.isfile(idx):
        out["error"] = "no index.tsv"
        return out
    with open(idx, "rb") as fh:
        data = fh.read()
    complete, _, tail = data.rpartition(b"\n")
    rows = complete.splitlines()
    out["partial_tail_bytes"] = len(tail)
    if not rows or rows[0].removeprefix(b"\xef\xbb\xbf") != HEADER:
        out["error"] = "index missing expected header"
        return out
    out["index_sha256"] = hashlib.sha256(complete + b"\n").hexdigest()
    counts = Counter()
    seen, usable, bad = set(), {}, {}
    for row in rows[1:]:
        num, cat = inspect_output(folder, row)
        if num is not None and num in seen:
            cat = "duplicate"
            usable.pop(num, None)   # neither copy gets to count
        if num is not None:
            seen.add(num)
        counts[cat] += 1
        if cat in USABLE and num is not None:
            usable[num] = cat
        elif cat not in USABLE:
            bad.setdefault(cat, [])
            if num is not None and len(bad[cat]) < 50:
                bad[cat].append(format(num, "x"))
    out["counts"] = dict(counts)
    out["complete_rows"] = len(rows) - 1
    out["usable"] = usable
    out["discrepancies"] = bad
    out["discrepancy_rows"] = sum(v for k, v in counts.items() if k not in USABLE)
    if out["completion_marker"]:
        try:
            m = json.load(open(marker, encoding="utf-8"))
            out["marker_counts"] = m
            # The marker's own arithmetic has to match what the files show.
            # present+reported_failure can legitimately be lower than the
            # marker only when discrepancies explain the difference.
            out["marker_agrees"] = (
                m.get("decompiled", -1) + m.get("failed", -1) == out["complete_rows"]
                and counts.get("present", 0) <= m.get("decompiled", -1)
                and counts.get("reported_failure", 0) <= m.get("failed", -1))
        except Exception as e:
            out["marker_agrees"] = False
            out["marker_error"] = str(e)
    return out


def summary(rec):
    """Counts-only view, safe to log or hand to a model. No pseudocode."""
    return {k: rec.get(k) for k in
            ("completion_marker", "complete_rows", "partial_tail_bytes", "counts",
             "discrepancy_rows", "discrepancies", "marker_counts", "marker_agrees",
             "index_sha256", "error") if rec.get(k) is not None} | \
           {"usable_entries": len(rec.get("usable") or {})}


if __name__ == "__main__":
    # python export_reconcile.py <evidence_dir>   (read-only, counts only)
    r = reconcile(sys.argv[1])
    print(json.dumps(summary(r), indent=2))
    sys.exit(0 if r["completion_marker"] and not r.get("error") else 2)
