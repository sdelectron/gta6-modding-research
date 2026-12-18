# Synthetic fixtures for the reconciliation gate. No game data anywhere.
import os, sys, json, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import export_reconcile as er

def build(d, rows, files, marker=True, tail=b""):
    os.makedirs(os.path.join(d, "functions"), exist_ok=True)
    for addr, raw in files.items():
        open(os.path.join(d, "functions", addr + ".txt"), "wb").write(raw)
    data = er.HEADER + b"\n" + b"".join(r + b"\n" for r in rows) + tail
    open(os.path.join(d, "index.tsv"), "wb").write(data)
    if marker:
        json.dump(marker if isinstance(marker, dict) else
                  {"decompiled": 1, "failed": 1, "thunks_or_external_skipped": 0},
                  open(os.path.join(d, "decompile-all.json"), "w"))

def row(addr, length, failed=0):
    return f"{addr}\tF_{addr}\t16\t1\t0\t{length}\t{failed}".encode()

good = b"=== FUNCTION abc F_abc bytes=16 callers=1 data_refs=0\r\nCALLER x in y\r\nreturn 1;\r\n"
fail = b"=== FUNCTION def F_def bytes=16 callers=0 data_refs=0\r\nDECOMPILE_FAILED: timeout\r\n"
trunc = b"=== FUNCTION 111 F_111 bytes=16 callers=0 data_refs=0\r\nreturn some_"  # interrupted write

with tempfile.TemporaryDirectory() as d:
    # Astra's nine row checks, through the generalized module
    os.makedirs(os.path.join(d, "functions"))
    p = os.path.join(d, "functions", "abc.txt")
    def check(body, status, expect, extra=0, header=b"abc"):
        raw = b"=== FUNCTION " + header + b" Example\r\nCALLER item\r\n" + body
        open(p, "wb").write(raw)
        r = f"abc\tExample\t5\t1\t0\t{len(raw)+extra}\t{status}".encode()
        assert er.inspect_output(d, r) == (0xabc, expect), (body, expect)
    check(b"return;\r\n", 0, "present")
    check(b"DECOMPILE_FAILED: example\r\n", 1, "reported_failure")
    check(b"DECOMPILE_FAILED: example\r\n", 0, "flag_disagreement")  # the restart hazard
    check(b"return;\r\n", 1, "flag_disagreement")
    check(b"return;\r\n", 0, "length_mismatch", 1)
    check(b"return;\r\n", 0, "wrong_header", header=b"def")
    check(b" \r\n", 0, "incomplete")
    check(b"return;", 0, "incomplete")
    assert er.inspect_output(d, b"junk")[1] == "malformed_row"

with tempfile.TemporaryDirectory() as d:
    # Whole directory: good + honest failure count; truncated, duplicate,
    # missing, and flag-lying rows don't.
    files = {"abc": good, "def": fail, "111": trunc,
             "222": b"=== FUNCTION 222 F\r\nDECOMPILE_FAILED: x\r\n"}
    rows = [row("abc", len(good)), row("def", len(fail), 1),
            row("111", len(trunc)), row("222", len(files["222"]), 0),
            row("333", 10), row("abc", len(good))]
    build(d, rows, files, marker={"decompiled": 5, "failed": 1, "thunks_or_external_skipped": 0},
          tail=b"444\tpart")
    r = er.reconcile(d)
    assert r["completion_marker"] and r["complete_rows"] == 6, r
    assert r["partial_tail_bytes"] == 8
    assert r["counts"] == {"present": 1, "reported_failure": 1, "incomplete": 1,
                           "flag_disagreement": 1, "missing_or_invalid": 1, "duplicate": 1}, r["counts"]
    assert set(r["usable"]) == {0xdef}, r["usable"]  # duplicate poisons abc entirely
    assert r["discrepancy_rows"] == 4

with tempfile.TemporaryDirectory() as d:
    # Clean export agrees with its marker; missing marker means unfinished.
    build(d, [row("abc", len(good)), row("def", len(fail), 1)], {"abc": good, "def": fail})
    r = er.reconcile(d)
    assert r["marker_agrees"] is True and len(r["usable"]) == 2 and r["discrepancy_rows"] == 0, r
    os.remove(os.path.join(d, "decompile-all.json"))
    r = er.reconcile(d)
    assert r["completion_marker"] is False

# The indexer gate itself: unfinished export refuses coverage; discrepant
# rows never reach the ledger.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import sqlite3
import codeindex
with tempfile.TemporaryDirectory() as d:
    codeindex.EVIDENCE = d
    sha = "a" * 64
    ev = codeindex.evidence_dir(sha)
    files = {"abc": good, "def": fail, "111": trunc}
    rows = [row("abc", len(good)), row("def", len(fail), 1), row("111", len(trunc))]
    build(ev, rows, files, marker=False)
    c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE functions(file_id INT,address TEXT,name TEXT,bytes INT,chars INT,
      callers INT,data_refs INT,score INT,signals TEXT,decompiled INT,decompile_failed INT,
      PRIMARY KEY(file_id,address))""")
    res = codeindex.index_file(c, 1, sha)
    assert "error" in res and c.execute("SELECT COUNT(*) FROM functions").fetchone()[0] == 0, res
    json.dump({"decompiled": 2, "failed": 1, "thunks_or_external_skipped": 0},
              open(os.path.join(ev, "decompile-all.json"), "w"))
    res = codeindex.index_file(c, 1, sha)
    addrs = {r[0] for r in c.execute("SELECT address FROM functions")}
    assert addrs == {"abc", "def"}, (addrs, res)          # 111 truncated: not coverage
    assert res["reconciliation"]["discrepancies"]["incomplete"] == ["111"]
    assert c.execute("SELECT decompile_failed FROM functions WHERE address='def'").fetchone()[0] == 1

print("export reconciliation fixtures passed")
