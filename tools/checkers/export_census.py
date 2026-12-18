#!/usr/bin/env python3
"""Check a folder of exported text files against its index.
Index TSV: name, chars, failed (0/1). Verifies every indexed file exists,
has the recorded size, ends in a newline, and carries a failure marker
exactly when the index says it failed; also flags unindexed files. Born
from auditing a very large decompiler export, but it reads no code and
works on any indexed export. Marker is configurable."""
import argparse,csv,hashlib,pathlib,sys
def census(index,root,marker="DECOMPILE_FAILED:",suffix=".txt"):
    root=pathlib.Path(root); rows=[]; problems=[]
    with open(index,encoding="utf-8-sig") as f: rows=list(csv.DictReader(f,delimiter="\t"))
    names=[r["name"] for r in rows]
    if len(names)!=len(set(names)): problems.append("duplicate names in index")
    for r in rows:
        p=root/(r["name"]+suffix)
        if not p.exists(): problems.append(f"missing {r['name']}"); continue
        b=p.read_bytes()
        if len(b)!=int(r["chars"]): problems.append(f"size {r['name']}: {len(b)} != {r['chars']}")
        if b and not b.endswith(b"\n"): problems.append(f"truncated? {r['name']} has no final newline")
        if (marker.encode() in b)!=(r["failed"]=="1"): problems.append(f"failure flag disagrees for {r['name']}")
    extra=sorted(p.name for p in root.glob("*"+suffix) if p.name[:-len(suffix)] not in set(names))
    problems += [f"unindexed {n}" for n in extra]
    return len(rows),problems
def main():
    a=argparse.ArgumentParser(); a.add_argument("index"); a.add_argument("root")
    a.add_argument("--marker",default="DECOMPILE_FAILED:"); a.add_argument("--suffix",default=".txt"); x=a.parse_args()
    n,p=census(x.index,x.root,x.marker,x.suffix); print(f"{n} indexed, {len(p)} problems")
    for i in p[:50]: print(i)
    sys.exit(1 if p else 0)
if __name__=="__main__": main()
