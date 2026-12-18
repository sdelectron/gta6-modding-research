#!/usr/bin/env python3
"""Reconcile two classifiers over the same inventory.
Each TSV has library, symbol, route. The original use was import routing:
a library-level policy said "host" while a symbol-level registry claimed
some of those symbols anyway, and both totals looked plausible alone.
This refuses different denominators, then names agreements, overrides
(same item, different route), and per-library override counts. It reads
tables you generate locally; it parses no binary and ships no inventory."""
import argparse,csv,collections,sys
def load(path):
    out={}
    with open(path,encoding="utf-8-sig") as f:
        r=csv.DictReader(f,delimiter="\t")
        if r.fieldnames!=["library","symbol","route"]: raise SystemExit(f"{path}: header must be library/symbol/route")
        for row in r:
            k=(row["library"].lower(),row["symbol"])
            if k in out or not all(row.values()): raise SystemExit(f"{path}: duplicate or empty {k}")
            out[k]=row["route"]
    if not out: raise SystemExit(f"{path}: empty inventory is not a pass")
    return out
def reconcile(a,b):
    if set(a)!=set(b):
        raise ValueError(f"different denominators: {len(a)} vs {len(b)}, "
                         f"{len(set(a)-set(b))} only in first, {len(set(b)-set(a))} only in second")
    diff=[(k,a[k],b[k]) for k in sorted(a) if a[k]!=b[k]]
    return dict(total=len(a),agree=len(a)-len(diff),diff=diff,
                transitions=collections.Counter((x,y) for _,x,y in diff),
                by_library=collections.Counter(k[0] for k,_,_ in diff))
def main():
    p=argparse.ArgumentParser(); p.add_argument("first"); p.add_argument("second")
    p.add_argument("--fail-on-difference",action="store_true"); x=p.parse_args()
    r=reconcile(load(x.first),load(x.second))
    print(f"total {r['total']} agree {r['agree']} differ {len(r['diff'])}")
    for (a,b),n in sorted(r["transitions"].items()): print(f"{a} -> {b}\t{n}")
    for (lib,sym),a,b in r["diff"]: print(f"{lib}\t{sym}\t{a}\t{b}")
    if x.fail_on_difference and r["diff"]: sys.exit(1)
if __name__=="__main__": main()
