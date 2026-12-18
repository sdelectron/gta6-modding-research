#!/usr/bin/env python3
"""Account for byte ranges without lying about the gaps.
Input TSV: start, length, kind (start may be decimal or 0x hex).
Refuses overlaps and unsorted duplicates, reports coverage by kind and
the unexplained remainder against a total you declare. The remainder is
the point: a report that only sums what it classified hides exactly the
bytes nobody looked at."""
import argparse,csv,collections,sys
def load(path):
    rows=[]
    with open(path,encoding="utf-8-sig") as f:
        for i,r in enumerate(csv.DictReader(f,delimiter="\t"),2):
            try: start=int(r["start"],0); length=int(r["length"]); kind=r["kind"].strip()
            except Exception as e: raise SystemExit(f"line {i}: bad row {r!r} ({e})")
            if length<=0 or not kind: raise SystemExit(f"line {i}: length must be >0 and kind named")
            rows.append((start,length,kind))
    return sorted(rows)
def account(rows,total=None):
    by=collections.Counter(); gaps=[]; last=None
    for start,length,kind in rows:
        if last is not None:
            if start<last: raise ValueError(f"overlap: range at {start:#x} starts before previous ends at {last:#x}")
            if start>last: gaps.append((last,start-last))
        by[kind]+=length; last=start+length
    covered=sum(by.values())
    return dict(by_kind=dict(sorted(by.items())),covered=covered,gaps=gaps,
                gap_bytes=sum(n for _,n in gaps),
                remainder=None if total is None else total-covered,
                span=None if not rows else (rows[0][0],last))
def main():
    a=argparse.ArgumentParser(); a.add_argument("tsv"); a.add_argument("--total",type=lambda x:int(x,0))
    a.add_argument("--require-complete",action="store_true"); x=a.parse_args()
    r=account(load(x.tsv),x.total)
    for k,v in r["by_kind"].items(): print(f"{k}\t{v}")
    print(f"covered\t{r['covered']}\ngaps\t{len(r['gaps'])}\tgap_bytes\t{r['gap_bytes']}")
    if r["remainder"] is not None: print(f"declared_total\t{x.total}\nremainder\t{r['remainder']}")
    if x.require_complete and (r["gap_bytes"] or r["remainder"]): sys.exit("not complete: gaps or remainder remain")
if __name__=="__main__": main()
