"""Offline structural comparison only. Does not run the target."""
from pathlib import Path
import hashlib, json, struct, sys, time
from collections import Counter
import audit_common as audit
import codeindex
from reading_quality import save

ROOT=Path(audit.AUDIT_ROOT)
TITLE=Path(sys.argv[1]) if len(sys.argv)>1 else None  # binary you supply

def original(path):
    if not audit.check_input_path(path)[0] or not audit.check_input_path(path.resolve())[0]:
        raise ValueError("outside scope")
    buf=path.read_bytes()
    def at(fmt,offset):
        return struct.unpack_from("<"+fmt,buf,offset)
    pe,=at("I",60)
    if buf[:2]!=b"MZ" or buf[pe:pe+4]!=b"PE\0\0" or at("H",pe+4)[0]!=0x8664:
        raise ValueError("Not PE x64")
    opt=pe+24
    if at("H",opt)[0]!=523 or at("I",opt+108)[0]<4:
        raise ValueError("Missing PE32+ directory")
    base,=at("Q",opt+24)
    rva,size=at("II",opt+112+3*8)
    first=opt+at("H",pe+20)[0]
    sections=[]
    records=set()
    invalid=0
    for i in range(at("H",pe+6)[0]):
        sec=first+i*40
        vs,va,length,pos=at("IIII",sec+8)
        if at("I",sec+36)[0]&0x20000000:
            sections.append((va,va+max(length,vs)))
        if va<=rva and rva+size<=va+length and size:
            offset=pos+rva-va
            if offset+size>len(buf) or size%12: raise ValueError("Incomplete exception table")
            for start,end,_ in struct.iter_unpack("<III",buf[offset:offset+size]):
                if start<end: records.add(start)
                else: invalid+=1
    starts={base+a for a in records if any(lo<=a<hi for lo,hi in sections)}
    return hashlib.sha256(buf).hexdigest().upper(),starts,dict(
        reference_starts=len(starts),excluded=len(records)-len(starts)+invalid,
        file_bytes=len(buf),reference="x64 exception records in executable sections")

def compare(path,expected=None):
    sha,starts,report=original(path)
    folder=Path(codeindex.evidence_dir(sha))
    index=folder/"index.tsv"
    recovered=set()
    failed=set()
    if index.exists():
        with index.open(encoding="utf-8-sig") as stream:
            next(stream,None)
            for line in stream:
                fields=line.rstrip("\r\n").split("\t")
                if len(fields)!=7: continue
                try: addr=int(fields[0],16)
                except ValueError: continue
                if fields[-1]=="0" and (folder/"functions"/(fields[0]+".txt")).is_file():
                    recovered.add(addr)
                else: failed.add(addr)
    report.update(checked=audit.now(),sha256=sha,
        matches_ledger=sha==expected if expected else None,
        indexed=index.exists(),successful_entries=len(recovered),failed_entries=len(failed),
        matched_starts=len(starts & recovered),unmatched_reference=len(starts-recovered),
        other_entries=len(recovered-starts),runtime_equivalence="unverified",
        limitations="Unwind ranges can include fragments and omit leaf functions. Counts measure overlap only.")
    return report

if __name__=="__main__":
    for path in [Path(a) for a in sys.argv[1:]]:
        report=compare(path)
        report.pop("sha256")
        print(path.name,report)
