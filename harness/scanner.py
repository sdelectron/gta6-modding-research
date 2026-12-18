# Phase 2 deterministic pass: every in-scope file read once for SHA-256, magic,
# 64 KiB windowed entropy and structural carving. Resumable: a file whose size
# and mtime still match the ledger is skipped, a changed file requeues.
# Reads files as data. Nothing is executed, loaded, or extracted-to-run.
import os, sys, json, struct, math, time, hashlib, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import traps
try:
    import numpy as np
except Exception:
    np = None

WIN = 65536
SIGS = {b"PK\x03\x04":"ZIP", b"\x7fELF":"ELF", b"MSCF":"CAB", b"7z\xbc\xaf\x27\x1c":"7z",
        b"Rar!":"RAR", b"#!":"shebang", b"\x28\xb5\x2f\xfd":"zstd", b"MZ":"MZ"}

def entropy_win(b):
    if not b: return 0.0
    if np is not None:
        c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype(float)
        p = c[c>0]/len(b); return float(-(p*np.log2(p)).sum())
    from collections import Counter
    n=len(b); return -sum((v/n)*math.log2(v/n) for v in Counter(b).values())

def entropy_windows(b):
    """All 64 KiB windows in a chunk in one bincount. Per-window calls made
    entropy, not the disk or Defender, the bottleneck."""
    n=len(b)//WIN
    out=[]
    if np is not None and n:
        a=np.frombuffer(b[:n*WIN],dtype=np.uint8).astype(np.int32).reshape(n,WIN)
        idx=(a + (np.arange(n,dtype=np.int32)*256)[:,None]).ravel()
        c=np.bincount(idx,minlength=n*256).reshape(n,256).astype(float)
        p=c/WIN
        with np.errstate(divide='ignore',invalid='ignore'):
            e=-np.nansum(np.where(p>0,p*np.log2(p),0),axis=1)
        out=[round(float(x),3) for x in e]
    tail=b[n*WIN:] if np is not None else b
    if np is None:
        for i in range(0,len(b),WIN):
            w=b[i:i+WIN]
            if len(w)>=4096: out.append(round(entropy_win(w),3))
    elif len(tail)>=4096:
        out.append(round(entropy_win(tail),3))
    return out

def valid_pe_at(buf, o):
    """The five structural checks. Raw MZ in compressed data is noise until
    all five hold."""
    try:
        if o+64 > len(buf): return None
        e, = struct.unpack_from("<I", buf, o+0x3C)
        if not (0x40 <= e <= 0x400) or o+e+24 > len(buf): return None
        if buf[o+e:o+e+4] != b"PE\0\0": return None
        machine, nsec = struct.unpack_from("<HH", buf, o+e+4)
        if machine not in (0x8664, 0x014C, 0xAA64) or not (1 <= nsec <= 32): return None
        optsize, = struct.unpack_from("<H", buf, o+e+20)
        magic, = struct.unpack_from("<H", buf, o+e+24)
        if magic not in (0x20B, 0x10B): return None
        names=[]
        soff=o+e+24+optsize
        for i in range(min(nsec,8)):
            if soff+i*40+8 <= len(buf):
                names.append(buf[soff+i*40:soff+i*40+8].rstrip(b"\0").decode("ascii","replace"))
        return {"offset":o,"e_lfanew":e,"machine":hex(machine),"sections":nsec,
                "opt_magic":hex(magic),"section_names":names}
    except Exception:
        return None

def valid_zip_at(buf, o):
    try:
        if o+30 > len(buf): return None
        method, = struct.unpack_from("<H", buf, o+8)
        nlen, elen = struct.unpack_from("<HH", buf, o+26)
        if method not in (0,8) or not (1 <= nlen <= 260) or o+30+nlen > len(buf): return None
        name = buf[o+30:o+30+nlen]
        if not all(32 <= b < 127 for b in name): return None
        return {"offset":o,"method":method,"name_len":nlen}
    except Exception:
        return None

# Generic magics only. Formats specific to your target go in audit.config.json
# as "extra_magics": [[magic, name], ...] — the ones we used described a build
# we don't distribute.
MAGICS=[(b"DXBC","DXBC shader"),(b"DXIL","DXIL"),
 (b"\x89PNG","PNG"),(b"\xff\xd8\xff","JPEG"),(b"DDS ","DDS"),(b"RIFF","RIFF"),
 (b"OggS","Ogg"),(b"MSCF","CAB"),(b"\x7fELF","ELF"),(b"SQLite","SQLite"),
 (b"PK\x03\x04","ZIP")]+[(m.encode("latin1"),n) for m,n in EXTRA_MAGICS]

def classify(head, size, ext):
    if size == 0: return "empty"
    if head[:2] == b"MZ":
        v = valid_pe_at(head, 0)
        if v: return "PE32+ x64" if v["machine"]=="0x8664" else f"PE {v['machine']}"
        return "MZ-noPE"
    for m, name in MAGICS:
        if head.startswith(m): return name
    if head[4:8] == b"ftyp": return "MP4"
    sample = head[:512]
    if sample and sum(1 for b in sample if b in (9,10,13) or 32<=b<127)/len(sample) > 0.95:
        return "text"
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"): return "text-UTF16"
    if head[:3] == b"\xef\xbb\xbf": return "text-BOM"
    return "unknown-binary"

def scan_file(path, deep=True):
    st = os.stat(path); size = st.st_size
    h = hashlib.sha256(); wins=[]; carves=[]; sig_carves=[]; sig_counts={}; head=b""; tail=b""
    off = 0; carry = b""
    with open(path,"rb") as f:
        while True:
            b = f.read(4*1024*1024)
            if not b: break
            if off == 0: head = b[:4096]
            h.update(b)
            if deep:
                wins.extend(entropy_windows(b))
                buf = carry + b; base = off - len(carry)
                for sig, name in SIGS.items():
                    if name == "shebang": continue  # only meaningful at offset 0, handled by classify
                    start = 0; cnt = 0
                    while True:
                        j = buf.find(sig, start)
                        if j < 0: break
                        start = j+1; cnt += 1
                        ao = base + j
                        if ao == 0: continue          # the file's own header
                        if len(carves) >= 40: continue
                        if name == "MZ":
                            v = valid_pe_at(buf, j)
                            if v: v["offset"]=ao; v["kind"]="PE"; carves.append(v)
                        elif name == "ZIP":
                            v = valid_zip_at(buf, j)
                            if v: v["offset"]=ao; v["kind"]="ZIP"; carves.append(v)
                        elif name in ("ELF","CAB","7z","RAR"):
                            sig_carves.append({"offset":ao,"kind":name,"note":"signature only, not structurally validated"}) if len(sig_carves)<40 else None
                    if cnt: sig_counts[name] = sig_counts.get(name,0)+cnt
                carry = buf[-1024:]
            tail = b[-65536:]; off += len(b)
    st2 = os.stat(path)
    changed = (st2.st_size != size or st2.st_mtime != st.st_mtime)
    wins_sorted = sorted(wins)
    def pct(p): return wins_sorted[min(len(wins_sorted)-1,int(p*len(wins_sorted)))] if wins_sorted else None
    ext = os.path.splitext(path)[1].lower() or "(none)"
    fmt = classify(head, size, ext)
    # trailing uniform padding, and a low-entropy island summary rather than every window
    trailing_zero = 0
    for b in reversed(tail):
        if b == 0: trailing_zero += 1
        else: break
    low = [i for i,w in enumerate(wins) if w < 6.5]
    rec = {"size":size,"mtime":st.st_mtime,"sha256":h.hexdigest().upper(),
      "magic":head[:8].hex(),"magic_ascii":"".join(chr(x) if 32<=x<127 else "." for x in head[:8]),
      "format":fmt,"ext":ext,"changed_during_scan":changed,
      "entropy":{"windows":len(wins),"min":wins_sorted[0] if wins else None,
        "p25":pct(.25),"median":pct(.5),"p75":pct(.75),"max":wins_sorted[-1] if wins else None,
        "first":wins[:4],"last":wins[-4:],
        "low_windows":len(low),"low_window_indexes":low[:20]},
      "sig_counts":sig_counts,"validated_carves":carves,"signature_only_carves":sig_carves,
      "trailing_zero_bytes_at_least":trailing_zero}
    if fmt.startswith("PE") or (size<=512*1024 and ext in (".lua",".ps1",".bat",".cmd",".ini",".txt",".json",".xml",".cfg",".fx",".hlsl")):
        try:
            t=traps.scan_file_strings(path)
            # Summary only in scan_json; payload excerpts stay operator-side.
            rec["traps"]={"summary":t["summary"],"strings_scanned":t["strings_scanned"],
                          "bytes_unscanned":t["bytes_unscanned"]}
        except Exception as e:
            rec["traps"]={"error":str(e)[:200]}
    if fmt == "DXBC shader" and size >= 32:
        rec["dxbc"] = dxbc(path, size, head)
    return rec

def dxbc(path, size, head):
    try:
        declared, nchunks = struct.unpack_from("<II", head, 24)
        offs = list(struct.unpack_from("<%dI"%min(nchunks,64), head, 32)) if nchunks else []
        chunks=[]
        with open(path,"rb") as f:
            for o in offs:
                if o+8 > size: chunks.append({"offset":o,"error":"out of bounds"}); continue
                f.seek(o); d=f.read(8)
                sz, = struct.unpack_from("<I", d, 4)
                chunks.append({"offset":o,"fourcc":d[:4].decode("ascii","replace"),"size":sz,
                               "fits": o+8+sz <= size})
        return {"declared_total_size":declared,"size_bytes":size,
                "trailing_bytes":size-declared,"chunks":chunks}
    except Exception as e:
        return {"error":str(e)}

def inventory(c, roots=None, limit=None, only_root=None, max_seconds=None, progress=True):
    t0=time.time(); n=done=skipped=err=0; byts=0
    todo=[]
    for label, root in (roots or ROOTS).items():
        if only_root and label != only_root: continue
        for dirpath, dirnames, filenames in os.walk(root):
            for fn in filenames:
                path=os.path.join(dirpath,fn)
                rel=os.path.relpath(path,root).lower()
                try: sz=os.path.getsize(path)
                except Exception: sz=0
                # code and scripts first, then archives, then the cache ocean
                pri = 3 if rel.startswith("cache"+os.sep) else (2 if sz>100*1024*1024 else 0)
                todo.append((pri,label,root,path))
    todo.sort(key=lambda x:(x[0],x[1],x[3]))
    if True:
        for _pri,label,root,path in todo:
            if True:
                fn=os.path.basename(path)
                ok, why = check_input_path(path)
                if not ok: continue
                n += 1
                if limit and done >= limit: return locals_summary(t0,n,done,skipped,err,byts)
                if max_seconds and time.time()-t0 > max_seconds: return locals_summary(t0,n,done,skipped,err,byts)
                try: st=os.stat(path)
                except Exception: err+=1; continue
                row=c.execute("SELECT size,mtime,sha256 FROM files WHERE path=?",(path,)).fetchone()
                if row and row[0]==st.st_size and abs((row[1] or 0)-st.st_mtime)<0.01 and row[2]:
                    skipped+=1; continue
                try:
                    r=scan_file(path)
                    if r["changed_during_scan"]: raise RuntimeError("changed during scan; requeue")
                    c.execute("""INSERT INTO files(root,rel,path,size,mtime,sha256,magic,format,ext,scan_json,scanned_at,scan_error)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)
                      ON CONFLICT(path) DO UPDATE SET size=excluded.size,mtime=excluded.mtime,sha256=excluded.sha256,
                      magic=excluded.magic,format=excluded.format,ext=excluded.ext,scan_json=excluded.scan_json,
                      scanned_at=excluded.scanned_at,scan_error=NULL,disposition='PENDING'""",
                      (label, os.path.relpath(path,root), path, r["size"], r["mtime"], r["sha256"],
                       r["magic"], r["format"], r["ext"], json.dumps(r), now()))
                    done+=1; byts+=r["size"]
                except Exception as e:
                    err+=1
                    c.execute("""INSERT INTO files(root,rel,path,size,mtime,ext,scan_error) VALUES(?,?,?,?,?,?,?)
                      ON CONFLICT(path) DO UPDATE SET scan_error=excluded.scan_error""",
                      (label, os.path.relpath(path,root), path, st.st_size, st.st_mtime,
                       os.path.splitext(fn)[1].lower(), str(e)[:300]))
                if done % 20 == 0:
                    c.commit()
                    if progress and done: print(f"scanned {done} skipped {skipped} err {err} {byts/1e9:.2f}GB {time.time()-t0:.0f}s",flush=True)
        c.commit()
    return locals_summary(t0,n,done,skipped,err,byts)

def locals_summary(t0,n,done,skipped,err,byts):
    dt=time.time()-t0
    return {"seen":n,"scanned":done,"skipped":skipped,"errors":err,"bytes":byts,
            "seconds":round(dt,1),"files_per_min":round(done/dt*60) if dt else None,
            "mb_per_s":round(byts/1e6/dt,1) if dt else None,"numpy":bool(np is not None)}

if __name__ == "__main__":
    import argparse
    a=argparse.ArgumentParser(); a.add_argument("--limit",type=int); a.add_argument("--root")
    a.add_argument("--max-seconds",type=int); x=a.parse_args()
    c=init_ledger()
    print(json.dumps(inventory(c,limit=x.limit,only_root=x.root,max_seconds=x.max_seconds),indent=1))
    print(json.dumps(closure(c),indent=1))
