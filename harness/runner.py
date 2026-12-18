# The whitelisted runner. Qwen sends {"command": name, "params": {...}} and
# nothing else: no shell strings, ever. This builds argv itself, validates
# every path, caps time and output, hashes inputs before and after, and logs
# every request including the ones it refuses. No command here can execute,
# load, or launch anything from the build.
import os, sys, json, re, struct, subprocess, time, zipfile, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import scanner, pe_meta

MAX_OUT = 42000          # characters handed back to the model per command
ADDR = re.compile(r"^(0x)?[0-9a-fA-F]{3,16}$")

class Refuse(Exception): pass

_ACTIVE_C=None   # run_request sets this, so queries use the caller's ledger

def _in(p, benign=False):
    ok, why = check_input_path(p, allow_benign=benign)
    if not ok: raise Refuse(why)
    return os.path.abspath(p)

def _ev(job, name):
    d = os.path.join(EVIDENCE, re.sub(r"[^A-Za-z0-9._-]", "_", job or "adhoc"))
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, re.sub(r"[^A-Za-z0-9._-]", "_", name))

def _clip(s):
    return s if len(s) <= MAX_OUT else s[:MAX_OUT] + f"\n[truncated: {len(s)} chars total; ask for a narrower function or range]"

def _ghidra_project(path, sha):
    d = os.path.join(AUDIT_ROOT, "ghidra-projects")
    os.makedirs(d, exist_ok=True)
    return d, "p_" + sha[:16]

def cmd_hash_file(p, job):
    f=_in(p["path"], p.get("_benign")); return {"sha256":sha256_file(f),"size":os.path.getsize(f)}, None

def cmd_pe_metadata(p, job):
    f=_in(p["path"], p.get("_benign"))
    return pe_meta.pe_metadata(f, strings=bool(p.get("strings", True))), None

def cmd_scan_file(p, job):
    f=_in(p["path"], p.get("_benign")); return scanner.scan_file(f), None

def cmd_format_probe(p, job):
    """Read-only header spike: what the first bytes declare, whether offsets
    look like a table of contents, and whether the tail is accounted for.
    It does not decrypt, decompress protected payloads, or guess keys."""
    f=_in(p["path"], p.get("_benign")); size=os.path.getsize(f)
    with open(f,"rb") as fh:
        head=fh.read(65536)
        fh.seek(max(0,size-65536)); tail=fh.read()
        probes={}
        for off in (0,0x200,0x1000,0x10000):
            if off < size:
                fh.seek(off); d=fh.read(64)
                probes[hex(off)]={"hex":d[:32].hex(),
                  "ascii":"".join(chr(b) if 32<=b<127 else "." for b in d[:32])}
    words=[struct.unpack_from("<I",head,i)[0] for i in range(0,min(64,len(head)-3),4)]
    qwords=[struct.unpack_from("<Q",head,i)[0] for i in range(0,min(64,len(head)-7),8)]
    def plaus(v): return [hex(x) for x in v if 0 < x <= size]
    # printable strings in the header only (entry names would show here)
    strs=[m.group().decode('ascii','ignore') for m in re.finditer(rb"[\x20-\x7e]{4,80}", head)][:60]
    return {"size":size,"magic_ascii":"".join(chr(b) if 32<=b<127 else "." for b in head[:8]),
      "header_hex_128":head[:128].hex(),"u32_fields":words,"u64_fields":qwords,
      "u32_values_that_fit_the_file":plaus(words),"u64_values_that_fit_the_file":plaus(qwords),
      "probes":probes,"header_strings":strs,
      "header_entropy":round(scanner.entropy_win(head),3),
      "tail_entropy":round(scanner.entropy_win(tail),3),
      "tail_trailing_zeros":len(tail)-len(tail.rstrip(b"\0")),
      "note":"A readable TOC shows entry names or many in-bounds offset/size pairs here. "
             "High header entropy with no strings means encrypted or compressed metadata: "
             "record a residual, do not attempt to open it."}, None

def cmd_archive_list(p, job):
    f=_in(p["path"], p.get("_benign"))
    if not zipfile.is_zipfile(f):
        return {"is_zip":False,"note":"Not a zip. Opaque containers have no legitimately available reader here; "
                "use format_probe + scan_file and record the interior honestly."}, None
    with zipfile.ZipFile(f) as z:
        return {"is_zip":True,"entries":[{"name":i.filename,"size":i.file_size,
                "compressed":i.compress_size,"method":i.compress_type,"crc":hex(i.CRC)}
                for i in z.infolist()[:500]]}, None

def cmd_dxbc_validate(p, job):
    f=_in(p["path"], p.get("_benign"))
    return scanner.dxbc(f, os.path.getsize(f), open(f,'rb').read(4096)), None

def cmd_read_text(p, job):
    f=_in(p["path"], p.get("_benign")); size=os.path.getsize(f)
    if size > 512*1024: raise Refuse(f"text read capped at 512 KiB; this file is {size} bytes")
    d=open(f,'rb').read()
    if b"\0" in d[:4096]: raise Refuse("that file is binary, not text. Use pe_metadata / ghidra_analyze.")
    return {"text":_clip(d.decode('utf-8','replace')),"size":size}, None

def cmd_capstone_disasm(p, job):
    f=_in(p["path"], p.get("_benign"))
    off=int(p["offset"]); n=min(int(p.get("length",256)), 4096)
    if off < 0 or off >= os.path.getsize(f): raise Refuse("offset outside the file")
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    with open(f,'rb') as fh: fh.seek(off); d=fh.read(n)
    md=Cs(CS_ARCH_X86, CS_MODE_64)
    lines=[f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md.disasm(d, int(p.get("va", off)))][:300]
    out=_ev(job, f"capstone-{off:x}.txt"); open(out,'w').write("\n".join(lines))
    return {"instructions":len(lines),"disassembly":_clip("\n".join(lines))}, out

GHIDRA_HEAP = "10G"   # headless launcher defaults to 2G, which starves a AAA title;
                      # 10G fits this 32 GB PC alongside Qwen's 48k profile

def _run_ghidra(args, timeout, job, tag):
    log=_ev(job, f"ghidra-{tag}.log")
    t0=time.time()
    env=dict(os.environ, GHIDRA_HEADLESS_MAXMEM=GHIDRA_HEAP)
    with open(log,'wb') as lf:
        try:
            # stdin closed: Ghidra's launch.bat pauses for a keypress on error
            # and would hang the job to its timeout (measured 2026-12-17).
            r=subprocess.run(["cmd.exe","/c",GHIDRA]+args, stdout=lf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, timeout=timeout, shell=False, env=env)
            code=r.returncode
        except subprocess.TimeoutExpired:
            return {"error":f"Ghidra timed out after {timeout}s. That is achieved depth NONE, not a pass. "
                             "Escalate with the file size, or ask for a longer budget in the next night window.",
                    "seconds":round(time.time()-t0,1)}, log
    return {"exit_code":code,"seconds":round(time.time()-t0,1),"log":log}, log

def _analysis_marker(projdir, proj):
    return os.path.join(projdir, proj+".analysis-complete.json")

def _set_aside_partial(projdir, proj):
    """A .rep folder alone proves nothing - a killed or timed-out analysis
    leaves one behind. Move it aside, clearly named, so the rerun does full
    analysis instead of reusing half a project with -noanalysis."""
    stamp=time.strftime("%Y%m%d-%H%M%S")
    moved=[]
    for suffix in (".rep", ".gpr", ".lock", ".lock~"):
        src=os.path.join(projdir, proj+suffix)
        if os.path.exists(src):
            dst=os.path.join(projdir, f"{proj}.partial-{stamp}{suffix}")
            os.replace(src, dst); moved.append(dst)
    return moved

def cmd_ghidra_analyze(p, job):
    f=_in(p["path"], p.get("_benign"))
    sha=sha256_file(f) if os.path.getsize(f)<=400*1024*1024 else hashlib.sha256(f.encode()).hexdigest().upper()
    projdir, proj=_ghidra_project(f, sha)
    out=_ev(job, "ghidra-summary.json")
    scripts=os.path.join(os.path.dirname(os.path.abspath(__file__)),"ghidra_scripts")
    # Reuse only a project we recorded as complete. Anything else is partial
    # until proven otherwise, whatever folders happen to exist.
    complete=(os.path.isdir(os.path.join(projdir, proj+".rep"))
              and os.path.isfile(_analysis_marker(projdir, proj)))
    moved=[] if complete else _set_aside_partial(projdir, proj)
    if os.path.isfile(out): os.remove(out)   # never let a stale summary pass for this run
    # Budget scales with size and treats the requested value as a floor: the
    # cookbook's flat 3600s is fine for a DLL and hopeless for a 120 MB title.
    size_mb=os.path.getsize(f)/(1024*1024)
    scaled=int(1800 + 120*size_mb)
    timeout=min(max(int(p.get("timeout_s", 3600)), scaled), 6*3600)
    args=[projdir, proj, "-scriptPath", scripts, "-max-cpu", "6"]
    args += (["-process", os.path.basename(f), "-noanalysis"] if complete else ["-import", f])
    args += ["-postScript","AuditSummary.java", out]
    res, log=_run_ghidra(args, timeout, job, "analyze")
    res["project_reused"]=complete; res["sha256"]=sha
    res["heap"]=GHIDRA_HEAP; res["timeout_s"]=timeout
    if moved: res["partial_project_set_aside"]=moved
    if os.path.isfile(out):
        res["summary"]=json.load(open(out))
        if res.get("exit_code")==0:
            with open(_analysis_marker(projdir, proj),"w") as fh:
                json.dump({"sha256":sha,"job":job,"seconds":res.get("seconds"),
                           "heap":GHIDRA_HEAP,"timeout_s":timeout,
                           "completed_at":time.strftime("%Y-%m-%dT%H:%M:%S")}, fh, indent=1)
    else:
        res["error"]=res.get("error","Ghidra produced no summary; read the log path in the command log and escalate")
    return res, out

def cmd_ghidra_decompile(p, job):
    f=_in(p["path"], p.get("_benign"))
    addrs=p.get("addresses") or []
    if not isinstance(addrs,list) or not addrs or len(addrs)>8:
        raise Refuse("addresses must be a list of 1-8 function addresses from the summary's call sites")
    for a in addrs:
        if not ADDR.match(str(a).strip()): raise Refuse(f"{a!r} is not an address")
    sha=sha256_file(f) if os.path.getsize(f)<=400*1024*1024 else hashlib.sha256(f.encode()).hexdigest().upper()
    projdir, proj=_ghidra_project(f, sha)
    if not os.path.isdir(os.path.join(projdir, proj+".rep")):
        raise Refuse("no Ghidra project yet. Run ghidra_analyze on this file first.")
    tag="-".join(str(a)[-6:] for a in addrs)[:60]
    out=_ev(job, f"decompiled-{tag}.txt")
    scripts=os.path.join(os.path.dirname(os.path.abspath(__file__)),"ghidra_scripts")
    res, log=_run_ghidra([projdir, proj, "-scriptPath", scripts, "-max-cpu","6",
        "-process", os.path.basename(f), "-noanalysis",
        "-postScript","AuditDecompile.java", out, ",".join(str(a) for a in addrs)],
        min(int(p.get("timeout_s",900)),3600), job, "decompile")
    if os.path.isfile(out):
        res["decompiled_local_only"]=_clip(open(out,errors='replace').read())
        res["reminder"]="This code stays on the PC. Describe behavior in your own words; cite addresses, do not paste code into the verdict."
    else:
        res["error"]=res.get("error","no decompiler output produced")
    return res, out

def cmd_ledger_query(p, job):
    c=db(); name=p.get("name")
    if name=="closure": return closure(c), None
    if name=="cohorts":
        return {"cohorts":[dict(r) for r in c.execute(
          "SELECT format,COUNT(*) n,SUM(size) bytes,MIN(size) min_size,MAX(size) max_size FROM files GROUP BY format ORDER BY n DESC")]}, None
    if name=="file":
        r=c.execute("SELECT id,root,rel,size,sha256,format,disposition,scan_json FROM files WHERE path=?",
                    (os.path.abspath(p["path"]),)).fetchone()
        return (dict(r) if r else {"error":"not in ledger yet"}), None
    if name=="outliers":
        fmt=p.get("format","")
        return {"rows":[dict(r) for r in c.execute(
          "SELECT rel,size,sha256,format FROM files WHERE format=? ORDER BY size DESC LIMIT 30",(fmt,))]}, None
    raise Refuse("ledger_query name must be closure, cohorts, file, or outliers. Free-form SQL is not on the whitelist.")


def cmd_authenticode(p, job):
    f=_in(p["path"], p.get("_benign"))
    script=os.path.join(os.path.dirname(os.path.abspath(__file__)),"sig.ps1")
    r=subprocess.run(["powershell","-NoProfile","-ExecutionPolicy","Bypass","-File",script,"-Path",f],
                     capture_output=True,text=True,timeout=120)
    try: return json.loads(r.stdout), None
    except Exception: return {"error":"signature check failed","detail":(r.stdout+r.stderr)[:500]}, None


def cmd_ghidra_decompile_all(p, job):
    """Full depth: every recovered function, then deterministic indexing so
    review goes scary-first instead of linear. Resumable - existing function
    files are kept, so a timed-out night doesn't start over."""
    import codeindex
    f=_in(p["path"], p.get("_benign"))
    sha=sha256_file(f) if os.path.getsize(f)<=400*1024*1024 else hashlib.sha256(f.encode()).hexdigest().upper()
    projdir, proj=_ghidra_project(f, sha)
    if not os.path.isdir(os.path.join(projdir, proj+".rep")):
        raise Refuse("no Ghidra project yet. Run ghidra_analyze on this file first.")
    outdir=codeindex.evidence_dir(sha); os.makedirs(outdir,exist_ok=True)
    scripts=os.path.join(os.path.dirname(os.path.abspath(__file__)),"ghidra_scripts")
    res, log=_run_ghidra([projdir, proj, "-scriptPath", scripts, "-max-cpu","6",
        "-process", os.path.basename(f), "-noanalysis",
        "-postScript","AuditDecompileAll.java", outdir],
        min(int(p.get("timeout_s",6*3600)),8*3600), job, "decompile-all")
    dj=os.path.join(outdir,"decompile-all.json")
    if os.path.isfile(dj): res.update(json.load(open(dj)))
    c=db()
    row=c.execute("SELECT id FROM files WHERE path=?",(f,)).fetchone()
    if row and os.path.isfile(os.path.join(outdir,"index.tsv")):
        res["index"]=codeindex.index_file(c,row[0],sha)
        # Facts warehouse pass over the saved project (-noanalysis, minutes).
        # A failure here shouldn't fail a decompile that otherwise worked.
        if os.environ.get("AUDIT_AUTO_FACTS","1")!="0":
            try:
                import facts as factsmod
                c.commit()
                res["facts"]=factsmod.backfill(f, heap="8G" if os.path.getsize(f)>50*1024*1024 else "4G")
            except Exception as e:
                res["facts"]={"error":f"facts pass failed, decompile stands: {e}"}
    res["evidence_dir"]=outdir
    res["reminder"]=("Pseudocode evidence stays on this PC. It isn't a source tree and it isn't "
                     "reviewed yet - review batches come next, scary paths first.")
    return res, outdir

def cmd_read_decompiled(p, job):
    """Paginated, receipted reads (ReVa's design, reimplemented). The tool
    owns the budget: it never silently clips, and the receipt names which
    addresses arrived in full so the driver can refuse closure over code
    Qwen never saw. Call again with next_offset to continue."""
    import codeindex
    f=_in(p["path"], p.get("_benign"))
    sha=sha256_file(f) if os.path.getsize(f)<=400*1024*1024 else hashlib.sha256(f.encode()).hexdigest().upper()
    addrs=p.get("addresses") or []
    if not isinstance(addrs,list) or not addrs or len(addrs)>40:
        raise Refuse("addresses must be a list of 1-40 function addresses from your batch")
    offset=max(0,int(p.get("offset",0))); budget=16000
    parts=[]; missing=[]; ranges=[]
    pos=0
    for a in addrs:
        if not ADDR.match(str(a).strip()): raise Refuse(f"{a!r} is not an address")
        fp=os.path.join(codeindex.evidence_dir(sha),"functions",str(a)+".txt")
        if os.path.isfile(fp):
            t=open(fp,encoding='utf-8',errors='replace').read()
            ranges.append((str(a),pos,pos+len(t))); parts.append(t); pos+=len(t)+2
        else: missing.append(str(a))
    full="\n\n".join(parts)
    chunk=full[offset:offset+budget]
    end=offset+len(chunk)
    complete=[a for a,s,e in ranges if s>=offset and e<=end]
    partial=[a for a,s,e in ranges if s<end and e>offset and a not in complete]
    nxt=end if end<len(full) else None
    return {"functions":len(parts),"missing":missing,
            "decompiled_local_only":chunk,
            "receipt":{"offset":offset,"delivered_chars":len(chunk),"total_chars":len(full),
                       "complete_addresses":complete,"partial_addresses":partial,
                       "next_offset":nxt,
                       "note":("MORE REMAINS: call read_decompiled again with the same addresses and "
                               f"offset={nxt} before any verdict." if nxt else "All requested code delivered.")},
            "reminder":"Describe behavior in your own words and cite addresses; don't paste code into the verdict."}, None

def cmd_typepatch_structs(p, job):
    """Struct labels from a TypePatch sidecar, if the operator has enriched
    this binary. Advisory only: the original pseudocode stays authoritative,
    because TypePatch occasionally mistypes a signature (measured 2026-12-17:
    92 raw offset derefs -> 2, but one float parameter became a struct*).
    Never let a struct label override what the code in front of you says."""
    f=_in(p["path"], p.get("_benign"))
    sha=sha256_file(f) if os.path.getsize(f)<=400*1024*1024 else hashlib.sha256(f.encode()).hexdigest().upper()
    plan_path=os.path.join(AUDIT_ROOT,"typepatch",sha[:16],"plan.json")
    if not os.path.isfile(plan_path):
        return {"available":False,
                "note":"No TypePatch sidecar for this binary yet. That's an operator enrichment step, not a blocker: review the original pseudocode and say in limitations that types were unrecovered if it mattered."}, None
    plan=json.load(open(plan_path,encoding='utf-8',errors='replace'))
    structs=plan.get("structs") or plan.get("global_structs") or []
    requested = p.get("addresses", [])
    if not isinstance(requested, list) or not requested or any(
        not isinstance(a,str) or not re.fullmatch(r"(?:0[xX])?[a-fA-F0-9]{1,16}",a) for a in requested):
        return {"available":False,"note":"Provide a list of exact function addresses for TypePatch labels."}, None
    targets={int(a,16) for a in requested}
    def relevant(s):
        for key in s.get("source_bases",[]) or []:
            token=str(key).partition(":")[0]
            if re.fullmatch(r"(?:0[xX])?[a-fA-F0-9]{1,16}",token) and int(token,16) in targets:
                return True
        return False
    matches=[s for s in structs if relevant(s)]
    picked=matches[:40]
    return {"available":True,"structs_total":len(structs),"structs_returned":len(picked),
            "structs":picked,"matched":len(matches),"truncated":len(matches)>len(picked),
            "warning":"Advisory labels from a 1.7B model. Offsets were restricted to observed accesses, but exact scalar types are ~2/3 right and cross-function merges are weak. The pseudocode wins every disagreement."}, None

# --- Facts warehouse queries (A2). Read-only, typed, bounded. Qwen doesn't
# load facts or add labels here; proposed names travel in the verdict, where
# the operator turns accepted ones into inferred labels.
def _file_id(p):
    f=_in(p["path"], p.get("_benign"))
    c=_ACTIVE_C or db()
    row=c.execute("SELECT id FROM files WHERE path=?", (f,)).fetchone()
    if not row: raise Refuse("that file isn't in the ledger yet, so it has no facts")
    return c, row[0]

def _bounded(p, key, default, cap):
    try: return max(1, min(int(p.get(key, default)), cap))
    except Exception: raise Refuse(f"{key} must be an integer")

def _addr_param(p, key="address"):
    a=str(p.get(key) or "").strip()
    if not ADDR.match(a): raise Refuse(f"{key} must be a function address like 1400010f0")
    return a[:64]

def cmd_callers_of(p, job):
    import facts
    c,fid=_file_id(p)
    t=str(p.get("target") or "").strip()
    if not t or len(t)>200: raise Refuse("target must be a function address or an import name")
    return facts.callers_of(c, fid, t, limit=_bounded(p,"limit",50,100)), None

def cmd_callees_of(p, job):
    import facts
    c,fid=_file_id(p)
    return facts.callees_of(c, fid, _addr_param(p), limit=_bounded(p,"limit",100,200)), None

def cmd_path_to(p, job):
    import facts
    c,fid=_file_id(p)
    sink=str(p.get("sink") or "").strip()
    if not sink or len(sink)>200: raise Refuse("sink must be a function address or an import name")
    start=_addr_param(p,"start") if p.get("start") else None
    return facts.path_to(c, fid, sink, start=start,
                         include_function_ptrs=bool(p.get("include_function_ptrs"))), None

def cmd_refs_to_string(p, job):
    import facts
    c,fid=_file_id(p)
    q=str(p.get("query") or "")
    if not q or len(q)>200: raise Refuse("query must be a short string to search for")
    return facts.refs_to_string(c, fid, q, limit=_bounded(p,"limit",10,20)), None

def cmd_function_facts(p, job):
    import facts
    c,fid=_file_id(p)
    return facts.function_facts(c, fid, _addr_param(p)), None

def cmd_labels_for(p, job):
    import facts
    c,fid=_file_id(p)
    kind=p.get("kind")
    if kind is not None and kind not in facts.SUBJECT_KINDS:
        raise Refuse(f"kind must be one of {facts.SUBJECT_KINDS}")
    return facts.labels_for(c, fid, subject_kind=kind,
                            address=(_addr_param(p) if p.get("address") else None),
                            limit=_bounded(p,"limit",50,100)), None

WHITELIST={"hash_file":cmd_hash_file,"pe_metadata":cmd_pe_metadata,"scan_file":cmd_scan_file,
  "format_probe":cmd_format_probe,"archive_list":cmd_archive_list,"dxbc_validate":cmd_dxbc_validate,
  "read_text":cmd_read_text,"capstone_disasm":cmd_capstone_disasm,"ghidra_analyze":cmd_ghidra_analyze,
  "ghidra_decompile":cmd_ghidra_decompile,"ledger_query":cmd_ledger_query,"authenticode":cmd_authenticode,
  "ghidra_decompile_all":cmd_ghidra_decompile_all,"read_decompiled":cmd_read_decompiled,
  "typepatch_structs":cmd_typepatch_structs,"callers_of":cmd_callers_of,
  "callees_of":cmd_callees_of,"path_to":cmd_path_to,"refs_to_string":cmd_refs_to_string,
  "function_facts":cmd_function_facts,"labels_for":cmd_labels_for}

def run_request(req, requester="qwen", job=None, c=None):
    global _ACTIVE_C
    c = c or init_ledger(); _ACTIVE_C=c
    if not isinstance(req, dict) or set(req) - {"command","params","why"}:
        req = {"command":(req or {}).get("command") if isinstance(req,dict) else None,
               "params":(req or {}).get("params",{}) if isinstance(req,dict) else {}}
    name=req.get("command"); params=req.get("params") or {}
    # _benign is operator-only; a model cannot grant itself a wider root
    if requester == "qwen": params.pop("_benign", None)
    t0=time.time(); before=after=None; out=None; code=None
    try:
        if name not in WHITELIST:
            raise Refuse(f"{name!r} is not on the whitelist. Allowed: {sorted(WHITELIST)}. "
                         "If your question needs something else, escalate and name it.")
        if not isinstance(params, dict): raise Refuse("params must be an object")
        for k,v in params.items():
            if isinstance(v,str) and any(x in v for x in ("&&","||",";","|","`","$(","\n")) and k not in ("why","query"):  # query only reaches a parameterized LIKE, never a shell
                raise Refuse(f"param {k} looks like a shell string. Send typed values only.")
        p=params.get("path")
        if p and os.path.isfile(str(p)) and os.path.getsize(str(p))<=400*1024*1024:
            ok,_=check_input_path(p, allow_benign=bool(params.get("_benign")))
            if ok: before=sha256_file(p)
        result, out = WHITELIST[name](params, job)
        if before: after=sha256_file(params["path"])
        if before and after and before!=after:
            result={"URGENT":"input file changed during the command","before":before,"after":after}
        accepted, reason = 1, ""
        code = result.get("exit_code") if isinstance(result,dict) else None
    except Refuse as e:
        result, accepted, reason = {"refused":str(e)}, 0, str(e)
    except Exception as e:
        result, accepted, reason = {"error":f"{type(e).__name__}: {e}"}, 1, str(e)
    c.execute("""INSERT INTO command_log(ts,requester,job_id,command,params_json,accepted,reason,
      exit_code,duration_s,output_path,input_sha_before,input_sha_after) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
      (now(),requester,job,str(name),json.dumps(params)[:2000],accepted,reason[:500],code,
       round(time.time()-t0,2),out,before,after))
    c.commit()
    return result
