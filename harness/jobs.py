# Job generation and packets. Packets carry verified type, size and hash from
# the ledger, so nobody has to trust anyone's memory of what a file is.
import os, sys, json, re, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import traps

# Named questions come from audit.config.json ("named_rules"): the questions
# that matter are specific to your target, and ours carried findings about a
# build we don't distribute, so they don't ship. "Audit this DLL" is never a
# job — write the falsifiable question per binary in your config.
NAMED = [(r["pattern"], r.get("priority",20), r.get("skill","native-pe"),
          r.get("depth","FULL_DECOMPILE"), r["question"]) for r in NAMED_RULES]
VENDOR_Q = ("Signed vendor DLL: verify Authenticode against the Windows trust store (digest, expected publisher, "
  "chain, revocation availability), then structural checks. it gets fully "
  "decompiled and reviewed in batches like everything else; a signature is provenance evidence, not closure.")
SCRIPT_Q = ("Read this source file in full. What does it run, download, write, or collect, and does anything "
  "leave the PC or persist? Encoded blobs, hidden windows and broad globs are findings; boring is the expected result.")
ARCHIVE_Q = ("Container: does a table of contents parse, do offsets tile the file, and are entries stored, "
  "compressed or encrypted? Judge byte accounting, validated carving hits and entropy against the cohort "
  "baseline in the packet. Encrypted without a legitimately available reader becomes a named residual "
  "with its byte count - never a cracking project, never CLEAN.")
COHORT_Q = ("Cache cohort: judge this template once. Does the format parse consistently, are the deterministic "
  "checks (validated carves, trailing bytes, magic) clean across the cohort, and which outliers deserve "
  "their own jobs? High entropy on compressed game data is what game data looks like.")

def classify_job(r):
    rel, fmt, ext = r["rel"], r["format"] or "", r["ext"] or ""
    for pat, pri, skill, depth, q in NAMED:
        if re.search(pat, rel, re.I): return ("named", pri, skill, depth, q)
    if fmt.startswith("PE"):
        return ("vendor-dll", 26, "native-pe", "IMPORTS_XREFS", VENDOR_Q)
    if ext in (".lua",".ps1",".bat",".cmd",".ini",".env",".txt",".json",".xml",".cfg",".fx",".hlsl") and r["size"]<=512*1024:
        return ("script", 18, "native-pe", "DATA", SCRIPT_Q)
    if fmt in OPAQUE_FORMATS or r["size"]>100*1024*1024:
        return ("archive", 40, "archives-cache", "CONTAINER", ARCHIVE_Q)
    if ext == ".zip": return ("archive", 19, "archives-cache", "CONTAINER",
        "List this zip through archive_list. Is every entry what it claims to be, and is there any executable or script inside?")
    if fmt == "DXBC shader": return None            # cohort + outliers
    if fmt in COHORT_FORMATS: return None
    return ("loose-file", 50, "archives-cache", "STRUCTURE",
            "Loose file that fits no cohort: does its format parse, do offsets and tables stay consistent, and is there unexplained slack, appended data, or a validated embedded executable?")

def generate(c):
    made=0
    rows=c.execute("SELECT * FROM files WHERE sha256 IS NOT NULL").fetchall()
    for r in rows:
        j=classify_job(r)
        if not j: continue
        kind,pri,skill,depth,q=j
        jid=f"J{r['id']:06d}-{kind}"
        if (r["format"] or "").startswith("PE") and kind!="outlier":
            depth="FULL_DECOMPILE"; q=FULL_PREFIX+q
        pri=pri*10
        cur=c.execute("""INSERT OR IGNORE INTO jobs(job_id,kind,skill,priority,file_id,question,status,created_at)
                         VALUES(?,?,?,?,?,?, 'QUEUED', ?)""",(jid,kind,skill,pri,r["id"],q,now()))
        c.execute("UPDATE jobs SET priority=? WHERE job_id=? AND status='QUEUED'",(pri,jid))
        made+=cur.rowcount
        c.execute("UPDATE jobs SET question=? WHERE job_id=? AND status='QUEUED'",(q,jid))
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"depth:{jid}",depth))
    # cohort jobs, one per format with real population
    for r in c.execute("SELECT format,COUNT(*) n FROM files WHERE sha256 IS NOT NULL GROUP BY format"):
        if r["format"].startswith("PE") or r["format"] in OPAQUE_FORMATS: continue  # every other format needs a cohort or small groups (PNG/text) would stay PENDING forever
        jid="COHORT-"+re.sub(r"[^A-Za-z0-9]+","-",r["format"]).strip("-")
        cur=c.execute("""INSERT OR IGNORE INTO jobs(job_id,kind,skill,priority,file_id,question,status,created_at)
                         VALUES(?,'cohort','archives-cache',450,NULL,?, 'QUEUED', ?)""",
                      (jid, COHORT_Q+f" Cohort format: {r['format']} ({r['n']} files).", now()))
        made+=cur.rowcount
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"depth:{jid}","DATA"))
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"cohort:{jid}",r["format"]))
    # outliers the deterministic pass already caught get their own jobs
    for r in rows:
        s=json.loads(r["scan_json"] or "{}")
        why=[]
        if s.get("validated_carves"): why.append(f"{len(s['validated_carves'])} validated carve hit(s)")
        d=s.get("dxbc") or {}
        if d.get("trailing_bytes"): why.append(f"{d['trailing_bytes']} trailing bytes past declared DXBC size")
        if not why: continue
        jid=f"J{r['id']:06d}-outlier"
        cur=c.execute("""INSERT OR IGNORE INTO jobs(job_id,kind,skill,priority,file_id,question,status,created_at)
                         VALUES(?,'outlier','archives-cache',160,?,?, 'QUEUED', ?)""",
            (jid,r["id"],"Deterministic outlier: "+"; ".join(why)+". Is this a real embedded executable or "
             "appended payload, or does structure explain it? A validated PE hidden in data is an urgent halt.",now()))
        made+=cur.rowcount
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"depth:{jid}","STRUCTURE"))
    c.commit(); return made

V2_INSTRUCTIONS=(
 "SCHEMA v2 for this batch: the usual verdict fields, schema_version 2, plus function_reviews "
 "and claims. function_reviews has exactly one record per batch address: {address, classification "
 "(ordinary|signal_explained|suspicious|inconclusive), behavior (one line, your words), "
 "sensitive_calls (import names or addresses this function really calls), strings_cited (defined "
 "strings it really references), proposed_name (one identifier or null; advisory only)}. "
 "Inconclusive is an honest answer and spawns a follow-up; it never sinks the batch. "
 "claims is a list of typed, machine-checkable claims, checked against the facts warehouse: "
 "{type:'calls',function,target} {type:'caller_count',function,count} "
 "{type:'string_present',value} {type:'string_referenced',function,value} "
 "{type:'reachable_from',root,target,direct:true only if you mean a direct path} "
 "{type:'capability',function,import,string}. sensitive_calls and strings_cited are checked the "
 "same way, so list only what a function really does - a mangled string comes back with the real "
 "value, an ungrounded claim blocks closure. Judgment stays in observations; the checker settles "
 "edges, refs and counts, not intent. Warehouse tools: callers_of, callees_of, path_to, "
 "refs_to_string, function_facts, labels_for (all take path). Labels carry provenance: asserted "
 "means a source said so, inferred means a model judged so. The code wins.")

def spawn_inconclusive(c, job, addresses):
    """Inconclusive functions get their own follow-up batch instead of sinking
    the batch or being silently absorbed into CLEAN. A follow-up that comes
    back inconclusive again parks as ESCALATED - two honest shrugs are a
    reviewer question, not a third identical retry."""
    if not addresses: return None
    is_followup=c.execute("SELECT 1 FROM meta WHERE k=?",(f"followup_of:{job['job_id']}",)).fetchone()
    n=c.execute("SELECT COUNT(*) FROM jobs WHERE job_id LIKE ?",(job["job_id"]+"-F%",)).fetchone()[0]
    jid=f"{job['job_id']}-F{n+1}"
    status="ESCALATED" if is_followup else "QUEUED"
    q=(f"Follow-up on {len(addresses)} function(s) Qwen couldn't classify in {job['job_id']}: "
       f"{', '.join(addresses)}. Read them in full, use callers_of/callees_of/path_to for context, "
       "and classify each one. Inconclusive again parks them for a reviewer, which is fine if honest.")
    c.execute("""INSERT OR IGNORE INTO jobs(job_id,kind,skill,priority,file_id,question,status,created_at,last_error)
                 VALUES(?,'review-batch','native-pe',?,?,?,?,?,?)""",
              (jid, job["priority"], job["file_id"], q, status, now(),
               "inconclusive twice; a reviewer should look" if is_followup else None))
    c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"depth:{jid}","FULL_DECOMPILE"))
    c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"followup_of:{jid}",job["job_id"]))
    for a in addresses:
        c.execute("UPDATE functions SET batch_job=?,reviewed=0 WHERE file_id=? AND address=?",
                  (jid, job["file_id"], a))
    c.commit()
    return {"followup_job":jid,"status":status,"functions":len(addresses)}

def cohort_stats(c, fmt):
    rows=c.execute("SELECT size,scan_json FROM files WHERE format=? AND sha256 IS NOT NULL",(fmt,)).fetchall()
    med=[json.loads(r["scan_json"] or "{}").get("entropy",{}).get("median") for r in rows]
    med=[m for m in med if m is not None]
    if not med: return {"format":fmt,"files":len(rows)}
    med.sort()
    return {"format":fmt,"files":len(rows),"entropy_median":med[len(med)//2],
            "entropy_iqr":[med[len(med)//4], med[3*len(med)//4]],
            "size_min":min(r["size"] for r in rows),"size_max":max(r["size"] for r in rows)}

def packet_for(c, job):
    depth=(c.execute("SELECT v FROM meta WHERE k=?",(f"depth:{job['job_id']}",)).fetchone() or ["STRUCTURE"])[0]
    p={"packet_id":job["job_id"],"kind":job["kind"],"question":job["question"],
       "required_depth":depth,"attempt":(job["attempt"] or 0)+1,"evidence":[]}
    if job["kind"]=="cohort":
        fmt=c.execute("SELECT v FROM meta WHERE k=?",(f"cohort:{job['job_id']}",)).fetchone()[0]
        st=cohort_stats(c, fmt)
        rows=c.execute("SELECT rel,size,sha256,scan_json FROM files WHERE format=? ORDER BY size DESC LIMIT 15",(fmt,)).fetchall()
        carves=c.execute("SELECT COUNT(*) FROM files WHERE format=? AND scan_json LIKE '%\"validated_carves\": [{%'",(fmt,)).fetchone()[0]
        dups=c.execute("SELECT COUNT(*),COUNT(DISTINCT sha256) FROM files WHERE format=?",(fmt,)).fetchone()
        p.update({"artifact_sha256":None,"verified_type":fmt,"container_outcome":None,
          "evidence":[{"id":"E1","what":"cohort statistics computed by the operator","data":st},
            {"id":"E2","what":"deduplication and deterministic checks",
             "data":{"files":dups[0],"unique_hashes":dups[1],"files_with_validated_carves":carves}},
            {"id":"E3","what":"largest members (outliers live here)",
             "data":[{"rel":r["rel"],"size":r["size"],"sha256":(r["sha256"] or "")[:16],
                      "entropy":json.loads(r["scan_json"] or "{}").get("entropy"),
                      "carves":json.loads(r["scan_json"] or "{}").get("validated_carves"),
                      "dxbc":json.loads(r["scan_json"] or "{}").get("dxbc")} for r in rows]}]})
        return p
    if job["kind"]=="review-batch":
        r=c.execute("SELECT * FROM files WHERE id=?",(job["file_id"],)).fetchone()
        fns=[dict(x) for x in c.execute(
            "SELECT address,name,bytes,chars,callers,data_refs,score,signals,decompile_failed FROM functions WHERE batch_job=? ORDER BY score DESC",
            (job["job_id"],))]
        p.update({"artifact_sha256":r["sha256"],"path":r["path"],"root":r["root"],"rel":r["rel"],
          "verified_type":r["format"],"size_bytes":r["size"],"container_outcome":None,
          "evidence":[{"id":"E1","what":"this batch, from the deterministic function index","data":fns},
                      {"id":"E2","what":"file cohort baseline","data":cohort_stats(c,r["format"])},
                      {"id":"E3","what":"pseudocode you read through read_decompiled","data":"pending"}],
          "addresses":[x["address"] for x in fns],
          "verdict_schema":2})
        # Class-only trap warning, computed from real rows only. This is the
        # order-sensitive spot: planted.begin() runs later in the driver, so
        # a calibration plant can't warn Qwen about itself.
        warning=traps.warning_from_signal_rows(fns)
        if warning: p["operator_warning"]=warning
        try:
            import claims as claimsmod
            kf=claimsmod.known_false(c, job["file_id"], p["addresses"])
            if kf:
                p["known_false_claims"]={"note":"Claims the facts warehouse already refuted for "
                    "these functions. Don't re-propose them; if the code seems to say otherwise, "
                    "say so in limitations and cite the address.","claims":kf}
        except Exception:
            pass
        p["verdict_instructions"]=V2_INSTRUCTIONS
        return p
    r=c.execute("SELECT * FROM files WHERE id=?",(job["file_id"],)).fetchone()
    s=json.loads(r["scan_json"] or "{}")
    outcome=None
    if job["kind"]=="archive":
        outcome="OPAQUE_RESIDUAL" if r["format"] in OPAQUE_FORMATS else None
    p.update({"artifact_sha256":r["sha256"],"path":r["path"],"root":r["root"],"rel":r["rel"],
      "verified_type":r["format"],"size_bytes":r["size"],"ext":r["ext"],
      "container_outcome":outcome,
      "evidence":[{"id":"E1","what":"deterministic scan (hash, magic, entropy windows, validated carves)",
                   "data":{k:s.get(k) for k in ("size","magic_ascii","format","entropy","sig_counts",
                           "validated_carves","signature_only_carves","trailing_zero_bytes_at_least","dxbc")}},
                  {"id":"E2","what":"cohort baseline for this format","data":cohort_stats(c, r["format"])},
                  {"id":"E3","what":"tool output you request through the runner (cite E3 for anything a command returned)",
                   "data":"pending your command requests"}]})
    return p

# --- Full depth: tiers are gone ---------------------------
# Every code-bearing file gets fully decompiled, signed vendor DLLs and the
# whole title included. Deterministic indexing then orders review so scary
# paths get read first and the long tail gets systematic batches afterward.
# The ledger tracks functions individually, because decompiled isn't reviewed
# and reviewed isn't understood.
FULL_PREFIX = ("FULL DEPTH, no tiers: run pe_metadata, authenticode where it applies, "
  "ghidra_analyze, then ghidra_decompile_all so every recovered function becomes local "
  "pseudocode evidence, indexed by signal score. Your verdict for THIS job covers "
  "decompilation completeness (functions recovered, failures, undefined executable bytes), "
  "structure and provenance, and what the top-scored functions suggest. It does not claim "
  "the code was reviewed - review batches do that, scary paths first. "
  "BUDGET DISCIPLINE: this job needs about four tools (pe_metadata, authenticode, ghidra_analyze, ghidra_decompile_all) and at most two spot reads of top-scored functions. Then emit the verdict. Do NOT walk call chains here; review batches read every function, and burning the budget here ends the job with no verdict. "
  "Named security questions those batches must answer: ")

def generate_review_batches(c, max_batches=400):
    made=0
    files=c.execute("""SELECT DISTINCT file_id FROM functions
                       WHERE reviewed=0 AND batch_job IS NULL""").fetchall()
    for (fid,) in files:
        f=c.execute("SELECT * FROM files WHERE id=?",(fid,)).fetchone()
        base=c.execute("SELECT MIN(priority) FROM jobs WHERE file_id=?",(fid,)).fetchone()[0] or 50
        rows=c.execute("""SELECT * FROM functions WHERE file_id=? AND reviewed=0 AND batch_job IS NULL
                          ORDER BY score DESC, bytes DESC""",(fid,)).fetchall()
        batch=[]; chars=0; idx=c.execute(
            "SELECT COUNT(*) FROM jobs WHERE kind='review-batch' AND file_id=?",(fid,)).fetchone()[0]
        def flush(batch, idx):
            if not batch: return 0
            jid=f"R{fid:06d}-{idx:04d}"
            top=max(r["score"] for r in batch)
            # scary first, right after its own decompile job; long tail later
            pri = base+1 if top>=40 else (base+5 if top>0 else 9000+base)
            q=(f"Review batch {idx} for {f['rel']}: {len(batch)} decompiled functions, "
               f"signal scores {min(r['score'] for r in batch)}-{top}. Read them through "
               "read_decompiled in ONE or two calls covering every address in the packet, then emit the verdict. Do not re-read functions one by one. Answer, for this batch only: does any function collect "
               "credentials or personal files, send anything off the PC, persist, download or "
               "load code, or hide behavior behind indirect or dynamic calls? Name the function "
               "and address for anything that does, and say plainly when a batch is ordinary "
               "compiled code. A high score is an ordering hint, not a finding; a zero score "
               "isn't a clean verdict until you've read it.")
            c.execute("""INSERT OR IGNORE INTO jobs(job_id,kind,skill,priority,file_id,question,status,created_at)
                         VALUES(?,'review-batch','native-pe',?,?,?, 'QUEUED', ?)""",
                      (jid,pri,fid,q,now()))
            c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",(f"depth:{jid}","FULL_DECOMPILE"))
            for r in batch:
                c.execute("UPDATE functions SET batch_job=? WHERE id=?",(jid,r["id"]))
            return 1
        for r in rows:
            if batch and (chars + (r["chars"] or 0) > 20000 or len(batch)>=15):  # v2 records: smaller batches
                made+=flush(batch,idx); idx+=1; batch=[]; chars=0
                if made>=max_batches: c.commit(); return made
            batch.append(r); chars+=r["chars"] or 0
        made+=flush(batch,idx)
    c.commit(); return made
