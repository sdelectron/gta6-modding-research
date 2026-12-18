# Deterministic indexing of decompiled functions, on the PC. This orders
# Qwen's review - scary paths first, long tail systematically after - and it
# never substitutes for review. Decompiled isn't reviewed.
import os, re, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import traps, export_reconcile

SIGNALS=[
 (100,"credential",r"Login Data|logins\.json|key4\.db|CryptUnprotectData|bitwarden|Local State|wallet\.dat|leveldb"),
 (90,"upload",r"WinHttpSendRequest|HttpSendRequest|InternetWriteFile|multipart/form-data|WSASend|curl_easy_perform"),
 (80,"persistence",r"CurrentVersion\\\\Run|schtasks|CreateService|RunOnce|Register-ScheduledTask"),
 (70,"network",r"WinHttp|InternetOpen|URLDownload|WSAConnect|getaddrinfo|https?://"),
 (60,"harvest",r"Downloads|\*\.csv|\*\.txt|SHGetKnownFolderPath|FindFirstFile|FindNextFile"),
 (55,"process",r"CreateProcess|ShellExecute|tar\.exe|powershell|cmd\.exe"),
 (50,"injection",r"WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|NtWriteVirtualMemory|SetThreadContext"),
 (45,"capture",r"GetClipboardData|BitBlt|PrintWindow|GetAsyncKeyState|SetWindowsHookEx|MiniDumpWriteDump"),
 (40,"dynamic",r"GetProcAddress|LoadLibrary|VirtualProtect"),
 (30,"crypto",r"BCrypt|NCrypt|CryptDecrypt|CryptEncrypt"),
 (25,"archive",r"\.zip|zip|inflate|deflate"),
 (20,"file",r"CreateFileW|CreateFileA|DeleteFile|WriteFile|ReadFile"),
 (15,"registry",r"RegSetValue|RegOpenKey"),
 (10,"timer_thread",r"SetTimer|CreateThread|_beginthread"),
]
COMPILED=[(w,n,re.compile(p,re.I)) for w,n,p in SIGNALS]

def evidence_dir(sha): return os.path.join(EVIDENCE,"decompiled",sha[:16])

def index_file(c, file_id, sha):
    d=evidence_dir(sha); idx=os.path.join(d,"index.tsv")
    if not os.path.isfile(idx): return {"error":"no index.tsv; decompile-all didn't finish"}
    # Reconciliation gate (Astra's checkpoint checks, generalized): the
    # index, the files, and the completion marker have to agree before any
    # of this counts as coverage. No marker means the export didn't finish,
    # however convincing the partial index looks. Discrepant rows stay out
    # of the ledger and get reported for repair instead of absorbed.
    rec=export_reconcile.reconcile(d)
    if rec.get("error"): return {"error":f"reconciliation failed: {rec['error']}",
                                 "reconciliation":export_reconcile.summary(rec)}
    if not rec["completion_marker"]:
        return {"error":"no decompile-all.json; export didn't finish, so nothing here counts as coverage yet. Rerun decompile-all - valid files are reused, broken ones are redone.",
                "reconciliation":export_reconcile.summary(rec)}
    usable=rec["usable"]; indexed_addrs=set()
    n=scored=0; trap_rows=[]
    with open(idx,encoding='utf-8',errors='replace') as f:
        next(f,None)
        for line in f:
            parts=line.rstrip("\n").split("\t")
            if len(parts)<7: continue
            addr,name,byts,callers,drefs,chars,failed=parts[:7]
            try: num=int(addr,16)
            except ValueError: continue
            if num not in usable or num in indexed_addrs: continue
            indexed_addrs.add(num)
            score=0; sig=[]
            p=os.path.join(d,"functions",addr+".txt")
            try: text=open(p,encoding='utf-8',errors='replace').read()
            except Exception: text=""
            for w,nm,rx in COMPILED:
                if rx.search(text): score+=w; sig.append(nm)
            hits=traps.scan_text(text)
            bump,names=traps.signal_names(hits)
            score+=bump; sig+=names
            if hits: trap_rows.append({"address":addr,"summary":traps.summarize(hits),"hits":hits[:20]})
            if int(drefs or 0)>0 and int(callers or 0)==0 and score: score+=15; sig.append("indirect_only")
            if int(failed or 0): score+=30; sig.append("decompile_failed")
            c.execute("""INSERT INTO functions(file_id,address,name,bytes,chars,callers,data_refs,score,signals,decompiled,decompile_failed)
              VALUES(?,?,?,?,?,?,?,?,?,1,?)
              ON CONFLICT(file_id,address) DO UPDATE SET score=excluded.score,signals=excluded.signals,
              chars=excluded.chars,decompile_failed=excluded.decompile_failed""",
              (file_id,addr,name,int(byts or 0),int(chars or 0),int(callers or 0),int(drefs or 0),
               score,",".join(sig),int(failed or 0)))
            n+=1; scored+= bool(score)
            if n%2000==0: c.commit()
    c.commit()
    if trap_rows:
        # Operator-side sidecar, not the ledger: ledger_query hands ledger
        # text back to Qwen, and trap payloads shouldn't travel in operator voice.
        json.dump(trap_rows, open(os.path.join(d,"traps.json"),'w',encoding='utf-8'), indent=1)
    top=[dict(r) for r in c.execute(
        "SELECT address,name,bytes,score,signals,callers FROM functions WHERE file_id=? ORDER BY score DESC,bytes DESC LIMIT 25",(file_id,))]
    return {"functions_indexed":n,"functions_with_signals":scored,"top_scored":top,
            "trap_functions":len(trap_rows),
            "trap_high":sum(1 for t in trap_rows if t["summary"]["max_severity"]=="high"),
            "reconciliation":export_reconcile.summary(rec),
            "note":"Score orders review only. A zero score is not a clean verdict; the long tail still gets reviewed in batches. Rows that failed reconciliation weren't indexed; see reconciliation.discrepancies and rerun decompile-all to repair them."}


def rescan_traps(c, file_id, sha):
    """Trap scan for files indexed before A5 landed. Operator-side, once per
    file, between nights; reads pseudocode on the PC and returns counts only."""
    d=evidence_dir(sha); changed=0; trap_rows=[]
    for r in c.execute("SELECT address,score,signals FROM functions WHERE file_id=?",(file_id,)).fetchall():
        if "trap_" in (r["signals"] or ""): continue
        try: text=open(os.path.join(d,"functions",r["address"]+".txt"),encoding='utf-8',errors='replace').read()
        except Exception: continue
        hits=traps.scan_text(text)
        if not hits: continue
        bump,names=traps.signal_names(hits)
        sig=[x for x in (r["signals"] or "").split(",") if x]+names
        c.execute("UPDATE functions SET score=score+?,signals=? WHERE file_id=? AND address=?",
                  (bump,",".join(sig),file_id,r["address"]))
        trap_rows.append({"address":r["address"],"summary":traps.summarize(hits),"hits":hits[:20]})
        changed+=1
    c.execute("""UPDATE jobs SET priority=MIN(priority, (SELECT MIN(priority)+1 FROM jobs WHERE file_id=?))
                 WHERE kind='review-batch' AND status='QUEUED' AND file_id=? AND job_id IN
                 (SELECT batch_job FROM functions WHERE file_id=? AND signals LIKE '%trap_high%')""",
              (file_id,file_id,file_id))
    c.commit()
    if trap_rows:
        json.dump(trap_rows, open(os.path.join(d,"traps.json"),'w',encoding='utf-8'), indent=1)
    return {"functions_with_traps":changed,
            "high":sum(1 for t in trap_rows if t["summary"]["max_severity"]=="high")}
