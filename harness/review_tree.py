# the operator's local review tree. DECOMPILATION is the organizing principle (the operator,
# 2026-12-17): as soon as Qwen decompiles a binary, every recovered function
# appears here in full, neatly grouped by binary, whether or not a verdict
# exists yet. Review status is a visible tag, never a gate - nothing waits
# for review before the operator can read it, and unjudged code is labeled UNJUDGED.
#
# This lives ONLY on this PC under <audit_root>/review-tree. It is never in
# the council folder, never served to cloud agents, never uploaded. It is
# audit evidence organized for the owner's inspection, not a reconstructed
# source project: no renaming, no build system, nothing made to compile.
import os, sys, json, html, re, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import codeindex
from reading_display import Reader, FILTER, publish, same_build, work, database

TREE=os.path.join(AUDIT_ROOT,"review-tree")
SHARD_FUNCS=200   # title-scale pseudocode: ~200 functions/page keeps pages loadable
CSS="""body{font-family:system-ui,Segoe UI,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;line-height:1.5;background:#111;color:#ddd}
a{color:#7db8ff} pre{background:#1b1b1b;padding:1em;overflow:auto;font:14px/1.65 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;tab-size:4;border:1px solid #333}
.tag{padding:.1em .5em;border-radius:.3em;font-size:.8em;font-weight:700}
.UNJUDGED{background:#444;color:#fff}.CLEAN{background:#1d5c2e;color:#d8ffe0}.SUSPICIOUS{background:#7a1f1f;color:#ffd8d8}
.ESCALATED{background:#7a5a1f;color:#fff0d0}.FAILED{background:#5c1d5c;color:#f0d8ff}
.fn{border:1px solid #333;margin:1em 0;padding:.5em 1em} .meta{color:#999;font-size:.9em}
table{border-collapse:collapse} td,th{border:1px solid #333;padding:.3em .7em;text-align:left}"""
def esc(x): return html.escape(str(x if x is not None else ""))
def page(title, body):
    return f"<!doctype html><meta charset=utf-8><title>{esc(title)}</title><style>{CSS}</style><body>{body}</body>"
def slug(rel, fid): return re.sub(r"[^A-Za-z0-9._-]+","_",rel)+f"__{fid}"

def verdict_html(v, job, c, address=None):
    if not v: return "<p class=meta>No verdict yet. Qwen hasn't judged this function; see the evidence above.</p>"
    cmds=c.execute("SELECT command,accepted,reason,duration_s,input_sha_before,input_sha_after FROM command_log WHERE job_id=?",(job,)).fetchall()
    det="".join(f"<li>{esc(r['command'])}: {'ran' if r['accepted'] else 'REFUSED - '+esc(r['reason'])}"
                f"{' ('+str(r['duration_s'])+'s)' if r['duration_s'] else ''}"
                f"{'; input hash unchanged' if r['input_sha_before'] and r['input_sha_before']==r['input_sha_after'] else ''}</li>" for r in cmds)
    record=""
    rec=next((r for r in (v.get("function_reviews") or []) if r.get("address")==address),None)
    if rec:
        record=(f"<p><b>This function:</b> {esc(rec.get('classification'))} - {esc(rec.get('behavior'))}"
                f"{' · Qwen suggests <code>'+esc(rec.get('proposed_name'))+'</code> (advisory)' if rec.get('proposed_name') else ''}"
                f"<br><span class=meta>sensitive calls cited: {esc(', '.join(rec.get('sensitive_calls') or []) or 'none')}"
                f" · strings cited: {esc(', '.join(rec.get('strings_cited') or []) or 'none')}</span></p>")
        try:
            rows=c.execute("SELECT claim_type,outcome,claim_json FROM claim_checks WHERE job_id=?",(job,)).fetchall()
            mine=[r for r in rows if address and address in (r["claim_json"] or "")]
            if mine: record+="<p class=meta>Claim checks (derived from Ghidra's recovery): "+", ".join(f"{esc(r['claim_type'])} {esc(r['outcome'])}" for r in mine)+"</p>"
        except Exception: pass
    obs="".join(f"<li>{esc(o.get('claim'))} <span class=meta>[{esc(', '.join(o.get('evidence_ids') or []))}]</span></li>" for o in v.get("observations",[]))
    return record+f"""<h4>Qwen's verdict for batch {esc(job)}: {esc(v.get('verdict'))}</h4>
<p><b>Hypothesis:</b> {esc(v.get('hypothesis'))}<br><b>Result:</b> {esc(v.get('hypothesis_result'))}
 · <b>Depth:</b> {esc(v.get('achieved_depth'))} (required {esc(v.get('required_depth'))}) · attempt {esc(v.get('attempt'))}</p>
<p><b>Observations</b></p><ul>{obs}</ul>
<p><b>Counterevidence:</b> {esc(v.get('counterevidence'))}</p>
<p><b>Evidence cited:</b> {esc('; '.join(str(x) for x in v.get('evidence_refs') or []))}</p>
<p><b>Limitations:</b></p><ul>{''.join('<li>'+esc(x)+'</li>' for x in v.get('limitations') or [])}</ul>
<p><b>Deterministic checks around this job</b> (operator-side; the validator also confirmed the packet hash,
legal enums, and that every cited address actually appeared in evidence Qwen saw):</p><ul>{det or '<li>none logged</li>'}</ul>"""

def main():
    reader=Reader()
    c=database(); cl=closure(c)
    reviews={}
    for r in c.execute("SELECT job_id,verdict_json FROM reviews ORDER BY id"):
        try: reviews[r["job_id"]]=json.loads(r["verdict_json"])
        except Exception: pass
    escalated_jobs={r[0] for r in c.execute("SELECT job_id FROM jobs WHERE status='ESCALATED'")}
    os.makedirs(TREE,exist_ok=True)
    files=c.execute("""SELECT f.*,COUNT(fn.id) nf,SUM(fn.reviewed) nr,SUM(fn.decompile_failed) nfail
        FROM files f JOIN functions fn ON fn.file_id=f.id GROUP BY f.id ORDER BY f.root,f.rel""").fetchall()
    rows=[]; total_shards=0
    for f in files:
        d=os.path.join(TREE,slug(f["rel"],f["id"])); os.makedirs(d,exist_ok=True)
        fns=c.execute("SELECT * FROM functions WHERE file_id=? ORDER BY score DESC,bytes DESC",(f["id"],)).fetchall()
        matched = same_build(f)
        file_reviews=[(j,reviews[j]) for j in reviews if c.execute("SELECT 1 FROM jobs WHERE job_id=? AND file_id=? AND kind!='review-batch'",(j,f["id"])).fetchone()]
        shard_links=[]; entries=[]; start_ready=reader.ready
        for si in range(0,len(fns),SHARD_FUNCS):
            chunk=fns[si:si+SHARD_FUNCS]; n=si//SHARD_FUNCS; total_shards+=1
            parts=[f"<p><a href=index.html>&larr; {esc(f['rel'])}</a></p><h2>{esc(f['rel'])} - functions {si+1}-{si+len(chunk)} of {len(fns)}</h2><p class=meta>Ordered by signal score: scary paths first, long tail after. Score orders reading only; it isn't a finding.</p>"]
            for fn in chunk:
                v=reviews.get(fn["reviewed_job"]) if fn["reviewed"] else None
                if fn["decompile_failed"]: tag="FAILED"; label="DECOMPILE FAILED"
                elif fn["reviewed_job"] in escalated_jobs: tag="ESCALATED"; label="ESCALATED"
                elif v: tag=v.get("verdict") if v.get("verdict") in ("CLEAN","SUSPICIOUS") else "ESCALATED"; label=f"JUDGED: {v.get('verdict')}"
                else: tag="UNJUDGED"; label="UNJUDGED - decompiled, not yet reviewed"
                state, reading = reader.view(f,fn,matched)
                entries.append(f"""<li class=entry><a href="shard-{n:04d}.html#{esc(fn['address'])}">{esc(fn['name'])} · {esc(fn['address'])}</a> {esc(label)} · {esc(state)}</li>""")
                parts.append(f"""<div class=fn id="{esc(fn['address'])}"><h3>{esc(fn['name'])} <span class="tag {tag}">{esc(label)}</span></h3>
<p class=meta>address {esc(fn['address'])} · {fn['bytes']} bytes · callers {fn['callers']} · data refs {fn['data_refs']} · signal score {fn['score']} ({esc(fn['signals'] or 'none')}) · batch {esc(fn['batch_job'] or 'unassigned')}</p>
{reading}{verdict_html(v,fn['reviewed_job'],c,fn['address'])}</div>""")
            name=f"shard-{n:04d}.html"; publish(os.path.join(d,name),page(f["rel"],FILTER+"\n".join(parts)))
            judged=sum(1 for x in chunk if x["reviewed"])
            shard_links.append(f"<li><a href={name}>Functions {si+1}-{si+len(chunk)}</a> - scores {chunk[-1]['score']}-{chunk[0]['score']}, {judged}/{len(chunk)} judged</li>")
        fr="".join(f"<h3>File-level job {esc(j)}</h3>"+verdict_html(v,j,c) for j,v in file_reviews)
        body=f"""<p><a href=../index.html>&larr; all binaries</a></p><h1>{esc(f['rel'])}</h1>
<p class=meta>{esc(f['root'])} · {esc(f['format'])} · {f['size']:,} bytes · SHA-256 {esc(f['sha256'])} · disposition {esc(f['disposition'])}</p>
<p><b>{len(fns):,} functions decompiled</b> ({f['nfail'] or 0} failed) · <b>{f['nr'] or 0:,} judged</b> · {len(fns)-(f['nr'] or 0):,} still UNJUDGED and fully readable below.</p>
<p>{reader.ready-start_ready} two-pass notes · Build hash {"matched" if matched else "unconfirmed"} · Runtime unverified · <a href="README.md">Reading guide</a></p>
{fr}<h2>Functions</h2>{FILTER}<ul>{''.join(entries)}</ul><h3>Browse by page</h3><ul>{''.join(shard_links)}</ul>"""
        publish(os.path.join(d,"index.html"),page(f["rel"],body))
        with open(os.path.join(d,"README.md"),"w",encoding="utf8") as guide:
            guide.write(f"# {f['rel']}\n\nSHA-256 {f['sha256']}\n\nOpen [the function index](index.html) to search by original name or address. "
                        f"{reader.ready-start_ready} of {len(fns)} entries have annotated copies. "
                        "Qwen drafts notes and checks them in a second pass. Names, confidence and line references are estimates. "
                        "The source is preserved verbatim. Count all lines from 1. Runtime equivalence is unverified. Verdicts are independent.\n")
        rows.append(f"<tr><td><a href='{slug(f['rel'],f['id'])}/index.html'>{esc(f['root'])}\\{esc(f['rel'])}</a></td><td>{len(fns):,}</td><td>{f['nr'] or 0:,}</td><td>{len(fns)-(f['nr'] or 0):,}</td><td>{f['nfail'] or 0}</td><td>{esc(f['disposition'])}</td></tr>")
    # reviewed source/text files get their own pages too
    src_rows=[]
    for r in c.execute("SELECT j.job_id,f.rel,f.root,f.path FROM jobs j JOIN files f ON f.id=j.file_id WHERE j.kind='script' AND j.status='DONE'"):
        d=os.path.join(TREE,"source-files"); os.makedirs(d,exist_ok=True)
        try: text=open(r["path"],encoding="utf-8",errors="replace").read()[:512000]
        except Exception as e: text=f"(unreadable: {e})"
        name=re.sub(r"[^A-Za-z0-9._-]+","_",r["job_id"])+".html"
        open(os.path.join(d,name),"w",encoding="utf-8").write(page(r["rel"],
          f"<p><a href=../index.html>&larr; index</a></p><h1>{esc(r['root'])}\\{esc(r['rel'])}</h1>"
          +verdict_html(reviews.get(r["job_id"]),r["job_id"],c)+f"<pre>{esc(text)}</pre>"))
        src_rows.append(f"<li><a href='source-files/{name}'>{esc(r['root'])}\\{esc(r['rel'])}</a> - {esc((reviews.get(r['job_id']) or {}).get('verdict','?'))}</li>")
    esc_rows="".join(f"<li>{esc(r[0])} ({esc(r[1])}) {esc(r[2] or '')}</li>" for r in c.execute("SELECT job_id,kind,last_error FROM jobs WHERE status='ESCALATED' LIMIT 200"))
    res_rows="".join(f"<li>{esc(r[0])}: {esc(r[1])}, {(r[2] or 0)/1e9:.2f} GB - {esc(r[3])}</li>" for r in c.execute("SELECT scope,kind,extent_bytes,reason FROM residuals LIMIT 200"))
    pending=c.execute("SELECT COUNT(*) FROM files WHERE format LIKE 'PE%' AND id NOT IN (SELECT file_id FROM functions)").fetchone()[0]
    body=f"""<h1>Binary audit - decompiled code</h1>
<p>Updated {now()}. <b>Everything Qwen has decompiled is here in full, judged or not.</b> Decompilation puts a
binary in this tree; review doesn't gate it. Each function carries a tag so you can tell at a glance:
<span class="tag UNJUDGED">UNJUDGED</span> decompiled, nobody has assessed it yet ·
<span class="tag CLEAN">JUDGED</span> a verdict exists and sits beside the code ·
<span class="tag ESCALATED">ESCALATED</span> parked for a reviewer ·
<span class="tag FAILED">DECOMPILE FAILED</span> Ghidra couldn't recover it. Opaque/encrypted material is listed
at the bottom, because there's no code to show you and pretending otherwise would be worse.</p>
<h2>What "correct" means here, honestly</h2>
<p>A judged function means Qwen's verdict passed schema validation, and since 2026-12-17 its typed claims
(calls, caller counts, cited strings, reachability) were checked against a facts warehouse built from Ghidra's
recovery where that warehouse exists - the packet hash matched, the enums were legal, limitations weren't empty,
and every address it cited really appeared in evidence it saw. Graph checks are derived, not byte-verified, and
unchecked or inconclusive claims are labeled that way rather than counted as passes. It does <b>not</b> prove the pseudocode matches the original source - Ghidra's output is a
reconstruction, and it can be wrong about types, control flow, and inlined code. It also doesn't prove Qwen's
interpretation can't be wrong; a misread branch can produce confident, internally consistent prose. That's
exactly why the code sits beside every verdict: so you can check the reader, not just trust it.</p>
<p>This is audit evidence on your PC only. It isn't a reconstructed or compilable source project, it doesn't go
in the council folder, and cloud agents don't read it.</p>
<p><b>{cl['functions_decompiled']:,} functions decompiled</b> ({cl['functions_failed']:,} failed) ·
<b>{cl['functions_reviewed']:,} judged</b> · {pending} code-bearing files not decompiled yet ·
pages shard at {SHARD_FUNCS} functions so the title's tail stays loadable instead of becoming one giant file.</p>
<h2>Source fidelity and review</h2>
<p><b>{reader.exact} / {reader.total}</b> pseudocode blocks passed the byte comparison against saved evidence.
<b>{reader.ready} / {reader.total}</b> notes passed validation and a second Qwen review.</p>
<p>Suggested names and interpretations are separate from the original text. Runtime equivalence remains unverified.</p>
<h2>Binaries</h2>{FILTER}<table><tr><th>Binary</th><th>Decompiled</th><th>Judged</th><th>Unjudged</th><th>Failed</th><th>Disposition</th></tr>{''.join(rows) or '<tr><td>none decompiled yet</td></tr>'}</table>
<h2>Source and script files Qwen has read</h2><ul>{''.join(src_rows) or '<li>none yet</li>'}</ul>
<h2>Escalated (parked, not passed)</h2><ul>{esc_rows or '<li>nothing escalated</li>'}</ul>
<h2>Opaque and missing (no code exists to show)</h2><ul>{res_rows or '<li>none recorded yet</li>'}</ul>"""
    publish(os.path.join(TREE,"index.html"),page("Audit review tree",body))
    c.close()
    print(json.dumps({"tree":TREE,"binaries":len(files),"shards":total_shards,
      "functions":cl['functions_decompiled'],"judged":cl['functions_reviewed'],"source_files":len(src_rows)}))
if __name__=="__main__":
    if "--read-now" in sys.argv or "--readable" in sys.argv:
        try:
            work(manual="--read-now" in sys.argv)
        finally:
            main()
    else:
        main()
