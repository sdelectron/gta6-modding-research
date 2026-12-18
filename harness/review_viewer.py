# Live review viewer. The ledger (read-only) is the index, evidence files are
# read one at a time on demand, and nothing is pre-built, so verdicts appear as
# soon as the queue writes them. Decompilation puts a function here; review
# never gates it, status is a tag. Binds localhost by default (AUDIT_VIEWER_BINDS
# to add an address, e.g. your Tailscale IP). It serves decompiled code from
# your own audit root — never expose it publicly.
import os, re, json, html, sqlite3, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote

import sys; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from audit_common import AUDIT_ROOT as ROOT, CONFIG
LEDGER = os.path.join(ROOT, "ledger.sqlite")
RECHECK = CONFIG.get("recheck_dir",os.path.join(ROOT,"recheck"))
PORT = 8767
BINDS = os.environ.get("AUDIT_VIEWER_BINDS","127.0.0.1").split(",")
PAGE = 100
SIGNALS = ["credential","upload","persistence","network","harvest","process",
           "injection","capture","dynamic","crypto","archive","file",
           "registry","timer_thread","decompile_failed"]

CSS = """body{font-family:system-ui,Segoe UI,sans-serif;max-width:1150px;margin:1.2em auto;padding:0 .8em;line-height:1.5;background:#111;color:#ddd}
a{color:#7db8ff;text-decoration:none}a:hover{text-decoration:underline}
pre{background:#1b1b1b;padding:1em;overflow:auto;font:13.5px/1.6 Consolas,ui-monospace,monospace;white-space:pre;tab-size:4;border:1px solid #333;border-radius:6px}
.tag{padding:.08em .5em;border-radius:.3em;font-size:.78em;font-weight:700;white-space:nowrap}
.UNJUDGED{background:#444;color:#fff}.CLEAN{background:#1d5c2e;color:#d8ffe0}
.SUSPICIOUS{background:#7a1f1f;color:#ffd8d8}.ESCALATED{background:#7a5a1f;color:#fff0d0}
.FAILED{background:#5c1d5c;color:#f0d8ff}.CANDIDATE{background:#14505c;color:#d0f4ff}
.meta{color:#999;font-size:.9em}.card{border:1px solid #333;border-radius:8px;padding:.6em 1em;margin:.7em 0;background:#161616}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #2a2a2a;padding:.35em .6em;text-align:left;vertical-align:top}
input,select,button{background:#1b1b1b;color:#ddd;border:1px solid #444;border-radius:6px;padding:.45em .6em;font-size:1em}
form{display:flex;gap:.4em;flex-wrap:wrap;margin:.8em 0}form input[name=q]{flex:1 1 220px}
code{color:#e8c07d}.warn{border-left:4px solid #14505c;padding-left:.8em}
@media(max-width:640px){.hide{display:none}pre{font-size:12px}}"""

def esc(x): return html.escape(str(x if x is not None else ""))
def page(title, body):
    return (f"<!doctype html><html><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)}</title><style>{CSS}</style></head><body>{body}</body></html>")

def db():
    c = sqlite3.connect(f"file:{LEDGER}?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def candidates():
    """the retry pass results, read fresh so the list grows as the task runs."""
    out = {}
    try:
        for line in open(os.path.join(RECHECK, "results.tsv"), encoding="utf-8"):
            p = line.strip().split("\t")
            if len(p) >= 2: out[p[0]] = p[1]
    except OSError: pass
    return out

_cache = {}
def home_data():
    if time.time() - _cache.get("t", 0) < 20: return _cache["v"]
    c = db()
    files = [dict(r) for r in c.execute(
        """SELECT f.id,f.root,f.rel,f.size,substr(f.sha256,1,16) sha,COUNT(fn.id) nf,
           COALESCE(SUM(fn.reviewed),0) nr,COALESCE(SUM(fn.decompile_failed),0) nfail
           FROM files f JOIN functions fn ON fn.file_id=f.id GROUP BY f.id ORDER BY nf DESC""")]
    c.close(); _cache.update(t=time.time(), v=files); return files

def verdict_map(c):
    return {r["job_id"]: r["verdict"] for r in c.execute("SELECT job_id,verdict FROM reviews")}

def tag_of(fn, vmap, esc_jobs):
    if fn["decompile_failed"]: return "FAILED", "DECOMPILE FAILED"
    if fn["reviewed_job"] in esc_jobs or fn["batch_job"] in esc_jobs:
        return "ESCALATED", "ESCALATED"
    v = vmap.get(fn["reviewed_job"]) if fn["reviewed"] else None
    if v: return (v if v in ("CLEAN","SUSPICIOUS") else "ESCALATED"), f"JUDGED: {v}"
    return "UNJUDGED", "UNJUDGED"

def home():
    files = home_data(); cand = candidates()
    n_cand = sum(1 for v in cand.values() if v == "candidate")
    rows = "".join(
        f"<tr><td><a href='/b/{f['id']}'><b>{esc(f['rel'])}</b></a><br><span class=meta>{esc(f['root'])}</span></td>"
        f"<td>{f['nf']:,}</td><td>{f['nr']:,}</td><td>{f['nf']-f['nr']:,}</td><td>{f['nfail']}</td></tr>"
        for f in files)
    tot = sum(f["nf"] for f in files); jud = sum(f["nr"] for f in files)
    return page("Decompiled code", f"""
<h1>Decompiled code</h1>
<p>Everything Ghidra has decompiled is here, judged or not — review status is a tag, never a gate.
<b>{tot:,} functions</b> across {len(files)} binaries, <b>{jud:,}</b> judged so far. This page reads the
ledger live, so Qwen's verdicts show up as the night queue writes them.</p>
<p><span class="tag UNJUDGED">UNJUDGED</span> nobody has assessed it yet ·
<span class="tag CLEAN">JUDGED</span> a verdict sits beside the code ·
<span class="tag ESCALATED">ESCALATED</span> parked for a reviewer ·
<span class="tag FAILED">DECOMPILE FAILED</span> Ghidra couldn't recover it</p>
<table><tr><th>Binary</th><th>Functions</th><th>Judged</th><th>Unjudged</th><th>Failed</th></tr>{rows}</table>
<div class=card><b><a href='/candidates'>Recovered candidates ({n_cand})</a></b>
<p class=meta>Title functions Ghidra originally failed on, retried with bigger limits. These passed basic
file checks only — nobody has inspected them, and they don't count as coverage until someone does.</p></div>
<p class=meta>Honest limits: pseudocode is Ghidra's reconstruction, not the original source, and it can be
wrong about types and control flow. A judged function means Qwen's checkable claims were verified against the
facts warehouse where one exists; it doesn't prove the interpretation can't be wrong. The code sits beside
every verdict so you can check the reader. Local and Tailscale only.</p>""")

def binary(fid, q):
    c = db()
    f = c.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    if not f: c.close(); return None
    term = (q.get("q") or [""])[0].strip()
    tag = (q.get("tag") or [""])[0]; sig = (q.get("signal") or [""])[0]
    sort = (q.get("sort") or ["score"])[0]
    try: pg = max(0, int((q.get("page") or ["0"])[0]))
    except ValueError: pg = 0
    where, args = ["file_id=?"], [fid]
    if term:
        t = term.lower().removeprefix("0x")
        where.append("(lower(address) LIKE ? OR lower(name) LIKE ?)")
        args += [f"%{t}%", f"%{term.lower()}%"]
    if sig in SIGNALS:
        where.append("(','||COALESCE(signals,'')||',') LIKE ?"); args.append(f"%,{sig},%")
    if tag == "FAILED": where.append("decompile_failed=1")
    elif tag == "JUDGED": where.append("reviewed=1 AND decompile_failed=0")
    elif tag == "UNJUDGED": where.append("reviewed=0 AND decompile_failed=0")
    order = {"score":"score DESC, bytes DESC","addr":"address ASC",
             "size":"bytes DESC","callers":"callers DESC, bytes DESC"}.get(sort,"score DESC, bytes DESC")
    W = " AND ".join(where)
    total = c.execute(f"SELECT COUNT(*) FROM functions WHERE {W}", args).fetchone()[0]
    pages = max(1, (total + PAGE - 1)//PAGE); pg = min(pg, pages-1)
    fns = c.execute(f"SELECT * FROM functions WHERE {W} ORDER BY {order} LIMIT ? OFFSET ?",
                    args + [PAGE, pg*PAGE]).fetchall()
    vmap = verdict_map(c)
    esc_jobs = {r[0] for r in c.execute("SELECT job_id FROM jobs WHERE status='ESCALATED'")}
    cand = candidates()
    rows = []
    for fn in fns:
        t, label = tag_of(fn, vmap, esc_jobs)
        extra = (f" <a class='tag CANDIDATE' href='/candidate/{esc(fn['address'])}'>CANDIDATE RETRY</a>"
                 if cand.get(fn["address"]) == "candidate" else "")
        rows.append(f"<tr><td><a href='/f/{fid}/{esc(fn['address'])}'><code>{esc(fn['name'])}</code></a>"
                    f"<br><span class=meta>{esc(fn['address'])}</span></td>"
                    f"<td><span class='tag {t}'>{esc(label)}</span>{extra}</td>"
                    f"<td>{fn['score']}</td><td class=hide>{esc(fn['signals'] or '—')}</td>"
                    f"<td>{fn['bytes']:,}</td><td class=hide>{fn['callers']}</td></tr>")
    def qs(p):
        from urllib.parse import urlencode
        return "?" + urlencode({k:v for k,v in
            {"q":term,"tag":tag,"signal":sig,"sort":sort,"page":p}.items() if v not in ("",0) or k=="page"})
    nav = " · ".join(x for x in [
        f"<a href='{qs(0)}'>first</a>" if pg else "",
        f"<a href='{qs(pg-1)}'>&larr; prev</a>" if pg else "",
        f"page {pg+1:,} of {pages:,}",
        f"<a href='{qs(pg+1)}'>next &rarr;</a>" if pg+1 < pages else "",
        f"<a href='{qs(pages-1)}'>last</a>" if pg+1 < pages else ""] if x)
    def sel(name, opts, cur):
        return (f"<select name={name}>" + "".join(
            f"<option value='{esc(v)}'{' selected' if v==cur else ''}>{esc(l)}</option>" for v,l in opts) + "</select>")
    body = f"""
<p><a href='/'>&larr; all binaries</a></p><h1>{esc(f['rel'])}</h1>
<p class=meta>{esc(f['root'])} · {f['size']:,} bytes · scary paths first by default (signal score orders
reading only; it isn't a finding, and a zero score isn't a clean verdict)</p>
<form><input name=q value="{esc(term)}" placeholder="address or name, e.g. 1455e4100 or WinHttp">
{sel('tag',[('','any status'),('UNJUDGED','unjudged'),('JUDGED','judged'),('FAILED','failed')],tag)}
{sel('signal',[('','any signal')]+[(s,s) for s in SIGNALS],sig)}
{sel('sort',[('score','scary first'),('addr','by address'),('size','largest'),('callers','most callers')],sort)}
<button>Search</button></form>
<p><b>{total:,}</b> functions match · {nav}</p>
<table><tr><th>Function</th><th>Status</th><th>Score</th><th class=hide>Signals</th><th>Bytes</th><th class=hide>Callers</th></tr>
{''.join(rows) or '<tr><td>Nothing matches that.</td></tr>'}</table><p>{nav}</p>"""
    c.close(); return page(f["rel"], body)

def verdict_html(c, fn):
    if not fn["reviewed"]:
        return ("<div class=card><b>UNJUDGED.</b> Qwen hasn't reviewed this function yet. "
                "The pseudocode below is exactly what Ghidra produced, with no interpretation attached.</div>")
    r = c.execute("SELECT * FROM reviews WHERE job_id=?", (fn["reviewed_job"],)).fetchone()
    if not r: return "<div class=card>Marked reviewed, but no verdict row was found — that's a ledger inconsistency worth flagging.</div>"
    v = json.loads(r["verdict_json"])
    rec = c.execute("SELECT * FROM function_reviews WHERE job_id=? AND address=?",
                    (fn["reviewed_job"], fn["address"])).fetchone()
    out = [f"<div class=card><h3>Qwen's verdict: {esc(v.get('verdict'))} <span class=meta>(batch {esc(fn['reviewed_job'])}, {esc(r['accepted_at'])})</span></h3>"]
    if rec:
        out.append(f"<p><b>This function:</b> {esc(rec['classification'])} — {esc(rec['behavior'])}"
                   + (f"<br>Suggested name <code>{esc(rec['proposed_name'])}</code> (advisory)" if rec["proposed_name"] else "")
                   + "</p>")
    obs = "".join(f"<li>{esc(o.get('claim') if isinstance(o,dict) else o)}</li>" for o in v.get("observations") or [])
    out.append(f"<p><b>Hypothesis:</b> {esc(v.get('hypothesis'))}<br><b>Result:</b> {esc(v.get('hypothesis_result'))}"
               f" · <b>Depth:</b> {esc(v.get('achieved_depth'))}</p><ul>{obs}</ul>")
    if v.get("counterevidence"): out.append(f"<p><b>Counterevidence:</b> {esc(v['counterevidence'])}</p>")
    lim = "".join(f"<li>{esc(x)}</li>" for x in v.get("limitations") or [])
    if lim: out.append(f"<p><b>Limitations</b></p><ul>{lim}</ul>")
    claims = c.execute("SELECT claim_type,outcome,COUNT(*) n FROM claim_checks WHERE job_id=? GROUP BY 1,2",
                       (fn["reviewed_job"],)).fetchall()
    if claims:
        out.append("<p class=meta>Claim checks for this batch: " +
                   ", ".join(f"{esc(x['claim_type'])} {esc(x['outcome'])} ×{x['n']}" for x in claims) + "</p>")
    return "".join(out) + "</div>"

def function(fid, addr):
    if not re.fullmatch(r"[0-9a-fA-F]{3,20}", addr): return None
    c = db()
    f = c.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    fn = c.execute("SELECT * FROM functions WHERE file_id=? AND lower(address)=lower(?)", (fid, addr)).fetchone()
    if not f or not fn: c.close(); return None
    p = os.path.join(ROOT, "evidence", "decompiled", f["sha256"][:16], "functions", fn["address"] + ".txt")
    try: text = open(p, encoding="utf-8", errors="replace").read()
    except OSError as e: text = f"(evidence file unreadable: {e})"
    vmap = verdict_map(c)
    esc_jobs = {r[0] for r in c.execute("SELECT job_id FROM jobs WHERE status='ESCALATED'")}
    t, label = tag_of(fn, vmap, esc_jobs)
    cand = candidates().get(fn["address"])
    note = ""
    if fn["decompile_failed"]:
        note = ("<div class='card warn'><b>Ghidra failed on this function</b> in the main export, so what's below "
                "is the failure marker, not code."
                + (f" the retry pass produced an <a href='/candidate/{esc(fn['address'])}'>uninspected candidate</a>."
                   if cand == "candidate" else
                   f" the retry pass status so far: {esc(cand or 'not attempted yet')}.") + "</div>")
    body = f"""
<p><a href='/b/{fid}'>&larr; {esc(f['rel'])}</a></p>
<h1><code>{esc(fn['name'])}</code> <span class='tag {t}'>{esc(label)}</span></h1>
<p class=meta>address {esc(fn['address'])} · {fn['bytes']:,} bytes · {fn['chars']:,} chars of pseudocode ·
callers {fn['callers']} · data refs {fn['data_refs']} · signal score {fn['score']} ({esc(fn['signals'] or 'none')}) ·
batch {esc(fn['batch_job'] or 'unassigned')}<br>raw file: <code>{esc(p)}</code></p>
{note}{verdict_html(c, fn)}<h2>Pseudocode</h2><pre>{esc(text)}</pre>"""
    c.close(); return page(fn["name"], body)

def candidate_list():
    cand = candidates(); c = db()
    title = c.execute("SELECT id FROM files WHERE rel=?",(CONFIG.get('recheck_rel',''),)).fetchone()
    rows = []
    for addr, st in sorted(cand.items(), key=lambda kv: (kv[1] != "candidate", kv[0])):
        fn = c.execute("SELECT bytes,score,signals FROM functions WHERE file_id=? AND address=?",
                       (title["id"], addr)).fetchone() if title else None
        link = (f"<a href='/candidate/{esc(addr)}'><code>{esc(addr)}</code></a>" if st == "candidate"
                else f"<code>{esc(addr)}</code>")
        rows.append(f"<tr><td>{link}</td><td><span class='tag {'CANDIDATE' if st=='candidate' else 'FAILED'}'>{esc(st.upper())}</span></td>"
                    f"<td>{fn['bytes'] if fn else '?'}</td><td>{esc(fn['signals'] if fn else '')}</td></tr>")
    c.close()
    return page("Recovered candidates", f"""
<p><a href='/'>&larr; all binaries</a></p><h1>Recovered candidates</h1>
<p class=warn>These are functions Ghidra failed on in the main export, retried read-only with 180 seconds
each. A candidate passed basic file checks and nothing more — nobody has inspected it, it isn't in the ledger,
and it doesn't count as coverage. Unresolved and timeout rows stay honest residuals. This list reads the
results file live, so it grows while the retry task runs.</p>
<table><tr><th>Address</th><th>Retry</th><th>Bytes</th><th>Signals</th></tr>{''.join(rows)}</table>""")

def candidate(addr):
    if not re.fullmatch(r"[0-9a-fA-F]{3,20}", addr): return None
    if candidates().get(addr) != "candidate": return None
    p = os.path.join(RECHECK, addr + ".txt")
    try: text = open(p, encoding="utf-8", errors="replace").read()
    except OSError: return None
    return page(f"Candidate {addr}", f"""
<p><a href='/candidates'>&larr; candidates</a></p>
<h1><code>{esc(addr)}</code> <span class='tag CANDIDATE'>UNINSPECTED CANDIDATE</span></h1>
<p class=warn>Recovered by the retry pass after the main export failed here. Basic file checks passed;
nobody has inspected this, warnings and missing semantics are possible, and it isn't coverage yet.<br>
<span class=meta>raw file: <code>{esc(p)}</code></span></p><pre>{esc(text)}</pre>""")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        ip = self.client_address[0]
        if not (ip == "127.0.0.1" or re.match(r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.", ip)):
            self.send_response(403); self.end_headers(); return
        u = urlparse(self.path); q = parse_qs(u.query); path = unquote(u.path)
        try:
            if path == "/": out = home()
            elif path == "/candidates": out = candidate_list()
            elif m := re.fullmatch(r"/b/(\d+)", path): out = binary(int(m[1]), q)
            elif m := re.fullmatch(r"/f/(\d+)/([^/]+)", path): out = function(int(m[1]), m[2])
            elif m := re.fullmatch(r"/candidate/([^/]+)", path): out = candidate(m[1])
            elif path == "/healthz": out = "ok"
            else: out = None
        except Exception as e:
            out = page("Error", f"<h1>Viewer error</h1><pre>{esc(type(e).__name__)}: {esc(e)}</pre>")
        if out is None:
            self.send_response(404); self.send_header("Content-Type","text/html; charset=utf-8"); self.end_headers()
            self.wfile.write(page("Not found","<h1>Not found</h1><p><a href='/'>&larr; home</a></p>").encode()); return
        b = out.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers(); self.wfile.write(b)

if __name__ == "__main__":
    servers = []
    for bind in BINDS:
        try: servers.append(ThreadingHTTPServer((bind, PORT), H))
        except OSError as e: print(f"skip {bind}: {e}")
    for s in servers[:-1]: threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"review viewer on {PORT}: {[s.server_address for s in servers]}", flush=True)
    servers[-1].serve_forever()
