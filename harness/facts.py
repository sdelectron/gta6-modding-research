# The fact warehouse (workflow-ideas A2): relations between functions, in the
# ledger, queryable without touching the binary or the pseudocode.
#
# Design credit, because we reimplemented ideas rather than inventing them:
# the REWiki's fact-warehouse pattern (extract facts deterministically into a
# queryable store; let the agent query the store instead of the binary) and
# reverify's semantic layer (MIT; graph facts derived from a recovery tool
# sit below byte-verified facts and never get presented as certain). No code
# was copied from either.
#
# The split of labour matters. AuditFacts.java exports TSVs from an analyzed
# Ghidra project - usually with -noanalysis, so a finished analysis never
# runs twice - and this module loads them and answers questions. Qwen never
# writes any of these tables. The operator loads facts, the runner exposes
# bounded queries, and the claim checker (A3, later) checks verdicts against
# the same tables, which is the real point: "that function xrefs the upload"
# stops being something a model asserts and becomes something we look up.
#
# Honesty tiers, kept in the data:
#   - fact_edges / fact_refs are DERIVED from Ghidra's recovery. A function
#     Ghidra missed takes its edges with it.
#   - kind='indirect' edges have no target, on purpose. Reachability results
#     say "direct edges only" and report how many indirect sites exist,
#     because a clean path query over a graph full of vtables proves less
#     than it looks like it proves.
#   - fact_labels carries source + confidence on every row. A label Larp's
#     strings assert, a name Qwen proposes, and a fact the operator checked
#     are three different things, and the schema won't let them blur.
import os, sys, json, re, sqlite3, subprocess, time, hashlib
from collections import deque
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *

# --------------------------------------------------------------------- schema
FACT_SCHEMA = """
CREATE TABLE IF NOT EXISTS fact_runs(
  file_id INTEGER PRIMARY KEY, program TEXT, language TEXT, image_base TEXT,
  script_version INTEGER, source_dir TEXT, counts_json TEXT, loaded_at TEXT);
CREATE TABLE IF NOT EXISTS fact_edges(
  file_id INTEGER, from_func TEXT, site TEXT, op INTEGER, to_addr TEXT,
  to_name TEXT, to_import TEXT, to_library TEXT, kind TEXT, ref_type TEXT);
CREATE INDEX IF NOT EXISTS ix_fe_from ON fact_edges(file_id, from_func);
CREATE INDEX IF NOT EXISTS ix_fe_to   ON fact_edges(file_id, to_addr);
CREATE INDEX IF NOT EXISTS ix_fe_imp  ON fact_edges(file_id, to_import);
CREATE TABLE IF NOT EXISTS fact_refs(
  file_id INTEGER, from_func TEXT, site TEXT, op INTEGER, to_addr TEXT,
  to_name TEXT, to_import TEXT, to_library TEXT, kind TEXT, ref_type TEXT);
CREATE INDEX IF NOT EXISTS ix_fr_from ON fact_refs(file_id, from_func);
CREATE INDEX IF NOT EXISTS ix_fr_to   ON fact_refs(file_id, to_addr);
CREATE INDEX IF NOT EXISTS ix_fr_kind ON fact_refs(file_id, kind);
CREATE TABLE IF NOT EXISTS fact_strings(
  file_id INTEGER, address TEXT, value TEXT, length INTEGER, truncated INTEGER,
  PRIMARY KEY(file_id, address));
CREATE TABLE IF NOT EXISTS fact_roots(
  file_id INTEGER, kind TEXT, address TEXT, name TEXT,
  PRIMARY KEY(file_id, kind, address));
CREATE TABLE IF NOT EXISTS fact_imports(
  file_id INTEGER, library TEXT, name TEXT, iat_addr TEXT,
  external_addr TEXT, thunk_addr TEXT);
CREATE INDEX IF NOT EXISTS ix_fi_name ON fact_imports(file_id, name);
-- Labels: anything someone CLAIMS about a subject, with provenance. file_id=0
-- means cross-binary or not yet bound to a binary (a Larp hook name whose
-- title offset lives in code Qwen hasn't read yet, say). subject is the
-- stable key: a Ghidra address for functions, "dll!Name" for imports, a name
-- for hooks/modules/structs. confidence is one of:
--   proven   - operator-checked against bytes or a deterministic tool
--   derived  - computed from Ghidra recovery (graph terms, thunk resolution)
--   asserted - a source says so and nobody checked yet (Larp strings, configs)
--   inferred - a model's judgment (Qwen's proposed name or struct layout)
CREATE TABLE IF NOT EXISTS fact_labels(
  id INTEGER PRIMARY KEY, file_id INTEGER NOT NULL DEFAULT 0,
  subject_kind TEXT, subject TEXT, address TEXT, label TEXT, detail TEXT,
  source TEXT, source_detail TEXT, confidence TEXT, evidence_json TEXT,
  created_at TEXT, updated_at TEXT,
  UNIQUE(file_id, subject_kind, subject, label, source));
CREATE INDEX IF NOT EXISTS ix_fl_subject ON fact_labels(file_id, subject_kind, subject);
CREATE INDEX IF NOT EXISTS ix_fl_addr ON fact_labels(file_id, address);
"""
CONFIDENCE = ("proven", "derived", "asserted", "inferred")
SUBJECT_KINDS = ("function", "import", "address", "struct", "hook", "module", "file")
DIRECT_NOTE = ("Direct edges only, derived from Ghidra's recovery. Indirect calls "
               "(vtables, callbacks, function pointers) aren't traversed, so no path "
               "here doesn't mean unreachable at runtime.")

def connect(db_path=None):
    if db_path is None:
        c = db()
    else:
        c = sqlite3.connect(db_path, timeout=60)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
    ensure_schema(c)
    return c

def ensure_schema(c):
    c.executescript(FACT_SCHEMA)
    c.commit()
    return c

def _has_table(c, name):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                     (name,)).fetchone() is not None

# --------------------------------------------------------------------- loader
_ESC = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}
def _unescape(s):
    if "\\" not in s:
        return s
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n in _ESC:
                out.append(_ESC[n]); i += 2; continue
            if n == "x" and i + 3 < len(s) + 1 and len(s) >= i + 4:
                try:
                    out.append(chr(int(s[i + 2:i + 4], 16))); i += 4; continue
                except ValueError:
                    pass
        out.append(s[i]); i += 1
    return "".join(out)

def _tsv(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        header = f.readline().rstrip("\n").rstrip("\r").split("\t")
        for line in f:
            parts = line.rstrip("\n").rstrip("\r").split("\t")
            if len(parts) < len(header):
                parts += [""] * (len(header) - len(parts))
            yield dict(zip(header, (_unescape(p) for p in parts[:len(header)])))

def load_facts(c, file_id, facts_dir):
    """Idempotent per file_id: the binary's old fact rows go, the new export
    lands in one transaction, and labels survive - a facts rerun shouldn't
    erase what Larp or Qwen claimed about the same addresses."""
    ensure_schema(c)
    need = ["edges.tsv", "refs.tsv", "strings.tsv", "imports.tsv", "roots.tsv", "facts.json"]
    missing = [n for n in need if not os.path.isfile(os.path.join(facts_dir, n))]
    if missing:
        return {"error": f"incomplete facts export, missing {missing}; nothing loaded"}
    meta = json.load(open(os.path.join(facts_dir, "facts.json"), encoding="utf-8"))
    counts = {}
    c.commit()
    c.execute("BEGIN")
    try:
        for t in ("fact_edges", "fact_refs", "fact_strings", "fact_roots",
                  "fact_imports", "fact_runs"):
            c.execute(f"DELETE FROM {t} WHERE file_id=?", (file_id,))
        for table, fn, cols in (
            ("fact_edges", "edges.tsv",
             ("from_func","site","op","to_addr","to_name","to_import","to_library","kind","ref_type")),
            ("fact_refs", "refs.tsv",
             ("from_func","site","op","to_addr","to_name","to_import","to_library","kind","ref_type")),
            ("fact_strings", "strings.tsv", ("address","value","length","truncated")),
            ("fact_roots", "roots.tsv", ("kind","address","name")),
            ("fact_imports", "imports.tsv",
             ("library","name","iat_addr","external_addr","thunk_addr")),
        ):
            rows = []
            for r in _tsv(os.path.join(facts_dir, fn)):
                vals = []
                for col in cols:
                    v = r.get(col, "")
                    vals.append(int(v or 0) if col in ("op", "length", "truncated") else v)
                rows.append((file_id, *vals))
            c.executemany(
                f"INSERT OR IGNORE INTO {table}(file_id,{','.join(cols)}) "
                f"VALUES({','.join('?' * (len(cols) + 1))})", rows)
            counts[table] = len(rows)
        c.execute("""INSERT INTO fact_runs(file_id,program,language,image_base,script_version,
                       source_dir,counts_json,loaded_at) VALUES(?,?,?,?,?,?,?,?)""",
                  (file_id, meta.get("program"), meta.get("language"), meta.get("image_base"),
                   meta.get("script_version"), facts_dir, json.dumps(meta), now()))
        c.commit()
    except Exception:
        c.rollback()
        raise
    return {"file_id": file_id, "loaded": counts, "export": meta,
            "note": "Facts are derived from Ghidra's recovery, not byte-verified. "
                    "Indirect call targets stay unknown."}

# --------------------------------------------------------------------- labels
def _claim_guard(source, confidence, evidence):
    origin=str(source or "").strip().casefold()
    if not origin or not re.search("[a-z0-9]",origin):
        raise ValueError("missing label origin")
    if "larp" in origin and confidence not in ("asserted","inferred"):
        raise ValueError("Larp text is a claim. Record independent observations separately.")
    if any(x in origin for x in ("qwen","typepatch","llm")) and confidence!="inferred":
        raise ValueError("model labels must remain inferred")
    if confidence=="proven" and not evidence:
        raise ValueError("proven labels require an evidence record")

def add_label(c, file_id, subject_kind, subject, label, source, confidence,
              address="", detail="", source_detail="", evidence=None):
    """One provenance-tagged claim. Re-adding the same claim from the same
    source updates it; a different source saying the same thing is a second
    row, because agreement between sources is information."""
    ensure_schema(c)
    _claim_guard(source, confidence, evidence or source_detail or detail)
    if confidence not in CONFIDENCE:
        raise ValueError(f"confidence must be one of {CONFIDENCE}, got {confidence!r}")
    if subject_kind not in SUBJECT_KINDS:
        raise ValueError(f"subject_kind must be one of {SUBJECT_KINDS}, got {subject_kind!r}")
    c.execute("""INSERT INTO fact_labels(file_id,subject_kind,subject,address,label,detail,
                   source,source_detail,confidence,evidence_json,created_at,updated_at)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(file_id,subject_kind,subject,label,source) DO UPDATE SET
                   address=excluded.address, detail=excluded.detail,
                   source_detail=excluded.source_detail, confidence=excluded.confidence,
                   evidence_json=excluded.evidence_json, updated_at=excluded.updated_at""",
              (int(file_id or 0), subject_kind, subject, address or "", label, detail,
               source, source_detail, confidence,
               json.dumps(evidence) if evidence is not None else None, now(), now()))
    c.commit()

def labels_for(c, file_id, subject_kind=None, subject=None, address=None, limit=100):
    ensure_schema(c)
    # An unbound address cannot identify a function in any particular build.
    q = "SELECT * FROM fact_labels WHERE file_id=?" if (address or subject) else "SELECT * FROM fact_labels WHERE file_id IN (?,0)"
    args = [int(file_id or 0)]
    if subject_kind:
        q += " AND subject_kind=?"; args.append(subject_kind)
    if subject:
        q += " AND subject=?"; args.append(subject)
    if address:
        q += " AND address=?"; args.append(address)
    rows = [dict(r) for r in c.execute(q + " ORDER BY CASE confidence WHEN 'proven' THEN 1 WHEN 'derived' THEN 2 WHEN 'asserted' THEN 3 ELSE 4 END, subject, source LIMIT ?",
                                       (*args, int(limit)))]
    return {"labels": rows,
            "note": "Labels are claims with provenance, not facts. 'asserted' means a "
                    "source said so; 'inferred' means a model judged so. The code wins."}

# ------------------------------------------------------------------ addresses
def _function_labels(c, file_id, addr):
    rows = labels_for(c, file_id, address=addr)["labels"] + labels_for(c, file_id, subject=addr)["labels"]
    result = {}
    for item in rows:
        if item["address"] and item["address"] != addr:
            continue
        if not item["address"] and item["subject_kind"] not in ("function","address"):
            continue
        try:
            _claim_guard(item["source"],item["confidence"],json.loads(item["evidence_json"] or "null") or item["source_detail"] or item["detail"])
        except ValueError:
            continue
        result[(item["subject_kind"], item["subject"], item["label"], item["source"])] = item
    return list(result.values())

def _canon(c, file_id, addr):
    """Resolve what a caller typed to the address spelling Ghidra exported.
    Stored addresses match functions.address exactly (1400010f0, 001010c0);
    callers will still send 0x1400010F0, so meet them halfway."""
    raw = str(addr).strip()
    if ":" in raw:                      # EXTERNAL:00000001 and friends
        return raw
    s = raw[2:] if raw.lower().startswith("0x") else raw
    s = s.lower()
    cands = []
    for cand in (raw, s, s.lstrip("0") or "0", s.zfill(8), s.zfill(9), s.zfill(10), s.zfill(16)):
        if cand not in cands:
            cands.append(cand)
    for cand in cands:
        if c.execute("""SELECT 1 FROM fact_edges WHERE file_id=? AND (from_func=? OR to_addr=?)
                        UNION SELECT 1 FROM fact_roots WHERE file_id=? AND address=?
                        UNION SELECT 1 FROM fact_strings WHERE file_id=? AND address=? LIMIT 1""",
                     (file_id, cand, cand, file_id, cand, file_id, cand)).fetchone():
            return cand
    return s

def _find_imports(c, file_id, name):
    name = str(name).strip()
    if "!" in name:
        lib, _, nm = name.partition("!")
        rows = c.execute("SELECT * FROM fact_imports WHERE file_id=? AND lower(library)=lower(?) "
                         "AND lower(name)=lower(?)", (file_id, lib, nm)).fetchall()
        if rows:
            return [dict(r) for r in rows]
        name = nm
    rows = c.execute("SELECT * FROM fact_imports WHERE file_id=? AND lower(name)=lower(?)",
                     (file_id, name)).fetchall()
    if rows:
        return [dict(r) for r in rows]
    like = "%" + name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return [dict(r) for r in c.execute(
        "SELECT * FROM fact_imports WHERE file_id=? AND name LIKE ? ESCAPE '\\' LIMIT 20",
        (file_id, like))]

def _import_node(library, name):
    return f"import:{library}!{name}" if library else f"import:{name}"

def _indirect_count(c, file_id):
    return c.execute("SELECT COUNT(*) FROM fact_edges WHERE file_id=? AND kind='indirect'",
                     (file_id,)).fetchone()[0]

def _facts_present(c, file_id):
    ensure_schema(c)
    return c.execute("SELECT 1 FROM fact_runs WHERE file_id=?", (file_id,)).fetchone() is not None

_NO_FACTS = {"error": "no facts loaded for this binary yet. That's an operator backfill "
                      "(facts.py backfill), not evidence about the code."}

# -------------------------------------------------------------------- queries
def callers_of(c, file_id, target, limit=100):
    """Who calls a function address or an import name. Import callers include
    calls through the thunk, labelled as such, because 'nobody calls
    WinHttpSendRequest' is false comfort when everybody calls its thunk."""
    if not _facts_present(c, file_id):
        return dict(_NO_FACTS)
    imports = _find_imports(c, file_id, target) if not re.fullmatch(
        r"(0x)?[0-9a-fA-F]{3,16}", str(target).strip()) or "!" in str(target) else []
    if imports:
        out = []
        for im in imports:
            direct = [dict(r) for r in c.execute(
                """SELECT from_func,site,kind,ref_type FROM fact_edges
                   WHERE file_id=? AND kind='import' AND to_import=? AND to_library=?
                   ORDER BY from_func,site LIMIT ?""",
                (file_id, im["name"], im["library"], int(limit)))]
            thunks = [r[0] for r in c.execute(
                """SELECT DISTINCT from_func FROM fact_edges WHERE file_id=?
                   AND kind='thunk_target' AND to_import=? AND to_library=?""",
                (file_id, im["name"], im["library"]))]
            via = []
            for th in thunks:
                via += [dict(r, via_thunk=th) for r in c.execute(
                    """SELECT from_func,site,kind,ref_type FROM fact_edges
                       WHERE file_id=? AND to_addr=? AND kind IN ('thunk','direct')
                       ORDER BY from_func,site LIMIT ?""", (file_id, th, int(limit)))]
            via = [r for r in via if r["from_func"] not in thunks]  # PLT->GOT chains aren't callers
            out.append({"import": im, "thunks": thunks,
                        "callers_direct": direct, "callers_via_thunk": via[:int(limit)],
                        "caller_functions": len({r["from_func"] for r in direct + via if r["from_func"]})})
        return {"target_kind": "import", "matches": out,
                "indirect_call_sites_in_binary": _indirect_count(c, file_id),
                "note": "GetProcAddress-style dynamic resolution won't appear here. "
                        "Absence of callers isn't absence of use."}
    addr = _canon(c, file_id, target)
    edges = [dict(r) for r in c.execute(
        """SELECT from_func,site,kind,ref_type,to_name FROM fact_edges
           WHERE file_id=? AND to_addr=? AND kind IN ('direct','thunk','unresolved')
           ORDER BY from_func,site LIMIT ?""", (file_id, addr, int(limit)))]
    ptrs = [dict(r) for r in c.execute(
        """SELECT from_func,site,kind,ref_type FROM fact_refs
           WHERE file_id=? AND to_addr=? AND kind='function' ORDER BY site LIMIT ?""",
        (file_id, addr, int(limit)))]
    return {"target_kind": "function", "address": addr, "callers": edges,
            "caller_functions": len({r["from_func"] for r in edges if r["from_func"]}),
            "function_pointer_refs": ptrs,
            "indirect_call_sites_in_binary": _indirect_count(c, file_id),
            "note": ("Pointer refs are vtables/callbacks/registration sites - a function "
                     "with no callers but pointer refs is reachable indirectly, not dead.")}

def callees_of(c, file_id, address, limit=200):
    if not _facts_present(c, file_id):
        return dict(_NO_FACTS)
    addr = _canon(c, file_id, address)
    edges = [dict(r) for r in c.execute(
        """SELECT site,to_addr,to_name,to_import,to_library,kind,ref_type FROM fact_edges
           WHERE file_id=? AND from_func=? ORDER BY site LIMIT ?""",
        (file_id, addr, int(limit)))]
    ptrs = [dict(r) for r in c.execute(
        """SELECT site,to_addr,to_name FROM fact_refs WHERE file_id=? AND from_func=?
           AND kind='function' ORDER BY site LIMIT ?""", (file_id, addr, int(limit)))]
    return {"address": addr, "callees": [e for e in edges if e["kind"] != "indirect"],
            "imports_called": sorted({_import_node(e["to_library"], e["to_import"])[7:]
                                      for e in edges if e["to_import"]}),
            "indirect_call_sites": [e["site"] for e in edges if e["kind"] == "indirect"],
            "function_pointers_taken": ptrs,
            "note": "Indirect sites have no known target. Say so in limitations if one "
                    "sits on the path your question asks about."}

def _adjacency(c, file_id, include_function_ptrs=False):
    adj = {}
    def add(src, dst, kind, site):
        if src and dst:
            adj.setdefault(src, []).append((dst, kind, site))
    for r in c.execute("""SELECT from_func,site,to_addr,to_import,to_library,kind
                          FROM fact_edges WHERE file_id=? AND from_func!=''""", (file_id,)):
        if r["kind"] in ("direct", "thunk"):
            add(r["from_func"], r["to_addr"], r["kind"], r["site"])
        elif r["kind"] == "import":
            add(r["from_func"], _import_node(r["to_library"], r["to_import"]), "import", r["site"])
        elif r["kind"] == "thunk_target":
            dst = (_import_node(r["to_library"], r["to_import"]) if r["to_import"]
                   else r["to_addr"])
            add(r["from_func"], dst, "thunk_target", r["site"])
        # indirect has no target; unresolved doesn't land on a function entry.
        # Neither gets traversed, and the result says how many exist.
    if include_function_ptrs:
        for r in c.execute("""SELECT from_func,site,to_addr FROM fact_refs
                              WHERE file_id=? AND kind='function' AND from_func!=''""", (file_id,)):
            add(r["from_func"], r["to_addr"], "function_ptr", r["site"])
    for k in adj:
        adj[k].sort(key=lambda e: (e[2], e[0], e[1]))
    return adj

def path_to(c, file_id, sink, start=None, include_function_ptrs=False):
    """Shortest direct path from any root (or a given start) to a function
    address or import name. This is the graph half of 'is the upload
    reachable without the button' - the judgment half stays with the reader,
    and the path shows its edges so the judgment has something to stand on."""
    if not _facts_present(c, file_id):
        return dict(_NO_FACTS)
    imports = [] if re.fullmatch(r"(0x)?[0-9a-fA-F]{3,16}", str(sink).strip()) \
        else _find_imports(c, file_id, sink)
    if imports:
        targets = {_import_node(i["library"], i["name"]) for i in imports}
        sink_desc = sorted(t[7:] for t in targets)
    else:
        targets = {_canon(c, file_id, sink)}
        sink_desc = sorted(targets)
    if start:
        roots = {_canon(c, file_id, start): [{"kind": "given_start", "name": ""}]}
    else:
        roots = {}
        for r in c.execute("SELECT kind,address,name FROM fact_roots WHERE file_id=?", (file_id,)):
            roots.setdefault(r["address"], []).append({"kind": r["kind"], "name": r["name"]})
    adj = _adjacency(c, file_id, include_function_ptrs)
    prev = {a: None for a in roots}
    queue = deque(sorted(roots))
    hit = None
    while queue and hit is None:
        node = queue.popleft()
        if node in targets:
            hit = node; break
        for dst, kind, site in adj.get(node, ()):
            if dst not in prev:
                prev[dst] = (node, kind, site)
                if dst in targets:
                    hit = dst; break
                queue.append(dst)
    base = {"sink": sink_desc, "roots_considered": len(roots),
            "include_function_ptrs": bool(include_function_ptrs),
            "indirect_call_sites_in_binary": _indirect_count(c, file_id),
            "note": ("Direct edges plus function-pointer refs, derived from Ghidra's "
                     "recovery. Pointer steps are labelled function_ptr: a pointer taken "
                     "isn't proof the pointer gets called, and indirect call targets "
                     "still aren't known." if include_function_ptrs else
                     DIRECT_NOTE + " Re-run with include_function_ptrs if callbacks or "
                     "thread starts could carry this path.")}
    if hit is None:
        base.update({"found": False, "functions_reachable_from_roots": len(prev),
                     "reading": "No direct path in the recovered graph. That's a fact about "
                                "the graph, not yet a fact about the program."})
        return base
    steps, node = [], hit
    while prev[node] is not None:
        src, kind, site = prev[node]
        steps.append({"from": src, "site": site, "kind": kind, "to": node})
        node = src
    steps.reverse()
    base.update({"found": True, "root": {"address": node, "kinds": roots.get(node, [])},
                 "hops": len(steps), "path": steps,
                 "functions_reachable_from_roots": len(prev)})
    return base

def refs_to_string(c, file_id, query, exact=False, limit=20, refs_limit=50):
    if not _facts_present(c, file_id):
        return dict(_NO_FACTS)
    if re.fullmatch(r"(0x)?[0-9a-fA-F]{3,16}", str(query).strip()) and \
            c.execute("SELECT 1 FROM fact_strings WHERE file_id=? AND address=?",
                      (file_id, _canon(c, file_id, query))).fetchone():
        rows = c.execute("SELECT * FROM fact_strings WHERE file_id=? AND address=?",
                         (file_id, _canon(c, file_id, query))).fetchall()
    elif exact:
        rows = c.execute("SELECT * FROM fact_strings WHERE file_id=? AND value=? LIMIT ?",
                         (file_id, query, int(limit))).fetchall()
    else:
        like = "%" + str(query).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = c.execute("SELECT * FROM fact_strings WHERE file_id=? AND value LIKE ? ESCAPE '\\' "
                         "ORDER BY length LIMIT ?", (file_id, like, int(limit))).fetchall()
    out = []
    for r in rows:
        refs = [dict(x) for x in c.execute(
            """SELECT from_func,site,ref_type FROM fact_refs WHERE file_id=? AND to_addr=?
               AND kind='string' ORDER BY site LIMIT ?""", (file_id, r["address"], int(refs_limit)))]
        out.append({**dict(r), "refs": refs,
                    "referencing_functions": sorted({x["from_func"] for x in refs if x["from_func"]})})
    return {"query": query, "strings": out,
            "note": "Defined strings only, values capped at export. A stack-built or "
                    "decoded string won't be here, so an empty result isn't proof of absence."}

def function_facts(c, file_id, address, limit=25):
    """Everything the warehouse knows about one function, sized for a packet:
    a few callers and callees with counts, not the whole neighbourhood. The
    wiki's cap exists for a reason - more context mostly causes greedy
    fetching."""
    if not _facts_present(c, file_id):
        return dict(_NO_FACTS)
    addr = _canon(c, file_id, address)
    callers = callers_of(c, file_id, addr, limit=limit)
    callees = callees_of(c, file_id, addr, limit=200)
    strings = [dict(r) for r in c.execute(
        """SELECT DISTINCT s.address,s.value,s.truncated FROM fact_refs r
           JOIN fact_strings s ON s.file_id=r.file_id AND s.address=r.to_addr
           WHERE r.file_id=? AND r.from_func=? AND r.kind='string' LIMIT ?""",
        (file_id, addr, int(limit)))]
    out = {"address": addr,
           "roots": [dict(r) for r in c.execute(
               "SELECT kind,name FROM fact_roots WHERE file_id=? AND address=?", (file_id, addr))],
           "caller_functions": callers.get("caller_functions"),
           "callers_shown": callers.get("callers", [])[:int(limit)],
           "function_pointer_refs": callers.get("function_pointer_refs", [])[:int(limit)],
           "callees_shown": callees.get("callees", [])[:int(limit)],
           "imports_called": callees.get("imports_called", []),
           "indirect_call_sites": callees.get("indirect_call_sites", []),
           "strings_referenced": strings,
           "refs_out_by_kind": {r[0]: r[1] for r in c.execute(
               "SELECT kind,COUNT(*) FROM fact_refs WHERE file_id=? AND from_func=? GROUP BY kind",
               (file_id, addr))},
           "labels": _function_labels(c, file_id, addr),
           "note": DIRECT_NOTE}
    if _has_table(c, "functions"):
        r = c.execute("SELECT address,name,bytes,score,signals,callers,data_refs,reviewed "
                      "FROM functions WHERE file_id=? AND address=?", (file_id, addr)).fetchone()
        out["ledger_function"] = dict(r) if r else None
    return out

def sink_distances(c, file_id, sink_imports, include_function_ptrs=False):
    """Reverse BFS from sensitive imports: {function: hops}. This is the graph
    term codeindex scoring wants - a zero-regex function two hops from the
    network send should outrank one that merely contains the word zip."""
    if not _facts_present(c, file_id):
        return {}
    adj = _adjacency(c, file_id, include_function_ptrs)
    rev = {}
    for src, dsts in adj.items():
        for dst, _k, _s in dsts:
            rev.setdefault(dst, []).append(src)
    dist, queue = {}, deque()
    for name in sink_imports:
        for im in _find_imports(c, file_id, name):
            node = _import_node(im["library"], im["name"])
            if node not in dist:
                dist[node] = 0; queue.append(node)
    while queue:
        node = queue.popleft()
        for src in rev.get(node, ()):
            if src not in dist:
                dist[src] = dist[node] + 1; queue.append(src)
    return {k: v for k, v in dist.items() if not k.startswith("import:")}

def reachable_from_roots(c, file_id, include_function_ptrs=True):
    if not _facts_present(c, file_id):
        return {}
    adj = _adjacency(c, file_id, include_function_ptrs)
    dist, queue = {}, deque()
    for r in c.execute("SELECT DISTINCT address FROM fact_roots WHERE file_id=?", (file_id,)):
        dist[r[0]] = 0; queue.append(r[0])
    while queue:
        node = queue.popleft()
        for dst, _k, _s in adj.get(node, ()):
            if dst not in dist and not dst.startswith("import:"):
                dist[dst] = dist[node] + 1; queue.append(dst)
    return dist

# ------------------------------------------------------------------- backfill
def backfill(path, db_path=None, heap="4G", timeout=3600, max_cpu=6):
    """Operator backfill for a binary already in the ledger. It refuses unless
    the runner's analysis-complete marker exists, and that refusal is load-
    bearing: a .rep folder without a marker may be an analysis running right
    now (the title, on 2026-12-17), and opening it would contend for the
    project lock. No marker, no facts pass, no exceptions in this function."""
    c = connect(db_path)
    f = os.path.abspath(path)
    ok, why = check_input_path(f)
    if not ok:
        return {"error": why}
    row = c.execute("SELECT id,sha256,size,rel FROM files WHERE path=?", (f,)).fetchone()
    if not row:
        return {"error": "not in the ledger; the scanner owns file rows, facts.py doesn't invent them"}
    sha = row["sha256"] if (row["size"] or 0) <= 400 * 1024 * 1024 and row["sha256"] \
        else hashlib.sha256(f.encode()).hexdigest().upper()
    projdir = os.path.join(AUDIT_ROOT, "ghidra-projects")
    proj = "p_" + sha[:16]
    marker = os.path.join(projdir, proj + ".analysis-complete.json")
    if not (os.path.isdir(os.path.join(projdir, proj + ".rep")) and os.path.isfile(marker)):
        return {"error": "no completed Ghidra analysis for this binary (marker missing). "
                         "If analysis is running, wait for it; if it never ran, ghidra_analyze "
                         "comes first. A facts pass never starts an analysis of its own.",
                "project": proj, "marker": marker}
    outdir = os.path.join(EVIDENCE, "decompiled", sha[:16], "facts")
    os.makedirs(outdir, exist_ok=True)
    scripts = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_scripts")
    log = os.path.join(outdir, "ghidra-facts.log")
    args = [projdir, proj, "-scriptPath", scripts, "-max-cpu", str(max_cpu),
            "-process", os.path.basename(f), "-noanalysis",
            "-postScript", "AuditFacts.java", outdir]
    t0 = time.time()
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM=heap)
    with open(log, "wb") as lf:
        try:
            # stdin closed, deliberately: Ghidra's launch.bat pauses for a
            # keypress on error, and an operator script that hangs until its
            # timeout looks exactly like a slow analysis. (Measured.)
            r = subprocess.run(["cmd.exe", "/c", GHIDRA] + args, stdout=lf,
                               stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                               timeout=timeout, shell=False, env=env)
        except subprocess.TimeoutExpired:
            return {"error": f"facts pass timed out after {timeout}s; see {log}"}
    secs = round(time.time() - t0, 1)
    if r.returncode != 0 or not os.path.isfile(os.path.join(outdir, "facts.json")):
        return {"error": f"Ghidra exited {r.returncode} without a complete export; see {log}",
                "seconds": secs}
    res = load_facts(c, row["id"], outdir)
    res.update({"rel": row["rel"], "facts_pass_seconds": secs, "heap": heap,
                "mode": "-process -noanalysis over the saved project; nothing re-analyzed"})
    return res

# ------------------------------------------------------------------------ CLI
def _main(argv):
    import argparse
    p = argparse.ArgumentParser(description="Audit fact warehouse: load, backfill, query.")
    p.add_argument("--db", default=None, help="SQLite path (default: the live ledger)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("load"); s.add_argument("--file-id", type=int, required=True)
    s.add_argument("--dir", required=True)
    s = sub.add_parser("backfill"); s.add_argument("--path", required=True)
    s.add_argument("--heap", default="4G"); s.add_argument("--timeout", type=int, default=3600)
    s.add_argument("--max-cpu", type=int, default=6)
    for name in ("callers", "callees", "function", "strings"):
        s = sub.add_parser(name); s.add_argument("--file-id", type=int, required=True)
        s.add_argument("target"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("path"); s.add_argument("--file-id", type=int, required=True)
    s.add_argument("sink"); s.add_argument("--start", default=None)
    s.add_argument("--function-ptrs", action="store_true")
    s = sub.add_parser("labels"); s.add_argument("--file-id", type=int, default=0)
    s.add_argument("--kind", default=None)
    s = sub.add_parser("stats"); s.add_argument("--file-id", type=int, required=True)
    a = p.parse_args(argv)
    if a.cmd == "backfill":
        out = backfill(a.path, a.db, a.heap, a.timeout, a.max_cpu)
    else:
        c = connect(a.db)
        if a.cmd == "load":
            out = load_facts(c, a.file_id, a.dir)
        elif a.cmd == "callers":
            out = callers_of(c, a.file_id, a.target, a.limit)
        elif a.cmd == "callees":
            out = callees_of(c, a.file_id, a.target, a.limit)
        elif a.cmd == "function":
            out = function_facts(c, a.file_id, a.target, min(a.limit, 50))
        elif a.cmd == "strings":
            out = refs_to_string(c, a.file_id, a.target, limit=min(a.limit, 50))
        elif a.cmd == "path":
            out = path_to(c, a.file_id, a.sink, a.start, a.function_ptrs)
        elif a.cmd == "labels":
            out = labels_for(c, a.file_id, subject_kind=a.kind, limit=500)
        elif a.cmd == "stats":
            r = c.execute("SELECT * FROM fact_runs WHERE file_id=?", (a.file_id,)).fetchone()
            out = {"run": dict(r) if r else None,
                   "edges_by_kind": {x[0]: x[1] for x in c.execute(
                       "SELECT kind,COUNT(*) FROM fact_edges WHERE file_id=? GROUP BY kind", (a.file_id,))},
                   "refs_by_kind": {x[0]: x[1] for x in c.execute(
                       "SELECT kind,COUNT(*) FROM fact_refs WHERE file_id=? GROUP BY kind", (a.file_id,))},
                   "labels": c.execute("SELECT COUNT(*) FROM fact_labels WHERE file_id IN (?,0)",
                                       (a.file_id,)).fetchone()[0]}
    print(json.dumps(out, indent=1, default=str))
    return 1 if isinstance(out, dict) and "error" in out else 0

if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
