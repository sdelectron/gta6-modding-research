# Deterministic claim checking (workflow-ideas A3) and the per-function
# record store (A4). This is the piece the synthesis promised and the harness
# didn't actually have until 2026-12-17: scripts re-derive the factual part
# of a verdict against the facts warehouse, so "that function xrefs the
# upload" stops being something a model asserts.
#
# Design credit, reimplemented in our own code with no copying: re-ground
# (MIT) for the GROUNDED/MANGLED/PARTIAL/UNGROUNDED vocabulary and for
# carrying the corrected value on a mangle, and reverify (MIT) for typed
# claims checked against a graph plus KNOWN FALSE negative memory.
#
# The line this module keeps visible: it checks facts the warehouse can
# settle - edges, refs, defined strings, roots, counts. It does not judge
# intent. A grounded address with an invented purpose passes here, which is
# why judgment stays in the verdict, labeled as judgment, and why the
# adversarial re-review still matters. Graph checks are derived from
# Ghidra's recovery, and every result says so.
import os, sys, json, re, difflib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import facts

# Outcomes. INCONCLUSIVE and UNCHECKED_NO_FACTS are honest shrugs, not passes:
# they get recorded, they don't block closure, and they never read as verified.
GROUNDED, MANGLED, PARTIAL = "GROUNDED", "MANGLED", "PARTIAL"
UNGROUNDED, INCONCLUSIVE = "UNGROUNDED", "INCONCLUSIVE"
UNSUPPORTED, UNCHECKED = "UNSUPPORTED", "UNCHECKED_NO_FACTS"

CLAIM_TYPES = ("calls", "caller_count", "string_present", "string_referenced",
               "reachable_from", "capability")
# constant_at is deliberately unsupported: the warehouse has no constants
# table, and pretending otherwise would be exactly the kind of fake gate
# this module exists to remove. Add it when AuditFacts exports constants.

SCHEMA = """
CREATE TABLE IF NOT EXISTS claim_checks(
  id INTEGER PRIMARY KEY, job_id TEXT, file_id INTEGER, attempt INTEGER,
  source TEXT, claim_type TEXT, claim_json TEXT, outcome TEXT,
  corrected_json TEXT, evidence_json TEXT, checked_at TEXT,
  UNIQUE(job_id, attempt, source, claim_json));
CREATE INDEX IF NOT EXISTS ix_cc_file ON claim_checks(file_id, outcome);
CREATE TABLE IF NOT EXISTS function_reviews(
  id INTEGER PRIMARY KEY, job_id TEXT, file_id INTEGER, address TEXT,
  classification TEXT, behavior TEXT, sensitive_calls_json TEXT,
  strings_cited_json TEXT, proposed_name TEXT, created_at TEXT,
  UNIQUE(job_id, address));
CREATE INDEX IF NOT EXISTS ix_frev_file ON function_reviews(file_id, classification);
"""

def ensure_schema(c):
    facts.ensure_schema(c)
    c.executescript(SCHEMA); c.commit(); return c

_ADDR = re.compile(r"^(0x)?[0-9a-fA-F]{3,16}$")

def _result(claim, outcome, evidence, corrected=None, source="claims"):
    return {"claim": claim, "outcome": outcome, "evidence": evidence,
            "corrected": corrected, "source": source,
            "tier": "derived from Ghidra's recovery, not byte-verified"}

def _close(want, candidates, cutoff=0.78):
    """Best near-miss, for MANGLED. A URL off by one character should come
    back with the real value, not as a flat rejection Qwen can't fix."""
    want = str(want)
    best, score = None, 0.0
    for cand in candidates:
        s = difflib.SequenceMatcher(None, want.lower(), str(cand).lower()).ratio()
        if s > score: best, score = cand, s
    return best if score >= cutoff else None

def _imports_called(c, fid, addr):
    """Import names this function reaches directly or through a thunk."""
    names = {}
    for r in c.execute("SELECT site,to_addr,to_import,to_library,kind FROM fact_edges "
                       "WHERE file_id=? AND from_func=?", (fid, addr)):
        if r["to_import"]:
            names[r["to_import"].lower()] = {"name": r["to_import"], "library": r["to_library"],
                                             "via": r["kind"], "site": r["site"]}
        elif r["kind"] in ("direct", "thunk") and r["to_addr"]:
            for t in c.execute("SELECT to_import,to_library FROM fact_edges WHERE file_id=? "
                               "AND from_func=? AND kind='thunk_target' AND to_import!=''",
                               (fid, r["to_addr"])):
                names[t["to_import"].lower()] = {"name": t["to_import"], "library": t["to_library"],
                                                 "via": f"thunk {r['to_addr']}", "site": r["site"]}
    return names

def _callee_addrs(c, fid, addr):
    return [r[0] for r in c.execute(
        "SELECT DISTINCT to_addr FROM fact_edges WHERE file_id=? AND from_func=? "
        "AND to_addr!='' AND kind IN ('direct','thunk','unresolved')", (fid, addr))]

def _indirect_sites(c, fid, addr):
    return [r[0] for r in c.execute("SELECT site FROM fact_edges WHERE file_id=? AND "
                                    "from_func=? AND kind='indirect'", (fid, addr))]

def _check_calls(c, fid, claim, source):
    addr = facts._canon(c, fid, claim.get("function", ""))
    target = str(claim.get("target", "")).strip()
    if not addr or not target:
        return _result(claim, UNSUPPORTED, "calls needs function and target", source=source)
    indirect = _indirect_sites(c, fid, addr)
    if _ADDR.match(target) and "!" not in target:
        taddr = facts._canon(c, fid, target)
        callees = _callee_addrs(c, fid, addr)
        if taddr in callees:
            return _result(claim, GROUNDED, {"edge": f"{addr} -> {taddr}"}, source=source)
        near = None
        try:
            tv = int(taddr, 16)
            near = next((a for a in callees if _ADDR.match(a) and abs(int(a, 16) - tv) <= 0x20), None)
        except ValueError:
            pass
        near = near or _close(taddr, callees, 0.85)
        if near:
            return _result(claim, MANGLED, f"{addr} has no edge to {taddr}; the nearby real callee is {near}",
                           corrected={**claim, "target": near}, source=source)
        if indirect:
            return _result(claim, INCONCLUSIVE,
                           {"why": f"no direct edge {addr} -> {taddr}, but the function has "
                                   f"{len(indirect)} indirect call site(s) whose targets Ghidra "
                                   "didn't recover; the warehouse can't settle this",
                            "indirect_sites": indirect[:10]}, source=source)
        return _result(claim, UNGROUNDED,
                       f"{addr} has no call edge to {taddr} and no indirect sites to hide one",
                       source=source)
    name = target.partition("!")[2] if "!" in target else target
    called = _imports_called(c, fid, addr)
    if name.lower() in called:
        return _result(claim, GROUNDED, {"import": called[name.lower()]}, source=source)
    near = _close(name, [v["name"] for v in called.values()])
    if near:
        return _result(claim, MANGLED, f"{addr} doesn't call {name!r}; it calls {near!r}",
                       corrected={**claim, "target": near}, source=source)
    if indirect:
        return _result(claim, INCONCLUSIVE,
                       {"why": f"no direct or thunk edge from {addr} to {name}, but "
                               f"{len(indirect)} indirect site(s) could carry it",
                        "imports_actually_called": sorted(v["name"] for v in called.values())[:20]},
                       source=source)
    known = bool(facts._find_imports(c, fid, name))
    return _result(claim, UNGROUNDED,
                   {"why": f"{addr} doesn't call {name} directly or via thunk, and has no indirect sites",
                    "import_exists_in_binary": known,
                    "imports_actually_called": sorted(v["name"] for v in called.values())[:20]},
                   source=source)

def _check_caller_count(c, fid, claim, source):
    addr = facts._canon(c, fid, claim.get("function", ""))
    try: want = int(claim.get("count"))
    except (TypeError, ValueError):
        return _result(claim, UNSUPPORTED, "caller_count needs an integer count", source=source)
    callers = facts.callers_of(c, fid, addr, limit=100000)
    real = callers.get("caller_functions", 0)
    ptrs = len({r["from_func"] for r in callers.get("function_pointer_refs", []) if r["from_func"]})
    ev = {"caller_functions": real, "function_pointer_ref_functions": ptrs,
          "note": "pointer refs aren't callers; they're counted separately on purpose"}
    if want == real:
        return _result(claim, GROUNDED, ev, source=source)
    return _result(claim, MANGLED, ev, corrected={**claim, "count": real}, source=source)

def _strings_of(c, fid, addr=None):
    if addr:
        return [(r["address"], r["value"]) for r in c.execute(
            "SELECT DISTINCT s.address,s.value FROM fact_refs r JOIN fact_strings s "
            "ON s.file_id=r.file_id AND s.address=r.to_addr WHERE r.file_id=? AND "
            "r.from_func=? AND r.kind='string'", (fid, addr))]
    return [(r["address"], r["value"]) for r in c.execute(
        "SELECT address,value FROM fact_strings WHERE file_id=?", (fid,))]

def _check_string(c, fid, claim, source, referenced):
    value = str(claim.get("value", ""))
    if not value:
        return _result(claim, UNSUPPORTED, "string claim needs value", source=source)
    addr = facts._canon(c, fid, claim.get("function", "")) if referenced else None
    pool = _strings_of(c, fid, addr)
    for saddr, sval in pool:
        if value == sval or (len(value) >= 4 and value in sval):
            return _result(claim, GROUNDED,
                           {"string_address": saddr, "defined_value": sval[:240],
                            "exact": value == sval}, source=source)
    near = _close(value, [v for _a, v in pool])
    if near:
        return _result(claim, MANGLED,
                       f"no defined string matches {value!r} here; the real one is {near!r}",
                       corrected={**claim, "value": near}, source=source)
    if referenced:
        elsewhere = [a for a, v in _strings_of(c, fid) if value == v or (len(value) >= 4 and value in v)]
        return _result(claim, UNGROUNDED,
                       {"why": f"{addr} doesn't reference a defined string matching {value!r}",
                        "exists_elsewhere_in_binary": elsewhere[:5],
                        "strings_this_function_references": [v for _a, v in pool][:10],
                        "fix": "cite a string this function really references, or drop the typed "
                               "claim and describe a stack-built string in observations"},
                       source=source)
    return _result(claim, UNGROUNDED,
                   {"why": f"no defined string matches {value!r}",
                    "fix": "defined strings only - a stack-built or decoded string isn't in the "
                           "warehouse, so describe it in observations instead of claiming it here"},
                   source=source)

def _check_reachable(c, fid, claim, source):
    root = facts._canon(c, fid, claim.get("root", ""))
    target = str(claim.get("target", "")).strip()
    if not root or not target:
        return _result(claim, UNSUPPORTED, "reachable_from needs root (address) and target", source=source)
    root_rows = [dict(r) for r in c.execute(
        "SELECT kind,name FROM fact_roots WHERE file_id=? AND address=?", (fid, root))]
    direct = facts.path_to(c, fid, target, start=root, include_function_ptrs=False)
    if direct.get("found"):
        ev = {"path": direct.get("path"), "hops": direct.get("hops"), "root_kinds": root_rows}
        if not root_rows:
            return _result(claim, PARTIAL,
                           {**ev, "why": f"a direct path from {root} exists, but {root} isn't a "
                                         "known root (entry, export, TLS, DllMain), so this doesn't "
                                         "show the program reaches it"}, source=source)
        return _result(claim, GROUNDED, ev, source=source)
    if claim.get("direct"):
        return _result(claim, UNGROUNDED,
                       {"why": f"you claimed a direct path from {root} to {target}; the recovered "
                               "direct graph has none",
                        "indirect_call_sites_in_binary": direct.get("indirect_call_sites_in_binary"),
                        "fix": "drop direct:true if you meant 'could be reached', or name the path you saw"},
                       source=source)
    ptr = facts.path_to(c, fid, target, start=root, include_function_ptrs=True)
    if ptr.get("found"):
        return _result(claim, PARTIAL,
                       {"why": "no direct path; a path exists only through function-pointer refs, "
                               "and a pointer taken isn't proof the pointer gets called",
                        "path": ptr.get("path"), "root_kinds": root_rows}, source=source)
    return _result(claim, INCONCLUSIVE,
                   {"why": "no path in the recovered graph, direct or via pointers. That's a fact "
                           "about the graph, not proof of unreachability - indirect targets stay unknown",
                    "indirect_call_sites_in_binary": direct.get("indirect_call_sites_in_binary")},
                   source=source)

def _check_capability(c, fid, claim, source):
    """re-ground's conjunction rule: one matching string is how dead library
    code becomes a 'capability'. Both legs or it isn't grounded."""
    legs = {}
    if claim.get("import"):
        legs["import_call"] = _check_calls(c, fid, {"type": "calls", "function": claim.get("function"),
                                                    "target": claim["import"]}, source)
    if claim.get("string"):
        legs["string_ref"] = _check_string(c, fid, {"type": "string_referenced",
                                                    "function": claim.get("function"),
                                                    "value": claim["string"]}, source, True)
    if len(legs) < 2:
        return _result(claim, UNSUPPORTED,
                       "capability needs both import and string - a single leg is an ordinary claim",
                       source=source)
    outs = {k: v["outcome"] for k, v in legs.items()}
    ev = {"legs": {k: {"outcome": v["outcome"], "evidence": v["evidence"]} for k, v in legs.items()}}
    if all(o == GROUNDED for o in outs.values()):
        return _result(claim, GROUNDED, ev, source=source)
    if any(o in (GROUNDED, INCONCLUSIVE) for o in outs.values()):
        return _result(claim, PARTIAL,
                       {**ev, "why": "only part of the capability is grounded; find the missing "
                                     "leg or drop the claim before calling this suspicious"},
                       source=source)
    return _result(claim, UNGROUNDED, ev, source=source)

def check_claim(c, fid, claim, source="claims"):
    if not isinstance(claim, dict):
        return _result({"raw": str(claim)[:200]}, UNSUPPORTED, "claim isn't an object", source=source)
    t = claim.get("type")
    if t == "constant_at":
        return _result(claim, UNSUPPORTED,
                       "the warehouse has no constants table yet, so constant_at isn't checkable. "
                       "Put the constant in observations; don't ask for a gate we don't have.",
                       source=source)
    if t not in CLAIM_TYPES:
        return _result(claim, UNSUPPORTED, f"type must be one of {CLAIM_TYPES}", source=source)
    if not fid or not facts._facts_present(c, fid):
        return _result(claim, UNCHECKED,
                       "no facts loaded for this binary yet, so this claim was recorded, not "
                       "checked. Unchecked is not verified.", source=source)
    if t == "calls": return _check_calls(c, fid, claim, source)
    if t == "caller_count": return _check_caller_count(c, fid, claim, source)
    if t == "string_present": return _check_string(c, fid, claim, source, False)
    if t == "string_referenced": return _check_string(c, fid, claim, source, True)
    if t == "reachable_from": return _check_reachable(c, fid, claim, source)
    return _check_capability(c, fid, claim, source)

def claims_from_verdict(v, skip_addresses=()):
    """Typed claims Qwen wrote, plus the claim surface hiding in the
    per-function records. skip_addresses covers the calibration plant, whose
    function quite properly isn't in the warehouse."""
    skip = {str(a).lower().removeprefix("0x") for a in skip_addresses}
    out = []
    def skipped(addr):
        return str(addr or "").lower().removeprefix("0x") in skip
    for cl in (v.get("claims") or []):
        if isinstance(cl, dict) and (skipped(cl.get("function")) or skipped(cl.get("target"))):
            continue
        out.append((cl, "claims"))
    for rec in (v.get("function_reviews") or []):
        if not isinstance(rec, dict) or skipped(rec.get("address")):
            continue
        for name in (rec.get("sensitive_calls") or []):
            out.append(({"type": "calls", "function": rec.get("address"), "target": str(name)},
                        "function_reviews.sensitive_calls"))
        for s in (rec.get("strings_cited") or []):
            out.append(({"type": "string_referenced", "function": rec.get("address"),
                         "value": str(s)}, "function_reviews.strings_cited"))
    return out

def check_verdict(c, fid, v, job_id=None, attempt=1, skip_addresses=(), persist=True):
    """Returns (results, blocking_errors). MANGLED/UNGROUNDED/UNSUPPORTED
    always block, with the corrected value where we have one. PARTIAL blocks
    a SUSPICIOUS or urgent verdict only - a half-grounded capability is a
    fine reason to keep looking and a bad reason to accuse."""
    ensure_schema(c)
    results = [check_claim(c, fid, cl, src) for cl, src in claims_from_verdict(v, skip_addresses)]
    if persist and job_id:
        for r in results:
            c.execute("""INSERT OR REPLACE INTO claim_checks(job_id,file_id,attempt,source,claim_type,
                           claim_json,outcome,corrected_json,evidence_json,checked_at)
                         VALUES(?,?,?,?,?,?,?,?,?,?)""",
                      (job_id, fid, attempt, r["source"], (r["claim"] or {}).get("type"),
                       json.dumps(r["claim"], sort_keys=True), r["outcome"],
                       json.dumps(r["corrected"]) if r["corrected"] else None,
                       json.dumps(r["evidence"], default=str)[:4000], now()))
        c.commit()
    errs = []
    accusatory = v.get("verdict") == "SUSPICIOUS" or bool(v.get("urgent"))
    for r in results:
        o = r["outcome"]
        if o in (MANGLED, UNGROUNDED, UNSUPPORTED) or (o == PARTIAL and accusatory):
            msg = f"claim check {o} ({r['source']}): {json.dumps(r['claim'])}"
            ev = r["evidence"]
            msg += " - " + (ev if isinstance(ev, str) else str(ev.get("why") or ev)[:400])
            if r["corrected"]:
                msg += f" The warehouse value is {json.dumps(r['corrected'])} - use it, or drop the claim."
            if o == PARTIAL:
                msg += " A partial claim can't carry SUSPICIOUS; find the missing leg, drop it, or escalate."
            errs.append(msg)
    return results, errs

def known_false(c, fid, addresses=None, limit=20):
    """KNOWN FALSE negative memory (reverify). Refuted claims come back in
    later packets for this binary, because summaries drop exactly this and
    models cheerfully re-propose what the graph already refuted."""
    ensure_schema(c)
    rows = c.execute("SELECT claim_json,outcome,corrected_json,evidence_json,job_id FROM claim_checks "
                     "WHERE file_id=? AND outcome IN ('UNGROUNDED','MANGLED') ORDER BY id DESC LIMIT 200",
                     (fid,)).fetchall()
    want = {str(a).lower().removeprefix("0x") for a in (addresses or [])}
    out, seen = [], set()
    for r in rows:
        if r["claim_json"] in seen: continue
        cl = json.loads(r["claim_json"])
        addrs = {str(cl.get(k) or "").lower().removeprefix("0x") for k in ("function", "target", "root")}
        if want and not (want & addrs): continue
        seen.add(r["claim_json"])
        ev = json.loads(r["evidence_json"] or "null")
        out.append({"claim": cl, "outcome": r["outcome"],
                    "corrected": json.loads(r["corrected_json"]) if r["corrected_json"] else None,
                    "why": ev if isinstance(ev, str) else (ev or {}).get("why"),
                    "refuted_in": r["job_id"]})
        if len(out) >= limit: break
    return out

def store_function_reviews(c, job_id, fid, v):
    ensure_schema(c)
    n = 0
    for rec in (v.get("function_reviews") or []):
        c.execute("""INSERT OR REPLACE INTO function_reviews(job_id,file_id,address,classification,
                       behavior,sensitive_calls_json,strings_cited_json,proposed_name,created_at)
                     VALUES(?,?,?,?,?,?,?,?,?)""",
                  (job_id, fid, rec.get("address"), rec.get("classification"),
                   str(rec.get("behavior") or "")[:600],
                   json.dumps(rec.get("sensitive_calls") or []),
                   json.dumps(rec.get("strings_cited") or []),
                   rec.get("proposed_name") or None, now()))
        n += 1
        # A proposed name is advisory forever: an inferred label, never load-bearing.
        if rec.get("proposed_name") and fid:
            try:
                facts.add_label(c, fid, "function", rec["address"],
                                "proposed_name:" + str(rec["proposed_name"])[:120],
                                "qwen", "inferred", address=rec["address"],
                                detail="Qwen's suggested name from its per-function record. "
                                       "Advisory only; the code wins and no query treats it as fact.",
                                source_detail=job_id)
            except Exception:
                pass
    c.commit(); return n

def summary(results):
    out = {}
    for r in results: out[r["outcome"]] = out.get(r["outcome"], 0) + 1
    return out
