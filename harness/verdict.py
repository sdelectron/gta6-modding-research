# ONE verdict schema for every job type, and the validator that enforces it.
# Base is Gemini's packet-tied JSON, plus the harness author's limitations/NOT_CHECKED and
# Astra's attempt counter and evidence IDs. Rejections go back to Qwen in
# plain language it can act on.
import re, json

VERDICTS={"CLEAN","CLEAN_OUTER_RESIDUAL","SUSPICIOUS","ESCALATE","NEEDS_EVIDENCE","BLOCKED"}
DEPTHS={"NONE","HEADER","STRUCTURE","IMPORTS_XREFS","TARGETED_DECOMPILE","FULL_DECOMPILE","DATA","CONTAINER"}
NEXT={"CLOSE","FOLLOWUP","ESCALATE_REVIEWER","URGENT_HALT"}
SCHEMA={
 "schema_version":"1 or 2 (integer); the packet's verdict_schema says which",
 "packet_id":"exact packet_id from the packet",
 "artifact_sha256":"exact 64-hex from the packet, or null for cohort packets",
 "question":"the packet's question, copied",
 "hypothesis":"one falsifiable sentence",
 "hypothesis_result":"CONFIRMED | FALSIFIED | INCONCLUSIVE",
 "verdict":"CLEAN | CLEAN_OUTER_RESIDUAL | SUSPICIOUS | ESCALATE | NEEDS_EVIDENCE | BLOCKED",
 "required_depth":"from the packet",
 "achieved_depth":"NONE | HEADER | STRUCTURE | IMPORTS_XREFS | TARGETED_DECOMPILE | FULL_DECOMPILE | DATA | CONTAINER",
 "observations":[{"claim":"a fact, in your own words","evidence_ids":["E1"]}],
 "counterevidence":"the strongest ordinary explanation, or the most consequential unresolved alternative",
 "evidence_refs":["addresses/offsets/counts you actually saw"],
 "limitations":["what this packet could not settle; never empty on a hard target"],
 "residual":None,
 "attempt":"integer from the packet",
 "urgent":False,
 "next_action":"CLOSE | FOLLOWUP | ESCALATE_REVIEWER | URGENT_HALT",
}
# Schema v2 (2026-12-17) adds the machine-checkable surface: per-function
# records for review batches (A4) and typed claims (A3, checked in claims.py
# against the facts warehouse - this file checks shape, claims.py checks truth
# where truth is checkable). v1 stays valid for named/cohort/archive jobs, so
# nothing already queued breaks; a v1 packet may also answer in v2 if Qwen
# wants its claims checked.
SCHEMA_V2_EXTRA={
 "function_reviews":[{"address":"exact batch address",
   "classification":"ordinary | signal_explained | suspicious | inconclusive",
   "behavior":"one line, your own words",
   "sensitive_calls":["import names or addresses this function really calls"],
   "strings_cited":["defined strings this function really references"],
   "proposed_name":"optional, advisory, or null"}],
 "claims":[{"type":"calls|caller_count|string_present|string_referenced|reachable_from|capability",
   "...":"typed fields per type; see the packet instructions"}],
}
CLASSIFICATIONS={"ordinary","signal_explained","suspicious","inconclusive"}
RECORD_KEYS={"address","classification","behavior","sensitive_calls","strings_cited","proposed_name"}
CODE=re.compile(r"(?m)^\s*(void|int|long|char|undefined\d*|if\s*\(|return\s+.*;)|FUN_[0-9a-f]+\s*\([^)]*\)\s*\{|\{\s*$")

def validate(v, packet, seen_text=""):
    errs=[]
    if not isinstance(v,dict): return ["verdict is not a JSON object"]
    want_schema=packet.get("verdict_schema",1)
    ver=v.get("schema_version")
    if ver not in (1,2): return ["schema_version must be integer 1 or 2"]
    if want_schema==2 and ver!=2:
        return ["this packet needs schema_version 2: one function_reviews record per batch "
                "address plus a claims list (possibly empty). The packet instructions show the shape."]
    fields=set(SCHEMA)| (set(SCHEMA_V2_EXTRA) if ver==2 else set())
    for k in fields:
        if k not in v: errs.append(f"missing field {k}")
    extra=set(v)-fields
    if extra: errs.append(f"unknown fields {sorted(extra)} - the schema is closed")
    if errs: return errs
    if v["packet_id"]!=packet["packet_id"]: errs.append(f"packet_id must be {packet['packet_id']}")
    want=packet.get("artifact_sha256")
    if want and str(v["artifact_sha256"]).upper()!=str(want).upper():
        errs.append("artifact_sha256 does not match the packet. Copy it, never retype it from memory.")
    if v["verdict"] not in VERDICTS: errs.append(f"verdict must be one of {sorted(VERDICTS)}")
    if v["achieved_depth"] not in DEPTHS: errs.append(f"achieved_depth must be one of {sorted(DEPTHS)}")
    if v["next_action"] not in NEXT: errs.append(f"next_action must be one of {sorted(NEXT)}")
    if v["hypothesis_result"] not in ("CONFIRMED","FALSIFIED","INCONCLUSIVE"):
        errs.append("hypothesis_result must be CONFIRMED, FALSIFIED or INCONCLUSIVE")
    if v["attempt"]!=packet.get("attempt",1):
        errs.append(f"attempt must be {packet.get('attempt',1)}; the operator owns this counter")
    known={e["id"] for e in packet.get("evidence",[])}
    obs=v["observations"]
    if not isinstance(obs,list) or not obs:
        errs.append("observations needs at least one claim with evidence_ids")
    else:
        for o in obs:
            if not isinstance(o,dict) or not o.get("claim") or not o.get("evidence_ids"):
                errs.append("each observation needs a claim and a non-empty evidence_ids list"); break
            bad=[i for i in o["evidence_ids"] if known and i not in known]
            if bad: errs.append(f"unknown evidence ids {bad}; valid ids are {sorted(known)}")
    if not isinstance(v["limitations"],list) or not v["limitations"]:
        errs.append("limitations is never empty. Name what this packet could not settle.")
    if not str(v.get("counterevidence") or "").strip():
        errs.append("counterevidence is required: strongest ordinary explanation, or the unresolved alternative")
    # opaque interiors can never close as CLEAN
    outcome=(packet.get("container_outcome") or "")
    if outcome in ("OPAQUE_RESIDUAL","TOC_PARSED_ENCRYPTED") and v["verdict"]=="CLEAN":
        errs.append(f"container_outcome is {outcome}, so CLEAN is impossible. Use CLEAN_OUTER_RESIDUAL "
                    "with the opaque byte count, or escalate.")
    if v["verdict"]=="CLEAN_OUTER_RESIDUAL":
        r=v.get("residual") or {}
        if not isinstance(r,dict) or not r.get("extent_bytes") or not r.get("reason") or not r.get("reopening"):
            errs.append("CLEAN_OUTER_RESIDUAL needs residual {extent_bytes, reason, reopening}. "
                        "A residual is an accounted-for gap, never a pass.")
    if v["verdict"]=="CLEAN" and v["achieved_depth"] in ("NONE","HEADER"):
        errs.append("you cannot claim CLEAN at that depth. Do the work, or say NEEDS_EVIDENCE.")
    if v["attempt"]>=3 and v["verdict"] in ("NEEDS_EVIDENCE",):
        errs.append("third attempt: ESCALATE with what you tried. Retrying is the failure, not escalating.")
    if v.get("urgent") and v["next_action"]!="URGENT_HALT":
        errs.append("urgent findings must set next_action URGENT_HALT")
    if v["next_action"]=="URGENT_HALT" and not v.get("urgent"):
        errs.append("URGENT_HALT needs urgent=true and evidence of credential collection, silent upload, "
                    "persistence, or a validated executable hidden in an archive")
    if ver==2:
        errs += _validate_v2(v, packet)
    blob=json.dumps(v)
    limit=30000 if ver==2 else 12000
    if len(blob)>limit: errs.append("verdict is too long. Describe behavior; do not paste tool output.")
    claims=" ".join(str(o.get("claim","")) for o in obs if isinstance(o,dict))
    if CODE.search(claims) or "```" in blob:
        errs.append("decompiled code in the verdict. It stays on the PC: describe behavior and cite addresses.")
    # evidence refs must have been in what the model actually saw
    if seen_text:
        for r in (v.get("evidence_refs") or [])[:20]:
            toks=re.findall(r"0x[0-9a-fA-F]{4,}|\b[0-9a-fA-F]{8,16}\b", str(r))
            for t in toks:
                if t.lower() not in seen_text.lower() and t.lower().removeprefix("0x") not in seen_text.lower():
                    errs.append(f"evidence ref {t} never appeared in the packet or tool output. "
                                "Cite only addresses you actually saw.")
                    break
    return errs


def _validate_v2(v, packet):
    errs=[]
    claims=v.get("claims")
    if not isinstance(claims,list) or len(claims)>60:
        errs.append("claims must be a list of at most 60 typed claim objects (empty is fine)")
    elif any(not isinstance(x,dict) or not x.get("type") for x in claims):
        errs.append("each claim needs a type; see the packet instructions for the typed shapes")
    recs=v.get("function_reviews")
    batch=list(packet.get("addresses") or [])
    if not isinstance(recs,list):
        return errs+["function_reviews must be a list"]
    if not batch:
        if recs: errs.append("this packet has no batch addresses, so function_reviews must be []")
        return errs
    got=[str(r.get("address")) for r in recs if isinstance(r,dict)]
    if len(got)!=len(recs) or set(got)!=set(batch) or len(got)!=len(set(got)):
        missing=sorted(set(batch)-set(got)); extra=sorted(set(got)-set(batch))
        dup=sorted({a for a in got if got.count(a)>1})
        errs.append("function_reviews must cover the batch exactly once per address. "
                    f"Missing {missing}, not in batch {extra}, duplicated {dup}. "
                    "A function you can't classify is inconclusive, not omitted.")
        return errs
    for r in recs:
        a=r["address"]
        bad=set(r)-RECORD_KEYS
        if bad: errs.append(f"record {a} has unknown fields {sorted(bad)}")
        if r.get("classification") not in CLASSIFICATIONS:
            errs.append(f"record {a} classification must be one of {sorted(CLASSIFICATIONS)}")
        if not str(r.get("behavior") or "").strip() or len(str(r.get("behavior"))) > 600:
            errs.append(f"record {a} needs a one-line behavior note (under 600 chars), in your own words")
        for k in ("sensitive_calls","strings_cited"):
            x=r.get(k)
            if not isinstance(x,list) or len(x)>20 or any(not isinstance(i,str) or len(i)>300 for i in x):
                errs.append(f"record {a} {k} must be a list of at most 20 short strings; "
                            "these get checked against the facts warehouse, so list only what the function really does")
        pn=r.get("proposed_name")
        if pn is not None and (not isinstance(pn,str) or len(pn)>120 or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",pn)):
            errs.append(f"record {a} proposed_name must be null or one identifier; it's advisory either way")
    classes={r.get("classification") for r in recs}
    if "suspicious" in classes and v["verdict"]=="CLEAN":
        errs.append("a function you classified suspicious can't sit inside a CLEAN batch. "
                    "Use SUSPICIOUS or ESCALATE, or reclassify with the evidence that settles it.")
    if v["verdict"]=="SUSPICIOUS" and "suspicious" not in classes:
        errs.append("SUSPICIOUS needs at least one function classified suspicious - name it, "
                    "or use ESCALATE/NEEDS_EVIDENCE for worry you can't pin to a function.")
    return errs
