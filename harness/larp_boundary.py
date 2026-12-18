# Wrapper-boundary seeding: a compatibility wrapper already holds a tested
# dictionary of what its target asks the platform for, so the names in its
# own strings become seed labels in the fact warehouse before the model judges
# functions in earnest. Written for a Rust wrapper (panic/log strings carry
# source module paths and hook names); adjust the patterns for yours.
# Everything lands as source='larp_strings', confidence='asserted', because a
# wrapper saying so is not Ghidra proving so. It doesn't resolve hook names to
# addresses, run Ghidra, execute anything, or touch the target. The shoreline
# is a real map of the shoreline.
import os, sys, json, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_common import *
import facts

LARP_EXE = CONFIG.get("wrapper_exe","")
LARP_ROOT = CONFIG.get("wrapper_root","")
READABLE = CONFIG.get("wrapper_readable",["README.txt","BUILD.txt"])

def _clean(s):
    s = " ".join(s.split()).strip(" .,:;")
    if not (3 <= len(s) <= 90):
        return None
    if any(ord(ch) < 0x20 or ord(ch) > 0x7e for ch in s):
        return None
    if s.lower() in ("none", "the", "a", "an"):
        return None
    return s

def scan_larp(path=LARP_EXE):
    """Deterministic string scan of larp.exe. Rust packs string literals
    without separators, so every pattern here anchors on Larp's own log
    phrasing rather than hoping for null terminators."""
    ok, why = check_input_path(path)
    if not ok:
        return {"error": why}
    import hashlib
    with open(path,"rb") as stream:
        raw = stream.read()
    fingerprint = hashlib.sha256(raw).hexdigest()
    txt = raw.decode("latin1")

    modules = sorted(set(re.findall(r"(?:crates|apps)\\[\w\-]+(?:\\[\w\-]+)+\.rs", txt)))
    hle = [m for m in modules if r"larp-hle\src\modules" in m]
    loader = [m for m in modules if "larp-loader" in m]

    hooks = {}
    def add_hook(name, how):
        name = _clean(name)
        if name and name.lower() not in ("none for this build",):
            hooks.setdefault(name, how)
    for m in re.finditer(r"hook: ([A-Za-z0-9_][A-Za-z0-9_ '\-/(),]{2,80}?) at title\+", txt):
        add_hook(m.group(1), "log line names the hook and prints its title offset at runtime")
    for m in re.finditer(r"hook: none for this build \(([^)]{3,80})\)", txt):
        add_hook(m.group(1), "fallback log line (hook: none for this build ...) names the hook or hook group")
    for m in re.finditer(r"hook: ([A-Za-z0-9_][A-Za-z0-9_ '\-/(),]{2,80}?) not (?:patched|placed|replaced|hooked)[:;]", txt):
        add_hook(m.group(1), "failure log line names the hook")
    for m in re.finditer(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+){2,9}) at title\+", txt):
        add_hook(m.group(1), "snake_case title-function name in a title+ log line")
    # Names Larp uses for title functions it replaces also surface as bare
    # identifiers next to hook tables, but Rust concatenates them
    # and splitting that reliably
    # needs the code's string lengths. Qwen reading hooks.rs's decompiled
    # equivalent gets them cleanly; guessing boundaries here would invent
    # names, so this scan doesn't.

    unimpl = sorted({x for x in (
        [_clean(m.group(1) + ": " + m.group(2)) for m in re.finditer(
            r"([A-Za-z][A-Za-z0-9_ ]{2,40}): ([a-z][A-Za-z0-9_ ]{0,40}?) ?not implemented", txt)]
        + [_clean(m.group(1)) for m in re.finditer(
            r"\b(audio coprocessor method|GetProcAddress|texture computer)\b[^A-Za-z]{0,3}(?:method )?not implemented", txt)]
        ) if x and "NotImplemented" not in x and len(x.split(":")[0].split()) <= 3})
    dlls = sorted({m.lower() for m in re.findall(r"\b([A-Za-z][\w\-]{2,40}\.dll)\b", txt)
                   if not m.lower().startswith(("api-ms-",))})
    switches = sorted(set(re.findall(r"\b(LARP_[A-Z][A-Z0-9_]{2,40})\b", txt)))
    return {"path": path, "size": len(raw), "source_sha256": fingerprint,
            "source_modules": modules, "hle_modules": hle, "loader_modules": loader,
            "hooks": [{"name": k, "how": v} for k, v in sorted(hooks.items())],
            "title_plus_log_sites": len(re.findall(r"title\+", txt)),
            "unimplemented_areas": unimpl, "dll_names": dlls,
            "larp_switches_seen": len(switches)}

def readable_inventory(root=LARP_ROOT):
    out = {"readable_present": [], "symbol_material_in_root_or_bin": []}
    for rel in READABLE:
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            out["readable_present"].append({"rel": rel, "size": os.path.getsize(p)})
    for d in (root, os.path.join(root, "bin")):
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.lower().endswith((".pdb", ".h", ".hpp", ".def", ".lib", ".map", ".sym")):
                    out["symbol_material_in_root_or_bin"].append(os.path.join(d, f))
    out["note"] = "Configs describe options, not the platform surface; the dictionary lives in the wrapper's code and strings."
    return out

def seed_labels(c, scan=None, larp_file_id=0, title_file_id=0):
    """Write the string-derived labels. Hooks bind to the title's file_id when
    the caller knows it (address still empty until Qwen resolves the offset);
    everything else stays cross-binary rather than pretending."""
    scan = scan or scan_larp()
    if "error" in scan:
        return scan
    n = {"hooks": 0, "modules": 0, "dlls": 0, "unimplemented": 0}
    for h in scan["hooks"]:
        facts.add_label(c, title_file_id, "hook", h["name"], "larp_hook_or_patch",
                        "larp_strings", "asserted",
                        detail="A string mentions a possible hook. Target, build and execution are unconfirmed.",
                        source_detail=str(scan["path"]), evidence={"source_sha256":scan.get("source_sha256"),"basis":"string only","runtime":"unverified"})
        n["hooks"] += 1
    for m in scan["source_modules"]:
        if r"larp-hle\src\modules" in m:
            label, detail = "hle_boundary_module", (
                "A source path names a module. Implementation, call routing and parameter types remain unknown.")
        elif "larp-loader" in m:
            label, detail = "loader_module", (
                "A path mentions the loader. Its role and runtime use are unverified.")
        elif m.endswith("hooks.rs"):
            label, detail = "hooks_module", "The hook table itself, by name."
        else:
            label, detail = "larp_source_module", "Source path carried in Rust log/panic strings."
        facts.add_label(c, larp_file_id, "module", m, label, "larp_strings",
                        "asserted", detail=detail, source_detail=str(scan["path"]), evidence={"source_sha256":scan.get("source_sha256"),"basis":"string only","runtime":"unverified"})
        n["modules"] += 1
    for d in scan["dll_names"]:
        facts.add_label(c, 0, "module", d, "dll_name_in_larp", "larp_strings", "asserted",
                        detail=("Named somewhere in larp.exe. Boundary DLLs, host DLLs it "
                                "loads, and DLLs it refuses all look alike at string level; "
                                "the code decides which."),
                        source_detail=str(scan["path"]), evidence={"source_sha256":scan.get("source_sha256"),"basis":"string only","runtime":"unverified"})
        n["dlls"] += 1
    for u in scan["unimplemented_areas"]:
        facts.add_label(c, larp_file_id, "module", u, "larp_says_unimplemented",
                        "larp_strings", "asserted",
                        detail="A message says not implemented. Reachability, return value and fallback behavior are unknown.",
                        source_detail=str(scan["path"]), evidence={"source_sha256":scan.get("source_sha256"),"basis":"string only","runtime":"unverified"})
        n["unimplemented"] += 1
    return {"labels_written": n,
            "note": "All asserted, none proven. Addresses stay empty until Qwen reads "
                    "the hook and loader code through the normal queue."}

def attribute_modules(c, larp_file_id):
    """Once larp.exe's own facts are loaded, tie functions to source modules.

    Rust's log and panic macros embed file!() at the call site, so a function
    that references the string crates\\larp-hle\\src\\modules\\net.rs almost
    certainly lives in net.rs. That's a deterministic graph query over
    fact_refs, not a model judgment, and it's what turns "prioritize the
    network boundary" from a wish into a list of addresses. Confidence stays
    'derived': inlining can carry a log line into a caller in another module,
    so a function may collect two modules, and both rows stay."""
    facts.ensure_schema(c)
    rows = c.execute(
        """SELECT DISTINCT r.from_func, s.value FROM fact_refs r
           JOIN fact_strings s ON s.file_id=r.file_id AND s.address=r.to_addr
           WHERE r.file_id=? AND r.kind='string' AND r.from_func!=''
             AND s.truncated=0 AND s.value LIKE '%.rs%'""",
        (larp_file_id,)).fetchall()
    n = 0; modules = {}
    for r in rows:
        m = re.search(r"(?:crates|apps)\\[\w\-]+(?:\\[\w\-]+)+\.rs", r[1])
        if not m:
            continue
        facts.add_label(c, larp_file_id, "function", r[0], "larp_module:" + m.group(0),
                        "ghidra_string_reference", "derived", address=r[0], evidence={"basis":"static string reference","module_ownership":"unverified"},
                        detail=("Function references this module's path string, which "
                                "Rust embeds at log/panic call sites. Inlining can blur "
                                "this, so treat it as strong evidence, not proof."))
        n += 1; modules[m.group(0)] = modules.get(m.group(0), 0) + 1
    return {"function_module_labels": n, "modules_with_functions": len(modules),
            "top_modules": sorted(modules.items(), key=lambda x: -x[1])[:20],
            "note": "Functions with no log or panic line get no label. Silence isn't "
                    "absence from a module, it's just silence."}

def _main(argv):
    import argparse
    p = argparse.ArgumentParser(description="Seed Larp-boundary labels from strings.")
    p.add_argument("--db", default=None)
    p.add_argument("--write", action="store_true",
                   help="actually write labels (default is a dry inventory)")
    p.add_argument("--larp-file-id", type=int, default=0)
    p.add_argument("--title-file-id", type=int, default=0)
    a = p.parse_args(argv)
    scan = scan_larp()
    out = {"readable": readable_inventory(),
           "scan_summary": {k: (len(v) if isinstance(v, list) else v)
                            for k, v in scan.items()},
           "hle_modules": scan.get("hle_modules", []),
           "hooks": scan.get("hooks", []),
           "unimplemented_areas": scan.get("unimplemented_areas", [])}
    if a.write:
        c = facts.connect(a.db)
        out["seed"] = seed_labels(c, scan, a.larp_file_id, a.title_file_id)
    print(json.dumps(out, indent=1))
    return 0

if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
