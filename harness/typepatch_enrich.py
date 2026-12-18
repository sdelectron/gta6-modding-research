# Operator-side TypePatch enrichment. Produces a struct-label sidecar at
# <audit_root>/typepatch/<sha16>/plan.json that Qwen can query through the
# whitelisted typepatch_structs command. The original pseudocode is never
# replaced: TypePatch cleared 92 raw offset derefs to 2 on our benign test,
# but it also mistyped one float parameter as a struct pointer, so its output
# stays advisory. CPU only by default, so it never squeezes Qwen's GPU.
#
# Usage:  python typepatch_enrich.py <binary> [--force-large]
# Guard:  binaries over 30 MB are refused without --force-large, because
#         TypePatch imports a fresh Ghidra project and the title deserves a
#         deliberate decision, not an accident.
import hashlib, json, os, shutil, subprocess, sys, time, urllib.request

import sys as _s; _s.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from audit_common import AUDIT_ROOT as AUDIT, CONFIG
EVAL = os.path.join(AUDIT, "typepatch-eval")
REPO = os.path.join(EVAL, "TypePatchLLM")
PY = os.path.join(EVAL, "venv", "Scripts", "python.exe")
LLAMA = CONFIG.get("llama_server","llama-server")
GGUF = os.path.join(EVAL, "model", "typepatch-lfm3-1.7b-v2-Q4_K_M.gguf")
GHIDRA_HOME = CONFIG.get("ghidra_home","")  # headless scripts verified on Ghidra 12.1.4
PORT = 8098

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest().upper()

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    binary = os.path.abspath(sys.argv[1])
    from audit_common import check_input_path
    ok,why=check_input_path(binary,allow_benign=True)
    if not ok: print(why); return 2
    size = os.path.getsize(binary)
    if size > 30 * 1024 * 1024 and "--force-large" not in sys.argv:
        print(f"{size/1e6:.0f} MB is over the 30 MB guard. TypePatch re-imports a fresh "
              "Ghidra project, so a binary this size is a deliberate decision: rerun "
              "with --force-large when the queue is idle.")
        return 2
    sha = sha256(binary)
    out = os.path.join(AUDIT, "typepatch", sha[:16])
    if os.path.isfile(os.path.join(out, "plan.json")):
        print(f"sidecar already exists: {out}"); return 0
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ, TYPEPATCH_CACHE_DIR=os.path.join(EVAL, "model"),
               GHIDRA_HEADLESS_MAXMEM="4G")
    server = subprocess.Popen(
        [LLAMA, "-m", GGUF, "--host", "127.0.0.1", "--port", str(PORT),
         "-c", "16384", "-np", "2", "-t", "4", "-ngl", "0", "-fa", "on",
         "--jinja", "--alias", "typepatch-lfm3-1.7b-v2"],
        stdout=open(os.path.join(out, "llama.log"), "wb"), stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=2); break
            except Exception:
                time.sleep(2)
        t0 = time.time()
        r = subprocess.run(
            [PY, "-m", "serving.cli", "run-binary", binary, "--out", out,
             "--backend", "llama", "--server", f"http://127.0.0.1:{PORT}",
             "--workers", "2", "--ghidra-home", GHIDRA_HOME],
            cwd=REPO, env=env, capture_output=True, text=True)
        open(os.path.join(out, "enrich.log"), "w").write(r.stdout + r.stderr)
        if r.returncode or not os.path.isfile(os.path.join(out, "plan.json")):
            print("enrichment failed; see", os.path.join(out, "enrich.log")); return 1
        plan = json.load(open(os.path.join(out, "plan.json")))
        # keep the sidecar small: labels and report stay, scratch project goes
        shutil.rmtree(os.path.join(out, "ghidra_proj"), ignore_errors=True)
        print(f"sidecar ready: {out}  structs={len(plan.get('structs', []))} "
              f"functions={len(plan.get('functions', {}))}  {time.time()-t0:.0f}s")
        return 0
    finally:
        server.terminate()

if __name__ == "__main__":
    raise SystemExit(main())
