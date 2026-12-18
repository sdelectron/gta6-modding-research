# Shared config, path policy, ledger. Decompiled output lives under the
# configured audit root and never leaves it.
# Config: audit.config.json beside this file (see audit.config.example.json),
# or AUDIT_CONFIG=/path/to.json. Paths the operator supplies; nothing here
# ships with a real machine's layout.
import os, sqlite3, json, time, hashlib

_HERE=os.path.dirname(os.path.abspath(__file__))
_cfg_path=os.environ.get("AUDIT_CONFIG",os.path.join(_HERE,"audit.config.json"))
CONFIG=json.load(open(_cfg_path,encoding="utf-8")) if os.path.isfile(_cfg_path) else {}
def _c(k,d=""): return os.environ.get("AUDIT_"+k.upper(),CONFIG.get(k,d))
AUDIT_ROOT = os.path.abspath(_c("audit_root",os.path.join(_HERE,"audit-work")))
EVIDENCE   = os.path.join(AUDIT_ROOT, "evidence")
PACKETS    = os.path.join(AUDIT_ROOT, "packets")
VERDICTS   = os.path.join(AUDIT_ROOT, "verdicts")
LEDGER     = os.path.join(AUDIT_ROOT, "ledger.sqlite")
STATUS     = os.path.join(AUDIT_ROOT, "STATUS.md")
SKILLS     = _c("skills_dir",os.path.join(_HERE,"skills"))
GHIDRA     = _c("ghidra_headless","analyzeHeadless")
LLAMA      = _c("model_url","http://127.0.0.1:8099")
MODEL      = _c("model","local-model")
# In-scope input roots, e.g. {"target": "C:/path/you/supply"}. Nothing else is an input.
ROOTS = CONFIG.get("roots",{})
BENIGN = os.path.join(AUDIT_ROOT, "benchmark", "benign")
# Hard deny substrings, checked before the allow-list.
DENY_SUBSTRINGS = tuple(s.lower() for s in CONFIG.get("deny_substrings",[]))
NAMED_RULES = CONFIG.get("named_rules",[])  # [{pattern,priority,skill,depth,question}]
EXTRA_MAGICS = CONFIG.get("extra_magics",[])  # [[latin1-magic, format-name], ...]
OPAQUE_FORMATS = tuple(CONFIG.get("opaque_formats",["unknown-binary"]))
COHORT_FORMATS = tuple(CONFIG.get("cohort_only_formats",["PNG","JPEG","DDS","empty","text"]))

DISPOSITIONS = ("PENDING","ESCALATED","CODE_REVIEWED","DATA_VALIDATED",
                "CONTAINER_VALIDATED","RESIDUAL_OPAQUE","RESIDUAL_INCOMPLETE")

def norm(p): return os.path.normcase(os.path.abspath(str(p)))

def check_input_path(p, allow_benign=False):
    """Returns (ok, reason). Input must sit under an in-scope root."""
    n = norm(p)
    if any(d in n for d in DENY_SUBSTRINGS):
        return False, "path matches a configured deny rule. Escalate; do not examine it."
    allowed = [norm(r) for r in ROOTS.values()] + ([norm(BENIGN)] if allow_benign else [])
    if not any(n == a or n.startswith(a + os.sep) for a in allowed):
        return False, f"path is outside the approved roots {list(ROOTS.values())}"
    if not os.path.isfile(p):
        return False, "file does not exist"
    return True, ""

def check_output_path(p):
    n = norm(p)
    if not n.startswith(norm(AUDIT_ROOT) + os.sep):
        return False, f"output must stay under {AUDIT_ROOT}"
    return True, ""

def sha256_file(p, limit=None):
    h = hashlib.sha256(); n = 0
    with open(p, "rb") as f:
        while True:
            b = f.read(4*1024*1024 if limit is None else min(4*1024*1024, limit-n))
            if not b: break
            h.update(b); n += len(b)
            if limit is not None and n >= limit: break
    return h.hexdigest().upper()

def db():
    os.makedirs(AUDIT_ROOT, exist_ok=True)
    c = sqlite3.connect(LEDGER, timeout=60)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON")
    return c

SCHEMA = """
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, root TEXT, rel TEXT, path TEXT UNIQUE, size INTEGER,
  mtime REAL, sha256 TEXT, magic TEXT, format TEXT, ext TEXT,
  scan_json TEXT, scanned_at TEXT, scan_error TEXT,
  disposition TEXT DEFAULT 'PENDING');
CREATE INDEX IF NOT EXISTS ix_files_sha ON files(sha256);
CREATE INDEX IF NOT EXISTS ix_files_disp ON files(disposition);
CREATE INDEX IF NOT EXISTS ix_files_format ON files(format);
CREATE TABLE IF NOT EXISTS objects(
  id INTEGER PRIMARY KEY, parent_file INTEGER, parent_object INTEGER,
  name TEXT, offset INTEGER, size INTEGER, decoded_size INTEGER,
  sha256 TEXT, format TEXT, disposition TEXT DEFAULT 'PENDING', note TEXT);
CREATE TABLE IF NOT EXISTS regions(
  id INTEGER PRIMARY KEY, file_id INTEGER, object_id INTEGER,
  start INTEGER, end INTEGER, purpose TEXT, validation TEXT);
CREATE TABLE IF NOT EXISTS reviews(
  id INTEGER PRIMARY KEY, job_id TEXT, file_id INTEGER, question TEXT,
  required_depth TEXT, achieved_depth TEXT, verdict TEXT, verdict_json TEXT,
  accepted_at TEXT, reviewer TEXT);
CREATE TABLE IF NOT EXISTS residuals(
  id INTEGER PRIMARY KEY, file_id INTEGER, object_id INTEGER, scope TEXT,
  kind TEXT, extent_bytes INTEGER, reason TEXT, reopening TEXT,
  created_at TEXT, UNIQUE(scope, kind));
CREATE TABLE IF NOT EXISTS jobs(
  job_id TEXT PRIMARY KEY, kind TEXT, skill TEXT, priority INTEGER,
  file_id INTEGER, question TEXT, packet_path TEXT, status TEXT DEFAULT 'QUEUED',
  attempt INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT, last_error TEXT);
CREATE INDEX IF NOT EXISTS ix_jobs_status ON jobs(status, priority);
CREATE TABLE IF NOT EXISTS command_log(
  id INTEGER PRIMARY KEY, ts TEXT, requester TEXT, job_id TEXT, command TEXT,
  params_json TEXT, accepted INTEGER, reason TEXT, exit_code INTEGER,
  duration_s REAL, output_path TEXT, input_sha_before TEXT, input_sha_after TEXT);
CREATE TABLE IF NOT EXISTS functions(
  id INTEGER PRIMARY KEY, file_id INTEGER, address TEXT, name TEXT, bytes INTEGER,
  chars INTEGER, callers INTEGER, data_refs INTEGER, score INTEGER, signals TEXT,
  decompiled INTEGER DEFAULT 1, decompile_failed INTEGER DEFAULT 0,
  reviewed INTEGER DEFAULT 0, reviewed_job TEXT, batch_job TEXT,
  UNIQUE(file_id,address));
CREATE INDEX IF NOT EXISTS ix_fn_file ON functions(file_id, reviewed, score DESC);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""

def init_ledger():
    c = db(); c.executescript(SCHEMA)
    c.commit(); return c

def now(): return time.strftime("%Y-%m-%dT%H:%M:%S")

def closure(c):
    """Closure queries. A residual is an accounted-for gap and contributes
    zero validation; physical, decoded and unique bytes are reported
    separately and never summed."""
    q = lambda s, *a: c.execute(s, a).fetchone()[0] or 0
    out = {
      "files": q("SELECT COUNT(*) FROM files"),
      "physical_bytes": q("SELECT COALESCE(SUM(size),0) FROM files"),
      "unique_bytes": q("SELECT COALESCE(SUM(s),0) FROM (SELECT MIN(size) s FROM files WHERE sha256 IS NOT NULL GROUP BY sha256)"),
      "decoded_bytes": q("SELECT COALESCE(SUM(decoded_size),0) FROM objects"),
      "null_hash": q("SELECT COUNT(*) FROM files WHERE sha256 IS NULL"),
      "null_format": q("SELECT COUNT(*) FROM files WHERE format IS NULL OR format=''"),
      "scan_errors": q("SELECT COUNT(*) FROM files WHERE scan_error IS NOT NULL"),
      "objects": q("SELECT COUNT(*) FROM objects"),
      "residual_rows": q("SELECT COUNT(*) FROM residuals"),
      "residual_bytes": q("SELECT COALESCE(SUM(extent_bytes),0) FROM residuals"),
      "residuals_missing_fields": q("SELECT COUNT(*) FROM residuals WHERE reason IS NULL OR reopening IS NULL"),
      "by_disposition": {r[0]: {"files": r[1], "bytes": r[2] or 0} for r in c.execute(
          "SELECT disposition,COUNT(*),SUM(size) FROM files GROUP BY disposition")},
      "jobs": {r[0]: r[1] for r in c.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")},
      "reviews": q("SELECT COUNT(*) FROM reviews"),
      "functions_decompiled": q("SELECT COUNT(*) FROM functions WHERE decompiled=1"),
      "functions_failed": q("SELECT COUNT(*) FROM functions WHERE decompile_failed=1"),
      "functions_reviewed": q("SELECT COUNT(*) FROM functions WHERE reviewed=1"),
      "function_bytes_decompiled": q("SELECT COALESCE(SUM(bytes),0) FROM functions"),
      "function_bytes_reviewed": q("SELECT COALESCE(SUM(bytes),0) FROM functions WHERE reviewed=1"),
      "commands": q("SELECT COUNT(*) FROM command_log"),
      "commands_rejected": q("SELECT COUNT(*) FROM command_log WHERE accepted=0"),
    }
    out["pending"] = out["by_disposition"].get("PENDING", {}).get("files", 0)
    out["escalated"] = out["by_disposition"].get("ESCALATED", {}).get("files", 0)
    out["closed"] = bool(out["files"] and not out["null_hash"] and not out["null_format"]
                         and not out["pending"] and not out["escalated"]
                         and not out["residuals_missing_fields"] and not out["scan_errors"])
    return out
