"""Read-only selection of in-scope, indexed evidence. No execution of inputs."""
import contextlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
import urllib.error

import audit_common as audit
import codeindex
from reading_quality import MAX_TRIES, annotate, digest, note_path, read_state, save, source_text

ROOT = Path(audit.AUDIT_ROOT)
OUT = ROOT / "reading-v3"


def database():
    connection = sqlite3.connect(Path(audit.LEDGER).as_uri()+"?mode=ro", uri=True, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def same_build(binary):
    path = Path(binary["path"])
    try:
        return (audit.check_input_path(path)[0] and audit.check_input_path(path.resolve())[0]
                and re.fullmatch(r"[a-fA-F0-9]{64}", binary["sha256"] or "") is not None
                and audit.sha256_file(path) == binary["sha256"].upper())
    except OSError:
        return False


def evidence(binary, fn):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", binary["sha256"] or ""):
        raise ValueError("sha256")
    if not re.fullmatch(r"[\w.-]+", fn["address"]):
        raise ValueError("address")
    path = Path(codeindex.evidence_dir(binary["sha256"])) / "functions" / (fn["address"]+".txt")
    if not path.resolve().is_relative_to(Path(audit.EVIDENCE).resolve()):
        raise ValueError("path")
    raw = path.read_bytes()
    source_text(raw)
    return raw


def cache(binary, fn, raw):
    return note_path(ROOT, binary["sha256"], fn["address"], raw)


def selected(c, file_id):
    sql = "SELECT DISTINCT f.* FROM files f JOIN functions n ON n.file_id=f.id"
    files = c.execute(sql + (" WHERE f.id=?" if file_id is not None else ""),
                      (file_id,) if file_id is not None else ()).fetchall()
    for binary in files:
        ok = same_build(binary)
        for fn in c.execute("SELECT * FROM functions WHERE file_id=? ORDER BY id", (binary["id"],)).fetchall():
            if not ok or fn["decompile_failed"]:
                yield None, None
                continue
            try:
                raw = evidence(binary, fn)
                yield cache(binary, fn, raw), raw
            except (OSError, ValueError):
                yield None, None


@contextlib.contextmanager
def exclusive():
    import msvcrt
    OUT.mkdir(exist_ok=True)
    with (OUT / "run.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def work(manual=False, file_id=None, publish=None):
    # Do not change any scheduled window or run into its server restart.
    deadline = time.monotonic() + (2 * 3600 if manual else 600)
    def permit():
        hour = time.localtime().tm_hour
        minute = time.localtime().tm_min
        in_window = (7 <= hour < 23 and (hour, minute) < (22, 54)) if manual else (
            hour >= 23 or (hour, minute) < (6, 55))
        return in_window and time.monotonic() < deadline and not (ROOT / "STOP.txt").exists()

    summary = dict(started=audit.now(), state="running", attempted=0, accepted=0,
                   held=0, unavailable=0, skipped=0, reasons={})
    def report():
        summary["updated"] = audit.now()
        save(OUT / "progress.json", summary)
    with exclusive(), contextlib.closing(database()) as c:
        report()
        try:
            for turn in range(MAX_TRIES):
                retries = 0
                for path, raw in selected(c, file_id):
                    if not permit():
                        summary["state"] = "paused"
                        return
                    if path is None:
                        summary["unavailable"] += int(turn == 0)
                        continue
                    state = read_state(path, raw)
                    if state["status"] in ("accepted", "held"):
                        summary["skipped"] += int(turn == 0)
                        continue
                    summary["attempted"] += 1
                    report()
                    state = annotate(path, raw, permit)
                    status = state["status"]
                    if status in ("retry", "held"):
                        reasons = summary["reasons"]
                        error = state["errors"][-1]
                        reasons[error] = reasons.get(error, 0) + 1
                    if status == "retry":
                        retries += 1
                    if status in ("accepted", "held"):
                        summary[status] += 1
                    report()
                    if publish and (summary["attempted"] == 1 or summary["attempted"] % 4 == 0):
                        publish()
                if not retries:
                    break
            summary["state"] = "finished" if permit() else "paused"
        except Exception as exc:
            summary["state"] = "interrupted"
            summary["failure"] = type(exc).__name__
            if isinstance(exc, urllib.error.HTTPError):
                summary["http"] = exc.code
            raise
        finally:
            report()
            if publish:
                publish()


if __name__ == "__main__":
    # A single explicit file ID for a local daylight pass. Rebuild only with the v3 renderer.
    def refresh():
        renderer = Path(__file__).with_name("review_tree.py")
        if "from reading_display import" in renderer.read_text(encoding="utf8"):
            import review_tree
            review_tree.main()
    work(manual=True, file_id=int(sys.argv[1]), publish=refresh)
