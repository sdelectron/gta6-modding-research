#!/usr/bin/env python3
"""
Council - read-only transcript viewer for multi-model rounds.

Python standard library only. No external assets, no writes to the council
folder, no POST/PUT/DELETE handlers. It renders every .md file under
COUNCIL_DIR (recursively) as one readable transcript,
grouped by round and labelled by author, and the page refreshes itself
when a file appears or changes.

Binds only to this PC's Tailscale address and to localhost, so it is
not from the LAN or the internet unless you say so.
There is no password; set COUNCIL_TAILSCALE_IP to your own Tailscale
address if you want your devices to reach it, and membership is the gate.

Deliberately separable, because the plan is for a nicer frontend later:
data (load_transcript / transcript_data), Markdown rendering, the v1 HTML
page, and the HTTP server are independent sections below. A new frontend
only needs GET /api/transcript and GET /api/version - see README.md for the
schema. It should never need to touch this file.

MIT licensed. Standard library only.
"""

import hashlib
import html
import json
import os
import re
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

COUNCIL_DIR = Path(os.environ.get("COUNCIL_DIR", "./council"))
PORT = int(os.environ.get("COUNCIL_PORT", "8765"))
TAILSCALE_IP = os.environ.get("COUNCIL_TAILSCALE_IP", "")
LOG_PATH = Path(__file__).with_name("council_viewer.log")
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
             "tasks", "logs", "scripts", "_viewer", "viewer"}
MAX_FILE_BYTES = 2_000_000

AUTHORS = [
    # key,      display,        initials, patterns in path/filename
    ("brief",   "The brief",    "§",      ("brief", "readme", "charter", "rules", "join", "agents")),
    ("nolan",   "nolan",        "N",      ("nolan", "Muse")),
    ("gemini",  "Gemini",       "G",      ("gemini", "antigravity")),
    ("qwen",    "Qwen (local)", "Q",      ("qwen", "local")),
    ("astra",   "Astra",        "A",      ("astra", "codex", "chatgpt")),
    ("operator","Operator",    "O",      ("operator","decisions")),
    ("council", "Council",      "C",      ()),
]
AUTHOR_ORDER = {a[0]: i for i, a in enumerate(AUTHORS)}


def log(message):
    line = "%s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), message)
    try:
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass
    try:
        sys.stderr.write(line)
    except Exception:
        pass


# --------------------------------------------------------------------------
# Finding and classifying council files
# --------------------------------------------------------------------------

def council_files():
    if not COUNCIL_DIR.is_dir():
        return []
    found = []
    for root, dirs, names in os.walk(COUNCIL_DIR):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith(".")]
        for name in names:
            if name.lower().endswith((".md", ".markdown")) and not name.startswith("."):
                p = Path(root) / name
                try:
                    st = p.stat()
                except OSError:
                    continue
                found.append((p, st.st_mtime, st.st_size))
    return found


def detect_author(rel):
    low = rel.lower().replace("\\", "/")
    stem = Path(low).stem
    # A brief/readme wins only when the filename itself says so, otherwise
    # "nolan-plan.md" inside a "briefs" folder would be mislabelled.
    if any(w == stem or stem.startswith(w + "-") or stem.startswith(w + "_")
           or stem.endswith("-" + w) for w in AUTHORS[0][3]):
        return "brief"
    for key, _display, _init, patterns in AUTHORS[1:-1]:
        if any(p in low for p in patterns):
            return key
    return "council"


def detect_round(rel, author):
    if author == "brief":
        return 0
    low = rel.lower()
    m = re.search(r"round[\s\-_]*(\d+)", low) or re.search(r"(?:^|[/\\\-_])r(\d+)(?:[/\\\-_.]|$)", low)
    if m:
        return int(m.group(1))
    if any(w in low for w in ("cross", "critique", "rebuttal", "response", "review", "examination")):
        return 2
    if any(w in low for w in ("synthesis", "consensus", "verdict", "final", "decision")):
        return 3
    if any(w in low for w in ("plan", "proposal", "position", "opening", "submission")):
        return 1
    return 1


def kind_of(rel, author):
    low = rel.lower()
    if author == "brief":
        return (0, "Brief")
    if "reserved" in low or "placeholder" in low:
        return (4, "Seat reserved")
    if any(w in low for w in ("synthesis", "consensus", "verdict", "final", "decision")):
        return (3, "Synthesis")
    if any(w in low for w in ("cross", "critique", "rebuttal", "response", "review", "examination")):
        return (2, "Cross-examination")
    if any(w in low for w in ("plan", "proposal", "position", "opening", "submission")):
        return (1, "Plan")
    r = detect_round(rel, author)
    if r == 1:
        return (1, "Plan")
    if r == 2:
        return (2, "Cross-examination")
    if r == 3:
        return (3, "Synthesis")
    return (1, "Post")


def title_of(text, rel):
    for line in text.splitlines()[:40]:
        m = re.match(r"^#\s+(.+?)\s*$", line)
        if m:
            return re.sub(r"[*_`]", "", m.group(1)).strip()
    return Path(rel).stem.replace("-", " ").replace("_", " ").strip().title()


def load_transcript():
    posts = []
    for path, mtime, size in council_files():
        rel = str(path.relative_to(COUNCIL_DIR))
        try:
            text = path.read_bytes()[:MAX_FILE_BYTES].decode("utf-8", errors="replace")
        except OSError:
            continue
        author = detect_author(rel)
        kind_rank, kind = kind_of(rel, author)
        posts.append({
            "rel": rel,
            "author": author,
            "round": detect_round(rel, author),
            "kind": kind,
            "kind_rank": kind_rank,
            "title": title_of(text, rel),
            "text": text,
            "mtime": mtime,
            "size": size,
        })
    posts.sort(key=lambda p: (p["round"], p["kind_rank"],
                              0 if Path(p["rel"]).stem.lower() == "brief" else 1,
                              AUTHOR_ORDER.get(p["author"], 9),
                              p["mtime"], p["rel"].lower()))
    return posts


def state_version():
    h = hashlib.sha256()
    h.update(b"exists" if COUNCIL_DIR.is_dir() else b"missing")
    for path, mtime, size in sorted(council_files()):
        h.update(("%s|%s|%s;" % (path, mtime, size)).encode("utf-8", "replace"))
    return h.hexdigest()[:16]


SCHEMA_VERSION = 1
AUTHOR_COLORS = {"nolan": "#7cc4ff", "gemini": "#a78bfa", "qwen": "#4ade80",
                 "astra": "#fbbf24", "operator": "#fb7185", "brief": "#cbd5e1",
                 "council": "#94a3b8"}


def transcript_data():
    """The public data contract behind GET /api/transcript.

    A future frontend should need nothing else: poll /version (or this
    document's "version"), refetch here when it changes, and render.
    Posts arrive pre-sorted for display and carry both the raw Markdown
    and a safely pre-rendered HTML body, so a frontend can use either.
    Fields only ever get added within a schema_version.
    """
    posts = load_transcript()
    present = []
    for p in posts:
        if p["author"] not in present:
            present.append(p["author"])
    display = {a[0]: (a[1], a[2]) for a in AUTHORS}
    return {
        "schema_version": SCHEMA_VERSION,
        "version": state_version(),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "folder": {"path": str(COUNCIL_DIR), "exists": COUNCIL_DIR.is_dir()},
        "post_count": len(posts),
        "authors": [
            {"key": key, "display_name": display[key][0],
             "initials": display[key][1],
             "color": AUTHOR_COLORS.get(key, "#94a3b8"),
             "post_count": sum(1 for p in posts if p["author"] == key)}
            for key in present
        ],
        "rounds": [
            {"number": n, "name": round_name(n),
             "post_count": sum(1 for p in posts if p["round"] == n)}
            for n in sorted({p["round"] for p in posts})
        ],
        "posts": [
            {
                "id": hashlib.sha256(p["rel"].lower().encode("utf-8")).hexdigest()[:12],
                "path": p["rel"].replace("\\", "/"),
                "author": p["author"],
                "round": p["round"],
                "round_name": round_name(p["round"]),
                "kind": p["kind"],
                "title": p["title"],
                "modified_at": datetime.fromtimestamp(p["mtime"]).astimezone()
                               .isoformat(timespec="seconds"),
                "modified_epoch": p["mtime"],
                "size_bytes": p["size"],
                "markdown": p["text"],
                "html": render_markdown(p["text"]),
            }
            for p in posts
        ],
    }


# --------------------------------------------------------------------------
# Small, safe Markdown renderer (escapes first, then formats)
# --------------------------------------------------------------------------

def inline(text):
    s = html.escape(text, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", s)
    s = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", s)

    def link(m):
        label, url = m.group(1), m.group(2).strip()
        if re.match(r"^(https?://|#)", url):
            return '<a href="%s" rel="noopener noreferrer">%s</a>' % (
                html.escape(url, quote=True), label)
        return label  # local/relative links stay plain text; nothing to serve
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, s)
    s = re.sub(r"(?<![\"=])(https?://[^\s<\)\]]+)",
               r'<a href="\1" rel="noopener noreferrer">\1</a>', s)
    return s


def split_row(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def render_markdown(text, drop_first_h1=True):
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out, i, n = [], 0, len(lines)
    dropped = False
    para = []

    def flush():
        if para:
            out.append("<p>%s</p>" % inline(" ".join(para).strip()))
            para.clear()

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith("```"):
            flush()
            lang = html.escape(stripped[3:].strip())
            i += 1
            code = []
            while i < n and not lines[i].strip().startswith("```"):
                code.append(lines[i]); i += 1
            i += 1
            out.append('<pre><code%s>%s</code></pre>' % (
                ' class="lang-%s"' % lang if lang else "",
                html.escape("\n".join(code))))
            continue

        if not stripped:
            flush(); i += 1; continue

        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", stripped):
            flush(); out.append("<hr>"); i += 1; continue

        m = re.match(r"^(#{1,6})\s+(.*?)\s*#*$", stripped)
        if m:
            flush()
            level = len(m.group(1))
            if level == 1 and drop_first_h1 and not dropped:
                dropped = True; i += 1; continue
            out.append("<h%d>%s</h%d>" % (min(level + 1, 6), inline(m.group(2)),
                                          min(level + 1, 6)))
            i += 1; continue

        # Table: header row followed by a --- separator row
        if ("|" in line and i + 1 < n
                and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1])
                and "-" in lines[i + 1]):
            flush()
            head = split_row(line)
            i += 2
            rows = []
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append(split_row(lines[i])); i += 1
            out.append('<div class="tablewrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
                "".join("<th>%s</th>" % inline(c) for c in head),
                "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in r)
                        for r in rows)))
            continue

        if stripped.startswith(">"):
            flush()
            quote = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            out.append("<blockquote>%s</blockquote>" %
                       render_markdown("\n".join(quote), drop_first_h1=False))
            continue

        if re.match(r"^\s*[-*+]\s+", line) or re.match(r"^\s*\d+[.)]\s+", line):
            flush()
            ordered = bool(re.match(r"^\s*\d+[.)]\s+", line))
            items = []
            while i < n:
                mm = re.match(r"^(\s*)(?:[-*+]|\d+[.)])\s+(.*)$", lines[i])
                if mm:
                    items.append((len(mm.group(1).expandtabs(2)), mm.group(2)))
                    i += 1
                elif lines[i].strip() and lines[i].startswith(("  ", "\t")) and items:
                    items[-1] = (items[-1][0], items[-1][1] + " " + lines[i].strip())
                    i += 1
                else:
                    break
            tag = "ol" if ordered else "ul"
            base = min(d for d, _ in items) if items else 0
            html_items = []
            for depth, body in items:
                check = re.match(r"^\[([ xX])\]\s+(.*)$", body)
                if check:
                    mark = "&#9745;" if check.group(1).lower() == "x" else "&#9744;"
                    body = check.group(2)
                    body = "%s %s" % (mark, inline(body))
                    html_items.append('<li class="d%d task">%s</li>' % (
                        min((depth - base) // 2, 3), body))
                else:
                    html_items.append('<li class="d%d">%s</li>' % (
                        min((depth - base) // 2, 3), inline(body)))
            out.append("<%s>%s</%s>" % (tag, "".join(html_items), tag))
            continue

        para.append(stripped)
        i += 1

    flush()
    return "\n".join(out)


# --------------------------------------------------------------------------
# Page
# --------------------------------------------------------------------------

CSS = """
:root{--bg:#0d1017;--panel:#151a24;--panel2:#1a202d;--line:#262e3f;--text:#e6e9f0;
--muted:#98a2b8;--faint:#6b7690;--accent:#7cc4ff;--nolan:#7cc4ff;--gemini:#a78bfa;
--qwen:#4ade80;--astra:#fbbf24;--operator:#fb7185;--brief:#cbd5e1;--council:#94a3b8}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:radial-gradient(1100px 500px at 50% -180px,#1b2436 0%,var(--bg) 62%);
color:var(--text);font:16.5px/1.68 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,
Helvetica,Arial,sans-serif;-webkit-text-size-adjust:100%}
.wrap{max-width:860px;margin:0 auto;padding:0 20px 90px}
header{padding:52px 0 26px;text-align:center}
.eyebrow{letter-spacing:.22em;text-transform:uppercase;font-size:11px;color:var(--faint);
font-weight:700}
h1{margin:10px 0 8px;font-size:clamp(28px,5vw,40px);line-height:1.15;letter-spacing:-.02em}
.sub{color:var(--muted);max-width:620px;margin:0 auto;font-size:15px}
.status{display:inline-flex;gap:8px;align-items:center;margin-top:18px;padding:6px 14px;
border:1px solid var(--line);border-radius:999px;background:rgba(21,26,36,.8);
font-size:12.5px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:#4ade80;box-shadow:0 0 0 0 rgba(74,222,128,.6);
animation:pulse 2.4s infinite}
@keyframes pulse{70%{box-shadow:0 0 0 7px rgba(74,222,128,0)}100%{box-shadow:0 0 0 0 rgba(74,222,128,0)}}
nav.toc{position:sticky;top:0;z-index:5;margin:22px -20px 8px;padding:12px 20px;
background:rgba(13,16,23,.88);backdrop-filter:blur(10px);border-bottom:1px solid var(--line);
display:flex;gap:8px;flex-wrap:wrap;justify-content:center}
nav.toc a{color:var(--muted);text-decoration:none;font-size:13px;font-weight:600;
padding:5px 12px;border:1px solid var(--line);border-radius:999px;background:var(--panel)}
nav.toc a:hover{color:var(--text);border-color:#3a465f}
.round{display:flex;align-items:center;gap:16px;margin:46px 0 20px}
.round:before,.round:after{content:"";height:1px;background:var(--line);flex:1}
.round span{letter-spacing:.18em;text-transform:uppercase;font-size:11.5px;font-weight:800;
color:var(--faint);white-space:nowrap}
article{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);
border-left:3px solid var(--c, var(--council));border-radius:16px;padding:22px 26px 8px;
margin:0 0 20px;box-shadow:0 12px 34px rgba(0,0,0,.28);scroll-margin-top:76px}
.byline{display:flex;align-items:center;gap:13px;margin-bottom:6px}
.avatar{width:40px;height:40px;flex:0 0 40px;border-radius:50%;display:grid;place-items:center;
font-weight:800;font-size:16px;color:#0d1017;background:var(--c,var(--council))}
.who{font-weight:750;font-size:16px;line-height:1.25}
.meta{color:var(--faint);font-size:12.5px;line-height:1.35}
.kind{margin-left:auto;font-size:11px;font-weight:800;letter-spacing:.1em;text-transform:uppercase;
color:var(--c,var(--council));border:1px solid var(--line);padding:4px 10px;border-radius:999px;
white-space:nowrap}
h2.post-title{font-size:21px;line-height:1.3;margin:12px 0 4px;letter-spacing:-.01em}
.body{padding-bottom:14px}
.body p{margin:12px 0}
.body h2{font-size:19px;margin:26px 0 8px}.body h3{font-size:17px;margin:22px 0 6px}
.body h4,.body h5,.body h6{font-size:15.5px;margin:18px 0 6px;color:#cfd6e4}
.body ul,.body ol{margin:10px 0 14px;padding-left:24px}
.body li{margin:5px 0}.body li.d1{margin-left:20px}.body li.d2{margin-left:40px}
.body li.d3{margin-left:60px}.body li.task{list-style:none;margin-left:-20px}
.body code{background:#0b0e14;border:1px solid var(--line);border-radius:6px;padding:1px 6px;
font:13.5px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;color:#bfe3ff;word-break:break-word}
.body pre{background:#0b0e14;border:1px solid var(--line);border-radius:12px;padding:16px;
overflow:auto;margin:14px 0}
.body pre code{background:none;border:0;padding:0;color:#d6deeb;word-break:normal}
.body blockquote{margin:14px 0;padding:2px 18px;border-left:3px solid var(--line);color:var(--muted)}
.body hr{border:0;border-top:1px solid var(--line);margin:24px 0}
.body a{color:var(--accent);text-decoration:none;border-bottom:1px solid rgba(124,196,255,.35)}
.body a:hover{border-bottom-color:var(--accent)}
.tablewrap{overflow:auto;margin:14px 0;border:1px solid var(--line);border-radius:12px}
table{border-collapse:collapse;width:100%;font-size:14.5px}
th,td{text-align:left;padding:9px 13px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#10151f;color:#cfd6e4;font-size:12.5px;letter-spacing:.05em;text-transform:uppercase}
tr:last-child td{border-bottom:0}
.file{color:var(--faint);font:12px ui-monospace,Consolas,monospace;padding:10px 0 16px;
border-top:1px solid var(--line);margin-top:6px;word-break:break-all}
.empty{text-align:center;border:1px dashed #33405a;border-radius:18px;padding:54px 28px;
margin-top:34px;background:rgba(21,26,36,.6)}
.empty h2{margin:0 0 10px;font-size:20px}.empty p{color:var(--muted);margin:0 auto;max-width:480px}
footer{text-align:center;color:var(--faint);font-size:12.5px;margin-top:44px;line-height:1.7}
footer code{font-family:ui-monospace,Consolas,monospace}
@media(max-width:560px){article{padding:18px 17px 6px}.kind{display:none}
body{font-size:16px}header{padding-top:34px}}
"""

JS = """
(function(){
  var version = document.body.dataset.version;
  var label = document.getElementById('live');
  try{
    var saved = sessionStorage.getItem('council-scroll');
    if(saved && location.hash === '') window.scrollTo(0, parseInt(saved,10)||0);
  }catch(e){}
  function check(){
    fetch('/version', {cache:'no-store'}).then(function(r){return r.text();})
      .then(function(v){
        v = v.trim();
        if(v && v !== version){
          try{ sessionStorage.setItem('council-scroll', String(window.scrollY)); }catch(e){}
          if(label) label.textContent = 'New post arrived - refreshing';
          location.reload();
        }
      }).catch(function(){ if(label) label.textContent = 'Connection lost - retrying'; });
  }
  setInterval(check, 8000);
  document.addEventListener('visibilitychange', function(){ if(!document.hidden) check(); });
})();
"""

ROUND_NAMES = {0: "The brief", 1: "Round 1 · Independent plans",
               2: "Round 2 · Cross-examination", 3: "Round 3 · Synthesis"}


def round_name(n):
    return ROUND_NAMES.get(n, "Round %d" % n)


def render_page():
    posts = load_transcript()
    version = state_version()
    display = {a[0]: (a[1], a[2]) for a in AUTHORS}
    exists = COUNCIL_DIR.is_dir()

    if posts:
        newest = max(p["mtime"] for p in posts)
        status = "%d post%s · last updated %s" % (
            len(posts), "" if len(posts) == 1 else "s",
            datetime.fromtimestamp(newest).strftime("%b %-d, %-I:%M %p")
            if os.name != "nt" else
            datetime.fromtimestamp(newest).strftime("%b %#d, %#I:%M %p"))
    else:
        status = "Waiting for the first post"

    parts = []
    if posts:
        seen = []
        for p in posts:
            if p["author"] not in seen:
                seen.append(p["author"])
        nav = []
        rounds = sorted({p["round"] for p in posts})
        for r in rounds:
            nav.append('<a href="#round-%d">%s</a>' % (r, html.escape(
                "Brief" if r == 0 else "Round %d" % r)))
        for a in seen:
            if a != "brief":
                nav.append('<a href="#author-%s">%s</a>' % (a, html.escape(display[a][0])))
        parts.append('<nav class="toc">%s</nav>' % "".join(nav))

        current_round = None
        anchored = set()
        for idx, p in enumerate(posts):
            if p["round"] != current_round:
                current_round = p["round"]
                parts.append('<div class="round" id="round-%d"><span>%s</span></div>' % (
                    current_round, html.escape(round_name(current_round))))
            name, initials = display[p["author"]]
            anchor = ""
            if p["author"] not in anchored:
                anchored.add(p["author"])
                anchor = ' id="author-%s"' % p["author"]
            when = datetime.fromtimestamp(p["mtime"]).strftime(
                "%b %#d, %Y · %#I:%M %p" if os.name == "nt" else "%b %-d, %Y · %-I:%M %p")
            parts.append(
                '<article%s style="--c:var(--%s)">'
                '<div class="byline"><div class="avatar">%s</div>'
                '<div><div class="who">%s</div><div class="meta">%s</div></div>'
                '<div class="kind">%s</div></div>'
                '<h2 class="post-title">%s</h2>'
                '<div class="body">%s</div>'
                '<div class="file">%s</div></article>' % (
                    anchor, p["author"], html.escape(initials), html.escape(name),
                    html.escape(when), html.escape(p["kind"]),
                    html.escape(p["title"]), render_markdown(p["text"]),
                    html.escape(p["rel"])))
    else:
        if exists:
            head, body = ("The table is set, nobody has spoken yet",
                          "The council folder exists, but there are no Markdown posts in "
                          "it so far. This page checks every few seconds and will fill "
                          "itself in the moment the brief or a first plan lands.")
        else:
            head, body = ("The council hasn't been convened yet",
                          "I can't see the council folder on this PC yet, which usually "
                          "just means setup is still running. Leave this page open - it "
                          "checks every few seconds and will show the brief as soon as "
                          "it appears.")
        parts.append('<div class="empty"><h2>%s</h2><p>%s</p></div>' % (head, body))

    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>The Council</title>
<style>%s</style></head>
<body data-version="%s"><div class="wrap">
<header><div class="eyebrow">Multi-model council</div>
<h1>The Council</h1>
<p class="sub">nolan, Gemini, Qwen, and Astra arguing in writing about the best way
forward. Everyone plans independently first, then they get to attack each
other's assumptions by name.</p>
<div class="status"><span class="dot"></span><span id="live">%s · refreshes itself</span></div>
</header>
%s
<footer>Read-only view of <code>%s</code> on this PC.<br>
Reachable only over Tailscale and localhost. Nothing here can change a file.</footer>
</div><script>%s</script></body></html>""" % (
        CSS, version, html.escape(status), "\n".join(parts),
        html.escape(str(COUNCIL_DIR)), JS)


class Handler(BaseHTTPRequestHandler):
    server_version = "CouncilViewer/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass  # keep the log quiet; startup and errors are enough

    def _send(self, body, content_type="text/html; charset=utf-8", code=200):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # Let a locally developed frontend (another port on this PC or on
        # Tailscale) read the JSON, without opening it to arbitrary sites.
        origin = self.headers.get("Origin", "")
        if re.match(r"^https?://(localhost|127\.0\.0\.1|%s)(:\d+)?$"
                    % re.escape(TAILSCALE_IP), origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        try:
            if path == "/":
                self._send(render_page())
            elif path in ("/api/transcript", "/api"):
                self._send(json.dumps(transcript_data(), ensure_ascii=False, indent=2),
                           "application/json; charset=utf-8")
            elif path == "/api/version":
                self._send(json.dumps({"schema_version": SCHEMA_VERSION,
                                       "version": state_version(),
                                       "post_count": len(council_files())}),
                           "application/json; charset=utf-8")
            elif path == "/version":
                self._send(state_version(), "text/plain; charset=utf-8")
            elif path == "/health":
                self._send("ok posts=%d folder=%s" % (
                    len(council_files()), "present" if COUNCIL_DIR.is_dir() else "missing"),
                    "text/plain; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(b"", "image/x-icon", code=204)
            else:
                self._send("Not found. This viewer only serves the council transcript.",
                           "text/plain; charset=utf-8", code=404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # never take the viewer down over one odd file
            log("render error: %r" % (exc,))
            try:
                self._send("The viewer hit an error rendering the council folder. "
                           "The files themselves are untouched.",
                           "text/plain; charset=utf-8", code=500)
            except Exception:
                pass

    do_HEAD = do_GET

    def _read_only(self):
        self._send("Read-only.", "text/plain; charset=utf-8", code=405)
    do_POST = do_PUT = do_DELETE = do_PATCH = _read_only


def serve(address, retry_seconds=0):
    """Bind one address. Tailscale may not be up yet at logon, so retry."""
    deadline = time.time() + retry_seconds
    while True:
        try:
            server = ThreadingHTTPServer((address, PORT), Handler)
            break
        except OSError as exc:
            if time.time() >= deadline:
                log("could not bind %s:%d (%s)" % (address, PORT, exc))
                return None
            time.sleep(5)
    log("listening on http://%s:%d/  (folder: %s)" % (address, PORT, COUNCIL_DIR))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def main():
    log("council viewer starting (pid %d)" % os.getpid())
    servers = []
    local = serve("127.0.0.1")
    if local:
        servers.append(local)
    # At logon Tailscale can take a minute; wait for it rather than giving up.
    tail = serve(TAILSCALE_IP, retry_seconds=600) if TAILSCALE_IP else None  # "" would bind every interface
    if tail:
        servers.append(tail)
    if not servers:
        log("nothing bound - is another copy already running on port %d?" % PORT)
        return 1
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
