"""Presentation only. Source bytes never come from a model."""
from html import escape, unescape
from pathlib import Path
import re
from reading_job import cache, evidence, same_build, work, database
from reading_quality import read_state, digest, source_text, store

FILTER = """<label>Search this page <input type=search placeholder="Name, address or text"
oninput="for(const item of document.querySelectorAll('.fn,.entry,tbody tr:has(td)'))
item.hidden=!item.textContent.toLowerCase().includes(this.value.toLowerCase())"></label>"""


def verbatim(raw):
    text = source_text(raw)
    encoded = escape(text, quote=False).replace("\r", "&#13;")
    if unescape(encoded).encode("utf8") != raw:
        raise ValueError("source mismatch")
    return (f'<pre><code data-sha256="{digest(raw)}">{encoded}</code></pre>'
            f'<details><summary>Source SHA-256</summary><code>{digest(raw)}</code></details>')


def explain(note):
    labels = "".join(f'<li><code>{escape(x["token"])}</code> → {escape(x["label"])}</li>'
                     for x in note["aliases"])
    glossary = f"<details open><summary>Suggested names</summary><ul>{labels}</ul></details>" if labels else ""
    refs = ", ".join(str(i) for i in sorted(note["lines"]))
    return (f'<h4>{escape(note["name"])} · inferred · {note["confidence"]} confidence</h4>'
            f'<p>{escape(note["purpose"])}</p><p>{escape(note["logic"])}</p>'
            f'<p><b>Uncertainty</b> {escape(note["uncertainty"])}</p>'
            f'<p class=meta>Supporting lines {refs} · counted from 1 including blank lines</p>{glossary}')


class Reader:
    def __init__(self):
        self.total = self.ready = self.exact = 0

    def view(self, binary, fn, matched):
        self.total += 1
        try:
            if fn["decompile_failed"]:
                raise ValueError("failed")
            raw = evidence(binary, fn)
            original = verbatim(raw)
        except (ValueError, OSError):
            return "Unavailable", "<p>Source unavailable or invalid. Check the evidence.</p>"
        self.exact += 1
        if not matched:
            return "Build unconfirmed", original
        state = read_state(cache(binary, fn, raw), raw)
        if state["status"] == "accepted":
            self.ready += 1
            return state["note"]["name"], explain(state["note"]) + original
        status = {"pending":"Pending", "draft":"Awaiting review", "retry":"Needs revision",
                  "held":"Held for review"}[state["status"]]
        if state["errors"]:
            status += " · " + str(state["errors"][-1])
        return status, f'<p>{escape(status)}</p>' + original


def publish(path, html):
    data = html.encode("utf8")
    for sha, code in re.findall(rb'<code data-sha256="([0-9a-f]{64})">(.*?)</code>', data, re.S):
        if digest(unescape(code.decode()).encode()).encode() != sha:
            raise ValueError("source mismatch on publication")
    store(Path(path), data)
