"""Local, bounded annotation pass. Model replies can only become side notes."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
import urllib.error
import urllib.request

GUIDE = Path(__file__).with_name("reading_guide.md").read_text(encoding="utf-8")
MODEL = __import__("os").environ.get("AUDIT_MODEL","local-model")
API = "http://127.0.0.1:8099/v1/chat/completions"
MAX_TRIES = 3
MAX_BYTES = 30000
IDENT = re.compile(r"[A-Za-z_]\w*", re.ASCII)
EXCLUDED = re.compile(
    r"""//[^\r\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\])*(?:"|\Z)|'(?:\\.|[^'\\])*(?:'|\Z)""",
    re.DOTALL,
)
LOCAL = re.compile(r"(?:param_|local_|[A-Za-z]*Var|[A-Za-z]*Stack_|unaff_|extraout_)\w*\d\w*")
RESERVED = set("""alignas alignof and and_eq asm auto bitand bitor bool break case catch char char8_t
char16_t char32_t class compl concept const consteval constexpr constinit const_cast continue
co_await co_return co_yield decltype default delete do double dynamic_cast else enum explicit export
extern false float for friend goto if inline int long mutable namespace new noexcept not not_eq nullptr
operator or or_eq private protected public register reinterpret_cast requires return short signed
sizeof static static_assert static_cast struct switch template this thread_local throw true try typedef
typeid typename union unsigned using virtual void volatile wchar_t while xor xor_eq restrict
byte word dword qword ulong uint ushort undefined void null size_t""".split())
STR = {"type": "string"}


def record(**fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


def choice(values):
    return {"type": "string", "enum": list(values)}


PROBLEMS = {
    "unsupported": "Remove inferred domain, intent, effect or other claims not established in the lines.",
    "logic": "Correct omitted or misstated branches, results, side effects, casts or operation order.",
    "alias": "Only use eligible tokens with clear roles. When unsure return an empty aliases array.",
    "evidence": "Cite one to four distinct numbered statements supporting the key claims.",
    "uncertainty": "Identify a concrete limitation and calibrate confidence to the available evidence.",
    "title": "Use a cautious descriptive PascalCase heading grounded in the visible actions.",
    "collision": "Use unique lowerCamelCase labels distinct from every input identifier and keyword.",
    "format": "Follow the exact fields and types. Keep sentences short and on a single line.",
    "truncated": "Shorten the note. Use only the most important points. Return complete JSON.",
}
REVIEW = record(decision=choice(["accept", "unsupported", "logic", "alias", "evidence",
                                 "uncertainty", "title"]))
DRAFT_TASK = ("Write a note for this function. Lines are numbered from 1. Use only eligible tokens. "
              "Use plain text with no markdown. Aim for 1 sentence on purpose, 2 to 4 on key logic, "
              "and 1 on what is uncertain. Put line numbers only in lines.")
CHECK_TASK = "Review the proposed note critically against the supplied function. Return a decision."
VERSION = "reading-3.1"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def store(path, data):
    """Keep the previous good version intact on an interrupted write."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
        except BaseException:
            handle.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def save(path, obj):
    store(path, json.dumps(obj, ensure_ascii=True, indent=2).encode())


def distinct(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("format")
    return obj


def load_json(text):
    try:
        return json.loads(text, object_pairs_hook=distinct)
    except (TypeError, json.JSONDecodeError, RecursionError):
        raise ValueError("format") from None


def request(task, payload, schema, budget):
    body = dict(model=MODEL, temperature=0, max_tokens=budget, stream=False,
                response_format={"type": "json_schema", "json_schema": {
                    "name": "reading", "strict": True, "schema": schema}},
                messages=[{"role": "system", "content": GUIDE + "\n\n" + task},
                          {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}])
    req = urllib.request.Request(API, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    # Do not allow proxies or redirects to move local data off the machine.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with client.open(req, timeout=300) as response:
        result = json.load(response)["choices"][0]
    if result.get("finish_reason") != "stop":
        raise ValueError("truncated")
    return load_json(result["message"]["content"])


def source_text(raw):
    text = raw.decode("utf8")
    if not text.strip() or "\0" in text:
        raise ValueError("empty or invalid source")
    return text


def masked(text):
    return EXCLUDED.sub(lambda m: re.sub(r"[^\r\n]", " ", m[0]), text)


def candidates(text):
    clean = masked(text)
    if re.search(r'(?m)^\s*#|\\\r?\n|R"', text):
        return []
    # Offer labels only as a glossary. Do not substitute anything in the code.
    reject = set(re.findall(r"(?:\.|->|::)\s*(\w+)|\b(\w+)\s*\(", clean))
    reject = {part for pair in reject for part in pair}
    return sorted({word for word in IDENT.findall(clean) if LOCAL.fullmatch(word)} - reject)[:80]


def draft_schema(allowed):
    aliases = {"type": "array", "maxItems": 6,
               "items": record(token=choice(allowed) if allowed else STR, label=STR)}
    if not allowed:
        aliases = {"type": "array", "items": STR, "maxItems": 0}
    return record(name=STR, purpose=STR, logic=STR, uncertainty=STR,
                  confidence=choice(["low", "medium", "high"]),
                  lines={"type": "array", "items": {"type": "integer"},
                         "minItems": 1, "maxItems": 4}, aliases=aliases)


def normalize(note):
    if type(note) is not dict:
        return note
    for field in ("purpose", "logic", "uncertainty"):
        value = note.get(field)
        if type(value) is str:
            if chr(96)*3 in value:
                raise ValueError("fenced")
            note[field] = " ".join(value.split())
    return note


def validate(note, text):
    eligible = candidates(text)
    if type(note) is not dict or set(note) != set(draft_schema(eligible)["required"]):
        raise ValueError("fields")
    for key in ("name", "purpose", "logic", "uncertainty", "confidence"):
        value = note[key]
        if (type(value) is not str or not value.strip() or not value.isprintable()
                or len(value) > 1600):
            raise ValueError("invalid_" + key)
    if len(note["uncertainty"].split()) < 4 or note["confidence"] not in ("low", "medium", "high"):
        raise ValueError("uncertainty")
    if len(note["purpose"].split()) < 3 or len(note["logic"].split()) < 4:
        raise ValueError("logic")
    if not re.fullmatch("[A-Z][A-Za-z0-9]{3,59}", note["name"]):
        raise ValueError("title")
    lines = re.split(r"\r\n?|\n", masked(text))
    citations = note["lines"]
    if (type(citations) is not list or not 1 <= len(citations) <= 4 or
            any(type(n) is not int or not 1 <= n <= len(lines)
                or not re.search(r"\w", lines[n-1]) for n in citations)
            or len(set(citations)) != len(citations)):
        raise ValueError("evidence")
    used = set(IDENT.findall(text)) | RESERVED
    seen = set()
    if type(note["aliases"]) is not list or len(note["aliases"]) > 6:
        raise ValueError("alias")
    for entry in note["aliases"]:
        if type(entry) is not dict or set(entry) != {"token", "label"}:
            raise ValueError("alias")
        token, label = entry["token"], entry["label"]
        if (token not in eligible or token in seen or type(label) is not str or
                not re.fullmatch("[a-z][A-Za-z0-9]{2,47}", label)
                or re.fullmatch(r"(?:value|var|arg|temp|param|local)\d+", label)):
            raise ValueError("alias")
        if label in used:
            raise ValueError("collision")
        seen.add(token)
        used.add(label)


def note_path(root, binary, address, raw):
    key = digest(json.dumps([VERSION, GUIDE, MODEL, DRAFT_TASK, CHECK_TASK, binary,
                             address, digest(raw)], ensure_ascii=True).encode())
    return Path(root) / "reading-v3" / "notes" / key[:2] / (key + ".json")


def read_state(path, raw):
    if not path.is_file():
        return {"status": "pending", "errors": []}
    try:
        state = load_json(path.read_bytes())
        if (state["sha256"] != digest(raw) or state["version"] != VERSION or
                state["status"] not in ("accepted", "retry", "held", "draft")):
            raise ValueError("cache")
        if state["status"] in ("accepted", "draft"):
            validate(state["note"], source_text(raw))
        if state["status"] == "accepted" and state.get("review") != {"decision": "accept"}:
            raise ValueError("cache")
        if not isinstance(state["errors"], list):
            raise ValueError("cache")
        return state
    except (KeyError, ValueError, TypeError, IndexError):
        return {"status": "retry", "errors": ["cache"]}


def annotate(path, raw, permit, ask=request):
    """One attempt. Retry in later rounds so a difficult entry cannot block the rest."""
    state = read_state(path, raw)
    if state["status"] in ("accepted", "held") or not permit():
        return state
    errors = state["errors"]
    state.update(sha256=digest(raw), version=VERSION, model=MODEL)
    if len(raw) > MAX_BYTES:
        state.update(status="held", errors=["size"])
        save(path, state)
        return state
    text = source_text(raw)
    allowed = candidates(text)
    numbered = "\n".join(f"{i} | {line}" for i, line in
                          enumerate(re.split(r"\r\n?|\n", text), 1))
    payload = {"eligible": allowed, "lines": numbered}
    phase = "draft"
    try:
        if state["status"] != "draft":
            task = DRAFT_TASK
            if errors:
                task += "\nRevision required. " + " ".join(dict.fromkeys(
                    PROBLEMS.get(code.split(".")[-1], PROBLEMS["format"]) for code in errors))
                if any(code.endswith((".alias", ".collision")) for code in errors):
                    payload["eligible"] = []
                    task += " Omit all optional aliases for this revision."
                payload["previous"] = state.get("previous", {})
            note = normalize(ask(task, payload, draft_schema(payload["eligible"]), 1200))
            validate(note, text)
            if not payload["eligible"] and note["aliases"]:
                raise ValueError("alias")
            state.update(status="draft", note=note)
            state.pop("previous", None)
            save(path, state)
        if not permit():
            return state
        phase = "review"
        opinion = ask(CHECK_TASK, {"lines": numbered, "draft": state["note"]}, REVIEW, 80)
        if (type(opinion) is not dict or set(opinion) != {"decision"}
                or opinion["decision"] not in REVIEW["properties"]["decision"]["enum"]):
            raise ValueError("format")
        if opinion["decision"] != "accept":
            raise ValueError(opinion["decision"])
        state.update(status="accepted", review=opinion)
    except ValueError as error:
        reason = str(error) if str(error) in PROBLEMS or re.fullmatch(
            r"fenced|fields|invalid_(?:purpose|logic|uncertainty|confidence|name)", str(error)) else "format"
        errors.append(phase + "." + reason)
        if "note" in state:
            state["previous"] = state.pop("note")
        state.update(status="held" if len(errors) >= MAX_TRIES else "retry")
    state["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    save(path, state)
    return state
