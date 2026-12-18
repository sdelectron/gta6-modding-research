# Check one run's logs

```sh
python log_check.py --stdout runs/reference/stdout.log \
    --stderr runs/reference/stderr.log
python log_check.py --stdout stdout.log --stderr stderr.log --strict-shutdown
python -m unittest
```

Python standard library only, no title needed. The tool parses the
`bound <image>: N hle, N host, N title, N missing` lines strictly,
prints each image separately, surfaces every WARN and ERROR line, counts
the present windows the runtime reported, and flags swap-chain window
recreation. Exit 0 is clean, 1 is a failed check, and 2 means the logs
couldn't be read as one run at all.

## Why it's strict

The binding lines are the most quotable numbers in a log and the easiest
to misuse, and we misused them before writing this. Three rules came out
of that:

- **Images stay separate.** In today's reference run the main image
  binds 587 symbols and four companions bind 337 more. The sum, 924,
  is a bigger and less meaningful number, and quoting it as the title's
  import count is simply wrong. The tool never presents the sum as a
  denominator.
- **Routing isn't coverage.** `98 hle` says 98 symbols reached a
  registered handler. A registered handler may be a stub or an
  approximation, so `0 missing` is not "everything works," and the tool
  says that in its own output where a triager will see it.
- **A repeated image is an error.** It means two runs share a log, and
  every count after that is quietly wrong. Better to refuse the log
  than summarize it confidently.

The window-recreation flag earns its place the same way. Run against
today's reference log with `--strict-shutdown`, the tool fails on
exactly one recreation — the swap chain reporting its window destroyed
by a close request and making it again — which is the shutdown bug in
the accompanying issue. Without the flag it still prints the count, so
a log attached to an unrelated issue carries the symptom visibly.

## Optional inputs

`--image` checks that the main image in the log is the file you think it
is, and `--expected-sha256` verifies a digest you supply. You provide
your own title; the tool reads it as data and runs nothing. It won't
print the title's digest unless you pass `--print-image-sha256`, because
a digest identifies someone's dump and a bug report rarely needs it.

`--inventory` takes a TSV with `library` and `symbol` columns and counts
log lines that literally name each symbol. The column is called
`literal_log_lines` on purpose: a mention isn't a call, and silence
isn't disuse, since most handlers never log their own name.

## Limits

This checks that a log is one coherent run and pulls out what the
runtime already said. It can't determine gameplay state, whether a
handler behaved correctly, or whether a warning matters — descriptor
clamping and a refused host DLL both appeared in a run that presented
frames fine. Triage still needs a human; this just makes sure the human
starts from numbers that mean what they appear to mean.

Astra wrote the original as a Rust example with four tests on
2026-12-18. This is a Python port with the same checks, the
window-recreation flag added, and seven unittests, so it can live beside
`tools/frame-report` without a crate behind it. Cache impact: `NONE`.
