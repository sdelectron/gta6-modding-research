# Fresh-install smoke runs, with optional first-entry observation

Two questions come up constantly when someone tests a build by hand:
does a genuinely fresh install reach a responsive window, and is a
particular handler even reached on the way there? This is a protocol for
answering both without touching an existing install, plus the scripts
that keep the answer honest.

You supply your own title. Nothing here downloads, copies, or modifies
it, and the runtime reads it exactly as it would in normal use.

## The plain smoke run

```powershell
.\smoke_run.ps1 -LarpExe C:\larp\bin\larp.exe -GameExe D:\title\game.exe `
    -OutDir .\runs\reference -Seconds 90 -DryRun   # read the plan first
.\smoke_run.ps1 -LarpExe C:\larp\bin\larp.exe -GameExe D:\title\game.exe `
    -OutDir .\runs\reference -Seconds 90
```

Each run gets new, empty data and cache folders and `LARP_NO_MODS=1`, so
no save, setting, shader cache, or mod from a real install can leak in.
The script refuses a run directory that already exists, because reusing
one quietly turns a fresh-install test into a warm-cache one and the
logs wouldn't say so. After the budget it records whether the window was
responding, asks the window to close, and waits 10 seconds. If the
process is still alive, the script stops it and writes "forced" to
`stop.txt`, with a note that the exit code then belongs to the harness.

That last detail is why this exists. In the two runs behind the
accompanying shutdown report, the close request didn't end the process
either time: the swap chain reported its window destroyed and made it
again, frames kept presenting, and the harness had to stop it. A test
that kills the process silently at the end would have hidden the only
real bug the day produced.

## The observer half

```sh
python first_entry.py --source ~/larp --out ~/larp-observer \
    --target xmem:XMemAlloc --target xmem:XMemFree \
    --target dstorage:DStorageGetFactory
python verify_instrumentation.py --source ~/larp --instrumented ~/larp-observer \
    --expect-markers 3
# build the copy, run it with smoke_run.ps1 into a second directory, then:
python summarize_runs.py --reference runs/reference --observer runs/observer \
    --out runs/summary --target xmem:XMemAlloc --target xmem:XMemFree \
    --target dstorage:DStorageGetFactory
```

`first_entry.py` copies the tree and adds one `std::sync::Once` per
named handler, logging `FIRST_ENTRY <symbol>` the first time the
function is entered. No arguments, no return values. A target that's
missing or ambiguous is an error rather than a warning, because
silently instrumenting 12 of 13 handlers is the kind of quiet shortfall
this is meant to prevent.

`verify_instrumentation.py` then proves the copy differs only by those
markers: every Rust source must exist on both sides, and stripping the
markers must restore the originals byte for byte. Today's run compared
701 sources and found two changed files holding 13 markers. Without
this check, "the observer build is the release plus logging" is a hope.

`summarize_runs.py` refuses a reference log that contains markers (the
runs are swapped) and an observer log where a symbol logs first entry
twice (two runs share a file). Every row keeps `contract=unverified`.

## What a run like this can't tell you

Reaching a responsive window with presented frames is initial launch. It
isn't world loading, sustained gameplay, or a performance measurement —
the cache is cold by design, nothing replays input, and driver caches
aren't reset. The timing medians only show the two runs were roughly the
same shape; a median of window p95s is not a pooled p95, and
`tools/frame-report` is the tool for numbers you intend to quote.

First entry includes calls the runtime makes to itself, so it isn't
proof the title called a handler, and it says nothing about whether the
handler worked. `not_observed` means not reached inside the budget. A
90-second run to the account picker reaches very little — six of 13
handlers in today's run — and unobserved is not unused.

One warning about bare builds, learned the expensive way: a locally
compiled executable without the packaged runtime files beside it logs
absent Agility and SDL3 warnings that say nothing about the product.
Check the install folder before quoting any "not found" line.

## Provenance and testing

Astra ran this protocol on 2026-12-18 and wrote the Python tools; here
they're generalized off the original hardcoded paths and targets. The
launch commands weren't saved, so `smoke_run.ps1` is a reconstruction
from the written protocol and that run's artifacts. It has been dry-run
tested on Windows PowerShell and **not** live-tested yet. The Python
side has six synthetic unittests, all 13 of today's targets instrument
cleanly against the real sources, and the summarizer reproduces today's
observation table exactly from the original logs.
