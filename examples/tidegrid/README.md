# Tidegrid: the worked example

Tidegrid is the one thing in this repository you can actually drive on.
It turns a small, flat, original GLB road footprint into an offshore deck
built from an existing container prop — 165 tiles, a 77 m straight — and
then tests its own claim by dropping an empty car on the deck and
measuring whether the car settles, keeps its wheels down, and reaches the
finish without anyone repositioning it in transit.

The canonical copy lives at https://github.com/sdelectron/Tidegrid, and
the files here are that public version, included so the example doesn't
rot if the link does. (The installed local copy had an extra one-shot
testing ticket in it; the public version is the clean one, so that's what
shipped.) There is no video. The evidence is the log the script writes
and the checker that reads it, which is rather the point of the whole
project.

## What it proves, and what it doesn't

In the initial fixed-heading trial the game retained all 165 props and an
empty car travelled 54.4 m with all four wheels down on 31 of 31 samples
before crossing the lateral limit. That's an incomplete run, and the
script calls it one. Version 0.1.1 adds small heading corrections while
grounded. What this establishes is that drivable arrangements of existing
collision props work through the scripting interface. It does not load
arbitrary meshes, materials, or collision triangles, and it isn't a step
toward custom maps with their own assets — that problem is gated
elsewhere, and `road-ahead.md` explains where.

## Requirements and use

You need your own copy of the game running under a compatible runtime,
plus ViceHook and ViceMenu 0.13.0. No game files, loaders, or third-party
map assets are included; the two GLB scenes here are original synthetic
scenes, and the prop and vehicle names in the Lua are identifiers any mod
has to reference, not assets.

Use one build per game launch, offline story mode, away from missions and
unsaved progress. Copy `tidegrid/` under `mods/scripts/`, then F4 → Lua
mods → Tidegrid. **Build only** for a manual drive, **Build and test with
empty car** for the instrumented run, **Visit from outdoors** to go there,
Page Down to return. The full safety notes and the pass criteria are in
the upstream README; read them before the first run, because a failed
build needs a game restart.

To convert your own flat scene, `tools/streets.py` samples a Y-up GLB onto
a 2.30 × 5.50 m grid (numpy and trimesh required, versions pinned in
`requirements.txt`; run `pip install -r requirements.txt` in a venv first, or the tests die on a missing trimesh), and `tools/trial_report.py` checks a local log
against the plan. `tools/test_streets.py` runs the real plan and Lua
against mock natives — useful for logic, no substitute for physics.
