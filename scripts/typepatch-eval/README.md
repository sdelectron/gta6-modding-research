# TypePatch evaluation fixtures

`benign.cpp` is original synthetic C++ we wrote to evaluate TypePatchLLM before
letting it near anything real: inheritance, vtables, nested structs, padding,
pointers, and enough ordinary arithmetic to be boring in the right ways.
`offsets.cpp` prints the ground-truth sizes and field offsets. Compile both,
strip the binary, run TypePatch on it, and compare against the offsets rather
than against vibes.

Our result: 92 raw offset dereferences cleared to 2, and one float parameter
mistyped as a struct pointer. That's why `typepatch_enrich.py` in the harness
keeps TypePatch output advisory, as a sidecar the model can query, and never
replaces the original pseudocode. TypePatch itself isn't vendored here — get it
from its own project. The fixture compiles and runs clean with g++ -O2.
