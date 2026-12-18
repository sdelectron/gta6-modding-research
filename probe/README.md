# Differential probe: test your own functions against a library you supply

The most useful tool in this project wasn't a decompiler. It was a small
harness that ran a reference implementation and a candidate on identical
inputs and refused to round the result up. Its first real run caught two
genuine bugs across 112 discrepancies, which is exactly what a good test
should do and what eyeballing code almost never does.

This is that technique, rebuilt so it only works on functions you can
export by name from a library you supply. Nothing here knows about any
particular game: no addresses, no case data, no expected outputs, no
recovered code. The original private version called unexported functions
by address inside a mapped executable, and most of its 977 lines were
per-function case construction for one specific binary — that part isn't
separable from the binary it tested, so it stayed private. What did
separate cleanly is the part worth having: the suite that keeps every
counterexample, the rule that zero cases is not a pass, seeded-random
inputs behind a boundary grid, and a loader that takes your path.

## Run it in a minute

```sh
cargo build -p synthetic-reference
cargo build --example probe_synthetic
./target/debug/examples/probe_synthetic ./target/debug/libsynthetic_reference.so
./target/debug/examples/probe_synthetic ./target/debug/libsynthetic_reference.so --buggy
```

On Windows the library is `target\debug\synthetic_reference.dll`. The
synthetic reference is a tiny library you compile yourself (an alignment
function and a hash), standing in for "the binary I already trust." The
clean run agrees on 14,189 and 5,027 cases. `--buggy` swaps in a
candidate with a classic overflow bug, and the probe counts nine discrepancies and names five of them at the top of the range — the boundaries find it, the
random cases mostly don't, which is the lesson in miniature.

## Point it at your own library

Export the function (`#[no_mangle] pub extern "C"`, `__declspec(dllexport)`,
whatever your language wants), then look it up with `Library::symbol` and
drive it with a `Suite`. Two honest warnings. Loading a library runs its
initializers, so only load libraries you trust. And the signature you
declare must be the real one: guessing is undefined behaviour, not a test
failure you can read.

Good candidates are leaf functions: pure math, hashing, parsers over a
buffer you own, anything that doesn't need the rest of a program standing
around it. Compare return values and, where a function writes through a
pointer, compare the whole buffer including the parts you think it
shouldn't touch. A clean report means these cases agreed. It never means
the functions are equivalent, and the report says so on purpose.
