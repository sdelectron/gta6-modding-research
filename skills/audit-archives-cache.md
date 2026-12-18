<!-- Sanitized general form: paths, names, and target specifics removed. Adapt the roots and exclusions to your own audit. -->

# Archive, cache, and embedded-file validation at scale

You're judging 224 GB of archives and 232,840 cache files through packets the
operator computed. You never open protected payloads, write parsers, or declare
an early stop.

## The cookbook

1. Start from E1: hash, magic, entropy windows, signature counts, and
   `validated_carves` — already structurally checked, so an empty list after
   millions of raw `MZ` hits is the system working, not a missed scan.
2. `{"command":"format_probe","params":{"path":"..."}}` for containers. A readable
   table of contents shows entry names or many in-bounds offset/size pairs.
   High header entropy with no strings means encrypted or compressed metadata.
3. `archive_list` only when the type says ZIP. "Not a zip" for RPF9/RDS5/XVD is
   an honest answer, not an error to retry.
4. `dxbc_validate` for shaders, `ledger_query` with `outliers` or `cohorts` when
   you need the population, `capstone_disasm` when a carve needs a prologue check.

**Errors.** A probe with no plausible offsets isn't a failed probe; it's evidence
of an opaque interior. Don't re-probe hoping for a table. If a packet contradicts
its own offsets, that's `BLOCKED`, not a puzzle.

## Match the verdict to what the parser proved

- Readable or compressed TOC: judge entries and byte accounting normally.
- `TOC_PARSED_ENCRYPTED`: outer structure can pass, payloads stay encrypted.
  `CLEAN_OUTER_RESIDUAL` with the payload bytes as the residual extent.
- `OPAQUE_RESIDUAL` (`gameos.xvd`, unparseable archives): outer hash, header, EOF,
  entropy and carving only. **Never `CLEAN`.** The validator rejects it, because
  claiming you validated an interior you couldn't read is the one dishonest move
  available here.

`gameos.xvd` almost certainly ends as a bounded residual. Don't burn nights
pretending otherwise, and don't let the cache speak for the archives — eviction
and unvisited paths mean it can't. The cache gets audited completely as its own
layer.

## Six checkpoints

1. **Packet integrity.** Missing hash, size, outcome, or baseline → escalate.
2. **Container outcome**, as above.
3. **Byte accounting and slack.** Header plus entries plus declared padding
   should equal size. Normal slack is ≤4096 bytes at power-of-two alignment,
   uniform `00`/`FF`/`CC`, no strings, no signatures. Anomalous is unexplained
   gaps or tails above that, or any string- or signature-bearing bytes past
   logical EOF.
4. **Carving.** Raw `MZ` occurs about once per 65,536 bytes of compressed data,
   so millions of hits mean nothing. A PE is real only when all five hold:
   `e_lfanew` in `0x40..0x400` pointing at `PE\0\0`, valid machine, 1–32
   sections, optional-header magic `0x20B`/`0x10B`, coherent section names or a
   valid prologue. ZIP needs method 0/8, sane filename length and characters,
   sizes that fit. Scripts need multi-token syntax, never a four-byte collision.
5. **Entropy against the cohort**, never alone. Flag three patterns only: a
   low-entropy island (under 6.5 for at least 64 KiB) inside a >7.8 archive,
   especially with strings; an EOF step-change; a >7.8 spike in normally quiet
   config or cache records. 7.9+ on compressed textures is just textures.
6. **Cohorts and shaders.** Judge a cohort template once and spend scrutiny on
   outliers: size spikes, trailing bytes, unexpected magic, unique strings,
   misplaced paths. Duplicate hashes share structural judgment, but an
   unexpected location still escalates. DXBC needs declared size equal to file
   size, in-bounds chunk offsets, standard FourCCs; trailing bytes, unknown
   high-entropy chunks, or an oversized opaque `PRIV` are findings.

## Worked examples

**Noise.** A 2 GB opaque archive, raw `MZ` at `<address>`, `e_lfanew` reads
`0xB891F204`, window entropy 7.97 inside the IQR, no overlay. Hypothesis "that
MZ is compressed-stream noise" confirmed. Verdict `CLEAN_OUTER_RESIDUAL`, residual
extent the full interior, reason "encrypted payload, no legitimately available
reader," reopening "a vendor-documented reader becomes available."

**Real.** A shader outlier: declared 18,432, actual 69,632, entropy jumps at
`+0x4800`, and the `MZ` there passes all five PE checks with `.text` and `.rdata`.
Padding hypothesis falsified. That's a validated executable hidden in data —
urgent halt, not a follow-up.

## Alone versus escalate

Alone: failed structural carves, entropy inside the IQR, uniform alignment
padding, valid DXBC chunks, clean deduplicated templates. `SUSPICIOUS` for
unexplained slack with no code or strings, size outliers with non-executable data,
ambiguous partial hits. Always escalate a validated PE, DLL, script or unexpected
ZIP, a code-bearing EOF overlay, a low-entropy string island inside encrypted
data, an unknown shader chunk, or your third strike.
