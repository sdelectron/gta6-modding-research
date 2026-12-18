<!-- Sanitized general form: paths, names, and target specifics removed. Adapt the roots and exclusions to your own audit. -->

# Queue protocol — the operator contract

Your own round 2 unit, with one overrule noted at the end.

**One job is one packet is one verdict.** Packets arrive pre-computed: entropy,
cohort medians, carving validation and byte counts are done for you, because your
tokens should buy judgment rather than arithmetic. A real Tier 1 packet looks
like this:

```json
{"packet_id":"J000123-named","kind":"named","question":"W2 plugin ...",
 "required_depth":"FULL_DECOMPILE","attempt":1,"artifact_sha256":"<64 hex>",
 "path":"<local-path>","verified_type":"PE32+ x64",
 "size_bytes":3280000,"container_outcome":null,
 "evidence":[{"id":"E1","what":"deterministic scan","data":{"entropy":{...},
   "validated_carves":[],"sig_counts":{...}}},
  {"id":"E2","what":"cohort baseline","data":{...}},
  {"id":"E3","what":"tool output you request","data":"pending"}]}
```

An archive packet differs in three ways: `container_outcome` is
`OPAQUE_RESIDUAL`, `verified_type` says `RPF9 archive`, and E2 carries the
cohort's entropy median and IQR so you judge windows against peers rather than
against a feeling. A cohort packet has `artifact_sha256: null`, statistics in E1,
deduplication in E2, and the largest members in E3 — outliers live there.

**Cite evidence by ID.** E1 for the scan, E2 for the baseline, E3 for anything a
command returned. Claims without IDs don't validate.

**Budget.** The driver tells you your tool budget and trims older tool results,
so put what mattered into your next `why` line rather than trusting the window.
If the budget runs out mid-question, emit the verdict with the rest in
`limitations`, or escalate. Don't squeeze a conclusion out of evidence you
didn't get.

**Malformed packets.** Contradictions — a native executable assigned to a
script job, a hash that doesn't match, an obsolete packet for a changed file —
get `BLOCKED` immediately. Missing evidence gets `NEEDS_EVIDENCE` with the exact
thing you need named in `limitations`. Vague needs waste a night.

**The overrule.** You proposed ending the session on any escalation and waiting.
That wastes nights, so the driver parks an ordinarily escalated job and hands you
the next independent one. Only an urgent finding halts everything. Your part
stays the same either way: escalate with what you tried, what you ruled out, and
the address or offset where you got stuck.

**Hours and collisions.** The queue runs in allowed hours (23:00–07:00) unless
the owner or Muse forces a bounded run, it refuses to start while a game is running
or Aider is mid-run, and it works only in its designated audit tree. Nothing auto-commits. You never
write the ledger; the driver does, from accepted verdicts only.
