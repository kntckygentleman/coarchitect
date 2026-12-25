---
name: council
description: Convene a 7-seat blind review panel with anonymized briefs and active 1-to-2 function lenses to prevent sycophancy before major commits or strategic calls.
---

# Blind Review Council (`/council`)

Run a clean-room, multi-angle critique before locking major architecture, security gates, or irreversible decisions.

## Plain-English Mechanism

Before committing high-stakes changes, this skill sends an anonymized problem brief to seven independent reviewer subagents. Each reviewer operates without your chat history or workspace name (a Veil of Ignorance) and examines only one or two assigned failure areas (`Active Lens`), keeping reviews short and immune to confirmation bias. Cognitive priors sit strictly in Layer 4 as anti-sycophancy calibration subordinate to Python hook rules.

## Execution Rules

1. Anonymize the brief first so no author identity, local file path, or desired answer leaks into the prompt.
2. Invoke `invoke_subagent` with `TypeName: "research"` and `Model: "inherit"` from any active slot parent (`slot_0_mechanical` through `slot_3_architect`; never dispatch `flash`, `flash_lite`, or `pro`).
3. Pass each seat its exact block from `references/personas.md`, keeping its `Primary lane:` partition as its focus while allowing at most one high-severity cross-lane flag.
4. Have every seat lead with its single highest-severity finding in the first two sentences and stop when it runs out of real defects.
5. Aggregate dissent cleanly. Apply `0.5x` weight to the Devil's Advocate seat on open strategy calls and `1.0x` equal adversarial weight on code, security, financial risk, or clinical evidence reviews.
6. Terminate or ignore finished subagent outputs once the synthesis lands; use `slot_0_mechanical` workers if condensing large diffs before review.

## Code-Orchestrated Dispatch (`run_workflow`)

For single-shot blind panels where follow-up cross-examination is not needed, run `scripts/council_workflow.py` inside `run_workflow` so all seven persona prompts stay out of the parent context window. Pass `Args={"seats": "all", "case_brief": "<anonymized brief>", "code_or_security": false}` (supports `"all"`, `"rational"`, `"human"`, or explicit seat lists).
