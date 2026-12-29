---
name: iterate
description: Run clean-room Evaluate -> Plan -> Stage-Execute rounds inside an isolated staging sandbox with anonymized 1-to-2 function critic panels and automatic consensus halt.
---

# Clean-Room Staging Iteration (`/iterate`)

Test and refine changes inside an isolated copy before touching live workspace files or pushing to Git remotes.

## Tool-Choice Check

Stay on `/iterate` when refining one existing artifact, plan, or codebase. When comparing 3 to 5 distinct implementations, algorithms, or quantitative strategy variants head-to-head, pause before initializing staging and consider `hypothesis-fanout` instead because parallel blind judging benchmarks competing designs faster than serial draft refinement. For high-stakes security, hook, kernel, or quant final rounds, pass `--verify-receipts` and `--cross-family-qc` (`slot_qc_independent`) before applying to origin.

## Plain-English Mechanism

When refining sensitive code, docs, or operational rules, editing live files during back-and-forth reviews risks half-finished breaks. This workflow copies your target files into an isolated temporary staging tree, runs anonymized reviewer panels against the staged copy, merges accepted edits into the staging tree, and leaves your live repository untouched until you review the final diff and explicitly submit.

## Stage Lifecycle Commands

1. Initialize an isolated sandbox (`python3 .agents/skills/iterate/scripts/iterate_stage.py init --stage-dir "<artifact_dir>/scratch/iterate_stage" --source "<path>" --reset`) to snapshot files at `current_round: 0` and build sharded context bundles under 100 KB each.
2. Inspect staging status (`python3 .agents/skills/iterate/scripts/iterate_stage.py status --stage-dir "<artifact_dir>/scratch/iterate_stage"`) to confirm shard paths and round state.
3. Dispatch Round 1 critics (`invoke_subagent` with `TypeName: "research"`, `Model: "inherit"` from any active parent slot `slot_0_mechanical` through `slot_3_architect`, never `flash`, `flash_lite`, or `pro`) pointed exclusively at the staged copy using the 7 Council seats or the matching 3-seat domain panel in `references/critic_panels.md`. Each seat leads with its single highest-severity finding in the first two sentences, stays anchored in its primary lane with at most one cross-lane high-severity flag, and stops when out of real defects.
4. For Round 2 and later diffs, run `[ROUND_2_DIFF]` verification (`Model: "inherit"` or `slot_0_mechanical` swarm workers) over exact staged diffs rather than re-reading unchanged shards.
5. Record each round via `python3 .agents/skills/iterate/scripts/iterate_stage.py snapshot-round --stage-dir "<artifact_dir>/scratch/iterate_stage" --converged-seats <C> --panel-size <P> --hard-defects <D> --verify-receipts "<panel_or_map.json>" --summary "..."`. Pass repeatable `--critic-conv-id "<seat>=<conv_id>"` to auto-resolve transcripts from `~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl`; any `NO_CHANGES_REQUIRED` verdict lacking non-error `read_file` receipts fails closed as `UNVERIFIED_CLAIM` (exit code 1). Add `--cross-family-qc` (plus optional repeatable `--test-receipt <path_or_line>`) to `snapshot-round` or `bundle` to emit `cross_family_qc_bundle.patch` for an independent `slot_qc_independent` review pass. If consensus holds cleanly or delta is zero with zero hard defects, halt early as converged.
6. Apply reviewed staged edits back to the live repository only after explicit operator confirmation (`python3 .agents/skills/iterate/scripts/iterate_stage.py apply --stage-dir "<artifact_dir>/scratch/iterate_stage" --target origin`).

## Code-Orchestrated Panels (`run_workflow`)

To keep critic system prompts out of parent context and return structured quorum JSON directly for `snapshot-round`, invoke `scripts/iterate_panel_workflow.py` inside `run_workflow`. Pass `Args={"workspace": "core-hub", "round_num": 1, "bundle_paths": ["..."], "case_brief": "<anonymized brief>", "full_council": true}` (supports `core-hub`, `quant`, `bio`, `studio`, `tabletop`, and `growth`). Returned seat records include `conversation_id` when exposed by the workflow runtime so `snapshot-round --verify-receipts` can verify transcripts directly.
