---
name: hypothesis-fanout
description: Compare 3 to 5 competing implementation approaches, algorithms, architecture spikes, or quantitative strategy variants head-to-head instead of refining one draft with /iterate. Runs isolated workspace="share" worktrees, persists patches and Doorbell receipts directly to scratch storage, ranks anonymized diffs with a blind judge, and verifies receipts against native transcripts.
---

# Hypothesis Fan-Out Tournament (`hypothesis-fanout`)

Use this skill when comparing 3 to 5 concrete implementation approaches for one self-contained goal (prefer this over `/iterate` whenever multiple distinct designs or strategy variants should be benchmarked in parallel). Workers run in parallel `workspace="share"` copies with an immutable `<<<ROOT_INTENT_PIN>>>` envelope, write patches and Doorbell receipts directly to `<artifact_dir>/scratch/fanout_<run_id>/`, and hand off anonymized bundles to a blind judge that keeps at most 2 winners.

## Invocation Shim (`run_workflow`)

`scripts/fanout_workflow.py` is an importable Python 3.9 module with zero top-level `await`, so `ruff`, `mypy`, and `workflow_guard` stay green. Pass `Args` to `run_workflow` with this portable shim:

```python
import os, sys
for _d in (".agents/skills/hypothesis-fanout/scripts", os.path.expanduser("~/.gemini/config/plugins/coarchitect-kernel/skills/hypothesis-fanout/scripts")):
    if os.path.isdir(_d): sys.path.insert(0, _d); break
import fanout_workflow as fw
print(await fw.run_from_workflow_globals(globals()))
```

## `Args` Contract

| Key | Required | Default | Notes |
| --- | --- | --- | --- |
| `goal` | Yes | none | Exact root task description pinned into every worker and judge prompt. |
| `variants` | Yes | none | 3 to 5 strings or `{"id": "...", "hypothesis": "..."}` dicts. |
| `test_cmd` | Yes | none | Command workers run inside their share worktree. |
| `run_dir` | No | `<artifact_dir>/scratch/fanout_<run_id>/` | Override persistent output directory when needed. |
| `run_id` | No | `s<step>_<sha8>` | Short slug appended to default `fanout_<run_id>` folder. |
| `max_tokens` | No | `max(1500000, 500000 * len(variants))` | Sized for `total_tokens` including `cache_read_tokens` on `type_name="self"`. |
| `max_seconds` | No | `900` | Wall-clock cap for `with_budget`. |
| `top_k` | No | `2` | Maximum winners returned by the blind judge (clamped to `1..2`). |
| `baseline_files` | No | `{}` | Optional filename-to-text map materialized into `trial_base/` and `trial_work/`. |

## Persistence and Safety Behavior

1. Workers write `<run_dir>/patches/<variant_id>.patch` and `<run_dir>/doorbells/<variant_id>.json` directly to disk and leave `patch_content` empty when direct write succeeds. Inline `patch_content` fallback is accepted only for patches under 16 KB (16,384 bytes) to prevent LLM diff transcription corruption.
2. Every worker and judge `conversation_id` is saved into `<run_dir>/run_summary.json` under `conversation_ids`, `workers[].conversation_id`, and `judge_conversation_id`.
3. `BudgetExceeded` and `asyncio.CancelledError` re-raise cleanly before generic `Exception` handling inside both worker and judge wrappers.
4. `with_budget` receives the `run_tournament` callable directly so `workflow_guard.py` confirms budgeted parallel execution.

## Domain Presets

See [references/domain_presets.md](references/domain_presets.md) for `test_cmd` patterns, Doorbell `metrics` schemas, and blind judge elimination rules covering `core-hub` (code and harness spikes), `ablation-sandbox` (clean-room ablations), and `quant` (parallel walk-forward strategy variants). Every `quant` Doorbell `metrics` block requires sample size `N` (`sample_size_n`), out-of-sample split (`oos_split`), a `<=180d` recency check (`recency_days`, `recency_window_ok`), and explicit `slippage_assumptions`.

## Post-Run Verification

Run the deterministic validator against the completed run directory:

```bash
python3 .agents/skills/hypothesis-fanout/scripts/verify_fanout_run.py \
  --run-dir "<run_dir>" \
  --require-transcripts
```

`verify_fanout_run.py` validates Root-Intent Pin integrity across all hops, Doorbell SHA-256 and summary length limits, blind-bundle isolation, human-escalation suppression phrases, winner count caps, and native transcript receipts auto-resolved from `~/.gemini/antigravity/brain/<conv_id>/.system_generated/logs/transcript.jsonl` (overridable via `--brain-dir`, `--transcript-dir`, or `--transcript-map`). It exits 0 only when `scorecard.json` reports `"valid": true`.
