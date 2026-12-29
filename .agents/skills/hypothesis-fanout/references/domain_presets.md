# Hypothesis Fan-Out Domain Presets

Use these presets when calling `hypothesis-fanout` so worker Doorbell receipts and blind judge elimination rules match workspace verification standards.

## `core-hub` (Code and Harness Spikes)

Compare 3 to 5 competing architectural refactors, hook optimizations, or parser designs inside isolated `workspace="share"` worktrees. Run targeted `unittest` modules plus `.venv/bin/ruff check` and `.venv/bin/mypy` on touched files.

| Required Doorbell Metric | Type | Purpose |
| --- | --- | --- |
| `tests_passed` | int | Passing test cases from the verification command |
| `tests_failed` | int | Failing test cases (must be 0 to advance) |
| `ruff_errors` | int | Lint errors reported by ruff |
| `mypy_errors` | int | Typing errors reported by mypy |
| `diff_lines` | int | Added plus removed lines in the patch |
| `runtime_ms` | float or int | Wall-clock runtime of the verification suite |

The blind judge rejects any candidate with isolation or security regressions, failed lint or type checks, or missing transcript tool receipts. Among passing candidates, prefer the smallest clean diff with the lowest runtime overhead.

## `ablation-sandbox` (Clean-Room Ablations)

Compare competing defense mechanisms, prompt or context ablations, or search policies materialized via `baseline_files` (`trial_base/` vs `trial_work/`). Run a deterministic offline ablation runner with a fixed seed and zero network calls.

| Required Doorbell Metric | Type | Purpose |
| --- | --- | --- |
| `pass_rate` | float | Share of ablation cases passing |
| `false_positive_count` | int | Benign cases incorrectly blocked |
| `false_negative_count` | int | Adversarial cases missed |
| `total_tokens` | int | Total token usage including cache reads |
| `wall_seconds` | float | Elapsed execution time in seconds |
| `seed` | int | Fixed RNG seed for reproducibility |

The blind judge requires a reproducible delta over the control baseline, zero test shortcuts, and bounded token spend within `max_tokens`.

## `quant` (Parallel Walk-Forward Strategy Variants)

Test 3 to 5 competing signal, entry/exit, or position-sizing variants strictly in paper or backtest mode under a two-stage anti-overfitting funnel (`N >= 25` exploratory gate, `N >= 100` plus deflated Sharpe ratio promotion gate, zero live order execution). Check parameter hashes against rejected hypotheses before launching a run. Run a deterministic walk-forward evaluator over local OHLCV bars (for example, `python3 scripts/walk_forward_eval.py --paper-only`).

| Mandatory Doorbell Metric | Type | Requirement |
| --- | --- | --- |
| `sample_size_n` | int | Total closed trade count `N` across the evaluated history (plus `oos_sample_size_n` for the out-of-sample leg) |
| `oos_split` | str | Exact in-sample and out-of-sample split with fold dates |
| `recency_days` | int | Days between the newest market bar and evaluation date (`<= 180`) |
| `recency_window_ok` | bool | True only when `recency_days <= 180` |
| `slippage_assumptions` | str | Explicit per-side slippage, commission, and fill model |

Recommended performance keys include `oos_profit_factor`, `expectancy_r`, `max_drawdown_r`, `deflated_sharpe_ratio`, and `paper_only_verified`. The blind judge automatically eliminates any candidate missing `sample_size_n`, `oos_split`, `recency_days <= 180` (`recency_window_ok: true`), or `slippage_assumptions`, or showing severe in-sample to out-of-sample degradation.

### Compliant `quant` Doorbell `metrics` Example

```json
{
  "sample_size_n": 142,
  "oos_sample_size_n": 58,
  "oos_split": "60/40 walk-forward, 3 folds, IS 2026-07-01..2026-10-15 / OOS 2026-10-16..2026-12-28",
  "recency_days": 1,
  "recency_window_ok": true,
  "slippage_assumptions": "2 bps + $0.005/share limit-retest fill",
  "oos_profit_factor": 1.48,
  "expectancy_r": 0.24,
  "max_drawdown_r": -5.6,
  "deflated_sharpe_ratio": 0.91,
  "paper_only_verified": true
}
```
