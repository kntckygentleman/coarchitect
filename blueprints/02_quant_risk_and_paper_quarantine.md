# Blueprint 02: Quant Risk and Paper Quarantine

A quantitative research environment that blocks curve-fitted backtests, unrealistic zero-cost fills, and recycled failed ideas from reaching live capital.

## Why Quantitative Assistants Drift Into Overfitting

When asked to improve a trading strategy, language models naturally tweak parameters on historical charts until win rates look impressive. Without hard validation boundaries, the same model repeats parameter sets that already failed out-of-sample, forgets transaction slippage, or confuses paper ledger simulations with live brokerage routing.

## Plain-English Control Flow

1. Lock evaluation inside strict in-sample and holdout splits. Every backtest proposal must pass a split gate (`engine/reference_gates.py`) requiring 55% to 65% of trades (`in_sample_n`) in training and the remainder (`oos_n >= 25`) untouched until final scoring (60/40 out-of-sample split). Unseen holdout results must achieve at least a `1.25` profit factor (`oos_profit_factor >= 1.25`) and `1.0` t-statistic (`oos_t_stat >= 1.0`) before advancing.
2. Price realistic trading friction on every simulated share. Simulated fills calculate execution drag using the larger of basis-point spread plus market impact or a hard minimum cash floor per share (`max(price * (spread_bps + impact_bps) / 10000, $0.02)`). Small-ticket strategies that survive only on zero-fee paper assumptions fail immediately (`compute_execution_slippage`).
3. Quarantine retired hypotheses by parameter fingerprint. Rejected parameter hashes are stored in an append-only graveyard set. Submitting an identical configuration hash is rejected before spending compute on duplicate simulations, preventing cyclical rediscovery of dead rules.
4. Keep simulations mathematically separated from production keys. Paper ledgers live in isolated workspace data directories, and `.mcp.json` / `.env` credential files stay invisible to shell readers (`lint_security_payload` and `.agents/hooks.json`).
5. Record promoted thresholds in hash-chained audit logs. Each approved promotion adds a cryptographic SHA-256 record linking the previous entry hash to the exact parameter digest and sample count (`N`).
