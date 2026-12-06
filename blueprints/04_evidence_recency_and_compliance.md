# Blueprint 04: Evidence Recency and Compliance

An operational compliance pattern that stops outdated research, stale inventory logs, or unverified numerical claims from steering active decisions.

## Why Evergreen AI Summaries Become Stale Liabilities

AI assistants frequently treat a benchmark PDF, clinical abstract, or inventory ledger saved two years ago with the same confidence as yesterday's lab report. In regulated operations, clinical guidance, or perishable inventory management, silent reliance on expired evidence creates real liability.

## Plain-English Control Flow

1. Classify every citation and lab input on a rolling calendar window. Running `classify_evidence_recency` compares each sample date against today's date (`<= 180` days counts as `ACTIVE`, `181` to `365` days marks `AGING`, and `> 365` days locks out as `EXPIRED`). Future-dated or malformed ISO strings fail closed (`INVALID_DATE`) instead of sneaking past threshold comparisons.
2. Enforce shelf-life cutoffs on time-sensitive supplies and credentials. Time-bound assets run through `check_perishable_inventory_cutoff` (default `<= 28` days from opening or issuance), rejecting expired items and zero-day misconfigurations automatically with exact remaining-day counts.
3. Tie statistical claims to explicit sample metadata. Document lint rules and blind reviewer panels reject standalone percentages or comparative efficacy assertions unless accompanied by exact sample size (`N`), out-of-sample split details, and active recency dates.
4. Preserve tamper-evident verification logs for every audit check. Running `audit_log.py verify` validates the entire SHA-256 hash chain across workspace logs (`state/audit_log.jsonl`), ensuring nobody stripped an expired warning after an operational review.
5. Isolate domain research directories cleanly from personal inbox channels. Evidence dossiers stay cleanly partitioned per workspace so private customer records never leak into public audit bundles.
