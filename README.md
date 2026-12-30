# Co-Architect

Deterministic AI governance, safety locks, and token-frugal workflows for business operations.

Co-Architect enforces operational boundaries in local Python code before an assistant action runs, keeps token bills predictable across multi-step sessions, and runs natively across Claude Code, Cursor, Codex, and Antigravity.

## What Enforces Safety Automatically

| Business Guarantee | How It Works | Technical Name |
| :--- | :--- | :--- |
| Checks every file edit, command, and tool call before it runs in under 35 ms | Inspects paths, credentials, shell calls, and multi-edits at zero LLM cost | Pre-tool hooks (`PreToolUse`) |
| Requires reading a shared calendar or master document in this session before changing it | Blocks blind overwrites caused by stale assistant memory | Optimistic concurrency (`OCC`) |
| Locks network shells and package installs once untrusted emails, texts, or files enter context | Stops hidden instructions inside messages from reaching outbound tools | `CaMeL` taint quarantine |
| Stages draft replies with an approval code while physically blocking same-turn sends | Blocks direct Gmail, Outlook, MS365, Graph, and Slack connector calls until next-turn `RPL-xxxxxx` confirmation matching recipient, CC/BCC, subject, and body | Two-step outbound approval |
| Allows pre-approved internal staff reminders without blocking normal work | Checks `outbound_allowlist.json` for approved recipients, empty CC/BCC, prefix, cooldown, and zero taint | Scoped staff reminder allowlist |
| Splits core safety rules from house writing style | Keeps hidden Unicode, injection, pseudo-weight, and AI disclaimer locks on while letting `company-style.md` override prose rules | Two-layer writing rules |
| Uses fast, low-cost workers to condense noisy inbox dumps into 200-word tone-aware digests | Keeps expensive frontier models from resending 20 KB dumps across 20 steps | Slot-based model routing |
| Keeps a tamper-evident receipt log where editing past entries breaks verification | Links every action digest mathematically to the prior record under file lock | `SHA-256` hash chain |
| Blocks skipped, tautological, or eroded tests at edit time and audits suites weekly with AST mutants | Parses test ASTs, enforces a monotonic assertion ratchet, and injects sandboxed bugs weekly | Persistent anti-wireheading |
| Tests changes in an isolated sandbox using fresh blind reviewers without author history | Catches defects and reduces confirmation bias before live edits ship | Clean-room `/iterate` & `/council` |

## Four-Layer Control Stack

1. Layer 1 (Python Hook Kernel, `<35 ms`): Isolates `.env`, `.mcp.json`, and SSH keys, firewalls shell commands, enforces `OCC` read locks, quarantines tainted turns, blocks weak or eroded test edits, and filters prose slop inside `.agents/scripts/core_hooks.py` and `.agents/scripts/kernel/`.
2. Layer 2 (Token Economics): Condenses raw logs and messages in disposable `slot_0_mechanical` workers (defaulting to `gemini-helium-low` with Hydrogen and Haiku fallbacks) before escalating coding (`slot_1_workhorse`, `slot_2_engineer`) or high-risk audits (`slot_3_architect`).
3. Layer 3 (Cross-IDE Portability & Storage): Shares one hook engine across Antigravity (with `PreInvocation` JIT hydration, opt-in passive `VOICE_LINT` auditing, and one-shot unverified code-edit `Stop` checks), Claude Code (`exit 2`), Cursor, Codex, and local Git `pre-commit` hooks, paired with selectable `local` (default), `obsidian`, `notion`, `gdrive`, `sql`, `custom`, or optional legacy `notebooklm` canonical storage.
4. Layer 4 (Anti-Sycophancy Calibration): Keeps optional persona calibration (`--calibrate`) and seven blind `/council` review lenses cleanly subordinate to Layers 1 through 3.

## Five-Minute Quickstart

Clone the repository and run the setup script with standard `Python 3.9+` (zero external pip dependencies):

```bash
git clone https://github.com/kntckygentleman/coarchitect.git coarchitect
cd coarchitect
python3 bootstrap.py build --platform antigravity --ssot local --install-git-hook
```

Swap `--platform` (`--ide` alias) to `claude`, `cursor`, `codex`, or `all`. Add `--backup` when installing into an existing repo so pre-existing files snapshot into `.coarchitect_backup/<timestamp>/` and `.claude/settings.json` merges without wiping custom hooks. Swap `--ssot` (`git_plus_files` / `local_only` map to `local`; `notebooklm_vault` remains optional) for your preferred master document backend. Passing `--calibrate` is optional.

## Business Controls & Zero-CLI Claude App Pack

Pre-approved staff reminders are configured inside locked `.agents/scripts/kernel/policy/outbound_allowlist.json` (empty and fail-closed by default). An untainted send bypasses `RPL-xxxxxx` only when every recipient is allowlisted, `cc` and `bcc` are empty, the subject starts with an approved prefix, and the per-recipient cooldown (default 24 hours) tracked in `epistemic_manifest.json` has elapsed. Every approved autonomous send logs to `state/audit_log.jsonl`.

Two-layer writing rules keep Core Integrity checks (hidden Unicode, stored prompt injection, `[WEIGHT: ...]`, and AI disclaimers) always on while configuring prose style through `voice_profile` (`strict`, `core_only`, `company_override`) and `voice_exempt_paths` in `state/workspace_config.json`, plus an optional `.agents/rules/company-style.md` override that wins on conflicts such as em dashes or formal uncontracted phrasing.

Team members using Claude.ai Projects or Claude Desktop without a CLI can use the standalone Markdown pack under [exports/claude-app/README.md](exports/claude-app/README.md) or generate fresh Markdown and `.zip` skill bundles via:

```bash
python3 bootstrap.py export-claude-app --out-dir exports/claude-app
```

See the boundary note inside [exports/claude-app/README.md](exports/claude-app/README.md) for what works as prompt guidance inside the Claude chat app versus what requires Claude Code hooks (or a local MCP proxy) for hard automatic locks. Use `hypothesis-fanout` for parallel 3-to-5-variant benchmarks and `audit_log.py friction --anomalies` for zero-token Stage 0 anomaly prechecks.

## Executive Reference Blueprints

| Blueprint | Focus | Executable Python Controls |
| :--- | :--- | :--- |
| [Executive Chief of Staff](blueprints/01_executive_chief_of_staff.md) | Inbox triage and calendar safety | Taint quarantine, `RPL-xxxxxx` review pause, calendar read locks |
| [Quant Risk & Paper Quarantine](blueprints/02_quant_risk_and_paper_quarantine.md) | Strategy validation and risk bounds | `60/40` holdout split (`PF >= 1.25`, `t >= 1.0`), penny-floor slippage |
| [Multi-Brand Compartment Firewall](blueprints/03_multi_brand_compartment_firewall.md) | Cross-brand isolation and SEO | Forbidden-term walls, `JSON-LD` validation, single-campaign caps |
| [Evidence Recency & Compliance](blueprints/04_evidence_recency_and_compliance.md) | Fresh citations and cutoff controls | `180/365`-day recency windows, `28`-day shelf cutoffs, hash receipts |
| [Persistent Anti-Wireheading](blueprints/05_persistent_anti_wireheading.md) | Test integrity and weekly mutation CI | AST test lint, monotonic ratchet, prod backdoor lock, `audit_log.py anti-wirehead --mutate` |

## Local Verification & Mutant Benchmarks

Run the full test suite, in-memory security/math mutant suite, and harness checks locally:

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s .agents/skills/iterate/tests -v
python3 .agents/scripts/audit_log.py harness-audit --check
python3 .agents/scripts/audit_log.py anti-wirehead --check
python3 .agents/scripts/audit_log.py anti-wirehead --mutate --check
python3 .agents/scripts/audit_log.py mcp-pins --check
python3 .agents/scripts/audit_log.py index
python3 .agents/scripts/audit_log.py friction --days 7
python3 .agents/scripts/audit_log.py friction --anomalies --days 7 --format json
python3 .agents/scripts/audit_log.py cockpit --format html --out scratch/cockpit.html
python3 .agents/scripts/audit_log.py verify
```

Note on defaults and recovery: `kernel/policy/mcp_tool_pins.json` ships with an empty `servers` map so `mcp-pins --check` skips until you run `mcp-pins --refresh` under debug mode. Run `audit_log.py index` to build or refresh the local SQLite FTS5 recall index. Use `audit_log.py clear-taint --before-days 7` to prune stale non-injection taints; immediate clearance requires operator-prompted `audit_log.py epistemic --clear-taint`.

Optional dev static checks (requires `ruff` and `mypy` in `.venv`, zero runtime dependencies):

```bash
.venv/bin/ruff check .agents/scripts engine scripts tests bootstrap.py
.venv/bin/mypy .agents/scripts/core_hooks.py .agents/scripts/kernel .agents/scripts/audit engine scripts/install_kernel_pth.py bootstrap.py
```

Every Python module in the repository stays at or below 800 lines, enforced automatically by `audit_log.py harness-audit --check`. Read architecture and IDE wiring details in [docs/ARCHITECTURE_AND_ECONOMICS.md](docs/ARCHITECTURE_AND_ECONOMICS.md), [docs/PORTABILITY_AND_SSOT.md](docs/PORTABILITY_AND_SSOT.md), and [FRAMEWORK_CHANGELOG.md](FRAMEWORK_CHANGELOG.md). Licensed under MIT (`LICENSE`).
