# Release Notes

Public release summary covering Co-Architect deterministic governance, token routing, cross-IDE setup, and testing milestones.

## v2.4.0

Delivered ensemble governance hardening, universal mail and connector locks, non-destructive bootstrap upgrades, scoped internal staff reminders, two-layer writing rules, and the zero-CLI Claude App Skills Pack:

1. Stage 1 ensemble upgrades ported `lease_keeper.py`, `root_intent.py`, `doorbell.py`, `verifier_receipts.py`, `HUMAN_ESCALATION_SUPPRESSION_RE`, Stage 0 transcript anomaly auditing (`audit_log.py friction --anomalies`), `workflow_guard.py` host-Python AST import/call blocks, `propagated_child_taint`, and the `hypothesis-fanout` skill with receipt verification and `--cross-family-qc`.
2. Stage 2 expanded `.agents/scripts/kernel/mail_connector_gate.py` to block mutating `gmail`, `outlook`, `email`, `mail`, `ms365`, `messaging`, and `slack` MCP and non-`mcp__` connector calls (such as `outlook_send_mail`) with CaMeL taint quarantine and broadened `.claude/settings.json` hook matchers; added conflict refusal, `--backup` snapshots into `.coarchitect_backup/<timestamp>/`, and non-destructive `.claude/settings.json` merging inside `engine/bootstrap_safety.py`.
3. Stage 3 added locked `.agents/scripts/kernel/policy/outbound_allowlist.json` (empty and fail-closed by default) permitting untainted autonomous mail reminders only for allowlisted recipients, empty `cc` and `bcc`, approved subject prefixes, and elapsed per-recipient cooldowns (default 24h) tracked in `epistemic_manifest.json` with `state/audit_log.jsonl` logging.
4. Stage 3 added `.agents/scripts/kernel/voice_policy.py` splitting Core Integrity checks (hidden Unicode, stored prompt injection, `[WEIGHT: ...]`, AI disclaimers) from configurable prose style via `voice_profile` (`strict`, `core_only`, `company_override`), optional `.agents/rules/company-style.md` precedence, and `voice_exempt_paths` across `PreToolUse`, `Stop`, `check-files`, and `harness-audit`.
5. Stage 3 added `engine/claude_app_exporter.py`, `bootstrap.py export-claude-app`, and checked-in standalone zero-CLI skills under `exports/claude-app/` (Blind Review Council, Pre-Mortem Critique, Manual Outbound Staging Checklist, Core + Company Style template) with an explicit chat-app vs Claude Code hook / local MCP proxy boundary note.
6. Cold-audit hardening removed `permissionDecision: "allow"` pass-through auto-approval in Claude Code (preserving native user prompts), broadened token-level mail connector gating and inbound read tainting across real-world Gmail/Outlook/Graph/M365 tool names with case-insensitive CC/BCC checks, added single-use next-turn `RPL-xxxxxx` connector send matching, wired `UserPromptSubmit` prompt provenance (with `transcript_path` fallback), locked `state/epistemic_manifest.json`, `.claude/settings.local.json`, and `CLAUDE.local.md`, enforced Layer 1 stored-injection checks across Markdown writes, scaffolded `.agents/rules/company-style.md` with `@` import under `company_override`, anchored `voice_exempt_paths` globs to workspace-relative paths, preserved live state and policies on `--backup` re-runs, refused symlink and invalid-JSON targets fail closed, ensured target `.gitignore` ignores `.coarchitect_backup/`, and blocked dynamic `getattr`/`os.__dict__` bypasses in `workflow_guard.py`.

## v2.3.2

Hardened `run_workflow` sandboxing, panel fault isolation, exit-code parsing, exogenous web taint tracking, MCP schema diffing, and Layer 3 FTS5 recall:

1. Added `mcp-pins --diff` (`diff_mcp_tool_pins`) to `.agents/scripts/audit/mcp_pins.py` and `.agents/scripts/audit_log.py` to report per-server added, removed, and mutated MCP tool JSON schemas.
2. Replaced unanchored `PostToolUse` exit-code matching in `.agents/scripts/kernel/post_tool.py` with an anchored envelope-aware parser so exit-0 commands printing `"exit code 1"` in stdout no longer log false errors.
3. Closed CaMeL taint laundering in `.agents/scripts/kernel/post_tool.py` by recording `WEB:<source>` taint on all `search_web` calls (regardless of soft `domain=` hints) and on non-Tier-1 `read_url_content` fetches across multi-tenant hosts.
4. Extracted `.agents/scripts/kernel/workflow_guard.py` for fail-closed `run_workflow` `Cwd` confinement, missing or oversized `ScriptPath` blocking, recursive `Args` model checks, and AST `agent()` validation against variable-reassigned or dynamic `model=` arguments.
5. Hardened `council_workflow.py` and `iterate_panel_workflow.py` with per-seat `Exception` isolation (`verdict="SEAT_ERROR"` while preserving `asyncio.CancelledError` and `BudgetExceeded` unwinding), partial-seat retention across budget trips, and automatic `with_budget` scoping in `run_from_workflow_globals`.
6. Upgraded Layer 3 FTS5 recall in `.agents/scripts/kernel/pre_invocation.py` and `policy/jit_rules.json` to anchor-hybrid full-prompt queries with structural code-marker homonym checks and direct `ADR-XXXX` lookup.

## v2.3.1

Added declarative JSON policy extraction, Python 3.9 static typing and lint tooling, CaMeL pre-context quarantine, FTS5 JIT recall, code-orchestrated workflows, MCP tool schema pinning, and a modular audit package with an HTML cockpit:

1. Added `pyproject.toml` (Python 3.9 target for `ruff` and `mypy`), `scripts/install_kernel_pth.py` (`coarchitect_kernel.pth` boundary helper), and declarative locked policies under `.agents/scripts/kernel/policy/` (`security_and_tools.json`, `jit_rules.json`, `mcp_tool_pins.json`).
2. Split `kernel/constants.py` into `kernel/schemas.py` (`TypedDict` payloads), `kernel/patterns.py`, `kernel/model_slots.py`, and a slim policy-loading `kernel/constants.py` under 260 lines.
3. Added CaMeL `overwriteResult` quarantine across `run_command`, exogenous lookups, MCP reads, and `invoke_subagent`, fixed `STORED_INJECTION_RE` tag boundaries and per-segment epistemic clear-flag checks, added `rootConversationId` and `parentConversationId` sticky taint inheritance, and tightened `conv_reads` pruning to LRU 32 with 24-hour non-sticky taint decay.
4. Added `kernel/pre_invocation.py` (cross-platform Layer 1 mtime-debounced local hydration, Layer 2 Vault nudges, Layer 3 read-only FTS5 BM25 recall), browser `flash` silent rewrite to `slot_0_mechanical`, Kortex `get_source_content` `citation_format` stripping, `run_workflow` PreToolUse governance and PostToolUse logging, and the one-shot unverified code-edit `Stop` backstop across Antigravity and Claude transcripts.
5. Added portable `run_workflow` orchestrators (`council_workflow.py` and `iterate_panel_workflow.py`) keeping persona prompts out of parent context windows.
6. Split `audit_log.py` into `.agents/scripts/audit/` (`common`, `chain_and_adr`, `epistemic_and_tokens`, `fts_index`, `friction_miner`, `cockpit_html`, `mcp_pins`, `harness_audit`) with `index`/`search`, `friction`, `cockpit` (stdlib XSS-escaped HTML with semantic CSS variables), `clear-taint`, and `mcp-pins` SHA-256 schema verification.

## v2.3.0

Updated default low- and mid-tier routing to Gemini Helium, tightened outbound and swarm security gates, hardened atomic manifest I/O, and added opt-in passive Stop voice auditing:

1. Switched `slot_0_mechanical` to `gemini-helium-low` and `slot_1_workhorse` to `gemini-helium-high` (1M context) with `gemini-4-hydrogen` fallbacks across `state/model_registry.json`, `kernel/constants.py`, and dynamically read labels in `engine/renderer.py`.
2. Fixed spoken backtick density math (`(6, 0.07, 12)` across `6` free spans, `7%` density up to `12` spans) with blockquote and quoted-span stripping in `check_spoken_backtick_density`.
3. Added opt-in passive `Stop` auditing via `bootstrap.py build --stop-voice-mode passive`, `COARCHITECT_STOP_MODE=passive`, or `state/workspace_config.json`, preserving existing mode on rebuilds and logging errors to `state/hook_errors.log`.
4. Unified `epistemic_manifest.json` reads and writes behind `exclusive_file_lock`, atomic `fsync` + `os.replace`, `COARCHITECT_MANIFEST_PATH`, corrupt-file quarantine, and LRU eviction that preserves sticky injection taints and active `STAGED` drafts.
5. Blocked chained `stage-reply && send-staged` commands, empty `user_input_sha256` sends, unapproved `--transport-cmd` execution, `swarm` debug-header injection, unregistered Claude subagent models, and casual single-draft confirmation false positives.
6. Added `.pem`/`.key`/`.p12`/`.pfx`/`auth.json` secret-path read blocks, aligned root `AGENTS.md` anti-slop linting, and added ADR overflow rotation into `state/archive/decisions_overflow.md`.
7. Added `tests/test_v23_hardening.py` plus expanded Gemini Helium, backtick-density, and passive-audit regression tests.

## v2.2.0

Modularized the governance kernel, anti-wireheading engine, staging promotion, and test suite under a strict 800-line Python module ceiling:

1. Split `.agents/scripts/core_hooks.py` into an acyclic `.agents/scripts/kernel/` package (`constants`, `security_and_locks`, `audit_chain`, `pre_tool`, `post_tool`, `session_and_stop`, `cli`) behind a thin lazy facade.
2. Split `.agents/scripts/anti_wirehead.py` into `.agents/scripts/wirehead/` (`js_lint`, `static_lint`, `mutation_runner`) behind a thin facade so `PreToolUse` skips loading the mutation runner.
3. Added `.agents/scripts/provenance_gate.py` for canonical SHA-256 tree attestation and transactional CAS rollback across `/iterate` promotion (`iterate_stage.py`, `iterate_stage_common.py`, `iterate_stage_apply.py`).
4. Replaced provider-specific inbox glue with `.agents/skills/outbound-comms-gate/` (`outbound_comms_gate.py`) and enforced the 800-line module-size ceiling inside `audit_log.py harness-audit`.
5. Reorganized unit tests into subsystem-aligned files (`test_bootstrap_and_cross_ide.py`, `test_security_and_comms_gate.py`, `test_audit_and_reference_gates.py`, `test_anti_wirehead.py`, `test_fault_injection.py`).
6. Replaced single-token prose blacklists with context-aware Tier-1 syntactic collocations, Tier-2 soft-buzzword density checks (`>= 2` combined hits), statistical `robust` term exemptions, quote and table stripping, and user-prompt echo immunity.
7. Unlocked automatic `Model="inherit"` subagent delegation across active parent slots (`slot_0_mechanical` through `slot_3_architect`) while keeping retired legacy model aliases blocked, and updated `/council` and `/iterate` seats to primary-lane contracts leading with their single highest-severity finding in the first two sentences.
8. Prioritized critical `DECISION_FLIP` and `GUARD_DROP` AST mutants ahead of non-critical boundary shifts in `wirehead/mutation_runner.py`, gated weekly mutation checks strictly on zero critical survivors (`critical_survived == 0`), and added `tests/test_coarchitect_critical_guards.py` plus `tests/test_slop_collocations_and_density.py`.

## v2.1.0

Added Persistent Anti-Wireheading across live `PreToolUse` hooks, Git `pre-commit`, CLI auditing, and weekly CI:

1. Added `.agents/scripts/anti_wirehead.py` (`lint_test_source`, `check_test_edit_ratchet`, `lint_production_backdoors`, `shell_mutates_or_deletes_test_files`, and sandboxed `run_mutation_audit`) with zero external dependencies.
2. Wired real-time AST test linting, monotonic test/assertion ratchets, shell test-deletion blocks, and production test-backdoor checks into `core_hooks.py`, `workspace_hooks.py`, and `bootstrap.py verify`.
3. Added `audit_log.py anti-wirehead --mutate --check`, `.github/workflows/anti-wirehead.yml` weekly mutation CI, and `blueprints/05_persistent_anti_wireheading.md`.

## v2.0.0

Unified cross-platform installation (`bootstrap.py` for Claude Code, Cursor, Codex, and Antigravity), `<35 ms` pre-tool security and concurrency enforcement, slot-based model tiering (`slot_0_mechanical` through `slot_3_architect` and `slot_qc_independent`), four executive blueprints (`blueprints/01` through `04`), clean-room `/iterate` sandboxing, and an executable in-memory fault-injection benchmark into one runnable MIT repository.

Notable hardening included in this release:
1. Added Claude Code `mcp__.*` matchers, `"decision": "block"` `Stop` handling, and `exit 2` blocking parity alongside Antigravity hooks.
2. Enforced fail-closed Windows file locks (`msvcrt.locking`), `cmd.exe` path quoting, and cross-drive path guards.
3. Wired custom `--ssot-target` optimistic concurrency protection and automatic `PostToolUse` refresh of `.agents/rules/state-hydration.md`.
4. Added session taint quarantine on untrusted inbox MCP reads and bounded pruning for `staged_replies` and `vault_sources`.
5. Replaced private workspace references with business-neutral blueprints and plain-English explanations across all documentation.
