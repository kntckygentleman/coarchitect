# Architecture and Token Economics

Co-Architect puts hard deterministic guarantees in Python hooks first and reserves language models for synthesis, tradeoffs, and code architecture.

## Why Prompt Rules Alone Fail in Production

Long coding and operations sessions multiply every instruction stored at startup across every subsequent tool step. A 3,000-token prompt file checked across a 20-step debug loop adds roughly 60,000 input tokens before real work starts, while attention drift late in the loop causes the model to skip checklist rules quietly. Moving invariable checks out of prose and into Python eliminates both drift and repeated context spend.

## Four-Layer Control Stack

| Layer | Responsibility | Runtime Cost |
| :--- | :--- | :--- |
| Layer 1: Python Hook Kernel | Pre-tool inspection (`<35 ms`), credential protection, `CaMeL` taint lock, `OCC` read requirements, `RPL-xxxxxx` outbound blocks, AST test-integrity locks, and markdown slop linting | Deterministic, `$0` tokens |
| Layer 2: Slot-Based Model Routing | Routes heavy parsing to fast `slot_0_mechanical` digest workers (`<= 200` words) while holding `slot_1` through `slot_3` clean for engineering decisions | Scales cost by complexity |
| Layer 3: Cross-IDE & SSOT Wiring | Normalizes Antigravity, Claude Code (`exit 2`), Cursor, Codex, and local Git hooks onto one shared kernel plus selectable `ssot/` storage | Portable across IDEs |
| Layer 4: Cognitive Calibration & `/council` | Optional counterweight posture (`--calibrate`) and anonymized 7-seat clean-room review panels to challenge assumptions without flatteries | On-demand high-stakes check |

## Token Multiplication Math (`Turn-0 x K Steps`)

Every byte loaded in `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, or always-active `.agents/rules/` files is resent across every tool round trip in a session. Keeping root rules compact, shortening skill YAML frontmatter descriptions, toggling specialized MCP servers on only for the active task, and storing step-by-step instructions lazily inside `.agents/skills/*/SKILL.md` keeps baseline context small. When triaging email, chat threads, or long logs, running extraction inside a disposable `slot_0_mechanical` worker prevents 20 KB of noisy text from multiplying by 15 or 20 turns inside an expensive model.

## Slot Registry (`state/model_registry.json`)

| Slot Tier | Default Pool & Fallbacks | Primary Use | Delegation & Safeguard |
| :--- | :--- | :--- | :--- |
| `slot_0_mechanical` | `gemini-helium-low` (`gemini-4-hydrogen-low` / `haiku` fallback) | Inbox scans, CLI runners, Round 2+ diff verification, 200-word digests | Lowest-cost fast model; terminated immediately after summary |
| `slot_1_workhorse` | `gemini-helium-high` 1M (`gemini-4-hydrogen` / `sonnet` fallback) | Default coding sessions, Orchestrator executor, domain modeling, Round 1 `/iterate` critiques | Inherits smoothly for subagent workflows |
| `slot_2_engineer` | `gemini-4-neon-high` | Multi-file architecture, deep bug hunts, coordinated implementation passes | Paired two-phase planning and verification |
| `slot_3_architect` | `gemini-4-carbon-high` (`opus` fallback) | Core security boundaries, novel research validation, high-stakes `/council` audits | Supports `Model="inherit"` subagents while blocking retired legacy model aliases |
| `slot_qc_independent` | `claude-opus-5-5-high` | Cross-family non-promoting second opinion and quota fallback | Pinned to an independent model pool outside primary quota |

## Hash-Chained Audit Log, Declarative Policy, and State Caps

Operational ledgers (`state/active_sprint.md`, `state/epistemic_manifest.json`) stay fast through hard size limits enforced on edit (`100` lines, `8,000` bytes). Locked JSON policy files under `.agents/scripts/kernel/policy/` (`security_and_tools.json`, `jit_rules.json`, `mcp_tool_pins.json`) separate mutable allowlists and JIT hydration rules from Python enforcement logic while keeping runtime hooks stdlib-only. Meanwhile, `.agents/scripts/audit_log.py` (backed by `.agents/scripts/audit/`) chains every logged entry to the preceding SHA-256 hash under an exclusive file lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), provides read-only FTS5 BM25 recall (`index`/`search`), mines friction hotspots (`friction`), renders a zero-daemon XSS-escaped HTML cockpit (`cockpit`), pins MCP tool JSON schemas against post-install mutation (`mcp-pins`), and audits harness wiring continuously (`harness-audit --check`).

## CaMeL Quarantine, Taint Inheritance, and Code-Orchestrated Workflows

Inbound inspection sites (`run_command`, web lookups, MCP reads, and `invoke_subagent`) return `overwriteResult` quarantine messages whenever hidden bidirectional overrides, Unicode tags, or stored prompt-injection directives appear, preventing untrusted payloads from entering model context. Child subagents inherit sticky `INJECTION_DETECTED_IN_RESPONSE` taint through `rootConversationId` and `parentConversationId`, while `conv_reads` stays bounded at 32 entries with 24-hour non-sticky decay. `PreInvocation` JIT hydration (`kernel/pre_invocation.py`) injects on-demand local state and FTS5 ADR recall only on `invocationNum == 0` with mtime debouncing, and `council_workflow.py` plus `iterate_panel_workflow.py` keep multi-seat review prompts out of parent context windows.

## Persistent Anti-Wireheading and Module-Size Ceiling

Every deterministic check above relies on tests that fail when a control breaks. Without enforcement on test edits themselves, models under failure pressure skip cases, drop assertions, mock core gates, or insert test-runner shortcuts into production code. `.agents/scripts/anti_wirehead.py` (backed by `.agents/scripts/wirehead/`) closes that gap across two timescales: `PreToolUse` and Git `pre-commit` enforce an AST test linter, monotonic assertion ratchet, shell deletion block, and production backdoor scanner on every edit, while `audit_log.py anti-wirehead --mutate --check` and `.github/workflows/anti-wirehead.yml` run sandboxed weekly AST mutation sweeps requiring 100% critical mutant kill rates. Alongside test integrity, `audit_log.py harness-audit --check` enforces a hard 800-line ceiling on every Python module so `kernel/`, `wirehead/`, and skill scripts stay modular.
