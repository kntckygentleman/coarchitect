# Portability and Single Source of Truth (`SSOT`)

Run identical Python governance checks across AI editors and store workspace canon in whichever backend fits your team.

## Cross-IDE Hook Adapters

Co-Architect checks inputs through `normalize_hook_payload` (`core_hooks.py`), handling both native Antigravity payloads and Claude Code JSON schemas inside one evaluator (replace `--platform` with `--ide` if preferred):

1. Antigravity (`--platform antigravity`): Writes `GEMINI.md`, `SYSTEM_PROMPT.md`, `.agents/rules/state-hydration.md`, `.agents/rules/human-voice.md`, and `.agents/hooks.json` covering `SessionStart`, `PreInvocation` (JIT local hydration and read-only FTS5 recall), `PreToolUse` (including `run_workflow` governance), `PostToolUse` (including CaMeL `overwriteResult` quarantine), and `Stop` (one-shot unverified code-edit backstop plus prose checks). Streaming UIs that duplicate assistant bubbles on `Stop` retries can pass `--stop-voice-mode passive` to `bootstrap.py build` (or set `COARCHITECT_STOP_MODE=passive`) to log hash-chained `VOICE_LINT` warnings silently while returning `stop`; review them via `python3 .agents/scripts/audit_log.py query --category VOICE_LINT`.
2. Claude Code (`--platform claude`): Writes `CLAUDE.md`, `SYSTEM_PROMPT.md`, and `.claude/settings.json` (matching built-in tools plus `mcp__.*`) using native `exit 2` blocking semantics when `workspace_hooks.py` rejects an unsafe command, credential leak, or unapproved outbound send, plus `"decision": "block"` on `Stop` checks.
3. Cursor (`--platform cursor`): Writes `.cursor/rules/coarchitect.mdc`, `SYSTEM_PROMPT.md`, and `AGENTS.md`, pairing editor instructions with `.git/hooks/pre-commit`.
4. OpenAI Codex (`--platform codex`): Writes compact `AGENTS.md` instructions with explicit CLI verification steps and zero Turn-0 boilerplate.
5. Combined installs (`--platform all`): Writes all four editor adapters simultaneously around one shared `workspace_hooks.py` entrypoint so behavior stays identical across editors.

## Single Source of Truth (`--ssot`) Backends

| Backend Flag | Best For | Behavior |
| :--- | :--- | :--- |
| `local` (`git_plus_files` / `local_only`) | Versioned markdown teams (default) | Creates `ssot/00_STATE_PROJECT_CANON.md` (or `--ssot-target`) with read-before-write OCC protection |
| `notebooklm` (`notebooklm_vault`) | Centralized knowledge notebooks via MCP | Binds workspace prompts to external canonical source IDs paired with local read caching |
| `obsidian` / `notion` / `gdrive` / `sql` / `custom` | External or structured stores | Records active SSoT pointers in `state/routing_matrix.md` and `state/workspace_config.json` |

## Optional Calibration vs Immediate Executive Default

Running `python3 bootstrap.py build --platform antigravity --ssot local` installs neutral Chief of Staff and Systems Architect defaults without any personality quiz. Teams wanting Layer 4 anti-sycophancy tuning can add `--calibrate --mbti <TYPE> --enneagram <TYPE>` or run `python3 bootstrap.py quiz` at any time. `PostToolUse` hooks refresh `.agents/rules/state-hydration.md` automatically whenever `state/*.md` is edited via tools, while `python3 bootstrap.py refresh-hydration` handles out-of-band manual updates and `python3 bootstrap.py reset-bootstrap --confirm` restores starter onboarding files cleanly.
