# Release Notes

Public release summary covering Co-Architect deterministic governance, token routing, cross-IDE setup, and testing milestones.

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
