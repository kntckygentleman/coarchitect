# Release Notes

Public release summary covering Co-Architect deterministic governance, token routing, cross-IDE setup, and testing milestones.

## v2.0.0

Unified cross-platform installation (`bootstrap.py` for Claude Code, Cursor, Codex, and Antigravity), `<35 ms` pre-tool security and concurrency enforcement, slot-based model tiering (`slot_0_mechanical` through `slot_3_architect` and `slot_qc_independent`), four executive blueprints (`blueprints/01` through `04`), clean-room `/iterate` sandboxing, and an executable in-memory fault-injection benchmark into one runnable MIT repository.

Notable hardening included in this release:
1. Added Claude Code `mcp__.*` matchers, `"decision": "block"` `Stop` handling, and `exit 2` blocking parity alongside Antigravity hooks.
2. Enforced fail-closed Windows file locks (`msvcrt.locking`), `cmd.exe` path quoting, and cross-drive path guards.
3. Wired custom `--ssot-target` optimistic concurrency protection and automatic `PostToolUse` refresh of `.agents/rules/state-hydration.md`.
4. Added session taint quarantine on untrusted inbox MCP reads and bounded pruning for `staged_replies` and `vault_sources`.
5. Replaced private workspace references with business-neutral blueprints and plain-English explanations across all documentation.
