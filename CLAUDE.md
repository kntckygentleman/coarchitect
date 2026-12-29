# CO-ARCHITECT: BOOTSTRAP MODE

Run setup before starting work so your IDE activates Python safety checks, credential protection, and outbound approval locks automatically.

## What Changes Immediately After Setup

When you ask your assistant to email a client or reply to a text, Co-Architect generates a staged draft and receipt code (for example `RPL-a1b2c3`) while blocking any actual send in the same turn. Every edit, shell command, and tool call is inspected in under 35 milliseconds, incoming messages trigger network quarantine against hidden prompt injections, and shared master documents require a fresh read before editing.

## Recommended Quickstart

Initialize the neutral Executive Chief of Staff and Systems Architect setup with local markdown storage:

`python3 bootstrap.py build --platform antigravity --ssot local --install-git-hook`

Replace `--platform` (`--ide` also works) with `claude`, `cursor`, `codex`, or `all` depending on your editor, or change `--ssot` to `obsidian`, `notion`, `gdrive`, `sql`, or `custom` (`notebooklm` remains optional). Adding `--calibrate` (`--mbti <TYPE> --enneagram <TYPE>` or `python3 bootstrap.py quiz`) is optional.

## Post-Setup Verification

1. Confirm all tests and fault-injection probes pass (`python3 -m unittest discover -s tests -v`).
2. Verify hash-chained audit logs (`python3 .agents/scripts/audit_log.py verify`), harness checks (`python3 .agents/scripts/audit_log.py harness-audit --check`), and test-integrity checks (`python3 .agents/scripts/audit_log.py anti-wirehead --check`).
3. Tool edits inside `state/*.md` refresh `.agents/rules/state-hydration.md` automatically via `PostToolUse`.
