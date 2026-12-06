---
name: agent-scaffolder
description: Scaffold a portable slot-tiered skill, mechanical background worker, or blind critic definition pre-checked against markdown slop and model-routing gates.
---

# Agent & Skill Scaffolder

Create new specialized skills, cheap background digest workers (`slot_0_mechanical`), or isolated review seats while enforcing token economics and anti-slop limits automatically.

## Plain-English Mechanism

Adding ad-hoc capabilities often introduces bloated startup prompts or routes routine parsing to expensive frontier models. This scaffolder writes standardized skill definitions under `.agents/skills/<name>/SKILL.md` with explicit slot routing, optional Single-Source-of-Truth (`--notebook-id`) pointers, and automated checks against `lint_markdown_slop` and bold-colon list caps before saving.

## Usage

1. Run a dry preview first (`python3 .agents/skills/agent-scaffolder/scripts/scaffold_agent.py --name inbox-digest --kind worker --slot slot_0_mechanical --purpose "Condense raw exports into 200-word digests." --dry-run`) to inspect the rendered output cleanly.
2. Re-run without `--dry-run` to write `.agents/skills/<name>/SKILL.md` after validating slug safety, slot alignment (`slot_0_mechanical` through `slot_3_architect` or `slot_qc_independent`), and zero slop violations.
3. Pass `--force` only when intentionally overwriting an existing skill file.
