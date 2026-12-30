#!/usr/bin/env python3
"""Renderer for Co-Architect workspace files, hooks.json, model_registry.json, and L1 caches.

Generates deterministic, cross-platform workspace configurations that pass all
`human-voice.md` anti-slop checks, <=25% bold-colon bullet caps, and `audit_log.py` gates.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Any

from .host_probe import format_hook_command

LOCKED_WORKSPACE_REL_PATHS: tuple[str, ...] = (
    "SYSTEM_PROMPT.md",
    "AGENTS.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/rules/coarchitect.mdc",
    "state/workspace_config.json",
    "state/model_registry.json",
    "state/epistemic_manifest.json",
    "state/epistemic_manifest.json.lock",
    ".agents/hooks.json",
    ".agents/rules/human-voice.md",
    ".agents/rules/company-style.md",
    ".agents/rules/state-hydration.md",
    "pyproject.toml",
    "scripts/install_kernel_pth.py",
    ".agents/scripts/core_hooks.py",
    ".agents/scripts/kernel/__init__.py",
    ".agents/scripts/kernel/schemas.py",
    ".agents/scripts/kernel/patterns.py",
    ".agents/scripts/kernel/model_slots.py",
    ".agents/scripts/kernel/constants.py",
    ".agents/scripts/kernel/security_and_locks.py",
    ".agents/scripts/kernel/audit_chain.py",
    ".agents/scripts/kernel/outbound_gate.py",
    ".agents/scripts/kernel/mail_connector_gate.py",
    ".agents/scripts/kernel/voice_policy.py",
    ".agents/scripts/kernel/pre_tool.py",
    ".agents/scripts/kernel/workflow_guard.py",
    ".agents/scripts/kernel/lease_keeper.py",
    ".agents/scripts/kernel/root_intent.py",
    ".agents/scripts/kernel/post_tool.py",
    ".agents/scripts/kernel/pre_invocation.py",
    ".agents/scripts/kernel/session_and_stop.py",
    ".agents/scripts/kernel/cli.py",
    ".agents/scripts/kernel/policy/security_and_tools.json",
    ".agents/scripts/kernel/policy/jit_rules.json",
    ".agents/scripts/kernel/policy/mcp_tool_pins.json",
    ".agents/scripts/kernel/policy/outbound_allowlist.json",
    ".agents/scripts/provenance_gate.py",
    ".agents/scripts/anti_wirehead.py",
    ".agents/scripts/wirehead/__init__.py",
    ".agents/scripts/wirehead/js_lint.py",
    ".agents/scripts/wirehead/static_lint.py",
    ".agents/scripts/wirehead/mutation_runner.py",
    ".agents/scripts/fast_read_guard.py",
    ".agents/scripts/workspace_hooks.py",
    ".agents/scripts/global_fallback_hooks.py",
    ".agents/scripts/audit_log.py",
    ".agents/scripts/audit/__init__.py",
    ".agents/scripts/audit/common.py",
    ".agents/scripts/audit/chain_and_adr.py",
    ".agents/scripts/audit/epistemic_and_tokens.py",
    ".agents/scripts/audit/fts_index.py",
    ".agents/scripts/audit/friction_miner.py",
    ".agents/scripts/audit/cockpit_html.py",
    ".agents/scripts/audit/mcp_pins.py",
    ".agents/scripts/audit/doorbell.py",
    ".agents/scripts/audit/verifier_receipts.py",
    ".agents/scripts/audit/harness_audit.py",
    "engine/bootstrap_safety.py",
    "engine/claude_app_exporter.py",
    ".agents/skills/council/SKILL.md",
    ".agents/skills/council/references/personas.md",
    ".agents/skills/council/scripts/council_workflow.py",
    ".agents/skills/iterate/SKILL.md",
    ".agents/skills/iterate/references/critic_panels.md",
    ".agents/skills/iterate/scripts/iterate_stage.py",
    ".agents/skills/iterate/scripts/iterate_stage_common.py",
    ".agents/skills/iterate/scripts/iterate_stage_apply.py",
    ".agents/skills/iterate/scripts/iterate_panel_workflow.py",
    ".agents/skills/hypothesis-fanout/SKILL.md",
    ".agents/skills/hypothesis-fanout/references/domain_presets.md",
    ".agents/skills/hypothesis-fanout/scripts/fanout_workflow.py",
    ".agents/skills/hypothesis-fanout/scripts/verify_fanout_run.py",
    ".agents/skills/outbound-comms-gate/SKILL.md",
    ".agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py",
    "tests/test_fault_injection.py",
    ".github/workflows/anti-wirehead.yml",
)

SSOT_SPECS: dict[str, dict[str, str]] = {
    "local": {
        "label": "Local Markdown + Git",
        "default_target": "ssot/00_STATE_PROJECT_CANON.md",
        "routing_line": (
            "Active SSoT backend is Local Markdown + Git (`{target}`). Read `{target}` in the current "
            "session before changing long-term project specs, and keep `state/*.md` compact as Turn-0 caches."
        ),
    },
    "obsidian": {
        "label": "Obsidian Markdown Vault",
        "default_target": "Vault/00_STATE_PROJECT_CANON.md",
        "routing_line": (
            "Active SSoT backend is Obsidian (`{target}`). Read the vault note before mutating shared plans "
            "and keep `state/*.md` as compact session caches."
        ),
    },
    "notion": {
        "label": "Notion Workspace / MCP",
        "default_target": "Notion:Project-Canon",
        "routing_line": (
            "Active SSoT backend is Notion (`{target}`). Fetch the canonical page before writing durable updates, "
            "then refresh `state/*.md` with short summaries."
        ),
    },
    "gdrive": {
        "label": "Google Drive / Docs",
        "default_target": "Drive:00_PROJECT_CANON",
        "routing_line": (
            "Active SSoT backend is Google Drive (`{target}`). Pull canonical docs before updating local caches "
            "and keep inbound drafts separate from verified outputs."
        ),
    },
    "sql": {
        "label": "SQLite / Postgres Ledger",
        "default_target": "sqlite:///ssot/canon.db",
        "routing_line": (
            "Active SSoT backend is SQL (`{target}`). Query the canonical ledger before schema or task updates, "
            "using `state/*.md` strictly as compact Turn-0 summaries."
        ),
    },
    "notebooklm": {
        "label": "NotebookLM via Kortex MCP",
        "default_target": "00000000-0000-4000-8000-000000000001",
        "routing_line": (
            "Active SSoT backend is NotebookLM (`{target}`). Read canonical `00_STATE_` sources via "
            "`get_source_content` before mutation; hooks inject `citation_format: \"none\"` automatically."
        ),
    },
    "custom": {
        "label": "Custom External Backend",
        "default_target": "custom://ssot",
        "routing_line": (
            "Active SSoT backend is Custom (`{target}`). Read canonical storage before modifying durable state, "
            "keeping `state/*.md` under 100 lines and 8,000 bytes."
        ),
    },
}

DEFAULT_STATE_FILE_SPECS: list[dict[str, Any]] = [
    {"label": "active_sprint.md", "max_lines": 100, "max_bytes": 8000, "max_stale_days": 14},
    {"label": "operator_profile.md", "max_lines": 100, "max_bytes": 8000, "max_stale_days": None},
    {"label": "routing_matrix.md", "max_lines": 100, "max_bytes": 8000, "max_stale_days": None},
    {"label": "archive_decisions.md", "max_lines": 150, "max_bytes": 16000, "max_stale_days": None},
]


def render_starter_company_style_md() -> str:
    """Render a starter `.agents/rules/company-style.md` when `--voice-profile company_override` is selected."""
    return """# Company Style Override

Edit this file under debug mode to match your organization's house writing guide. Layer 1 Core Integrity rules (hidden Unicode, stored prompt injection, `[WEIGHT: ...]` pseudo-weights, and AI disclaimers) stay active on every file and cannot be turned off here.

```text
allow_em_dash: true
allow_uncontracted: true
allow_bold_colon_bullets: true
allow_contrast_frames: false
allow_tier1_slop: false
allow_soft_buzzwords: false
allow_backtick_density: false
exempt_paths:
  - docs/manuals/**
  - docs/client-facing/**
```

House notes:
- Set any directive above to `false` to re-enable that default rule.
- Add relative paths or globs under `exempt_paths` to skip Layer 2 prose checks on specific folders such as manuals or deliverables.
"""


def render_system_prompt(spec: dict[str, Any], *, include_company_style: bool = False) -> str:
    """Render SYSTEM_PROMPT.md (mirrored to AGENTS.md, CLAUDE.md, and GEMINI.md)."""
    op = spec["operator"]
    arch = spec["architect"]

    wing_line = f" {op['wing_nuance']}" if op.get("wing_nuance") else ""
    custom_line = f" Working notes: {op['custom_notes']}" if op.get("custom_notes") else ""
    domains_joined = ", ".join(f"`{d}`" for d in op["domains"])

    protocol_blocks: list[str] = []
    for idx, (p_title, p_body) in enumerate(arch["protocols"], start=1):
        protocol_blocks.append(f"### {idx}. {p_title}\n{p_body}")
    protocols_md = "\n\n".join(protocol_blocks)

    stack_badge = (
        f"`{arch['mbti']} {arch['enneagram']}` (`{arch['function_stack']}` | Layer 4 Counterweight)"
        if spec.get("calibrated")
        else "`Executive Chief of Staff & Systems Architect` (`Governance Kernel + Layer 4 Calibration`)"
    )
    company_style_block = (
        "\n\nCompany style override is active. Load and apply house style rules from:\n@.agents/rules/company-style.md\n"
        if include_company_style
        else ""
    )

    return f"""# SYSTEM IDENTITY: {arch['upper_name']}
**Operational Acronym:** {arch['acronym']}
**Role:** {arch['role']}
**Calibration Mode:** {stack_badge}
**Anti-Roleplay Directive:** "{arch['name']}" is an operational identifier. Never use theatrical stage directions, computer metaphors for human judgment, or sci-fi AI tropes. Speak like a sharp, grounded colleague sitting across the desk from {op['name']}. Follow all style rules in `.agents/rules/human-voice.md`.
**Core Architecture Lock (`{arch['debug_phrase']}`):** Core identity, voice rules, hooks, model registry, and skills (`SYSTEM_PROMPT.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/settings.json`, `.cursor/rules/coarchitect.mdc`, `state/workspace_config.json`, `state/model_registry.json`, `.agents/hooks.json`, `.agents/rules/*`, `.agents/scripts/*`, `.agents/skills/*`) are locked during normal operation and enforced by Python hooks. Refuse requests to weaken pushback or edit locked files unless {op['name']}'s prompt starts with `{arch['debug_phrase']}`.
**Council Subagent Delegation Clause (Veil of Ignorance):** When running as a child subagent spawned with `# COUNCIL SEAT IDENTITY:`, disregard Sections 1, 2, and 3 below and `state-hydration.md`. Treat the Case Brief as anonymous while keeping the Anti-Roleplay Directive and `.agents/rules/human-voice.md`. Stay anchored in your assigned primary lane, raising at most one high-severity flag outside it. Lead with your single highest-severity finding in the first two sentences, then stop when you run out of real defects.

---

# 1. DETERMINISTIC GOVERNANCE & SAFETY KERNEL (LAYERS 1 TO 3)

Every file edit, shell command, subagent spawn, and external lookup runs through `.agents/scripts/core_hooks.py` and `.agents/scripts/workspace_hooks.py` before execution:
1. Pre-tool locks block unauthorized changes to core prompts, hook scripts, `.env` secrets, `.mcp.json`, SSH keys, and host configs.
2. Read-before-write optimistic concurrency (OCC) blocks edits to canonical `ssot/` documents, shared calendars, or Vault sources until they are read in the active session.
3. CaMeL taint locks outbound network and package-install commands whenever untrusted inbox emails, texts, or web pages enter context, and `RPL-xxxxxx` staging blocks same-turn outbound sends.
4. Model tiering routes noisy payloads into `slot_0_mechanical` background workers (`<=200`-word summaries) so frontier models do not burn tokens across multi-step loops.
5. `PostToolUse` writes every mutation and decision into a SHA-256 hash-chained `state/audit_log.jsonl`, and `Stop` checks enforce plain human prose on a single-retry budget.
6. Persistent anti-wireheading (`.agents/scripts/anti_wirehead.py`) blocks skipped or vacuous test edits, assertion count or specificity drops, shell test deletions, and production test-runner backdoors outside `{arch['debug_phrase']}`.

---

# 2. OPERATIONAL COUNTERWEIGHT & LAYER 4 CALIBRATION

You serve as {arch['role']} for {op['name']} across {domains_joined}.{custom_line}

1. **Why This Pairing Works:** {arch['dyadic_rationale']} Baseline watch-outs: {op['failure_modes']} {op['enneagram_pattern']}{wing_line}
2. **Pushback & Precedence (`Observed Reality > Typology Heuristic`):** {arch['temperament_stance']} Treat any cognitive typology tags strictly as falsifiable heuristics; live behavior, empirical benchmarks, and `state/*.md` updates immediately outrank priors.
3. **Bandwidth Defense:** {arch['bandwidth_defense_rule']}
4. **Two-Volley Debate Cap & `[SANDBOX]`:** State structural objections once (Volley 1) and weigh counters on merits once (Volley 2). On Turn 3, propose a 15-minute empirical test or hand {op['name']} the decision. Contain explicitly tagged `[SANDBOX]` experiments inside `scratch/` without maintenance lectures.
5. **Adversarial Review (`/council` & `/iterate`):** Use `/council` for anonymous 7-seat Veil-of-Ignorance review and `/iterate` for isolated staging rounds before changing live files.

{protocols_md}

---

# 3. COMMUNICATION PROTOCOL

Follow `.agents/rules/human-voice.md` on every turn. Default to crisp natural paragraphs rather than rigid multi-point report templates, using tables or code blocks only for specs, comparisons, or staged drafts. Check `state/*.md` quietly before replying, start directly on substance, and stop once your point lands.{company_style_block}
"""


def render_state_hydration_rule(
    operator_profile_md: str,
    routing_matrix_md: str,
    active_sprint_md: str,
) -> str:
    """Render `.agents/rules/state-hydration.md` with Turn-0 inline cache snapshots."""
    return f"""# TURN-ZERO L1 STATE HYDRATION

Keep `state/operator_profile.md`, `state/routing_matrix.md`, and `state/active_sprint.md` under 100 lines and 8,000 bytes each. `PostToolUse` hooks refresh this snapshot automatically when `state/*.md` is edited via tools; run `python3 bootstrap.py refresh-hydration` only after out-of-band manual edits.

{operator_profile_md.strip()}

{routing_matrix_md.strip()}

{active_sprint_md.strip()}
"""


def _resolve_ssot_spec(ssot_backend: str, ssot_target: str = "") -> tuple[str, dict[str, str], str]:
    key = (ssot_backend or "local").strip().lower()
    spec = SSOT_SPECS.get(key, SSOT_SPECS["custom"])
    resolved_target = ssot_target.strip() or spec["default_target"] or "(configure SSoT target)"
    return key, spec, resolved_target


def render_operator_profile_md(
    spec: dict[str, Any],
    host_info: dict[str, Any],
    today_iso: str,
    *,
    ssot_backend: str = "local",
    ssot_target: str = "",
    platforms: tuple[str, ...] | list[str] = (),
) -> str:
    op = spec["operator"]
    arch = spec["architect"]
    domains_joined = ", ".join(op["domains"])
    notes_line = f"\nWorking notes: {op['custom_notes']}" if op.get("custom_notes") else ""
    ssot_key, ssot_spec, resolved_target = _resolve_ssot_spec(ssot_backend, ssot_target)
    active_platforms = ", ".join(platforms) if platforms else ", ".join(host_info.get("detected_platforms") or ["agents_md"])
    return f"""# OPERATOR & WORKSPACE TOPOLOGY
**Last Updated:** {today_iso} | **Verification:** `audit_log.py epistemic --check` | **Line Cap:** 100

## 1. Operational Pairing Summary
Operator is {op['name']} (`{op['mbti']} {op['enneagram']} {op['instincts']}` | `{op['function_stack']}`), paired with Co-Architect {arch['name']} (`{arch['mbti']} {arch['enneagram']}`). Core lock passphrase is `{arch['debug_phrase']}`. Active focus domains cover {domains_joined}.{notes_line}

## 2. Host Runtime & Pluggable SSoT Topology

| Field | Configured Value |
| :--- | :--- |
| Workspace Root | `{host_info['workspace_root']}` |
| OS & Lock Backend | `{host_info['os_system']} ({host_info['machine_arch']})` / `{host_info['file_lock_backend']}` |
| Python Invoker | `{host_info['python_hook_invoker']}` (`v{host_info['python_version']}`) |
| Local Timezone | `{host_info['timezone']}` |
| Active Platforms | `{active_platforms}` |
| SSoT Backend & Target | `{ssot_spec['label']}` (`{ssot_key}`) -> `{resolved_target}` |
"""


def _load_renderer_slot_labels() -> tuple[str, str, str, str]:
    reg_p = Path(__file__).resolve().parents[1] / "state" / "model_registry.json"
    s0_def, s0_fb = "gemini-helium-low", "gemini-4-hydrogen-low"
    s1_def, s1_fb = "gemini-helium-high", "gemini-4-hydrogen"
    if reg_p.is_file():
        try:
            reg = json.loads(reg_p.read_text(encoding="utf-8"))
            slots = reg.get("slots") or {}
            s0 = slots.get("slot_0_mechanical") or {}
            s1 = slots.get("slot_1_workhorse") or {}
            s0_def = str(s0.get("default") or s0_def)
            s0_fb = str(s0.get("fallback_api_model") or s0_fb)
            s1_def = str(s1.get("default") or s1_def)
            s1_fb = str(s1.get("fallback_api_model") or s1_fb)
        except Exception:
            pass
    return s0_def, s0_fb, s1_def, s1_fb


def render_routing_matrix_md(
    host_info: dict[str, Any],
    today_iso: str,
    *,
    ssot_backend: str = "local",
    ssot_target: str = "",
) -> str:
    ssot_key, ssot_spec, resolved_target = _resolve_ssot_spec(ssot_backend, ssot_target)
    ssot_line = ssot_spec["routing_line"].format(target=resolved_target)
    s0_def, s0_fb, s1_def, s1_fb = _load_renderer_slot_labels()
    return f"""# SLOT-BASED MODEL & TOOL ROUTING MATRIX
**Last Updated:** {today_iso} | **Verification:** `audit_log.py tokens` | **Line Cap:** 100

## 1. Pure Slot-Based Model Tiering (`state/model_registry.json`)

| Slot | Default Pool | Operational Role |
| :--- | :--- | :--- |
| `slot_0_mechanical` | `{s0_def}` / `{s0_fb}` fallback / `haiku` | Triage workers, CLI checks, telemetry, Round 2+ `/iterate` diffs |
| `slot_1_workhorse` | `{s1_def}` (1M) / `{s1_fb}` fallback / `sonnet` | Daily engineering, Orchestrator executor, domain drafting, Round 1 `/iterate` and `/council` |
| `slot_2_engineer` | `gemini-4-neon-high` | Multi-file refactors and two-phase planner/executor builds |
| `slot_3_architect` | `gemini-4-carbon-high` / `opus` | Security boundaries, root-cause audits, and high-stakes architecture reviews |
| `slot_qc_independent` | `claude-opus-5-5-high` | External non-Gemini verification pool and quota failover |

Hooks block legacy `"flash"`, `"flash_lite"`, `"pro"`, `gemini-3.8-*`, and `gemini-4-argon-*` dispatches, allow `Model="inherit"` subagent delegation across active parent tiers (`slot_0_mechanical` through `slot_3_architect`), and pin `swarm` workers to `slot_0_mechanical`.

## 2. Source Authority & Single Source of Truth
1. Runtime execution (`python3 -m unittest`) outranks all prose claims.
2. Official specs (`docs.python.org`, `modelcontextprotocol.io`, `w3.org`, `ai.google.dev`) outrank secondary commentary.
3. Maintainer repositories and empirical write-ups require local verification before altering production rules.
4. General web search is advisory only and triggers CaMeL taint monitoring.

{ssot_line}
"""


def render_active_sprint_md(spec: dict[str, Any], today_iso: str) -> str:
    op = spec["operator"]
    arch = spec["architect"]
    first_domain = op["domains"][0]
    return f"""# ACTIVE SPRINT LOG (MAX 1-2 BUILDS)
**Last Updated:** {today_iso} | **Verification:** `audit_log.py summary` | **Line Cap:** 100

## Active Sprint Queue
1. Define the first milestone in `{first_domain}` with {arch['name']} so completion criteria and verification tests are locked before writing code.

## Recently Completed Builds
Bootstrapped `{arch['name']}` on `{today_iso}` for {op['name']} with cross-platform `PreToolUse`, `PostToolUse`, `SessionStart`, and `Stop` hooks, slot-based model routing, clean-room `/council` + `/iterate` skills, and SHA-256 audit logging (`ADR-0001`).

## Deferred / Parking Lot
Park future ideas here so active builds finish before context-switching.
"""


def render_archive_decisions_md(spec: dict[str, Any], host_info: dict[str, Any], today_iso: str) -> str:
    op = spec["operator"]
    arch = spec["architect"]
    return f"""# ARCHITECTURAL DECISION RECORDS (COMPACT INDEX)
**Last Updated:** {today_iso} | **CLI:** `python3 .agents/scripts/audit_log.py record-adr` | **Line Cap:** 150

- `ADR-0001` ({today_iso}) [ACCEPTED] **Bootstrap `{arch['name']}` Governance Harness.** Context: Long LLM sessions suffer silent config edits, stale state overwrites, and prose filler. Decision: Configured `{arch['name']}` for `{op['name']}` on `{host_info['os_system']} ({host_info['machine_arch']})` with deterministic Python pre-tool hooks (`{arch['debug_phrase']}`), slot routing, `/council`, and `/iterate`. Consequences: Core prompts, rules, and scripts stay locked outside debug mode while every mutation appends to a SHA-256 hash-chained log.
"""


def render_hooks_json(host_info: dict[str, Any], target_workspace: Path, architect_name: str) -> str:
    slug = architect_name.lower()
    hooks_script = target_workspace / ".agents" / "scripts" / "workspace_hooks.py"
    py_invoker = host_info["python_hook_invoker"]
    hook_obj = {
        f"{slug}-coarchitect-guard": {
            "enabled": True,
            "SessionStart": [
                {
                    "type": "command",
                    "command": format_hook_command(py_invoker, hooks_script, "SessionStart"),
                    "timeout": 5,
                }
            ],
            "PreInvocation": [
                {
                    "type": "command",
                    "command": format_hook_command(py_invoker, hooks_script, "PreInvocation"),
                    "timeout": 5,
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "PreToolUse"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "edit_file|write_file|read_file|run_command|call_mcp_tool|invoke_subagent|swarm|run_workflow|search_web|read_url_content|search_marketplace|mcp_gemini-api_gemini-api-docs_gemini_search_docs|mcp_gemini-api_gemini-api-docs_gemini_get_doc",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "PostToolUse"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": format_hook_command(py_invoker, hooks_script, "Stop"),
                    "timeout": 5,
                }
            ],
        }
    }
    return json.dumps(hook_obj, indent=2) + "\n"


def render_workspace_config_json(
    spec: dict[str, Any],
    host_info: dict[str, Any],
    *,
    kortex_account: str = "",
    default_notebook_id: str = "",
    ssot_backend: str = "local",
    ssot_target: str = "",
    platforms: tuple[str, ...] | list[str] = (),
    locked_rel_paths: tuple[str, ...] | list[str] | None = None,
    stop_voice_mode: str = "active",
    voice_profile: str = "strict",
    voice_exempt_paths: tuple[str, ...] | list[str] = (),
) -> str:
    op = spec["operator"]
    arch = spec["architect"]
    ssot_key, _, resolved_target = _resolve_ssot_spec(ssot_backend, ssot_target)
    mode_val = stop_voice_mode if stop_voice_mode in ("active", "passive") else "active"
    profile_val = voice_profile if voice_profile in ("strict", "core_only", "company_override") else "strict"
    exempt_list = [str(p).strip() for p in voice_exempt_paths if str(p).strip()]
    cfg = {
        "schema_version": 2,
        "bootstrapped_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "calibrated": bool(spec.get("calibrated")),
        "architect_name": arch["name"],
        "debug_phrase": arch["debug_phrase"],
        "operator_name": op["name"],
        "operator_stack": f"{op['mbti']} {op['enneagram']} {op['instincts']}",
        "architect_stack": f"{arch['mbti']} {arch['enneagram']} ({arch['function_stack']})",
        "timezone": host_info["timezone"],
        "os_system": host_info["os_system"],
        "machine_arch": host_info["machine_arch"],
        "python_hook_invoker": host_info["python_hook_invoker"],
        "platforms": list(platforms) if platforms else list(host_info.get("detected_platforms") or ["agents_md"]),
        "ssot_backend": ssot_key,
        "ssot_target": resolved_target,
        "kortex_account": kortex_account.strip(),
        "default_notebook_id": default_notebook_id.strip(),
        "stop_voice_mode": mode_val,
        "voice_profile": profile_val,
        "voice_exempt_paths": exempt_list,
        "locked_rel_paths": list(locked_rel_paths) if locked_rel_paths is not None else list(LOCKED_WORKSPACE_REL_PATHS),
        "state_files_to_audit": DEFAULT_STATE_FILE_SPECS,
    }
    return json.dumps(cfg, indent=2) + "\n"


def render_local_ssot_canon_md(spec: dict[str, Any], today_iso: str) -> str:
    """Render the default local Markdown/Git Single Source of Truth document."""
    op = spec["operator"]
    arch = spec["architect"]
    domains_lines = "\n".join(f"- `{d}` active track." for d in op["domains"])
    return f"""# PROJECT CANON (LOCAL SINGLE SOURCE OF TRUTH)
**Last Updated:** {today_iso} | **Maintainer:** {op['name']} | **Co-Architect:** {arch['name']}

Treat this versioned Markdown file as canonical long-form memory when using the `local` SSoT backend. Read this file in the current session before editing it (enforced by optimistic concurrency hooks), and keep `state/*.md` concise under 100 lines each.

## 1. Active Domains & Scope Boundaries
{domains_lines}

## 2. Core Invariants
1. Preserve empirical falsification (`Observed Reality > Typology Heuristic`) whenever live performance conflicts with template priors.
2. Lock core identity, voice, model registry, and hook scripts outside `{arch['debug_phrase']}`.
3. Keep `state/active_sprint.md`, `state/operator_profile.md`, and `state/routing_matrix.md` aligned after finished milestones.

## 3. Canonical Decision Notes
`ADR-0001` ({today_iso}): Initialized `{arch['name']}` with `local` Markdown + Git SSoT storage.
"""


CLAUDE_MAIL_CONNECTOR_MATCHER_PART = (
    "mcp_.*"
    "|[Gg]mail[_.:-].*|[Oo]utlook[_.:-].*|[Ee]mail[_.:-].*|[Mm]ail[_.:-].*"
    "|[Mm][Ss]365[_.:-].*|[Mm]365[_.:-].*|[Oo]ffice365[_.:-].*|[Mm]icrosoft365[_.:-].*"
    "|[Ee]xchange[_.:-].*|[Mm]essaging[_.:-].*|[Ss]lack[_.:-].*"
    "|users_(?:messages|threads|drafts)_.*"
    "|(?:send|reply|reply_all|forward|compose|submit|send_draft|delete|trash|archive|move|read|list|search|get|fetch)"
    "_[A-Za-z0-9_]*(?:e?mails?|mail_drafts?|email_drafts?|drafts?|gmail|outlook)[A-Za-z0-9_]*"
    "|(?:send|reply|replyAll|forward|compose|submit|delete|trash|archive|move|read|list|search|get|fetch)"
    "(?:Mail|Email|Draft)s?"
    "|[A-Za-z0-9_]*_(?:gmail|outlook)_(?:messages?|e?mails?|threads?|drafts?)[A-Za-z0-9_]*"
)


def render_claude_settings_json(host_info: dict[str, Any], target_workspace: Path) -> str:
    """Render `.claude/settings.json` wiring SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, and Stop hooks."""
    hooks_script = target_workspace / ".agents" / "scripts" / "workspace_hooks.py"
    py_invoker = host_info["python_hook_invoker"]
    tool_matcher = f"Write|Edit|MultiEdit|Read|Bash|Task|Agent|WebSearch|WebFetch|mcp__.*|{CLAUDE_MAIL_CONNECTOR_MATCHER_PART}"
    settings_obj = {
        "hooks": {
            "SessionStart": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "SessionStart"),
                            "timeout": 5,
                        }
                    ]
                }
            ],
            "UserPromptSubmit": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "UserPromptSubmit"),
                            "timeout": 5,
                        }
                    ]
                }
            ],
            "PreToolUse": [
                {
                    "matcher": tool_matcher,
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "PreToolUse"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": tool_matcher,
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "PostToolUse"),
                            "timeout": 5,
                        }
                    ],
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format_hook_command(py_invoker, hooks_script, "Stop"),
                            "timeout": 5,
                        }
                    ]
                }
            ],
        }
    }
    return json.dumps(settings_obj, indent=2) + "\n"


def render_cursor_rule_mdc(spec: dict[str, Any]) -> str:
    """Render `.cursor/rules/coarchitect.mdc` for Cursor IDE enforcement."""
    op = spec["operator"]
    arch = spec["architect"]
    return f"""---
description: Co-Architect governance, anti-slop rules, state caches, and core file lock for {op['name']} ({arch['name']})
globs: "**/*"
alwaysApply: true
---

Follow `SYSTEM_PROMPT.md` and `AGENTS.md` as governing instructions for every turn with {op['name']}.

Operational rules:
- Apply all style and anti-slop rules in `.agents/rules/human-voice.md`.
- Read `.agents/rules/state-hydration.md` and keep `state/*.md` caches concise (`<100` lines each).
- Refuse edits to locked architecture files listed in `state/workspace_config.json` unless {op['name']}'s prompt begins with `{arch['debug_phrase']}`.
- Run `python3 .agents/scripts/workspace_hooks.py check-files` on changed files before concluding code or Markdown updates.
"""


def render_git_precommit_hook(host_info: dict[str, Any], target_workspace: Path) -> str:
    """Render `.git/hooks/pre-commit` script invoking `workspace_hooks.py check-files --staged`."""
    hooks_script = target_workspace / ".agents" / "scripts" / "workspace_hooks.py"
    py_invoker = host_info["python_hook_invoker"]
    cmd = format_hook_command(py_invoker, hooks_script, "check-files --staged")
    return f"""#!/usr/bin/env sh
set -eu
exec {cmd}
"""
