"""Portable audit friction miner (stdlib-only, zero external dependencies)."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import json
import os
import re
from typing import Any

from core_hooks import now_local, resolve_manifest_path

from .common import _read_json_safe, _ws_root, read_all_entries

_REMEDIATIONS: dict[str, str] = {
    "Epistemic Integrity Gate": "Require explicit operator flags (--clear-taint / --ack-incidents) before resetting telemetry.",
    "CaMeL Taint": "Run clean-room synthesis or ask operator for explicit '--clear-taint' after reviewing untrusted output.",
    "CaMeL Sticky Injection Gate": "Report the quarantined injection payload and wait for operator '--clear-taint' before web fetches.",
    "Subagent Model Tiering Gate": "Use Model='inherit' on active slot parents or pin swarm workers to slot_0_mechanical.",
    "Workflow Model Tiering Gate": "Omit model= or use model='inherit' inside run_workflow scripts.",
    "Core Architecture Lock": "Prefix prompt with workspace debug header before editing locked harness files.",
    "State Budget Gate": "Compact or archive stale L1 state items instead of appending past cap.",
    "Anti-Slop Gate": "Replace banned buzzwords, em dashes, or contrast frames with plain prose.",
    "Secret Isolation Gate": "Keep .env, mcp_config.json, keys, and auth.json out of direct reads and shell commands.",
    "Kortex Bulk Schema Gate": "Call get_source_content directly; reserve kortex.bulk for allowlisted batch operations.",
    "Optimistic Concurrency Gate": "Read the canonical SSOT file, notebook, or shared calendar before modifying it.",
    "Test Anti-Wirehead Gate": "Fix the underlying test or production bug instead of skipping or deleting tests.",
    "OPERATIONAL VOICE & JARGON AUDIT": "Lead with plain English, use natural contractions, and cut excess inline backticks.",
    "UNVERIFIED CODE EDIT BACKSTOP": "Run unittest, ruff, mypy, or harness-audit after modifying Python files.",
}


def _norm_gate_key(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (val or "").lower()).strip()


def _remediation_for(gate_id: str) -> str:
    norm_g = _norm_gate_key(gate_id)
    for prefix, hint in _REMEDIATIONS.items():
        if _norm_gate_key(prefix) in norm_g:
            return hint
    return "Inspect recent blocked audit entries and tighten prompt or rule instructions."


def collect_friction_report(
    days: int = 7,
    *,
    workspace_root: str | None = None,
) -> dict[str, Any]:
    """Aggregate blocks, tool errors, Stop vetoes, voice lint, incidents, and active drafts."""
    ws_root = workspace_root or _ws_root()
    now_dt = now_local()
    cutoff_date = (now_dt - timedelta(days=max(1, days))).strftime("%Y-%m-%d")

    block_counts: Counter[str] = Counter()
    block_sample: dict[str, str] = {}
    error_counts: Counter[str] = Counter()
    error_sample: dict[str, str] = {}
    stop_veto_counts: Counter[str] = Counter()
    voice_counts: Counter[str] = Counter()

    log_p = os.path.join(ws_root, "state", "audit_log.jsonl")
    if os.path.isfile(log_p):
        entries, _ = read_all_entries(log_p)
        for rec in entries:
            if str(rec.get("ts") or "")[:10] < cutoff_date:
                continue
            cat = str(rec.get("category") or "")
            status = str(rec.get("status") or "")
            tool = str(rec.get("tool") or "")
            summary = str(rec.get("summary") or "")
            gate = str(rec.get("gate_id") or "").strip() or (summary.split(":", 1)[0][:60] if summary else "UNKNOWN")
            if cat == "PRE_TOOL_BLOCK":
                block_counts[gate] += 1
                block_sample.setdefault(gate, summary[:140])
            elif cat == "STOP_VETO":
                stop_veto_counts[gate] += 1
            elif cat == "VOICE_LINT":
                v_key = re.sub(r"[^A-Za-z0-9_-]+", "_", gate).strip("_").upper() if " " in gate else (gate or "VOICE_LINT")
                voice_counts[v_key] += 1
            if status.startswith("ERROR:"):
                sig = f"{tool}:{status[:64]}"
                error_counts[sig] += 1
                error_sample.setdefault(sig, summary[:140])

    manifest = _read_json_safe(resolve_manifest_path(ws_root), {})
    unacked_incidents = [
        str(inc.get("source") or "unknown")
        for inc in (manifest.get("security_incidents") or [])
        if isinstance(inc, dict) and not inc.get("acknowledged")
    ]
    tainted_sessions = [
        cid
        for cid, meta in (manifest.get("conv_reads") or {}).items()
        if isinstance(meta, dict) and (meta.get("taint_sources") or ())
    ]

    return {
        "generated_at": now_dt.isoformat(timespec="seconds"),
        "window_days": max(1, days),
        "cutoff_date": cutoff_date,
        "workspace": os.path.basename(ws_root.rstrip("/")) or "coarchitect",
        "top_pre_tool_blocks": [
            {
                "gate_id": g,
                "count": c,
                "sample_summary": block_sample.get(g, ""),
                "remediation": _remediation_for(g),
            }
            for g, c in block_counts.most_common(10)
        ],
        "top_tool_errors": [
            {"signature": s, "count": c, "sample_summary": error_sample.get(s, "")}
            for s, c in error_counts.most_common(10)
        ],
        "stop_vetos": [{"gate_id": g, "count": c} for g, c in stop_veto_counts.most_common(10)],
        "voice_lint_hotspots": [{"gate_id": g, "count": c} for g, c in voice_counts.most_common(10)],
        "unacked_security_incidents": unacked_incidents,
        "tainted_sessions_count": len(tainted_sessions),
    }


def render_friction_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# FRICTION REPORT ({report['window_days']}d since {report['cutoff_date']} | {report['workspace']})",
        "",
        "## Pre-Tool Blocks",
    ]
    blocks = report.get("top_pre_tool_blocks") or []
    if not blocks:
        lines.append("- None.")
    for b in blocks:
        lines.append(f"- `{b['gate_id']}` ({b['count']}x): {b['remediation']}")
    lines.extend(["", "## Tool Errors"])
    errs = report.get("top_tool_errors") or []
    if not errs:
        lines.append("- None.")
    for e in errs:
        lines.append(f"- `{e['signature']}` ({e['count']}x)")
    lines.extend(["", "## Stop Vetoes & Voice Lint"])
    vetos = report.get("stop_vetos") or []
    voices = report.get("voice_lint_hotspots") or []
    if not vetos and not voices:
        lines.append("- None.")
    for v in vetos:
        lines.append(f"- STOP_VETO `{v['gate_id']}` ({v['count']}x)")
    for vl in voices:
        lines.append(f"- VOICE_LINT `{vl['gate_id']}` ({vl['count']}x)")
    lines.extend(["", "## Security Incidents & Taint"])
    incs = report.get("unacked_security_incidents") or []
    lines.append(f"- Unacknowledged incidents: {len(incs)}")
    lines.append(f"- Tainted sessions: {report.get('tainted_sessions_count', 0)}")
    return "\n".join(lines) + "\n"


def cmd_friction(args: argparse.Namespace) -> int:
    report = collect_friction_report(days=int(getattr(args, "days", 7)))
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(report, indent=2))
        return 0
    print(render_friction_markdown(report), end="")
    return 0
