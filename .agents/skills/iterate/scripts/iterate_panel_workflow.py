#!/usr/bin/env python3
"""Code-orchestrated /iterate parallel critic panel module (Python 3.9 stdlib only).

Runs inside Antigravity `run_workflow` via `await ipw.run_from_workflow_globals(globals())`
and imports cleanly under standard Python `unittest` with zero module-level `await`.
"""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
import re
from typing import Any, Callable

ITERATE_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["NO_CHANGES_REQUIRED", "CHANGES_REQUIRED"]},
        "top_finding": {"type": "string"},
        "hard_defects": {"type": "array", "items": {"type": "string"}},
        "non_blocking_notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "top_finding", "hard_defects", "non_blocking_notes"],
}

WORKSPACE_PANELS: dict[str, tuple[tuple[str, ...], tuple[str, str]]] = {
    "core-hub": (
        ("council-intj", "council-intp", "council-entj", "council-enfj", "council-istj", "council-isfp", "council-entp"),
        ("council-intj", "council-entp"),
    ),
    "quant": (("quant-intp", "quant-istj", "quant-entp"), ("quant-intp", "quant-entp")),
    "bio": (("bio-istp", "bio-istj", "bio-entp"), ("bio-istp", "bio-entp")),
    "studio": (("studio-estp", "studio-isfp", "studio-entp"), ("studio-estp", "studio-entp")),
    "tabletop": (("dm-istj", "dm-entj", "dm-entp"), ("dm-istj", "dm-entp")),
    "growth": (("brand-entj", "brand-isfp", "brand-entp"), ("brand-entj", "brand-entp")),
}

_PANEL_BLOCK_RE = re.compile(
    r"```markdown\s*(# COUNCIL SEAT IDENTITY:\s+([A-Z]+-[A-Z]+)\b[\s\S]*?)```",
    re.MULTILINE,
)
_PLAIN_PANEL_BLOCK_RE = re.compile(
    r"^(# COUNCIL SEAT IDENTITY:\s+([A-Z]+-[A-Z]+)\b[\s\S]*?)(?=^# |\Z)",
    re.MULTILINE,
)


def parse_critic_panels_markdown(text: str) -> dict[str, str]:
    """Extract lowercase `<scope>-<mbti>` -> `# COUNCIL SEAT IDENTITY:` blocks from critic_panels.md."""
    out: dict[str, str] = {}
    for m in _PANEL_BLOCK_RE.finditer(text or ""):
        out[m.group(2).strip().lower()] = m.group(1).strip()
    if not out:
        for m in _PLAIN_PANEL_BLOCK_RE.finditer(text or ""):
            out[m.group(2).strip().lower()] = m.group(1).strip()
    return out


def select_workspace_panel(
    workspace: str,
    round_num: int,
    *,
    full_council: bool = False,
) -> tuple[list[str], str]:
    """Return (seat_list, primary_lead_seat) for Round 1 full panel or Round 2+ diff pair."""
    ws_key = (workspace or "core-hub").strip().lower()
    if full_council or ws_key not in WORKSPACE_PANELS:
        r1, r2 = WORKSPACE_PANELS["core-hub"]
    else:
        r1, r2 = WORKSPACE_PANELS[ws_key]
    if round_num >= 2 and not full_council:
        return list(r2), r2[0]
    return list(r1), r1[0]


def required_supermajority_seats(panel_size: int) -> int:
    """Match iterate_stage._required_supermajority_seats (5/7 full, 2/3 domain, 2/2 pair)."""
    if panel_size <= 1:
        return 1
    if panel_size in (2, 3):
        return 2
    if panel_size == 7:
        return 5
    return max(1, math.ceil(panel_size * 5 / 7))


def _is_budget_exceeded(exc: BaseException) -> bool:
    return type(exc).__name__ == "BudgetExceeded"


def compute_iterate_quorum(
    results: list[dict[str, Any]],
    *,
    primary_lead_seat: str,
    is_round2_pair: bool,
    expected_panel_size: int | None = None,
) -> dict[str, Any]:
    """Aggregate critic verdicts into JSON fields matching `iterate_stage.py snapshot-round`."""
    panel_size = expected_panel_size if expected_panel_size is not None else len(results)
    isolated_failed_seats = [
        str(r.get("seat") or "") for r in results if r.get("seat_error") or str(r.get("verdict") or "") == "SEAT_ERROR"
    ]
    healthy_rows = [r for r in results if not r.get("seat_error") and str(r.get("verdict") or "") != "SEAT_ERROR"]
    converged_seats = sum(1 for r in healthy_rows if str(r.get("verdict") or "") == "NO_CHANGES_REQUIRED")
    hard_defects = sum(len(r.get("hard_defects") or ()) for r in healthy_rows)
    lead_row = next((r for r in healthy_rows if str(r.get("seat") or "") == primary_lead_seat), None)
    primary_lead_converged = bool(lead_row and str(lead_row.get("verdict") or "") == "NO_CHANGES_REQUIRED")
    req = required_supermajority_seats(panel_size)
    if hard_defects > 0:
        quorum_met = False
    elif is_round2_pair and panel_size == 2:
        quorum_met = bool(converged_seats == 2 or (primary_lead_converged and converged_seats >= 1))
        req = 1 if primary_lead_converged else 2
    else:
        quorum_met = converged_seats >= req

    return {
        "converged_seats": converged_seats,
        "healthy_seats": len(healthy_rows),
        "isolated_failed_seats": isolated_failed_seats,
        "panel_size": panel_size,
        "required_seats": req,
        "hard_defects": hard_defects,
        "primary_lead_seat": primary_lead_seat,
        "primary_lead_converged": primary_lead_converged,
        "quorum_met": quorum_met,
        "seats": results,
    }


def build_critic_prompt(
    system_block: str,
    case_brief: str,
    bundle_paths: list[str],
    *,
    round_num: int,
) -> str:
    tag_line = "[ROUND_2_DIFF]\n" if round_num >= 2 else ""
    paths_block = "\n".join(f"- {p}" for p in bundle_paths)
    return (
        f"{tag_line}{system_block}\n\n"
        "Inspect the target bundle path(s) below cold as if live. "
        "When zero substantive correctness, security, structural, domain, or anti-slop defects remain, "
        "set verdict to 'NO_CHANGES_REQUIRED' with empty hard_defects.\n\n"
        f"## Bundle Paths\n{paths_block}\n\n"
        f"## Anonymized Case Brief\n{case_brief.strip()}\n"
    )


def _default_panels_path() -> Path:
    return Path(__file__).resolve().parents[1] / "references" / "critic_panels.md"


async def run_iterate_panel_workflow(
    wf_args: dict[str, Any],
    *,
    agent_fn: Callable[..., Any],
    parallel_fn: Callable[..., Any],
    phase_fn: Callable[[str], Any],
    log_fn: Callable[..., Any],
    with_budget_fn: Callable[..., Any] | None = None,
    max_tokens: int = 4_500_000,
    max_seconds: int = 420,
) -> dict[str, Any]:
    workspace = str(wf_args.get("workspace") or "core-hub")
    round_num = int(wf_args.get("round_num") or 1)
    full_council = bool(wf_args.get("full_council", False))
    eff_max_tokens = int(wf_args.get("max_tokens") or max_tokens)
    eff_max_seconds = int(wf_args.get("max_seconds") or max_seconds)
    bundle_paths = [str(p) for p in (wf_args.get("bundle_paths") or []) if str(p).strip()]
    case_brief = str(wf_args.get("case_brief") or "").strip()
    if not bundle_paths:
        raise ValueError("args['bundle_paths'] must be non-empty")
    if not case_brief:
        raise ValueError("args['case_brief'] is required")

    panels_raw = wf_args.get("panels_path")
    panels_p = Path(str(panels_raw)) if panels_raw else _default_panels_path()
    panels_map = parse_critic_panels_markdown(panels_p.read_text(encoding="utf-8"))
    selected_seats, primary_lead = select_workspace_panel(workspace, round_num, full_council=full_council)
    missing = [s for s in selected_seats if s not in panels_map]
    if missing:
        raise ValueError(f"Missing critic blocks in {panels_p}: {missing}")

    is_round2_pair = round_num >= 2 and not full_council and len(selected_seats) == 2
    phase_fn(f"Iterate Round {round_num} Critics ({workspace})")
    log_fn(f"Dispatching {len(selected_seats)} critic(s): {', '.join(selected_seats)}")
    partial_by_seat: dict[str, dict[str, Any]] = {}

    async def _run_critic(seat_id: str) -> dict[str, Any]:
        handle: Any = None
        try:
            prompt = build_critic_prompt(panels_map[seat_id], case_brief, bundle_paths, round_num=round_num)
            handle = agent_fn(prompt, schema=ITERATE_OUTPUT_SCHEMA, role=seat_id)
            res = await handle
            if isinstance(res, dict):
                out = dict(res)
                out["seat_error"] = False
            else:
                out = {
                    "verdict": "SEAT_ERROR",
                    "top_finding": f"Seat returned non-dict output: {str(res)[:160]}",
                    "hard_defects": [],
                    "non_blocking_notes": ["INVALID_SEAT_SCHEMA"],
                    "seat_error": True,
                }
            out["seat"] = seat_id
            conv_id = getattr(handle, "conversation_id", None)
            if conv_id:
                out["conversation_id"] = str(conv_id)
            partial_by_seat[seat_id] = out
            return out
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            if _is_budget_exceeded(exc) or not isinstance(exc, Exception):
                raise
            err_rec: dict[str, Any] = {
                "seat": seat_id,
                "verdict": "SEAT_ERROR",
                "top_finding": f"Seat execution error isolated ({type(exc).__name__}: {exc})",
                "hard_defects": [],
                "non_blocking_notes": ["SEAT_EXECUTION_ERROR_ISOLATED"],
                "seat_error": True,
            }
            conv_id = getattr(handle, "conversation_id", None) if handle is not None else None
            if conv_id:
                err_rec["conversation_id"] = str(conv_id)
            partial_by_seat[seat_id] = err_rec
            return err_rec

    budget_exceeded = False
    budget_error: str | None = None
    try:
        if with_budget_fn is not None:
            results = list(
                await with_budget_fn(
                    lambda _scope=None: parallel_fn(selected_seats, _run_critic),
                    max_tokens=eff_max_tokens,
                    max_agents=len(selected_seats),
                    max_seconds=eff_max_seconds,
                )
            )
        else:
            results = list(await parallel_fn(selected_seats, _run_critic))
    except BaseException as exc:
        if _is_budget_exceeded(exc):
            budget_exceeded = True
            budget_error = str(exc) or "BudgetExceeded"
            results = [partial_by_seat[s] for s in selected_seats if s in partial_by_seat]
        else:
            raise

    report = compute_iterate_quorum(
        results,
        primary_lead_seat=primary_lead,
        is_round2_pair=is_round2_pair,
        expected_panel_size=len(selected_seats),
    )
    report["timed_out_seats"] = [s for s in selected_seats if s not in partial_by_seat]
    report["budget_exceeded"] = budget_exceeded
    report["budget_error"] = budget_error
    if budget_exceeded:
        report["quorum_met"] = False
    return report


async def run_from_workflow_globals(ns: dict[str, Any]) -> str:
    wf_args = ns.get("args") or {}
    report = await run_iterate_panel_workflow(
        wf_args,
        agent_fn=ns["agent"],
        parallel_fn=ns["parallel"],
        phase_fn=ns["phase"],
        log_fn=ns["log"],
        with_budget_fn=ns.get("with_budget"),
    )
    return json.dumps(report, indent=2)
