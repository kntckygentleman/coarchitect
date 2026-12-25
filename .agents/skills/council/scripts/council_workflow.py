#!/usr/bin/env python3
"""Code-orchestrated /council parallel workflow module (Python 3.9 stdlib only).

Runs inside Antigravity `run_workflow` via `await cw.run_from_workflow_globals(globals())`
and imports cleanly under standard Python `unittest` with zero module-level `await`.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Callable

ALL_COUNCIL_SEATS: tuple[str, ...] = (
    "council-intj",
    "council-intp",
    "council-entj",
    "council-enfj",
    "council-istj",
    "council-isfp",
    "council-entp",
)
RATIONAL_SEATS: tuple[str, ...] = ("council-intj", "council-intp", "council-entj", "council-entp")
HUMAN_SEATS: tuple[str, ...] = ("council-enfj", "council-istj", "council-isfp", "council-entp")

COUNCIL_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["APPROVE", "CONCERNS", "REJECT"]},
        "top_finding": {"type": "string"},
        "hard_defects": {"type": "array", "items": {"type": "string"}},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "top_finding", "hard_defects", "notes"],
}

_SEAT_BLOCK_RE = re.compile(
    r"```markdown\s*(# COUNCIL SEAT IDENTITY:\s+([A-Z]+-[A-Z]+)\b[\s\S]*?)```",
    re.MULTILINE,
)
_PLAIN_SEAT_BLOCK_RE = re.compile(
    r"^(# COUNCIL SEAT IDENTITY:\s+([A-Z]+-[A-Z]+)\b[\s\S]*?)(?=^# |\Z)",
    re.MULTILINE,
)


def parse_personas_markdown(text: str) -> dict[str, str]:
    """Extract lowercase seat-id -> `# COUNCIL SEAT IDENTITY:` block mappings from personas.md."""
    seats: dict[str, str] = {}
    for m in _SEAT_BLOCK_RE.finditer(text or ""):
        seats[m.group(2).strip().lower()] = m.group(1).strip()
    if not seats:
        for m in _PLAIN_SEAT_BLOCK_RE.finditer(text or ""):
            seats[m.group(2).strip().lower()] = m.group(1).strip()
    return seats


def resolve_selected_seats(seats_arg: Any) -> list[str]:
    """Resolve `all`, `rational`, `human`, or explicit seat slug lists to `council-<mbti>` IDs."""
    if seats_arg is None or seats_arg == "" or seats_arg == "all":
        return list(ALL_COUNCIL_SEATS)
    if isinstance(seats_arg, str):
        key = seats_arg.strip().lower()
        if key == "rational":
            return list(RATIONAL_SEATS)
        if key == "human":
            return list(HUMAN_SEATS)
        if key == "all":
            return list(ALL_COUNCIL_SEATS)
        tokens = [t.strip() for t in key.split(",") if t.strip()]
    elif isinstance(seats_arg, (list, tuple)):
        tokens = [str(t).strip().lower() for t in seats_arg if str(t).strip()]
    else:
        raise ValueError(f"Unsupported seats argument: {seats_arg!r}")
    out: list[str] = []
    for tok in tokens:
        if tok == "rational":
            out.extend(RATIONAL_SEATS)
        elif tok == "human":
            out.extend(HUMAN_SEATS)
        else:
            norm = tok if tok.startswith("council-") else f"council-{tok}"
            if norm not in ALL_COUNCIL_SEATS:
                raise ValueError(f"Unknown council seat: {tok!r}")
            out.append(norm)
    deduped: list[str] = []
    for sid in out:
        if sid not in deduped:
            deduped.append(sid)
    return deduped


def build_seat_prompt(system_block: str, case_brief: str) -> str:
    return (
        f"{system_block}\n\n"
        "Treat the Case Brief below as anonymous under the Veil of Ignorance. "
        "Keep plain prose with zero em/en dashes, lead with your highest-severity finding in two sentences, "
        "and return strictly matching JSON via finish.\n\n"
        f"## Anonymized Case Brief\n{case_brief.strip()}\n"
    )


def compute_weighted_tally(
    results: list[dict[str, Any]],
    *,
    code_or_security: bool = False,
) -> dict[str, Any]:
    """Compute weighted council scores, elevating council-entp from 0.5x to 1.0x on missed hard defects."""
    primary_defect_set = {
        str(d).strip().lower()
        for r in results
        if str(r.get("seat") or "") != "council-entp"
        for d in (r.get("hard_defects") or ())
        if str(d).strip()
    }
    primary_hard_defects = sum(
        len(r.get("hard_defects") or ())
        for r in results
        if str(r.get("seat") or "") != "council-entp"
    )
    entp_row = next((r for r in results if str(r.get("seat") or "") == "council-entp"), None)
    entp_defect_list = [str(d).strip() for d in ((entp_row or {}).get("hard_defects") or ()) if str(d).strip()]
    entp_unique_defect = any(d.lower() not in primary_defect_set for d in entp_defect_list)
    entp_elevated = bool(code_or_security or (len(results) > 1 and entp_unique_defect))
    entp_defects = len(entp_defect_list)
    entp_weight = 1.0 if entp_elevated else 0.5

    weighted_counts: dict[str, float] = {"APPROVE": 0.0, "CONCERNS": 0.0, "REJECT": 0.0}
    total_weight = 0.0
    annotated: list[dict[str, Any]] = []
    for r in results:
        seat = str(r.get("seat") or "")
        verdict = str(r.get("verdict") or "CONCERNS")
        w = entp_weight if seat == "council-entp" else 1.0
        weighted_counts[verdict] = round(weighted_counts.get(verdict, 0.0) + w, 2)
        total_weight = round(total_weight + w, 2)
        annotated.append({**r, "weight": w})

    return {
        "panel_size": len(results),
        "total_weight": total_weight,
        "entp_weight": entp_weight,
        "entp_elevated": entp_elevated,
        "weighted_verdicts": weighted_counts,
        "hard_defects_total": primary_hard_defects + entp_defects,
        "seats": annotated,
    }


def _default_personas_path() -> Path:
    return Path(__file__).resolve().parents[1] / "references" / "personas.md"


async def run_council_workflow(
    wf_args: dict[str, Any],
    *,
    agent_fn: Callable[..., Any],
    parallel_fn: Callable[..., Any],
    phase_fn: Callable[[str], Any],
    log_fn: Callable[..., Any],
) -> dict[str, Any]:
    case_brief = str(wf_args.get("case_brief") or "").strip()
    if not case_brief:
        raise ValueError("args['case_brief'] is required")
    selected_seats = resolve_selected_seats(wf_args.get("seats"))
    code_or_security = bool(wf_args.get("code_or_security", False))
    personas_raw = wf_args.get("personas_path")
    personas_p = Path(str(personas_raw)) if personas_raw else _default_personas_path()
    personas_map = parse_personas_markdown(personas_p.read_text(encoding="utf-8"))
    missing = [s for s in selected_seats if s not in personas_map]
    if missing:
        raise ValueError(f"Missing persona blocks in {personas_p}: {missing}")

    phase_fn("Parallel Clean-Room Council")
    log_fn(f"Dispatching {len(selected_seats)} seat(s): {', '.join(selected_seats)}")

    async def _run_seat(seat_id: str) -> dict[str, Any]:
        prompt = build_seat_prompt(personas_map[seat_id], case_brief)
        res = await agent_fn(prompt, schema=COUNCIL_OUTPUT_SCHEMA, role=seat_id)
        out = (
            dict(res)
            if isinstance(res, dict)
            else {"verdict": "CONCERNS", "top_finding": str(res), "hard_defects": [], "notes": []}
        )
        out["seat"] = seat_id
        return out

    results = await parallel_fn(selected_seats, _run_seat)
    return compute_weighted_tally(list(results), code_or_security=code_or_security)


async def run_from_workflow_globals(ns: dict[str, Any]) -> str:
    wf_args = ns.get("args") or {}
    report = await run_council_workflow(
        wf_args,
        agent_fn=ns["agent"],
        parallel_fn=ns["parallel"],
        phase_fn=ns["phase"],
        log_fn=ns["log"],
    )
    return json.dumps(report, indent=2)
