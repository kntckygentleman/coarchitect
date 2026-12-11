"""SessionStart anomaly/state-budget auditing and stateless single-retry Stop voice filter."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
from typing import Any

from .audit_chain import _load_epistemic_manifest
from .constants import (
    CONTRAST_FRAME_RE,
    DANGLING_REPLY_TTL_SECONDS,
    PSEUDO_WEIGHT_RE,
    SPOKEN_SERVILE_CLOSER_RE,
    SPOKEN_STAGE_DIRECTION_RE,
    SPOKEN_SYCOPHANTIC_OPENER_RE,
    UNPROMPTED_TYPOLOGY_JARGON_RE,
    USER_TYPOLOGY_TOPIC_RE,
    USER_VOICE_META_RE,
    WORKSPACE_ROOT,
    _META_BLOCK_RE,
    _USER_TAG_RE,
    now_local,
)
from .security_and_locks import file_sha256_and_size, lint_markdown_slop


def check_session_start_anomalies(
    workspace_root: str,
    *,
    tz_name: str | None = None,
) -> list[str]:
    alerts: list[str] = []
    now_val = now_local(tz_name)
    cutoff_24h = now_val - timedelta(seconds=DANGLING_REPLY_TTL_SECONDS)

    m_data = _load_epistemic_manifest(os.path.join(workspace_root, "state", "epistemic_manifest.json"))
    for sec_inc in (m_data.get("security_incidents") or [])[-5:]:
        if isinstance(sec_inc, dict) and not sec_inc.get("acknowledged"):
            try:
                inc_dt = datetime.fromisoformat(str(sec_inc.get("ts") or ""))
                if inc_dt.tzinfo is None:
                    inc_dt = inc_dt.replace(tzinfo=now_val.tzinfo)
                if inc_dt >= cutoff_24h:
                    alerts.append(
                        f"Prompt-injection / hidden-Unicode payload detected in {sec_inc.get('source')} ({str(sec_inc.get('ts'))[:16]})."
                    )
            except ValueError:
                pass

    cutoff_7d = now_val.timestamp() - (7 * 24 * 3600)
    for err_rel in ("state/hook_errors.log", "state/audit_corrupt.jsonl"):
        err_p = os.path.join(workspace_root, *err_rel.split("/"))
        if os.path.isfile(err_p) and os.path.getsize(err_p) > 0:
            try:
                if os.path.getmtime(err_p) >= cutoff_7d:
                    alerts.append(f"System anomaly log non-empty: {err_rel} ({os.path.getsize(err_p)}B).")
            except OSError:
                pass

    sys_p = os.path.join(workspace_root, "SYSTEM_PROMPT.md")
    if os.path.isfile(sys_p):
        sha_s, _ = file_sha256_and_size(sys_p)
        for mirror_name in ("AGENTS.md", "GEMINI.md", "CLAUDE.md"):
            m_p = os.path.join(workspace_root, mirror_name)
            if os.path.isfile(m_p):
                sha_m, _ = file_sha256_and_size(m_p)
                if sha_s and sha_m and sha_s != sha_m:
                    alerts.append(f"SYSTEM_PROMPT.md and {mirror_name} SHA-256 mismatch detected.")

    return alerts


def audit_state_files(
    state_files_to_audit: list[tuple[str, str, int, int, int | None]],
    *,
    workspace_root: str,
    alert_prefix: str = "STATE AUDIT ALERT",
    tz_name: str | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    now_dt = now_local(tz_name)
    today = now_dt.date()

    for label, path, max_lines, max_bytes, max_stale_days in state_files_to_audit:
        if not os.path.exists(path):
            warnings.append(f"Missing core state file: {label}")
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                content = "".join(lines)
            byte_size = len(content.encode("utf-8"))
        except OSError:
            continue

        if len(lines) > max_lines:
            warnings.append(f"{label} is at {len(lines)} lines (exceeds {max_lines}-line cap; compact immediately).")
        if max_bytes and byte_size > max_bytes:
            warnings.append(f"{label} is at {byte_size} bytes (exceeds {max_bytes}-byte cap; compact immediately).")

        match = re.search(
            r"(?:\*\*Last Updated:\*\*|\*\*Last Synced:\*\*|last_updated:)\s*(\d{4}-\d{2}-\d{2})",
            content,
            re.IGNORECASE,
        )
        if match:
            if max_stale_days is not None:
                try:
                    updated_date = datetime.strptime(match.group(1), "%Y-%m-%d").date()
                    delta_days = (today - updated_date).days
                    if delta_days > max_stale_days:
                        warnings.append(
                            f"{label} last_updated is {match.group(1)} ({delta_days} days old; confirm status with operator)."
                        )
                except ValueError:
                    pass
        elif max_stale_days is not None:
            warnings.append(f"{label} is missing a visible Last Updated date.")

    warnings.extend(check_session_start_anomalies(workspace_root, tz_name=tz_name))
    if not warnings:
        return {}
    joined = " | ".join(warnings)
    return {"additionalContext": f"{alert_prefix}: {joined}"}


def _normalize_stop_user_text(raw: str) -> str:
    cleaned = _META_BLOCK_RE.sub(" ", raw or "")
    cleaned = _USER_TAG_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def _extract_claude_step_text(step: dict[str, Any]) -> str:
    msg = step.get("message")
    raw_content = msg.get("content") if isinstance(msg, dict) else step.get("content")
    if isinstance(raw_content, str):
        return raw_content.strip()
    if isinstance(raw_content, list):
        parts: list[str] = []
        for blk in raw_content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                parts.append(blk["text"].strip())
            elif isinstance(blk, str):
                parts.append(blk.strip())
        return "\n".join(p for p in parts if p)
    return ""


def _read_stop_transcript_steps(transcript_path: str) -> list[dict[str, Any]]:
    if not transcript_path:
        return []
    candidate = Path(transcript_path)
    if candidate.name == "transcript.jsonl":
        full_cand = candidate.with_name("transcript_full.jsonl")
        if full_cand.is_file():
            candidate = full_cand
    if not candidate.is_file():
        return []
    steps: list[dict[str, Any]] = []
    try:
        with candidate.open("r", encoding="utf-8", errors="replace") as tf:
            for line in tf:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    st_type = str(obj.get("type") or "")
                    if st_type == "user" and not obj.get("isMeta"):
                        txt = _extract_claude_step_text(obj)
                        if txt:
                            steps.append({"type": "USER_INPUT", "content": txt})
                    elif st_type == "assistant":
                        txt = _extract_claude_step_text(obj)
                        if txt:
                            steps.append({"type": "PLANNER_RESPONSE", "content": txt})
                    else:
                        steps.append(obj)
    except OSError:
        return []
    return steps


def evaluate_operational_stop(
    payload: dict[str, Any],
    *,
    workspace_root: str = WORKSPACE_ROOT,
    debug_phrase: str = "[Architect Debug Mode]",
    pared_spoken_slop: bool = False,
) -> dict[str, Any]:
    """Stateless single-retry Stop filter blocking unprompted typology jargon and spoken prose slop."""
    last_user_input = str(payload.get("lastUserInput") or payload.get("prompt") or "")
    if debug_phrase and last_user_input.lstrip().lower().startswith(debug_phrase.lower()):
        return {"decision": "stop"}
    if bool(payload.get("continuationActive")) or bool(payload.get("stop_hook_active")):
        return {"decision": "stop"}
    if int(payload.get("executionNum") or 0) > 0:
        return {"decision": "stop"}
    term_reason = str(payload.get("terminationReason") or "")
    if term_reason and term_reason != "NO_TOOL_CALL":
        return {"decision": "stop"}

    steps = _read_stop_transcript_steps(str(payload.get("transcriptPath") or payload.get("transcript_path") or ""))
    if not steps:
        return {"decision": "stop"}

    last_user_idx = -1
    for idx, step in enumerate(steps):
        if step.get("type") == "USER_INPUT":
            last_user_idx = idx
    tail_steps = steps[last_user_idx + 1 :] if last_user_idx >= 0 else steps

    boundary_idx = -1
    for idx, step in enumerate(tail_steps):
        if step.get("type") not in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            continue
        low_txt = str(step.get("content") or "").lstrip().lower()
        if (
            low_txt.startswith("[plan review]")
            or "[plan review due]" in low_txt[:80]
            or "[message] timestamp=" in low_txt
        ):
            boundary_idx = idx
    if boundary_idx >= 0:
        tail_steps = tail_steps[boundary_idx + 1 :]

    for step in tail_steps:
        if step.get("type") not in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            continue
        txt = str(step.get("content") or "")
        if "Stop hook blocked termination:" in txt or "OPERATIONAL VOICE & JARGON VETO:" in txt:
            return {"decision": "stop"}

    chunks = [
        str(step.get("content") or "").strip()
        for step in tail_steps
        if step.get("type") == "PLANNER_RESPONSE" and str(step.get("content") or "").strip()
    ]
    if not chunks:
        return {"decision": "stop"}

    reply_text = "\n\n".join(chunks)
    prose_only = re.sub(r"```[\s\S]*?```", " ", reply_text)
    prose_only = re.sub(r"`[^`\n]+`", " ", prose_only)

    user_text = _normalize_stop_user_text(last_user_input)
    if not user_text and last_user_idx >= 0:
        user_text = _normalize_stop_user_text(str(steps[last_user_idx].get("content") or ""))

    veto_reasons: list[str] = []
    if not USER_TYPOLOGY_TOPIC_RE.search(user_text):
        jargon_m = UNPROMPTED_TYPOLOGY_JARGON_RE.search(prose_only)
        if jargon_m:
            veto_reasons.append(f"Unprompted typology shorthand '{jargon_m.group(0)}' detected")

    if not USER_VOICE_META_RE.search(user_text):
        if pared_spoken_slop:
            if PSEUDO_WEIGHT_RE.search(prose_only):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected.")
            elif CONTRAST_FRAME_RE.search(prose_only):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected.")
        else:
            slop_err = lint_markdown_slop("SPOKEN_REPLY.md", prose_only)
            if slop_err:
                veto_reasons.append(slop_err)
        if SPOKEN_SYCOPHANTIC_OPENER_RE.search(prose_only):
            veto_reasons.append("Sycophantic filler opener detected (start directly on substance)")
        if SPOKEN_STAGE_DIRECTION_RE.search(prose_only):
            veto_reasons.append("Theatrical stage direction detected (Anti-Roleplay Directive)")
        if SPOKEN_SERVILE_CLOSER_RE.search(prose_only):
            veto_reasons.append("Customer-service sign-off detected (stop cleanly when finished)")

    if veto_reasons:
        return {
            "decision": "continue",
            "reason": (
                "OPERATIONAL VOICE & JARGON VETO: "
                + "; ".join(veto_reasons)
                + ". Rewrite concisely in plain human prose without unprompted typology jargon, "
                "em/en dashes, contrast frames, or banned filler vocabulary."
            ),
        }
    return {"decision": "stop"}
