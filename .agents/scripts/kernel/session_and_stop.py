"""SessionStart anomaly/state-budget auditing and stateless single-retry Stop voice filter."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
from typing import Any

from .audit_chain import _load_epistemic_manifest, append_locked_audit_entry, resolve_manifest_path
from .root_intent import collect_session_start_denial_alerts, maybe_record_stop_denial_anomaly
from .constants import (
    AI_DISCLAIMER_HARD_RE,
    CONTRAST_FRAME_RE,
    DANGLING_REPLY_TTL_SECONDS,
    MD_FENCE_BLOCK_RE,
    MD_INLINE_CODE_RE,
    PSEUDO_WEIGHT_RE,
    SPOKEN_BACKTICK_LIMITS,
    SPOKEN_MACHINE_PSYCH_RE,
    SPOKEN_OVEREXPLAIN_TAKEAWAY_RE,
    SPOKEN_SERVILE_CLOSER_RE,
    SPOKEN_SOMMELIER_MENU_RE,
    SPOKEN_STAGE_DIRECTION_RE,
    SPOKEN_SYCOPHANTIC_OPENER_RE,
    SPOKEN_USER_OPTIONS_ASK_RE,
    STIFF_UNCONTRACTED_RE,
    UNPROMPTED_TYPOLOGY_JARGON_RE,
    USER_TYPOLOGY_TOPIC_RE,
    USER_VOICE_META_RE,
    WORKSPACE_ROOT,
    _META_BLOCK_RE,
    _USER_TAG_RE,
    _extract_gate_id,
    now_local,
)
from .schemas import StopDecision
from .security_and_locks import _classify_file_target, file_sha256_and_size, git_head_short, lint_markdown_slop
from .voice_policy import effective_voice_flags, load_voice_policy

_VERIFY_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*|\b(?:python3?(?:\.\d+)?|uv\s+run|poetry\s+run|env\s+\S+)\s+(?:-m\s+)?)"
    r"(?:(?:\S*/)?\.venv/bin/)?(?:unittest|pytest|ruff|mypy|harness-audit|anti-wirehead|anti_wirehead\.py|(?:\S*/)?audit_log\.py\s+(?:harness-audit|anti-wirehead|verify))\b",
    re.IGNORECASE,
)
_VERIFY_META_ONLY_RE = re.compile(
    r"^\s*(?:(?:\S*/)?\.venv/bin/)?(?:ruff|mypy|pytest)\s+(?:--version|-V|--help|-h)\s*$",
    re.IGNORECASE,
)
_VERIFY_FAIL_RE = re.compile(
    r"(?:Command exited with code [1-9]\d*|Hook blocked|Encountered error|\bFAILED\b|\bFound [1-9]\d* error|:\d+:\s*error:)"
)


def _unwrap_tc_arg(val: Any) -> str:
    s = "" if val is None else str(val)
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            parsed = json.loads(s)
            if isinstance(parsed, str):
                return parsed
        except json.JSONDecodeError:
            pass
    return s


def _extract_claude_tool_calls(step: dict[str, Any]) -> list[dict[str, Any]]:
    msg = step.get("message")
    raw_content = msg.get("content") if isinstance(msg, dict) else step.get("content")
    if not isinstance(raw_content, list):
        return []
    out: list[dict[str, Any]] = []
    for blk in raw_content:
        if not isinstance(blk, dict) or blk.get("type") != "tool_use":
            continue
        t_name = str(blk.get("name") or "")
        raw_in = blk.get("input")
        t_in: dict[str, Any] = raw_in if isinstance(raw_in, dict) else {}
        if t_name in ("Write", "Edit", "MultiEdit"):
            out.append({
                "name": "write_file" if t_name == "Write" else "edit_file",
                "args": {"Path": str(t_in.get("file_path") or t_in.get("path") or "")},
            })
        elif t_name == "Bash":
            out.append({"name": "run_command", "args": {"CommandLine": str(t_in.get("command") or t_in.get("cmd") or "")}})
        else:
            out.append({"name": t_name, "args": dict(t_in)})
    return out

_SPOKEN_MD_TABLE_LINE_RE = re.compile(r"^\s*\|.*\|\s*$", re.MULTILINE)
_SPOKEN_BLOCKQUOTE_LINE_RE = re.compile(r"^\s*>.*$", re.MULTILINE)
_SPOKEN_QUOTED_SPAN_RE = re.compile(
    r"\"[^\"\n]{1,240}\"|\u201c[^\u201d\n]{1,240}\u201d"
    r"|(?:(?<=^)|(?<=[\s(\[{]))(?:'[^'\n]{2,200}'|\u2018[^\u2019\n]{2,200}\u2019)(?=$|[\s.,!?;:)\]}])"
)
_VOICE_ANCHOR_LINE_RE = re.compile(r"^\s*(?:bad|good)\s*(?:\([^)]*\))?\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_SPOKEN_MD_LINK_TARGET_RE = re.compile(r"\]\([^)\n]+\)")
_SPOKEN_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_SPOKEN_WORD_RE = re.compile(r"\S+")
_USER_ECHO_WORD_RE = re.compile(r"[A-Za-z]{4,}")


def _strip_prose_for_contractions(reply_text: str) -> str:
    """Strip code blocks, inline code, tables, blockquotes, and quotes before contraction checks."""
    cleaned = MD_FENCE_BLOCK_RE.sub(" ", reply_text or "")
    cleaned = MD_INLINE_CODE_RE.sub(" ", cleaned)
    cleaned = _SPOKEN_MD_TABLE_LINE_RE.sub(" ", cleaned)
    cleaned = _SPOKEN_BLOCKQUOTE_LINE_RE.sub(" ", cleaned)
    return _SPOKEN_QUOTED_SPAN_RE.sub(" ", cleaned)


def check_voice_anchor_parrot(ws_root: str, prose_only: str) -> str | None:
    """Block spoken replies copying 6-word shingles verbatim from human-voice.md calibration anchors."""
    if not prose_only:
        return None
    reply_words = re.findall(r"[a-z0-9']+", prose_only.lower())
    if len(reply_words) < 6:
        return None
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    candidates = [
        os.path.join(ws_root, ".agents", "rules", "human-voice.md"),
        os.path.join(WORKSPACE_ROOT, ".agents", "rules", "human-voice.md"),
        os.path.join(repo_root, ".agents", "rules", "human-voice.md"),
    ]
    anchor_text = ""
    for cand in candidates:
        if cand and os.path.isfile(cand):
            try:
                with open(cand, "r", encoding="utf-8") as rf:
                    anchor_text = rf.read()
                break
            except OSError:
                continue
    if not anchor_text:
        return None
    shingles: dict[tuple[str, ...], str] = {}
    for m in _VOICE_ANCHOR_LINE_RE.finditer(anchor_text):
        w_list = re.findall(r"[a-z0-9']+", m.group(1).lower())
        for idx in range(len(w_list) - 5):
            gram = tuple(w_list[idx : idx + 6])
            shingles[gram] = " ".join(gram)
    if not shingles:
        return None
    for idx in range(len(reply_words) - 5):
        gram = tuple(reply_words[idx : idx + 6])
        if gram in shingles:
            return shingles[gram]
    return None


def check_session_start_anomalies(
    workspace_root: str,
    *,
    tz_name: str | None = None,
) -> list[str]:
    alerts: list[str] = []
    now_val = now_local(tz_name)
    cutoff_24h = now_val - timedelta(seconds=DANGLING_REPLY_TTL_SECONDS)

    m_data = _load_epistemic_manifest(resolve_manifest_path(workspace_root))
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
    alerts.extend(collect_session_start_denial_alerts(m_data, cutoff_dt=cutoff_24h))

    rpl_map = m_data.get("staged_replies") or {}
    if isinstance(rpl_map, dict):
        for rpl_id, r_info in sorted(rpl_map.items()):
            if not isinstance(r_info, dict):
                continue
            if r_info.get("status") in ("SENDING", "SEND_UNKNOWN"):
                alerts.append(
                    f"In-flight or unknown-outcome outbound draft: {rpl_id} ({r_info.get('status')}) -> inspect via outbound_comms_gate.py list-staged."
                )
            elif bool(r_info.get("dropped_in_flight")):
                alerts.append(
                    f"Outbound draft transmitted after mid-flight drop: {rpl_id} (SENT, dropped_in_flight=true) -> acknowledge via outbound_comms_gate.py drop-staged --approval-id {rpl_id}."
                )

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
                        tcs = _extract_claude_tool_calls(obj)
                        if txt or tcs:
                            norm_step: dict[str, Any] = {"type": "PLANNER_RESPONSE", "content": txt}
                            if tcs:
                                norm_step["tool_calls"] = tcs
                            steps.append(norm_step)
                    else:
                        steps.append(obj)
    except OSError:
        return []
    return steps


def check_spoken_backtick_density(
    reply_text: str,
    *,
    max_spans: int | None = None,
    max_ratio: float | None = None,
) -> str | None:
    """Check conversational prose outside code fences, tables, blockquotes, quotes, and link targets for backtick overload."""
    cleaned = MD_FENCE_BLOCK_RE.sub(" ", reply_text or "")
    cleaned = _SPOKEN_MD_TABLE_LINE_RE.sub(" ", cleaned)
    cleaned = _SPOKEN_BLOCKQUOTE_LINE_RE.sub(" ", cleaned)
    cleaned = _SPOKEN_QUOTED_SPAN_RE.sub(" ", cleaned)
    cleaned = _SPOKEN_MD_LINK_TARGET_RE.sub("]", cleaned)
    spans = _SPOKEN_INLINE_CODE_RE.findall(cleaned)
    span_count = len(spans)
    floor, default_ratio, default_max_spans = SPOKEN_BACKTICK_LIMITS
    eff_max_spans = default_max_spans if max_spans is None else int(max_spans)
    eff_max_ratio = default_ratio if max_ratio is None else float(max_ratio)
    eff_floor = (
        max(0, eff_max_spans - 1)
        if (max_spans is not None and eff_max_spans <= floor and max_ratio is not None)
        else min(floor, eff_max_spans)
    )
    if span_count <= eff_floor:
        return None
    unwrapped = _SPOKEN_INLINE_CODE_RE.sub(r"\1", cleaned)
    word_count = len(_SPOKEN_WORD_RE.findall(unwrapped))
    ratio = span_count / max(word_count, 1)
    if span_count > eff_max_spans or ratio > eff_max_ratio:
        pct = round(ratio * 100.0, 1)
        return (
            f"Inline backtick overload ({span_count} code spans across {word_count} prose words, "
            f"{pct}% density; cap is <={eff_max_spans} spans and <={int(eff_max_ratio * 100)}%). "
            "Lead with plain English and move file or symbol inventories into artifacts, tables, or fenced code blocks"
        )
    return None


def record_passive_voice_audit(
    ws_root: str,
    ws_name: str,
    payload: dict[str, Any],
    reasons: list[str],
    *,
    tag: str = "OPERATIONAL VOICE & JARGON AUDIT",
    audit_log_path: str | None = None,
    tz_name: str | None = None,
) -> dict[str, Any] | None:
    """Append a non-blocking VOICE_LINT warning to state/audit_log.jsonl without forcing a duplicate reply."""
    if not reasons:
        return None
    abs_ws = os.path.abspath(ws_root)
    if not audit_log_path and not os.path.isdir(abs_ws):
        return None
    target_log = audit_log_path or os.path.join(abs_ws, "state", "audit_log.jsonl")
    try:
        summary = f"{tag}: " + "; ".join(reasons)
        entry_core = {
            "ts": now_local(tz_name).isoformat(timespec="seconds"),
            "conv_id": str(payload.get("conversationId") or "local")[:12],
            "step_idx": payload.get("stepIdx"),
            "category": "VOICE_LINT",
            "tool": "Stop",
            "target": ws_name,
            "gate_id": _extract_gate_id(summary),
            "summary": summary,
            "status": "WARN",
            "model": str(payload.get("modelName") or "").strip(),
            "sha256_before": None,
            "sha256_after": None,
            "bytes_after": None,
            "mutated": False,
            "git_head": git_head_short(abs_ws),
        }
        return append_locked_audit_entry(target_log, entry_core, tz_name=tz_name)
    except Exception as exc:
        try:
            err_p = os.path.join(abs_ws, "state", "hook_errors.log")
            os.makedirs(os.path.dirname(err_p), exist_ok=True)
            with open(err_p, "a", encoding="utf-8") as ef:
                ef.write(f"[{now_local(tz_name).isoformat(timespec='seconds')}] Stop passive audit error: {exc}\n")
        except OSError:
            pass
        return None


def evaluate_operational_stop(
    payload: dict[str, Any],
    *,
    workspace_root: str = WORKSPACE_ROOT,
    debug_phrase: str = "[Architect Debug Mode]",
    pared_spoken_slop: bool = False,
    passive_audit: bool | None = None,
    audit_log_path: str | None = None,
    tz_name: str | None = None,
) -> dict[str, Any]:
    """Stateless single-retry Stop filter (or opt-in passive VOICE_LINT logger) for spoken prose slop."""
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
    maybe_record_stop_denial_anomaly(
        payload,
        workspace_root=workspace_root,
        manifest_path=resolve_manifest_path(workspace_root),
        audit_log_path=audit_log_path,
    )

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
    prose_only = MD_FENCE_BLOCK_RE.sub(" ", reply_text)
    prose_only = MD_INLINE_CODE_RE.sub(" ", prose_only)
    unquoted_prose = _strip_prose_for_contractions(reply_text)

    user_text = _normalize_stop_user_text(last_user_input)
    if not user_text and last_user_idx >= 0:
        user_text = _normalize_stop_user_text(str(steps[last_user_idx].get("content") or ""))
    user_echo_tokens = frozenset(_USER_ECHO_WORD_RE.findall(user_text.lower()))

    veto_reasons: list[str] = []
    if not USER_TYPOLOGY_TOPIC_RE.search(user_text):
        jargon_m = UNPROMPTED_TYPOLOGY_JARGON_RE.search(prose_only)
        if jargon_m:
            veto_reasons.append(f"Unprompted typology shorthand '{jargon_m.group(0)}' detected")

    v_policy = load_voice_policy(workspace_root)
    v_flags = effective_voice_flags("SPOKEN_REPLY.md", workspace_root, v_policy)
    if not USER_VOICE_META_RE.search(user_text):
        if v_flags["check_prose_style"]:
            parrot_hit = check_voice_anchor_parrot(workspace_root, prose_only)
            if parrot_hit:
                veto_reasons.append(
                    f"Copied voice-calibration anchor phrase '{parrot_hit}' verbatim "
                    "(human-voice.md: keep the cadence in your own words)"
                )
        if pared_spoken_slop:
            if PSEUDO_WEIGHT_RE.search(unquoted_prose):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected.")
            elif AI_DISCLAIMER_HARD_RE.search(unquoted_prose):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): AI self-identification or knowledge-cutoff disclaimer detected.")
            elif v_flags["check_prose_style"] and not v_flags["allow_contrast_frames"] and CONTRAST_FRAME_RE.search(unquoted_prose):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected.")
        else:
            slop_err = lint_markdown_slop(
                "SPOKEN_REPLY.md",
                unquoted_prose,
                exempt_tokens=user_echo_tokens,
                workspace_root=workspace_root,
                voice_policy=v_policy,
            )
            if slop_err:
                veto_reasons.append(slop_err)
            if v_flags["check_prose_style"] and not v_flags["allow_uncontracted"]:
                stiff_m = STIFF_UNCONTRACTED_RE.search(unquoted_prose)
                if stiff_m:
                    veto_reasons.append(
                        f"Stiff uncontracted conversational phrase '{stiff_m.group(0)}' detected "
                        "(human-voice.md: use natural contractions in chat prose)"
                    )
            if v_flags["check_prose_style"]:
                if SPOKEN_SOMMELIER_MENU_RE.search(prose_only) and not SPOKEN_USER_OPTIONS_ASK_RE.search(user_text):
                    veto_reasons.append(
                        "Multi-branch 'If you want X... If you want Y...' recommendation menu detected"
                    )
                if SPOKEN_OVEREXPLAIN_TAKEAWAY_RE.search(unquoted_prose):
                    veto_reasons.append("Moralizing takeaway tail detected (stop once the concrete point lands)")
            if v_flags["check_prose_style"] and not v_flags["allow_backtick_density"]:
                bt_err = check_spoken_backtick_density(reply_text)
                if bt_err:
                    veto_reasons.append(bt_err)
        if v_flags["check_prose_style"]:
            if SPOKEN_MACHINE_PSYCH_RE.search(unquoted_prose):
                veto_reasons.append("Machine/circuit metaphor applied to human psychology detected")
            if SPOKEN_SYCOPHANTIC_OPENER_RE.search(prose_only):
                veto_reasons.append("Sycophantic filler opener detected (start directly on substance)")
            if SPOKEN_STAGE_DIRECTION_RE.search(prose_only):
                veto_reasons.append("Theatrical stage direction detected (Anti-Roleplay Directive)")
            if SPOKEN_SERVILE_CLOSER_RE.search(prose_only):
                veto_reasons.append("Customer-service sign-off detected (stop cleanly when finished)")

    if veto_reasons:
        use_passive = (
            passive_audit
            if passive_audit is not None
            else (os.environ.get("COARCHITECT_STOP_MODE", "").strip().lower() == "passive")
        )
        if use_passive:
            ws_name = os.path.basename(os.path.abspath(workspace_root).rstrip("/")) or "workspace"
            record_passive_voice_audit(
                workspace_root,
                ws_name,
                payload,
                veto_reasons,
                audit_log_path=audit_log_path,
                tz_name=tz_name,
            )
            return {"decision": "stop"}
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


def evaluate_unverified_code_edit_stop_backstop(
    payload: dict[str, Any],
    *,
    workspace_root: str = WORKSPACE_ROOT,
) -> StopDecision:
    """Block turn end once when production/test .py files changed without a subsequent verify command."""
    if not isinstance(payload, dict):
        return {"decision": "stop"}
    if (
        bool(payload.get("continuationActive"))
        or bool(payload.get("stop_hook_active"))
        or int(payload.get("executionNum") or 0) > 0
    ):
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
        if step.get("type") in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            low = str(step.get("content") or "").lstrip().lower()
            if low.startswith("[plan review]") or "[plan review due]" in low[:80] or "[message] timestamp=" in low:
                boundary_idx = idx
    if boundary_idx >= 0:
        tail_steps = tail_steps[boundary_idx + 1 :]
    for st in tail_steps:
        if st.get("type") in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            st_txt = str(st.get("content") or "")
            if "UNVERIFIED CODE EDIT BACKSTOP:" in st_txt or "Stop hook blocked termination:" in st_txt:
                return {"decision": "stop"}
        if "Tool is running as a background task with task id:" in str(st.get("content") or ""):
            return {"decision": "stop"}
        for tc in (st.get("tool_calls") or []):
            if isinstance(tc, dict) and str(tc.get("name") or "") in ("invoke_subagent", "run_workflow", "exit_plan_mode"):
                return {"decision": "stop"}
    last_py_edit_idx = -1
    verify_cmds: list[int] = []
    for idx, st in enumerate(tail_steps):
        nxt_txt = str(tail_steps[idx + 1].get("content") or "") if idx + 1 < len(tail_steps) else ""
        tcs = [tc for tc in (st.get("tool_calls") or []) if isinstance(tc, dict)]
        step_err = any(tok in nxt_txt for tok in ("Hook blocked", "denied", "Encountered error"))
        for tc in tcs:
            tname = str(tc.get("name") or "")
            raw_targs = tc.get("args")
            targs: dict[str, Any] = raw_targs if isinstance(raw_targs, dict) else {}
            if tname in ("edit_file", "write_file"):
                p_str = _unwrap_tc_arg(targs.get("Path"))
                base_p = os.path.basename(p_str)
                edit_failed = step_err and (len(tcs) == 1 or not base_p or base_p in nxt_txt)
                if not edit_failed and p_str.lower().endswith(".py") and _classify_file_target(p_str, workspace_root) == "CODE_SYSTEM":
                    last_py_edit_idx = idx
            elif tname == "run_command":
                cmd_s = _unwrap_tc_arg(targs.get("CommandLine"))
                if (
                    _VERIFY_CMD_RE.search(cmd_s)
                    and not _VERIFY_META_ONLY_RE.match(cmd_s)
                    and not _VERIFY_FAIL_RE.search(nxt_txt)
                ):
                    verify_cmds.append(idx)
    if last_py_edit_idx >= 0 and not any(v_idx > last_py_edit_idx for v_idx in verify_cmds):
        return {
            "decision": "continue",
            "reason": (
                "UNVERIFIED CODE EDIT BACKSTOP: Modified production/test Python file(s) in this turn "
                "without a subsequent test or lint run. Run unittest, ruff, mypy, or harness-audit to verify before finishing."
            ),
        }
    return {"decision": "stop"}
