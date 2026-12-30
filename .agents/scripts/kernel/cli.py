"""Cross-platform Antigravity and Claude Code lifecycle hook CLI dispatcher."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Callable

from .audit_chain import append_locked_audit_entry, resolve_manifest_path, update_epistemic_manifest_atomic
from .constants import SECRET_FLAG_REDACT_RE, _extract_gate_id, now_local
from .security_and_locks import _redact_command, git_head_short, normalize_hook_payload


def _extract_latest_user_prompt_from_transcript(transcript_path: str) -> str:
    if not transcript_path or not os.path.isfile(transcript_path):
        return ""
    try:
        with open(transcript_path, "rb") as tf:
            tf.seek(0, os.SEEK_END)
            end = tf.tell()
            tf.seek(max(0, end - 65536))
            raw_lines = tf.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    for line in reversed(raw_lines):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        st_type = str(obj.get("type") or "")
        if st_type == "USER_INPUT":
            val = str(obj.get("content") or "").strip()
            if val:
                return val
        elif st_type == "user" and not obj.get("isMeta"):
            msg = obj.get("message")
            content = msg.get("content") if isinstance(msg, dict) else obj.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
            if isinstance(content, list):
                parts = [str(b["text"]).strip() for b in content if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
                joined = "\n".join(p for p in parts if p)
                if joined:
                    return joined
    return ""


def resolve_effective_user_input(
    payload: dict[str, Any], m_data: dict[str, Any] | None, conv_id: str,
) -> str:
    """Resolve current human prompt from payload, transcript_path fallback, or manifest cache."""
    explicit = str(payload.get("lastUserInput") or "")
    if payload.get("_has_explicit_user_input") or explicit.strip():
        return explicit
    tr_prompt = _extract_latest_user_prompt_from_transcript(
        str(payload.get("transcript_path") or payload.get("transcriptPath") or "")
    )
    if tr_prompt:
        return tr_prompt
    if isinstance(m_data, dict):
        cached = ((m_data.get("conv_reads") or {}).get(conv_id) or {}).get("last_user_prompt")
        if isinstance(cached, str) and cached:
            return cached
    return ""


def handle_user_prompt_submit(
    payload: dict[str, Any], *, workspace_root: str, tz_name: str | None = None,
) -> dict[str, Any]:
    """Record current turn prompt provenance in epistemic_manifest.json for Claude Code."""
    norm = normalize_hook_payload(payload)
    conv_id = str(norm.get("conversationId") or "local")[:12]
    raw_prompt = str(norm.get("lastUserInput") or norm.get("prompt") or "")
    if not raw_prompt.strip():
        raw_prompt = _extract_latest_user_prompt_from_transcript(
            str(norm.get("transcript_path") or norm.get("transcriptPath") or "")
        )
    trimmed = raw_prompt.lstrip()
    prompt_sha = hashlib.sha256(trimmed.encode("utf-8")).hexdigest()[:16] if trimmed else "empty"
    sanitized = SECRET_FLAG_REDACT_RE.sub(r"\1[REDACTED]", raw_prompt)[:4000]
    try:
        ts_iso = now_local(tz_name).isoformat(timespec="seconds")

        def _save_prompt(data: dict[str, Any]) -> None:
            data["last_user_input_sha256"] = prompt_sha
            data["updated_at"] = ts_iso
            c_entry = data.setdefault("conv_reads", {}).setdefault(conv_id, {
                "ssot_paths": [], "gcal_scopes": [], "kortex_uuids": [],
                "external_tiers": [], "taint_sources": [], "runtime_conformance": False,
            })
            prev_ts = c_entry.get("taint_sources") or []
            if (
                prev_ts and not c_entry.get("taint_inherited")
                and c_entry.get("taint_user_input_sha256") not in (None, "", prompt_sha)
                and prompt_sha != "empty"
            ):
                kept = [t for t in prev_ts if t == "INJECTION_DETECTED_IN_RESPONSE"]
                c_entry["taint_sources"] = kept
                if not kept:
                    c_entry.pop("tainted_at", None)
                    c_entry.pop("taint_user_input_sha256", None)
            c_entry["last_user_prompt"] = sanitized
            c_entry["last_user_input_sha256"] = prompt_sha
            c_entry["last_user_prompt_ts"] = ts_iso
            c_entry["updated_at"] = ts_iso

        update_epistemic_manifest_atomic(resolve_manifest_path(workspace_root), _save_prompt)
    except Exception:
        pass
    return {}


def dispatch_hook_cli(
    *,
    workspace_root: str,
    pre_handler: Callable[[dict[str, Any]], dict[str, Any]],
    post_handler: Callable[[dict[str, Any]], dict[str, Any]],
    session_handler: Callable[[dict[str, Any]], dict[str, Any]],
    pre_invocation_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    stop_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    user_prompt_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    tz_name: str | None = None,
) -> None:
    event_name = sys.argv[1] if len(sys.argv) > 1 else ""
    raw_stdin = ""
    if not sys.stdin.isatty():
        try:
            raw_stdin = sys.stdin.read()
        except Exception:
            raw_stdin = ""

    parse_err: Exception | None = None
    raw_payload: dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                raw_payload = parsed
            else:
                parse_err = ValueError("Hook stdin JSON payload must be an object")
        except json.JSONDecodeError as exc:
            parse_err = exc

    payload = normalize_hook_payload(raw_payload)
    is_claude = payload.get("_hook_platform") == "claude"
    exit_code = 0
    audit_log_path = os.path.join(workspace_root, "state", "audit_log.jsonl")
    err_log_path = os.path.join(workspace_root, "state", "hook_errors.log")

    if event_name == "SessionStart":
        out = session_handler(payload)
        if is_claude and isinstance(out, dict) and out.get("additionalContext"):
            out = {
                **out,
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": out["additionalContext"],
                },
            }
    elif event_name == "PreToolUse":
        if parse_err is not None:
            out = {
                "decision": "deny",
                "reason": f"Hook Integrity Gate (Fail-Closed): Malformed PreToolUse JSON ({type(parse_err).__name__}).",
            }
        else:
            try:
                out = pre_handler(payload)
            except Exception as exc:
                try:
                    os.makedirs(os.path.dirname(err_log_path), exist_ok=True)
                    with open(err_log_path, "a", encoding="utf-8") as ef:
                        ef.write(f"[{now_local(tz_name).isoformat()}] PreToolUse error: {exc}\n")
                except OSError:
                    pass
                out = {
                    "decision": "deny",
                    "reason": f"Hook Integrity Gate (Fail-Closed): Internal PreToolUse exception ({type(exc).__name__}).",
                }
        if out.get("decision") == "deny":
            try:
                tc = payload.get("toolCall") or {}
                t_name = str(tc.get("name") or "unknown")
                t_args = tc.get("args") or {}
                raw_tgt = str(
                    t_args.get("Path")
                    or t_args.get("CommandLine")
                    or t_args.get("ToolName")
                    or t_args.get("TypeName")
                    or t_name
                )
                reason_txt = str(out.get("reason") or "Denied")
                append_locked_audit_entry(
                    audit_log_path,
                    {
                        "ts": now_local(tz_name).isoformat(timespec="seconds"),
                        "conv_id": str(payload.get("conversationId") or "local")[:12],
                        "step_idx": payload.get("stepIdx"),
                        "category": "PRE_TOOL_BLOCK",
                        "tool": t_name,
                        "target": _redact_command(raw_tgt),
                        "gate_id": _extract_gate_id(reason_txt),
                        "summary": reason_txt[:200],
                        "status": "BLOCKED",
                        "sha256_before": None,
                        "sha256_after": None,
                        "bytes_after": None,
                        "mutated": False,
                        "git_head": git_head_short(workspace_root),
                    },
                    tz_name=tz_name,
                )
            except Exception:
                pass
            if is_claude:
                reason_txt = str(out.get("reason") or "Blocked by workspace policy.")
                out = {
                    **out,
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason_txt,
                    },
                }
                sys.stderr.write(reason_txt + "\n")
                sys.stderr.flush()
                exit_code = 2
        elif is_claude:
            overwrite = out.get("overwrite") if isinstance(out, dict) else None
            if isinstance(overwrite, dict) and isinstance(overwrite.get("Arguments"), dict):
                out = {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "updatedInput": overwrite["Arguments"],
                    }
                }
            else:
                # Pass through silently so Claude Code retains its native approval prompt.
                sys.stdout.flush()
                return
    elif event_name == "UserPromptSubmit":
        if parse_err is not None:
            out = {}
        else:
            try:
                if user_prompt_handler is not None:
                    out = user_prompt_handler(payload)
                else:
                    out = handle_user_prompt_submit(payload, workspace_root=workspace_root, tz_name=tz_name)
            except Exception as exc:
                try:
                    os.makedirs(os.path.dirname(err_log_path), exist_ok=True)
                    with open(err_log_path, "a", encoding="utf-8") as ef:
                        ef.write(f"[{now_local(tz_name).isoformat()}] UserPromptSubmit error: {exc}\n")
                except OSError:
                    pass
                out = {}
        if is_claude and not out:
            sys.stdout.flush()
            return
    elif event_name == "PostToolUse":
        out = post_handler(payload)
    elif event_name == "PreInvocation":
        if parse_err is not None or pre_invocation_handler is None:
            out = {}
        else:
            try:
                out = pre_invocation_handler(payload)
            except Exception as exc:
                try:
                    os.makedirs(os.path.dirname(err_log_path), exist_ok=True)
                    with open(err_log_path, "a", encoding="utf-8") as ef:
                        ef.write(f"[{now_local(tz_name).isoformat()}] PreInvocation error: {exc}\n")
                except OSError:
                    pass
                out = {}
    elif event_name == "Stop":
        if parse_err is not None:
            out = {"decision": "stop"}
        else:
            try:
                if stop_handler is not None:
                    out = stop_handler(payload)
                else:
                    from .session_and_stop import evaluate_operational_stop

                    out = evaluate_operational_stop(payload, workspace_root=workspace_root)
            except Exception:
                out = {"decision": "stop"}
        if isinstance(out, dict) and str(out.get("decision") or "stop").strip().lower() != "stop":
            veto_reason = str(out.get("reason") or "")
            if is_claude:
                out = {**out, "decision": "block", "reason": veto_reason}
            try:
                append_locked_audit_entry(
                    audit_log_path,
                    {
                        "ts": now_local(tz_name).isoformat(timespec="seconds"),
                        "conv_id": str(payload.get("conversationId") or "local")[:12],
                        "step_idx": payload.get("stepIdx"),
                        "category": "STOP_VETO",
                        "tool": "Stop",
                        "target": "PLANNER_RESPONSE",
                        "gate_id": _extract_gate_id(veto_reason),
                        "summary": veto_reason[:180],
                        "status": "VETOED",
                        "sha256_before": None,
                        "sha256_after": None,
                        "bytes_after": None,
                        "mutated": False,
                        "git_head": git_head_short(workspace_root),
                    },
                    tz_name=tz_name,
                )
            except Exception:
                pass
    else:
        out = {}

    sys.stdout.write(json.dumps(out or {}, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    if exit_code:
        sys.exit(exit_code)
