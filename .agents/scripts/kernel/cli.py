"""Cross-platform Antigravity and Claude Code lifecycle hook CLI dispatcher."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable

from .audit_chain import append_locked_audit_entry
from .constants import _extract_gate_id, now_local
from .security_and_locks import _redact_command, git_head_short, normalize_hook_payload


def dispatch_hook_cli(
    *,
    workspace_root: str,
    pre_handler: Callable[[dict[str, Any]], dict[str, Any]],
    post_handler: Callable[[dict[str, Any]], dict[str, Any]],
    session_handler: Callable[[dict[str, Any]], dict[str, Any]],
    pre_invocation_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    stop_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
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
        elif is_claude and isinstance(out, dict) and out.get("decision") == "allow":
            out = {
                **out,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                },
            }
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
