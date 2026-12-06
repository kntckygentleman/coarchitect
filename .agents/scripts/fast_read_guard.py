#!/usr/bin/env python3
"""Stdlib-only sub-2 ms fast-path read_file isolation guard for Co-Architect workspaces.

Short-circuits safe `read_file` invocations before loading full workspace hook modules.
Secret paths (`.env`, `.mcp.json`, `mcp_config.json`, OAuth tokens, SSH private keys) fall
through to `core_hooks.py` for full policy enforcement and audit logging.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any


def _fast_path_is_within(child: str, parent: str) -> bool:
    c = os.path.normpath(child)
    p = os.path.normpath(parent)
    return c == p or c.startswith(p + os.sep)


def check_workspace_fast_read_isolation(
    target_path: str,
    *,
    workspace_root: str = "",
) -> str | None:
    """Return a non-empty reason if `read_file` must fall through to `core_hooks`, else None."""
    if not target_path:
        return None

    abs_target = os.path.abspath(os.path.expanduser(target_path))
    resolved = os.path.realpath(abs_target)

    for cand in (abs_target, resolved):
        norm_c = cand.replace("\\", "/")
        norm_low = norm_c.lower()
        base_c = os.path.basename(norm_low)
        if base_c == ".env" or (
            base_c.startswith(".env.")
            and base_c not in (".env.example", ".env.sample", ".env.template")
        ):
            return "Secret Isolation Gate: '.env' blocked."
        if (
            base_c in ("mcp_config.json", ".mcp.json")
            or norm_low.endswith("/.agents/mcp.json")
            or norm_low.endswith("/jetski-standalone-oauth-token")
        ):
            return "Secret Isolation Gate: OAuth/bearer credential blocked."
        if "/.gemini/config/plugins/" in norm_low and norm_low.endswith("/auth.json"):
            plugin_tail = norm_low.split("/.gemini/config/plugins/", 1)[1].split("/")
            if len(plugin_tail) == 2 and plugin_tail[0] and plugin_tail[1] == "auth.json":
                return "Secret Isolation Gate: OAuth/bearer credential blocked."
        if "/.ssh/" in norm_low:
            if base_c not in ("config", "known_hosts", "known_hosts.old") and not base_c.endswith(".pub"):
                return "Secret Isolation Gate: SSH credential blocked."

    if workspace_root:
        abs_ws = os.path.abspath(workspace_root).rstrip("\\/")
        real_ws = os.path.realpath(abs_ws)
        if not (_fast_path_is_within(abs_target, abs_ws) or _fast_path_is_within(resolved, real_ws)):
            return "External Path Guard: path resolves outside active workspace root."

    return None


def try_workspace_fast_read_cli(
    workspace_root: str = "",
    *,
    argv: list[str] | None = None,
    stdin_stream: Any = None,
    stdout_stream: Any = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Short-circuit safe `read_file` PreToolUse/PostToolUse CLI invocations in <2 ms."""
    args_v = argv if argv is not None else sys.argv
    in_s = stdin_stream if stdin_stream is not None else sys.stdin
    out_s = stdout_stream if stdout_stream is not None else sys.stdout

    if len(args_v) < 2 or args_v[1] not in ("PreToolUse", "PostToolUse") or (
        hasattr(in_s, "isatty") and in_s.isatty()
    ):
        return None, None

    raw_input = in_s.read()
    try:
        payload = json.loads(raw_input) if raw_input.strip() else {}
    except Exception:
        return None, raw_input
    if not isinstance(payload, dict):
        return None, raw_input

    t_call = payload.get("toolCall")
    if isinstance(t_call, dict) and t_call.get("name") == "read_file":
        if args_v[1] == "PostToolUse":
            out_s.write("{}\n")
            raise SystemExit(0)
        t_args = t_call.get("args")
        t_path = str(t_args.get("Path") or "") if isinstance(t_args, dict) else ""
        if check_workspace_fast_read_isolation(t_path, workspace_root=workspace_root) is None:
            out_s.write('{"decision": "allow"}\n')
            raise SystemExit(0)

    return payload, raw_input
