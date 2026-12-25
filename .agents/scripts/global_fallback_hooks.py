#!/usr/bin/env python3
"""Global fallback lifecycle hooks for unattached or non-workspace sessions.

1. Defers (`{"decision": "allow"}` / `{}`) whenever any attached `workspacePaths` entry
   already configures `.agents/hooks.json`.
2. For unattached sessions, delegates to portable `core_hooks` evaluation with credential,
   host-config, and shell isolation without importing workspace-private symbols.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from core_hooks import (  # noqa: E402
    dispatch_hook_cli,
    evaluate_base_pre_tool_use,
    handle_post_tool_use as _core_handle_post_tool_use,
    resolve_workspace_root,
)
from fast_read_guard import _fast_path_is_within, check_workspace_fast_read_isolation  # noqa: E402

WORKSPACE_ROOT = resolve_workspace_root(__file__)


def _uri_to_local_path(raw_wp: str) -> str:
    txt = raw_wp.strip()
    if txt.lower().startswith("file://"):
        parsed = urlparse(txt)
        local_p = url2pathname(parsed.path or "")
        if len(local_p) >= 3 and local_p[0] == "/" and local_p[2] == ":" and local_p[1].isalpha():
            local_p = local_p[1:]
        return local_p
    return txt


def _workspace_has_local_hooks(payload: dict[str, Any]) -> bool:
    ws_paths = payload.get("workspacePaths")
    if not isinstance(ws_paths, list):
        return False
    for wp in ws_paths:
        if isinstance(wp, str) and wp.strip():
            clean_wp = os.path.abspath(os.path.expanduser(_uri_to_local_path(wp)))
            if os.path.isfile(os.path.join(clean_wp, ".agents", "hooks.json")) and not _fast_path_is_within(
                clean_wp, os.path.expanduser("~/.gemini")
            ):
                return True
    return False


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    if _workspace_has_local_hooks(payload):
        return {"decision": "allow"}
    tc = payload.get("toolCall") or {}
    if tc.get("name") == "read_file":
        t_path = str((tc.get("args") or {}).get("Path") or "")
        fast_err = check_workspace_fast_read_isolation(t_path)
        if fast_err:
            return {"decision": "deny", "reason": fast_err}
    return evaluate_base_pre_tool_use(
        payload,
        workspace_root=WORKSPACE_ROOT,
        locked_paths=set(),
        locked_rel_paths=(),
        debug_phrase="[Architect Debug Mode]",
    )


def handle_post_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    if _workspace_has_local_hooks(payload):
        return {}
    return _core_handle_post_tool_use(payload, workspace_root=WORKSPACE_ROOT)


def handle_session_start(_payload: dict[str, Any]) -> dict[str, Any]:
    return {}


def main() -> None:
    dispatch_hook_cli(
        workspace_root=WORKSPACE_ROOT,
        pre_handler=handle_pre_tool_use,
        post_handler=handle_post_tool_use,
        session_handler=handle_session_start,
        pre_invocation_handler=lambda _p: {},
    )


if __name__ == "__main__":
    main()
