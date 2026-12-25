"""Shared path, JSON I/O, and audit-log reading helpers for the portable audit package."""

from __future__ import annotations

import glob
import json
import os
from pathlib import Path
import sys
from typing import Any

from core_hooks import resolve_workspace_root


def _ws_root() -> str:
    mod = sys.modules.get("audit_log")
    if mod is not None and getattr(mod, "WORKSPACE_ROOT", None):
        return str(mod.WORKSPACE_ROOT)
    return resolve_workspace_root(__file__)


def _ordered_segments(log_path: str) -> list[str]:
    segs = sorted(glob.glob(f"{log_path}.*.bak"))
    if os.path.isfile(log_path):
        segs.append(log_path)
    return segs


def read_all_entries(log_path: str) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    for seg in _ordered_segments(log_path):
        seg_name = os.path.basename(seg)
        try:
            with open(seg, "r", encoding="utf-8") as f:
                for idx, ln in enumerate(f, start=1):
                    s = ln.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                        if isinstance(obj, dict):
                            entries.append(obj)
                        else:
                            errors.append(f"{seg_name}:{idx} non-object JSON")
                    except json.JSONDecodeError as exc:
                        errors.append(f"{seg_name}:{idx} JSON parse error: {exc}")
        except OSError as exc:
            errors.append(f"{seg_name}: read error: {exc}")
    return entries, errors


def _atomic_write_text(path: str | Path, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = target.parent / f".{target.name}.tmp.{os.getpid()}"
    with open(tmp_p, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_p, target)


def _read_json_safe(path: str | Path, default: Any = None) -> Any:
    p = Path(path)
    if not p.is_file():
        return default
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default


def _memory_index_db(workspace_root: str | None = None) -> str:
    ws = workspace_root or _ws_root()
    return os.path.join(ws, "state", "memory_index.sqlite")
