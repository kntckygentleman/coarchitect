#!/usr/bin/env python3
"""Shared test helpers and path bootstrap for Co-Architect test suites."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"
COMMS_SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "outbound-comms-gate" / "scripts"

for _p in (str(REPO_ROOT), str(SCRIPTS_DIR), str(COMMS_SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import core_hooks  # noqa: E402, F401
import outbound_comms_gate  # noqa: E402, F401
import provenance_gate  # noqa: E402, F401
import workspace_hooks  # noqa: E402, F401
from engine import reference_gates  # noqa: E402, F401


def copy_minimal_workspace(dst: Path) -> Path:
    """Copy minimal workspace skeleton into an isolated temp directory."""
    for rel in (".agents", "engine", "state", "templates"):
        src_p = REPO_ROOT / rel
        if src_p.exists():
            shutil.copytree(src_p, dst / rel, dirs_exist_ok=True)
    for fname in ("bootstrap.py", "LICENSE", "README.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".gitignore"):
        src_f = REPO_ROOT / fname
        if src_f.is_file():
            shutil.copy2(src_f, dst / fname)
    for runtime_f in (
        dst / "state" / "audit_log.jsonl",
        dst / "state" / "audit_log.jsonl.lock",
        dst / "state" / "epistemic_manifest.json",
        dst / "state" / ".pre_tool_hashes.json",
    ):
        if runtime_f.exists():
            runtime_f.unlink()
    (dst / "state").mkdir(parents=True, exist_ok=True)
    (dst / "state" / "epistemic_manifest.json").write_text("{}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(dst), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(dst), "config", "user.name", "Test Operator"], check=True)
    subprocess.run(["git", "-C", str(dst), "config", "user.email", "test@example.com"], check=True)
    return dst


def base_locked(ws_root: Path) -> tuple[tuple[str, ...], set[str]]:
    rels = tuple(workspace_hooks.FALLBACK_LOCKED_REL_PATHS)
    locked = {os.path.normcase(os.path.realpath(os.path.join(str(ws_root), *r.split("/")))) for r in rels}
    return rels, locked
