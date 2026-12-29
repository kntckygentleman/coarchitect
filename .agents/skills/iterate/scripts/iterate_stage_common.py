#!/usr/bin/env python3
"""Shared path resolution, tree stats, integrity audit, and bundle helpers for /iterate."""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any

for _cand_scripts in reversed((
    Path(__file__).resolve().parents[3] / "scripts",
    Path(__file__).resolve().parent,
    Path(os.environ["COARCHITECT_WORKSPACE_ROOT"]).resolve() / ".agents" / "scripts"
    if os.environ.get("COARCHITECT_WORKSPACE_ROOT")
    else None,
    Path.cwd().resolve() / ".agents" / "scripts",
)):
    if _cand_scripts is not None and _cand_scripts.is_dir():
        _cand_str = str(_cand_scripts)
        if _cand_str in sys.path:
            sys.path.remove(_cand_str)
        sys.path.insert(0, _cand_str)

import provenance_gate  # noqa: E402, F401

try:
    from core_hooks import (  # noqa: E402
        ALL_WORKSPACE_NAMES,
        ECOSYSTEM_ROOT,
        HIDDEN_UNICODE_RE,
        lint_markdown_slop,
    )
except ImportError:
    try:
        from workspace_hooks import (  # noqa: E402
            ALL_WORKSPACE_NAMES,
            ECOSYSTEM_ROOT,
            HIDDEN_UNICODE_RE,
            lint_markdown_slop,
        )
    except ImportError:
        ALL_WORKSPACE_NAMES = ("core-hub", "tabletop", "bio", "studio", "quant", "growth")
        ECOSYSTEM_ROOT = str(Path.cwd().resolve().parent)
        HIDDEN_UNICODE_RE = re.compile(
            r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
        )

        def lint_markdown_slop(
            target_path: str,
            text: str,
            *,
            exempt_tokens: set[str] | frozenset[str] | None = None,
        ) -> str | None:
            del exempt_tokens
            if not target_path.lower().endswith(".md") or os.path.basename(target_path) == "human-voice.md":
                return None
            if "\u2014" in text or "\u2013" in text:
                return "Anti-Slop Gate: Em dash or en dash detected."
            return None

IGNORE_NAMES = {
    ".git",
    "__pycache__",
    ".DS_Store",
    ".iterate_stage",
    "iterate_stage",
    ".venv",
    "venv",
    "node_modules",
}

SHARED_ECOSYSTEM_REL_PATHS = (
    ".agents/rules/human-voice.md",
    ".agents/scripts/core_hooks.py",
    ".agents/scripts/audit_log.py",
    ".agents/scripts/provenance_gate.py",
    ".agents/skills/iterate/SKILL.md",
    ".agents/skills/iterate/references/critic_panels.md",
    ".agents/skills/iterate/scripts/iterate_stage.py",
    ".agents/skills/iterate/scripts/iterate_stage_common.py",
    ".agents/skills/iterate/scripts/iterate_stage_apply.py",
    ".agents/skills/iterate/tests/test_iterate_stage.py",
)

MAX_BUNDLE_SHARD_LINES = 760
MAX_BUNDLE_SHARD_CHARS = 44000
MAX_BUNDLE_SHARDS = 12


_FACADE_GLOBALS: dict[str, Any] | None = None


def set_facade_globals(ns: dict[str, Any]) -> None:
    """Bind the top-level iterate_stage module globals so mock.patch on the facade propagates."""
    global _FACADE_GLOBALS
    _FACADE_GLOBALS = ns


def _facade_attr(name: str, default: Any) -> Any:
    if _FACADE_GLOBALS is not None and name in _FACADE_GLOBALS:
        return _FACADE_GLOBALS[name]
    return default


def _detect_workspace_anchor(src_path: Path, eco_root: Path) -> tuple[Path | None, str | None]:
    """Return (workspace_root, workspace_rel_posix) if src_path resides inside a workspace."""
    resolved = src_path.resolve()
    eco_resolved = eco_root.resolve()
    for ws in _facade_attr("ALL_WORKSPACE_NAMES", ALL_WORKSPACE_NAMES):
        ws_root = (eco_resolved / ws).resolve()
        if resolved == ws_root:
            return ws_root, "."
        try:
            rel = resolved.relative_to(ws_root)
            return ws_root, rel.as_posix()
        except ValueError:
            continue

    for anc in (resolved, *resolved.parents):
        if anc == eco_resolved or anc.parent == anc:
            break
        if (anc / ".agents").is_dir():
            if resolved == anc:
                return anc, "."
            return anc, resolved.relative_to(anc).as_posix()
    return None, None


def _sync_shared_ecosystem_files_in_stage(current_dir: Path) -> None:
    """Propagate canonical core-hub shared files across staged peer workspaces."""
    hub_dir = current_dir / "core-hub"
    if not hub_dir.is_dir():
        return
    for shared_rel in _facade_attr("SHARED_ECOSYSTEM_REL_PATHS", SHARED_ECOSYSTEM_REL_PATHS):
        canon_src = hub_dir / shared_rel
        if not canon_src.is_file():
            continue
        for ws in _facade_attr("ALL_WORKSPACE_NAMES", ALL_WORKSPACE_NAMES):
            if ws == "core-hub":
                continue
            peer_ws_dir = current_dir / ws
            if not peer_ws_dir.is_dir():
                continue
            peer_dst = peer_ws_dir / shared_rel
            if peer_dst.is_file() or peer_dst.is_symlink():
                peer_dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(canon_src, peer_dst)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_tree_stats(root: Path) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return stats
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORE_NAMES]
        for fn in sorted(filenames):
            if fn in IGNORE_NAMES:
                continue
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            rel = full.relative_to(root).as_posix()
            size = full.stat().st_size
            digest = sha256_file(full)
            lines = 0
            chars = 0
            try:
                text = full.read_text(encoding="utf-8")
                chars = len(text)
                lines = len(text.splitlines())
            except Exception:
                pass
            stats[rel] = {
                "sha256": digest,
                "bytes": size,
                "lines": lines,
                "chars": chars,
                "est_tokens": round(chars / 3.8) if chars else 0,
            }
    return stats


def copy_filtered_tree(src: Path, dst: Path) -> None:
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORE_NAMES]
        rel_dir = Path(dirpath).relative_to(src)
        target_dir = dst / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fn in sorted(filenames):
            if fn in IGNORE_NAMES:
                continue
            s_file = Path(dirpath) / fn
            d_file = target_dir / fn
            if s_file.is_symlink():
                real_src = s_file.resolve()
                if real_src.exists() and real_src.is_file():
                    shutil.copy2(real_src, d_file)
            elif s_file.is_file():
                shutil.copy2(s_file, d_file)


def audit_staged_tree(root: Path, *, skip_slop_lint: bool = False) -> list[str]:
    """Validate hidden Unicode, .py syntax, .json syntax (always), and .md anti-slop (unless skipped)."""
    violations: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORE_NAMES]
        for fn in sorted(filenames):
            low_fn = fn.lower()
            if not low_fn.endswith((".md", ".py", ".json")):
                continue
            full = Path(dirpath) / fn
            rel = full.relative_to(root).as_posix()
            try:
                text = full.read_text(encoding="utf-8")
            except Exception:
                continue
            if HIDDEN_UNICODE_RE.search(text):
                violations.append(
                    f"{rel}: Security Gate: Hidden zero-width, bidi override, or Unicode Tag character detected."
                )
            if low_fn.endswith(".md"):
                if not skip_slop_lint:
                    err = lint_markdown_slop(str(full), text)
                    if err:
                        violations.append(f"{rel}: {err}")
            elif low_fn.endswith(".py"):
                try:
                    ast.parse(text, filename=rel)
                except SyntaxError as exc:
                    violations.append(f"{rel}: Python SyntaxError at line {exc.lineno}: {exc.msg}")
            elif low_fn.endswith(".json") and text.strip():
                try:
                    json.loads(text)
                except json.JSONDecodeError as exc:
                    violations.append(f"{rel}: JSONDecodeError at line {exc.lineno}: {exc.msg}")
    return violations


def audit_staged_markdown(root: Path) -> list[str]:
    """Backward-compatible wrapper for full staged tree validation."""
    return audit_staged_tree(root, skip_slop_lint=False)


def _write_context_bundles(
    stage_dir: Path,
    current_dir: Path,
    stats: dict[str, dict[str, Any]],
    max_lines: int = MAX_BUNDLE_SHARD_LINES,
    max_chars: int = MAX_BUNDLE_SHARD_CHARS,
    max_shards: int = MAX_BUNDLE_SHARDS,
) -> list[Path]:
    """Write read_file-sized (<800 lines, <46KB) context bundle shards with zero silent mid-file drops."""
    for old_shard in stage_dir.glob("round_1_context_bundle*.txt"):
        try:
            old_shard.unlink()
        except OSError:
            pass

    manifest_lines = ["## File Manifest"]
    for rel, info in sorted(stats.items()):
        manifest_lines.append(
            f"- {rel} ({info['lines']} lines, ~{info['est_tokens']} tokens, sha256={info['sha256'][:12]})"
        )
    manifest_lines.append("")

    blocks: list[list[str]] = []
    for rel in sorted(stats.keys()):
        fp = current_dir / rel
        try:
            file_lines = fp.read_text(encoding="utf-8").splitlines()
        except Exception:
            continue
        total_l = len(file_lines)
        if total_l == 0:
            blocks.append([f"=== FILE: {rel} (0 lines, empty) ==="])
            continue
        chunk_span = max(100, max_lines - 40)
        if total_l <= chunk_span:
            blocks.append([f"=== FILE: {rel} (lines 1-{total_l} of {total_l}) ===", *file_lines, ""])
        else:
            for start_idx in range(0, total_l, chunk_span):
                seg = file_lines[start_idx : start_idx + chunk_span]
                s_ln = start_idx + 1
                e_ln = start_idx + len(seg)
                blocks.append(
                    [f"=== FILE: {rel} (lines {s_ln}-{e_ln} of {total_l}) ===", *seg, ""]
                )

    shards_body: list[list[str]] = []
    cur_lines: list[str] = list(manifest_lines)
    cur_chars = sum(len(x) + 1 for x in cur_lines)
    header_reserve_lines = 10
    header_reserve_chars = 600

    for blk in blocks:
        blk_lines = len(blk)
        blk_chars = sum(len(x) + 1 for x in blk)
        fits_current = (
            len(cur_lines) + blk_lines + header_reserve_lines <= max_lines
            and cur_chars + blk_chars + header_reserve_chars <= max_chars
        )
        if not fits_current and cur_lines and cur_lines != manifest_lines:
            if len(shards_body) + 1 >= max_shards:
                cur_lines.append(
                    f"... [Bundle cap reached at {max_shards} shards; inspect remaining files in {current_dir}]"
                )
                break
            shards_body.append(cur_lines)
            cur_lines = []
            cur_chars = 0
        cur_lines.extend(blk)
        cur_chars += blk_chars

    if cur_lines:
        shards_body.append(cur_lines)

    total_shards = max(1, len(shards_body))
    shard_paths: list[Path] = []
    for idx in range(total_shards):
        name = (
            "round_1_context_bundle.txt"
            if idx == 0
            else f"round_1_context_bundle_part{idx + 1}.txt"
        )
        shard_paths.append(stage_dir / name)

    for idx, s_path in enumerate(shard_paths):
        hdr = [
            f"# TARGET CONTEXT BUNDLE (SHARD {idx + 1} OF {total_shards})",
            f"# Source Root: {current_dir}",
            f"# Total Files: {len(stats)}",
        ]
        if total_shards > 1:
            hdr.append(
                "# Bundle Shards: " + ", ".join(str(p) for p in shard_paths)
            )
        hdr.append("")
        body = shards_body[idx] if idx < len(shards_body) else manifest_lines
        s_path.write_text("\n".join(hdr + body) + "\n", encoding="utf-8")

    return shard_paths


def _format_diff_entry(
    rel_item: str,
    old_dir: Path,
    new_dir: Path,
    old_prefix: str,
    new_prefix: str,
    context_lines: int,
) -> str:
    is_deleted = rel_item.startswith("DELETED:")
    rel = rel_item[len("DELETED:") :] if is_deleted else rel_item
    old_path = old_dir / rel
    new_path = new_dir / rel
    old_exists = old_path.is_file()
    new_exists = (not is_deleted) and new_path.is_file()

    old_lines = (
        old_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        if old_exists
        else []
    )
    new_lines = (
        new_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        if new_exists
        else []
    )

    from_label = f"{old_prefix}/{rel}" if old_exists else "/dev/null"
    to_label = f"{new_prefix}/{rel}" if new_exists else "/dev/null"
    diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=from_label,
            tofile=to_label,
            n=context_lines,
        )
    )
    if diff:
        return "".join(diff)
    if old_exists and not new_exists:
        return f"--- {from_label}\n+++ /dev/null\n@@ -0,0 +0,0 @@\n# DELETED EMPTY FILE: {rel}\n"
    if new_exists and not old_exists:
        return f"--- /dev/null\n+++ {to_label}\n@@ -0,0 +0,0 @@\n# ADDED EMPTY FILE: {rel}\n"
    return ""


def _write_round_diff_bundle(
    stage_dir: Path,
    current_dir: Path,
    prev_round_dir: Path,
    baseline_dir: Path,
    round_num: int,
    summary: str,
    changed_vs_prev: list[str],
    changed_vs_base: list[str],
) -> Path:
    """Write a unified diff bundle for Round 2+ tapered verification pairs with full deletion visibility."""
    diff_path = stage_dir / f"round_{round_num}_diff_bundle.patch"
    sections: list[str] = [
        "# PATCH VERIFICATION BUNDLE [ROUND_2_DIFF]",
        f"# Summary: {summary}",
        f"# Target Directory: {current_dir}",
        f"# Incremental Paths Changed ({len(changed_vs_prev)}): {', '.join(changed_vs_prev) or 'none'}",
        f"# Cumulative Paths Changed vs Baseline ({len(changed_vs_base)}): {', '.join(changed_vs_base) or 'none'}",
        "# Syntax, Unicode, & Anti-Slop Gate: PASS",
        "",
        "## 1. Incremental Delta",
    ]
    for rel_item in sorted(changed_vs_prev):
        rendered = _format_diff_entry(
            rel_item,
            old_dir=prev_round_dir,
            new_dir=current_dir,
            old_prefix="a",
            new_prefix="b",
            context_lines=10,
        )
        if rendered:
            sections.append(rendered)

    if prev_round_dir.resolve() == baseline_dir.resolve():
        sections.extend([
            "",
            "## 2. Cumulative Delta vs Baseline",
            "# Identical to Incremental Delta on Round 1 (omitted to prevent duplicate token load).",
        ])
    else:
        sections.extend(["", "## 2. Cumulative Delta vs Baseline"])
        for rel_item in sorted(changed_vs_base):
            rendered = _format_diff_entry(
                rel_item,
                old_dir=baseline_dir,
                new_dir=current_dir,
                old_prefix="baseline",
                new_prefix="current",
                context_lines=6,
            )
            if rendered:
                sections.append(rendered)

    diff_path.write_text("\n".join(sections) + "\n", encoding="utf-8")
    return diff_path
