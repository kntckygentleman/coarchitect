#!/usr/bin/env python3
"""Isolated Staging & Snapshot Manager for the /iterate Skill.

Enforces the core /iterate invariants:
- Never modifies live workspace files or commits/pushes to GitHub during iteration rounds.
- Mirrors target files/directories into an isolated staging directory (<stage_dir>/current/),
  preserving workspace-relative subpaths when staging scoped directories or files.
- Validates staged .md (human-voice.md anti-slop), .py (ast.parse), .json (json.loads), and
  hidden Unicode invariants before recording numbered snapshots in <stage_dir>/rounds/round_<N>/.
- Tracks additions, modifications, and deletions symmetrically across status, diff, diff bundles,
  and apply, and fans shared ecosystem files out across peer workspaces via resolved path matching.
"""

from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import difflib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any

for _cand_scripts in reversed((
    Path(__file__).resolve().parents[3] / "scripts",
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

        def lint_markdown_slop(target_path: str, text: str) -> str | None:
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
    ".agents/skills/iterate/SKILL.md",
    ".agents/skills/iterate/references/critic_panels.md",
    ".agents/skills/iterate/scripts/iterate_stage.py",
    ".agents/skills/iterate/tests/test_iterate_stage.py",
)

MAX_BUNDLE_SHARD_LINES = 760
MAX_BUNDLE_SHARD_CHARS = 44000
MAX_BUNDLE_SHARDS = 12


def _detect_workspace_anchor(src_path: Path, eco_root: Path) -> tuple[Path | None, str | None]:
    """Return (workspace_root, workspace_rel_posix) if src_path resides inside a workspace."""
    resolved = src_path.resolve()
    eco_resolved = eco_root.resolve()
    for ws in ALL_WORKSPACE_NAMES:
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
    for shared_rel in SHARED_ECOSYSTEM_REL_PATHS:
        canon_src = hub_dir / shared_rel
        if not canon_src.is_file():
            continue
        for ws in ALL_WORKSPACE_NAMES:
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


def cmd_init(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    current_dir = stage_dir / "current"
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"

    if stage_dir.exists() and args.reset:
        shutil.rmtree(stage_dir)

    current_dir.mkdir(parents=True, exist_ok=True)
    baseline_dir.mkdir(parents=True, exist_ok=True)

    sources_meta: list[dict[str, Any]] = []
    multi_source = len(args.source) > 1
    resolved_sources = [Path(s).resolve() for s in args.source]
    eco_root = Path(ECOSYSTEM_ROOT).resolve()
    basename_counts: dict[str, int] = {}
    for sp in resolved_sources:
        basename_counts[sp.name] = basename_counts.get(sp.name, 0) + 1
    used_rels: set[str] = set()

    for src_path in resolved_sources:
        if not src_path.exists():
            sys.stderr.write(f"Error: source path does not exist: {src_path}\n")
            sys.exit(1)
        ws_root, ws_rel = _detect_workspace_anchor(src_path, eco_root)
        rel_to_eco_str: str | None = None
        if multi_source:
            try:
                rel_to_eco_str = src_path.relative_to(eco_root).as_posix()
            except ValueError:
                rel_to_eco_str = None

        if src_path.is_file():
            if multi_source and rel_to_eco_str:
                dest_rel = rel_to_eco_str
            elif not multi_source and ws_rel and ws_rel != ".":
                dest_rel = ws_rel
            else:
                dest_rel = rel_to_eco_str or src_path.name
                if not rel_to_eco_str and (
                    basename_counts.get(src_path.name, 0) > 1 or dest_rel in used_rels
                ):
                    dest_rel = f"{src_path.parent.name}_{src_path.name}"
            used_rels.add(dest_rel)
            copy_filtered_tree(src_path, current_dir / dest_rel)
            copy_filtered_tree(src_path, baseline_dir / dest_rel)
        else:
            if multi_source:
                dest_rel = rel_to_eco_str or src_path.name
            elif ws_rel and ws_rel != ".":
                dest_rel = ws_rel
            else:
                dest_rel = "."
            if dest_rel != ".":
                used_rels.add(dest_rel)
            dest_curr = current_dir / dest_rel if dest_rel != "." else current_dir
            dest_base = baseline_dir / dest_rel if dest_rel != "." else baseline_dir
            copy_filtered_tree(src_path, dest_curr)
            copy_filtered_tree(src_path, dest_base)

        sources_meta.append({
            "source_path": str(src_path),
            "staged_rel": dest_rel,
            "workspace_root": str(ws_root) if ws_root else None,
            "workspace_rel": ws_rel,
        })

    baseline_stats = collect_tree_stats(current_dir)
    bundle_paths = _write_context_bundles(stage_dir, current_dir, baseline_stats)
    primary_bundle = str(bundle_paths[0])
    all_bundles = [str(p) for p in bundle_paths]

    manifest = {
        "initialized_at": datetime.now(timezone.utc).isoformat(),
        "stage_dir": str(stage_dir),
        "current_dir": str(current_dir),
        "round_1_context_bundle_path": primary_bundle,
        "round_1_context_bundle_paths": all_bundles,
        "current_round": 0,
        "converged": False,
        "converged_at_round": None,
        "halt_reason": None,
        "sources": sources_meta,
        "rounds": [
            {
                "round": 0,
                "label": "round_0_baseline",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "summary": "Initial clean baseline mirrored from source.",
                "files_changed_vs_prev": [],
                "files_changed_vs_baseline": [],
                "files": baseline_stats,
            }
        ],
    }
    manifest_path = stage_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "INITIALIZED",
        "stage_dir": str(stage_dir),
        "current_dir": str(current_dir),
        "round_1_context_bundle_path": primary_bundle,
        "round_1_context_bundle_paths": all_bundles,
        "bundle_shard_count": len(all_bundles),
        "file_count": len(baseline_stats),
        "sources": sources_meta,
    }, indent=2))


def _required_supermajority_seats(panel_size: int) -> int:
    """Return required NO_CHANGES_REQUIRED seat count (5/7 full council, 2/3 domain, 2/2 pair)."""
    if panel_size <= 1:
        return 1
    if panel_size in (2, 3):
        return 2
    if panel_size == 7:
        return 5
    return max(1, math.ceil(panel_size * 5 / 7))


def cmd_snapshot_round(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    manifest_path = stage_dir / "manifest.json"
    if not manifest_path.exists():
        sys.stderr.write(f"Error: manifest.json not found in {stage_dir}. Run `init` first.\n")
        sys.exit(1)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    force_continue = bool(getattr(args, "force_continue", False))
    consensus_flag = bool(getattr(args, "consensus_reached", False))
    converged_seats = getattr(args, "converged_seats", None)
    panel_size = getattr(args, "panel_size", None)
    hard_defects = int(getattr(args, "hard_defects", 0) or 0)
    primary_lead_converged = bool(getattr(args, "primary_lead_converged", False))
    if manifest.get("converged") and not force_continue:
        conv_round = manifest.get("converged_at_round")
        reason = manifest.get("halt_reason") or "CONSENSUS_NO_CHANGES"
        sys.stderr.write(
            f"CONVERGENCE CIRCUIT BREAKER ACTIVE: Stage directory already converged at round {conv_round} ({reason}). "
            "Halting remaining iterations automatically. Pass --force-continue only when --force-rounds was explicitly requested.\n"
        )
        sys.exit(2)

    current_dir = stage_dir / "current"
    _sync_shared_ecosystem_files_in_stage(current_dir)

    violations = audit_staged_tree(current_dir, skip_slop_lint=bool(args.skip_slop_lint))
    if violations:
        sys.stderr.write("STAGED TREE INTEGRITY / ANTI-SLOP GATE FAILED:\n")
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        sys.exit(1)

    next_round = int(manifest.get("current_round", 0)) + 1
    round_label = f"round_{next_round}"
    round_dir = stage_dir / "rounds" / round_label
    if round_dir.exists():
        shutil.rmtree(round_dir)
    copy_filtered_tree(current_dir, round_dir)

    curr_stats = collect_tree_stats(current_dir)
    prev_stats = manifest["rounds"][-1]["files"]
    base_stats = manifest["rounds"][0]["files"]

    changed_vs_prev: list[str] = []
    for rel, info in curr_stats.items():
        if rel not in prev_stats or prev_stats[rel]["sha256"] != info["sha256"]:
            changed_vs_prev.append(rel)
    for rel in prev_stats:
        if rel not in curr_stats:
            changed_vs_prev.append(f"DELETED:{rel}")

    changed_vs_base: list[str] = []
    for rel, info in curr_stats.items():
        if rel not in base_stats or base_stats[rel]["sha256"] != info["sha256"]:
            changed_vs_base.append(rel)
    for rel in base_stats:
        if rel not in curr_stats:
            changed_vs_base.append(f"DELETED:{rel}")

    prev_round_label = str(manifest["rounds"][-1]["label"])
    prev_round_dir = stage_dir / "rounds" / prev_round_label
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"
    diff_bundle_path = _write_round_diff_bundle(
        stage_dir=stage_dir,
        current_dir=current_dir,
        prev_round_dir=prev_round_dir,
        baseline_dir=baseline_dir,
        round_num=next_round,
        summary=args.summary,
        changed_vs_prev=sorted(changed_vs_prev),
        changed_vs_base=sorted(changed_vs_base),
    )

    zero_delta = len(changed_vs_prev) == 0
    halt_reason: str | None = None
    if force_continue or hard_defects > 0 or not zero_delta:
        converged_now = False
    elif converged_seats is not None and panel_size is not None and panel_size > 0:
        req_seats = _required_supermajority_seats(panel_size)
        if converged_seats >= req_seats:
            converged_now = True
            halt_reason = f"SUPERMAJORITY_CONSENSUS_{converged_seats}_OF_{panel_size}"
        elif panel_size == 2 and primary_lead_converged and converged_seats >= 1:
            converged_now = True
            halt_reason = f"LEAD_CONSENSUS_{converged_seats}_OF_2"
        else:
            converged_now = False
    else:
        converged_now = bool(consensus_flag or zero_delta)
        if converged_now:
            halt_reason = "PANEL_CONSENSUS_NO_CHANGES" if consensus_flag else "ZERO_ROUND_DELTA"

    round_entry = {
        "round": next_round,
        "label": round_label,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": args.summary,
        "converged": converged_now,
        "halt_reason": halt_reason,
        "converged_seats": converged_seats,
        "panel_size": panel_size,
        "hard_defects": hard_defects,
        "diff_bundle_path": str(diff_bundle_path),
        "files_changed_vs_prev": sorted(changed_vs_prev),
        "files_changed_vs_baseline": sorted(changed_vs_base),
        "files": curr_stats,
    }
    manifest["current_round"] = next_round
    manifest["converged"] = converged_now
    manifest["converged_at_round"] = next_round if converged_now else None
    manifest["halt_reason"] = halt_reason
    manifest["latest_diff_bundle_path"] = str(diff_bundle_path)
    manifest["rounds"].append(round_entry)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "status": "CONVERGED_HALT" if converged_now else "SNAPSHOT_RECORDED",
        "round": next_round,
        "converged": converged_now,
        "halt_remaining_rounds": converged_now,
        "halt_reason": halt_reason,
        "converged_seats": converged_seats,
        "panel_size": panel_size,
        "hard_defects": hard_defects,
        "snapshot_dir": str(round_dir),
        "current_dir": str(current_dir),
        "diff_bundle_path": str(diff_bundle_path),
        "files_changed_vs_prev": sorted(changed_vs_prev),
        "files_changed_vs_baseline": sorted(changed_vs_base),
        "slop_lint": "SKIPPED" if args.skip_slop_lint else "PASS",
    }, indent=2))


def cmd_status(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    manifest_path = stage_dir / "manifest.json"
    if not manifest_path.exists():
        sys.stderr.write(f"Error: manifest.json not found in {stage_dir}.\n")
        sys.exit(1)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if getattr(args, "reopen", False) and manifest.get("converged"):
        manifest["converged"] = False
        manifest["converged_at_round"] = None
        manifest["halt_reason"] = None
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    current_dir = stage_dir / "current"
    curr_stats = collect_tree_stats(current_dir)
    base_stats = manifest["rounds"][0]["files"]

    modified: list[dict[str, Any]] = []
    for rel, info in sorted(curr_stats.items()):
        base_info = base_stats.get(rel)
        if not base_info or base_info["sha256"] != info["sha256"]:
            base_tokens = base_info["est_tokens"] if base_info else 0
            modified.append({
                "file": rel,
                "status": "ADDED" if base_info is None else "MODIFIED",
                "staged_path": str(current_dir / rel),
                "lines": info["lines"],
                "est_tokens": info["est_tokens"],
                "token_delta_vs_baseline": info["est_tokens"] - base_tokens,
            })
    for rel in sorted(set(base_stats.keys()) - set(curr_stats.keys())):
        base_info = base_stats[rel]
        modified.append({
            "file": f"DELETED:{rel}",
            "status": "DELETED",
            "staged_path": None,
            "lines": 0,
            "est_tokens": 0,
            "token_delta_vs_baseline": -base_info["est_tokens"],
        })

    rounds_summary = [
        {
            "round": r["round"],
            "label": r["label"],
            "timestamp": r["timestamp"],
            "summary": r["summary"],
            "converged": bool(r.get("converged", False)),
            "halt_reason": r.get("halt_reason"),
            "converged_seats": r.get("converged_seats"),
            "panel_size": r.get("panel_size"),
            "hard_defects": r.get("hard_defects", 0),
            "files_changed_vs_prev": r.get("files_changed_vs_prev", []),
            "files_changed_vs_baseline": r.get("files_changed_vs_baseline", []),
        }
        for r in manifest.get("rounds", [])
    ]

    bundle_paths = manifest.get("round_1_context_bundle_paths") or (
        [manifest["round_1_context_bundle_path"]]
        if manifest.get("round_1_context_bundle_path")
        else []
    )
    print(json.dumps({
        "stage_dir": str(stage_dir),
        "current_dir": str(current_dir),
        "current_round": manifest.get("current_round", 0),
        "converged": bool(manifest.get("converged", False)),
        "converged_at_round": manifest.get("converged_at_round"),
        "halt_reason": manifest.get("halt_reason"),
        "round_1_context_bundle_path": manifest.get("round_1_context_bundle_path"),
        "round_1_context_bundle_paths": bundle_paths,
        "latest_diff_bundle_path": manifest.get("latest_diff_bundle_path"),
        "sources": manifest.get("sources", []),
        "modified_files_vs_baseline": modified,
        "rounds": rounds_summary,
    }, indent=2))
    if getattr(args, "require_unconverged", False) and manifest.get("converged"):
        sys.stderr.write(
            f"CONVERGENCE CIRCUIT BREAKER ACTIVE: Stage directory converged at round "
            f"{manifest.get('converged_at_round')} ({manifest.get('halt_reason')}). "
            "Stop early and do not dispatch additional critic rounds unless --force-rounds was explicitly requested "
            "(pass --reopen only when the operator supplied a new scope change).\n"
        )
        sys.exit(2)


def cmd_bundle(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    manifest_path = stage_dir / "manifest.json"
    if not manifest_path.exists():
        sys.stderr.write(f"Error: manifest.json not found in {stage_dir}.\n")
        sys.exit(1)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    cur_round = int(manifest.get("current_round", 0))
    bundle_paths = manifest.get("round_1_context_bundle_paths") or (
        [manifest["round_1_context_bundle_path"]]
        if manifest.get("round_1_context_bundle_path")
        else []
    )
    diff_path = manifest.get("latest_diff_bundle_path")
    active_mode = "ROUND_1_CONTEXT" if cur_round == 0 else "ROUND_2_DIFF"
    active_paths = bundle_paths if cur_round == 0 else ([diff_path] if diff_path else bundle_paths)
    print(json.dumps({
        "stage_dir": str(stage_dir),
        "current_round": cur_round,
        "next_audit_round": cur_round + 1,
        "converged": bool(manifest.get("converged", False)),
        "active_mode": active_mode,
        "active_bundle_paths": active_paths,
        "round_1_context_bundle_paths": bundle_paths,
        "latest_diff_bundle_path": diff_path,
    }, indent=2))


def cmd_diff(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    current_dir = stage_dir / "current"
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"
    if not baseline_dir.exists():
        sys.stderr.write("Error: round_0_baseline not found.\n")
        sys.exit(1)

    curr_stats = collect_tree_stats(current_dir)
    base_stats = collect_tree_stats(baseline_dir)
    all_rels = sorted(set(curr_stats) | set(base_stats))
    for rel in all_rels:
        in_curr = rel in curr_stats
        in_base = rel in base_stats
        if in_curr and in_base and curr_stats[rel]["sha256"] == base_stats[rel]["sha256"]:
            continue
        rel_item = f"DELETED:{rel}" if not in_curr else rel
        rendered = _format_diff_entry(
            rel_item,
            old_dir=baseline_dir,
            new_dir=current_dir,
            old_prefix="baseline",
            new_prefix="staged",
            context_lines=3,
        )
        if rendered:
            sys.stdout.write(rendered)


def _atomic_copy_file(src_file: Path, dst_file: Path) -> None:
    actual_dst = dst_file.resolve() if dst_file.is_symlink() else dst_file
    actual_dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".iter_apply_", dir=str(actual_dst.parent))
    try:
        with src_file.open("rb") as sf, os.fdopen(fd, "wb") as df:
            shutil.copyfileobj(sf, df)
            df.flush()
            os.fsync(df.fileno())
        shutil.copymode(src_file, tmp_path)
        os.replace(tmp_path, actual_dst)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _is_manifest_origin_target(
    sources_meta: list[dict[str, Any]],
    target_arg: str,
) -> bool:
    if target_arg in ("origin", "manifest"):
        return True
    target_root = Path(os.path.abspath(target_arg)).resolve()
    eco_root = Path(os.path.abspath(ECOSYSTEM_ROOT)).resolve()
    known_roots: set[Path] = {eco_root}
    for entry in sources_meta:
        src_p = Path(os.path.abspath(entry["source_path"])).resolve()
        known_roots.add(src_p)
        ws_root_str = entry.get("workspace_root")
        if ws_root_str:
            known_roots.add(Path(ws_root_str).resolve())
        else:
            ws_r, _ = _detect_workspace_anchor(src_p, eco_root)
            if ws_r is not None:
                known_roots.add(ws_r)
    return bool(sources_meta and target_root in known_roots)


def _resolve_apply_destination(
    rel: str,
    sources_meta: list[dict[str, Any]],
    target_arg: str,
) -> Path:
    """Resolve a staged relative path back to its origin source_path or external target directory."""
    eco_root = Path(os.path.abspath(ECOSYSTEM_ROOT)).resolve()
    exact_map: dict[str, Path] = {}
    prefix_map: list[tuple[str, Path]] = []
    ws_roots: dict[str, Path] = {}
    root_source: Path | None = None
    root_ws_rel: str | None = None

    for entry in sources_meta:
        src_p = Path(os.path.abspath(entry["source_path"]))
        s_rel = str(entry["staged_rel"])
        ws_rel = entry.get("workspace_rel")
        ws_root_str = entry.get("workspace_root")
        if ws_root_str:
            ws_r = Path(os.path.abspath(ws_root_str)).resolve()
            ws_roots[ws_r.name] = ws_r
        if ws_rel is None:
            ws_r, ws_rel = _detect_workspace_anchor(src_p, eco_root)
            if ws_r is not None:
                ws_roots[ws_r.name] = ws_r
        if s_rel == ".":
            root_source = src_p
            root_ws_rel = ws_rel
        elif src_p.is_file() or src_p.is_symlink():
            exact_map[s_rel] = src_p
        else:
            prefix_map.append((s_rel, src_p))

    if _is_manifest_origin_target(sources_meta, target_arg):
        if rel in exact_map:
            return exact_map[rel]
        for s_rel, src_p in prefix_map:
            if rel == s_rel:
                return src_p
            if rel.startswith(s_rel + "/"):
                return src_p / rel[len(s_rel) + 1 :]
        if "/" in rel:
            ws_prefix, sub_rel = rel.split("/", 1)
            if ws_prefix in ws_roots:
                return ws_roots[ws_prefix] / sub_rel
            if ws_prefix in ALL_WORKSPACE_NAMES:
                return eco_root / rel
        if root_source is not None:
            return root_source / rel

    target_root = Path(target_arg).resolve()
    if target_root.exists() and target_root.is_file():
        return target_root
    if len(sources_meta) == 1 and Path(sources_meta[0]["source_path"]).is_file():
        if target_root.suffix and not target_root.is_dir():
            return target_root

    target_posix = target_root.as_posix()
    for s_rel, _ in prefix_map:
        if s_rel != "." and target_posix.endswith("/" + s_rel):
            if rel == s_rel:
                return target_root
            if rel.startswith(s_rel + "/"):
                return target_root / rel[len(s_rel) + 1 :]

    if (
        root_source is not None
        and root_ws_rel
        and root_ws_rel != "."
        and not target_posix.endswith("/" + root_ws_rel)
        and target_root.name != root_source.name
    ):
        return target_root / root_ws_rel / rel

    return target_root / rel


def _match_shared_ecosystem_rel(rel: str, primary_dst: Path, eco_root: Path) -> str | None:
    """Return canonical shared relative path ONLY if primary_dst resides in ALL_WORKSPACE_NAMES."""
    resolved_dst = primary_dst.resolve()
    for shared_rel in SHARED_ECOSYSTEM_REL_PATHS:
        for ws in ALL_WORKSPACE_NAMES:
            cand = (eco_root / ws / shared_rel).resolve()
            if resolved_dst == cand:
                return shared_rel
        if rel == shared_rel and not resolved_dst.is_relative_to(eco_root):
            return shared_rel
    return None


def _resolve_fanout_destinations(
    rel: str,
    primary_dst: Path,
    sources_meta: list[dict[str, Any]],
    fanout_map: dict[str, list[str]],
    target_arg: str,
) -> list[Path]:
    if not _is_manifest_origin_target(sources_meta, target_arg):
        return []
    out: list[Path] = []
    for dst_str in fanout_map.get(rel) or []:
        p = Path(dst_str).resolve()
        if p not in out:
            out.append(p)
    for entry in sources_meta:
        s_rel = str(entry.get("staged_rel") or "")
        ft_list = entry.get("fanout_targets") or []
        if not isinstance(ft_list, list) or not ft_list:
            continue
        if s_rel == ".":
            for ft in ft_list:
                p = (Path(str(ft)).resolve() / rel).resolve()
                if p not in out:
                    out.append(p)
        elif rel == s_rel:
            for ft in ft_list:
                p = Path(str(ft)).resolve()
                if p not in out:
                    out.append(p)
        elif rel.startswith(s_rel + "/"):
            sub_rel = rel[len(s_rel) + 1 :]
            for ft in ft_list:
                p = (Path(str(ft)).resolve() / sub_rel).resolve()
                if p not in out:
                    out.append(p)

    eco_root = Path(ECOSYSTEM_ROOT).resolve()
    matched_shared = _match_shared_ecosystem_rel(rel, primary_dst, eco_root)
    if matched_shared:
        for ws in ALL_WORKSPACE_NAMES:
            ws_dir = (eco_root / ws).resolve()
            if not ws_dir.is_dir():
                continue
            p = (ws_dir / matched_shared).resolve()
            if (p.is_file() or p.is_symlink()) and p not in out:
                out.append(p)
    return out


def cmd_apply(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    current_dir = stage_dir / "current"
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"
    manifest_path = stage_dir / "manifest.json"

    if not current_dir.exists() or not baseline_dir.exists():
        sys.stderr.write(f"Error: staging directories missing inside {stage_dir}.\n")
        sys.exit(1)

    sources_meta: list[dict[str, Any]] = []
    fanout_map: dict[str, list[str]] = {}
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            sources_meta = manifest.get("sources", [])
            fanout_map = manifest.get("fanout_map", {}) or {}
        except Exception:
            sources_meta = []
            fanout_map = {}

    violations = audit_staged_tree(current_dir, skip_slop_lint=bool(getattr(args, "skip_slop_lint", False)))
    if violations:
        sys.stderr.write("STAGED TREE INTEGRITY / ANTI-SLOP GATE FAILED ON APPLY:\n")
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        sys.exit(1)

    curr_stats = collect_tree_stats(current_dir)
    base_stats = collect_tree_stats(baseline_dir)

    to_copy: list[str] = []
    for rel, info in curr_stats.items():
        if args.all_files or rel not in base_stats or base_stats[rel]["sha256"] != info["sha256"]:
            to_copy.append(rel)

    deleted_rels = [
        rel
        for rel in sorted(set(base_stats.keys()) - set(curr_stats.keys()))
        if not (rel == "vault_staging" or rel.startswith("vault_staging/"))
    ]

    applied: list[str] = []
    seen_applied: set[Path] = set()
    vault_staging_files: list[str] = []
    for rel in sorted(to_copy, key=lambda r: (0 if r.startswith("core-hub/") else 1, r)):
        if rel == "vault_staging" or rel.startswith("vault_staging/"):
            vault_staging_files.append(rel)
            continue
        src_file = current_dir / rel
        primary_dst = _resolve_apply_destination(rel, sources_meta, args.target)
        fanout_dsts = _resolve_fanout_destinations(rel, primary_dst, sources_meta, fanout_map, args.target)
        for dst_file in [primary_dst, *[p for p in fanout_dsts if p != primary_dst]]:
            resolved_dst = dst_file.resolve()
            if resolved_dst in seen_applied:
                continue
            seen_applied.add(resolved_dst)
            if not args.dry_run:
                _atomic_copy_file(src_file, dst_file)
            applied.append(str(dst_file))

    removed: list[str] = []
    seen_removed: set[Path] = set()
    for rel in deleted_rels:
        primary_dst = _resolve_apply_destination(rel, sources_meta, args.target)
        fanout_dsts = _resolve_fanout_destinations(rel, primary_dst, sources_meta, fanout_map, args.target)
        for dst_file in [primary_dst, *[p for p in fanout_dsts if p != primary_dst]]:
            resolved_dst = dst_file.resolve()
            if resolved_dst in seen_removed:
                continue
            seen_removed.add(resolved_dst)
            if dst_file.is_file() or dst_file.is_symlink():
                if not args.dry_run:
                    dst_file.unlink()
                removed.append(str(dst_file))

    print(json.dumps({
        "status": "DRY_RUN" if args.dry_run else "APPLIED",
        "target": args.target if args.target in ("origin", "manifest") else str(Path(args.target).resolve()),
        "files_count": len(applied),
        "files": applied,
        "removed_count": len(removed),
        "removed_files": removed,
        "vault_staging_files": vault_staging_files,
    }, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Isolated staging & round snapshot manager for /iterate."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize staging sandbox from source file(s) or folder(s).")
    p_init.add_argument("--stage-dir", required=True, help="Staging directory path (e.g., <artifact_dir>/scratch/iterate_stage).")
    p_init.add_argument("--source", action="append", required=True, help="Source file or directory to mirror (repeatable).")
    p_init.add_argument("--reset", action="store_true", help="Wipe existing stage-dir before initializing.")
    p_init.set_defaults(func=cmd_init)

    p_snap = sub.add_parser("snapshot-round", help="Validate integrity/anti-slop gates and snapshot current staged files as Round N.")
    p_snap.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_snap.add_argument("--summary", required=True, help="One-line summary of changes staged in this round.")
    p_snap.add_argument("--consensus-reached", action="store_true", help="Mark critic panel consensus (NO_CHANGES_REQUIRED) when zero files changed.")
    p_snap.add_argument("--converged-seats", type=int, default=None, help="Count of critic seats returning NO_CHANGES_REQUIRED.")
    p_snap.add_argument("--panel-size", type=int, default=None, help="Total critic seats dispatched in this round (7, 3, or 2).")
    p_snap.add_argument("--hard-defects", type=int, default=0, help="Count of verifiable correctness, security, test, or anti-slop defects raised (>0 vetoes convergence).")
    p_snap.add_argument("--primary-lead-converged", action="store_true", help="For 2-seat [ROUND_2_DIFF] pairs, marks that the 1.0x primary lead returned NO_CHANGES_REQUIRED.")
    p_snap.add_argument("--force-continue", action="store_true", help="Override convergence circuit breaker only when operator explicitly passed --force-rounds.")
    p_snap.add_argument("--skip-slop-lint", action="store_true", help="Skip human-voice.md prose check on staged .md files (AST/JSON/Unicode checks still run).")
    p_snap.set_defaults(func=cmd_snapshot_round)

    p_stat = sub.add_parser("status", help="Show current round, modified/deleted files vs baseline, and round history.")
    p_stat.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_stat.add_argument("--require-unconverged", action="store_true", help="Exit with code 2 if the stage directory has already converged.")
    p_stat.add_argument("--reopen", action="store_true", help="Clear convergence lock when operator introduces a new scope change on an existing stage tree.")
    p_stat.set_defaults(func=cmd_status)

    p_diff = sub.add_parser("diff", help="Print unified diff (including additions and deletions) between baseline and current staged files.")
    p_diff.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_diff.set_defaults(func=cmd_diff)

    p_bundle = sub.add_parser("bundle", help="Print active context shard paths (Round 1) or unified diff bundle path (Round 2+).")
    p_bundle.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_bundle.set_defaults(func=cmd_bundle)

    p_apply = sub.add_parser("apply", help="Apply modified and deleted staged files to a target directory or origin on explicit user request.")
    p_apply.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_apply.add_argument("--target", required=True, help="Target root directory, file path, or 'origin'.")
    p_apply.add_argument("--all-files", action="store_true", help="Copy all staged files, not only modified ones.")
    p_apply.add_argument("--dry-run", action="store_true", help="Preview files that would be applied or removed without writing.")
    p_apply.add_argument("--skip-slop-lint", action="store_true", help="Skip human-voice.md prose check during apply (AST/JSON/Unicode checks still run).")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
