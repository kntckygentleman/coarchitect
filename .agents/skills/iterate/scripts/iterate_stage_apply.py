#!/usr/bin/env python3
"""Promotion destination resolution and transactional CAS apply logic for /iterate."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

from iterate_stage_common import (  # noqa: E402
    ALL_WORKSPACE_NAMES,
    ECOSYSTEM_ROOT,
    SHARED_ECOSYSTEM_REL_PATHS,
    _detect_workspace_anchor,
    _facade_attr,
    audit_staged_tree,
    collect_tree_stats,
    provenance_gate,
)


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
    eco_root = Path(os.path.abspath(_facade_attr("ECOSYSTEM_ROOT", ECOSYSTEM_ROOT))).resolve()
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
    eco_root = Path(os.path.abspath(_facade_attr("ECOSYSTEM_ROOT", ECOSYSTEM_ROOT))).resolve()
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
            ws_r_found = Path(os.path.abspath(ws_root_str)).resolve()
            ws_roots[ws_r_found.name] = ws_r_found
        if ws_rel is None:
            ws_r_det, ws_rel = _detect_workspace_anchor(src_p, eco_root)
            if ws_r_det is not None:
                ws_roots[ws_r_det.name] = ws_r_det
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
            if ws_prefix in _facade_attr("ALL_WORKSPACE_NAMES", ALL_WORKSPACE_NAMES):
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
    all_ws = _facade_attr("ALL_WORKSPACE_NAMES", ALL_WORKSPACE_NAMES)
    for shared_rel in _facade_attr("SHARED_ECOSYSTEM_REL_PATHS", SHARED_ECOSYSTEM_REL_PATHS):
        for ws in all_ws:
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

    eco_root = Path(_facade_attr("ECOSYSTEM_ROOT", ECOSYSTEM_ROOT)).resolve()
    matched_shared = _match_shared_ecosystem_rel(rel, primary_dst, eco_root)
    if matched_shared:
        for ws in _facade_attr("ALL_WORKSPACE_NAMES", ALL_WORKSPACE_NAMES):
            ws_dir = (eco_root / ws).resolve()
            if not ws_dir.is_dir():
                continue
            p = (ws_dir / matched_shared).resolve()
            if (p.is_file() or p.is_symlink()) and p not in out:
                out.append(p)
    return out


def _resolve_promotion_state_dir(
    stage_dir: Path,
    sources_meta: list[dict[str, Any]],
    target_arg: str,
) -> Path:
    eco_root = Path(os.path.abspath(_facade_attr("ECOSYSTEM_ROOT", ECOSYSTEM_ROOT))).resolve()
    if _is_manifest_origin_target(sources_meta, target_arg):
        hub_state = eco_root / "core-hub" / "state"
        if (eco_root / "core-hub").is_dir():
            return hub_state
        for entry in sources_meta:
            ws_root_str = entry.get("workspace_root")
            if ws_root_str:
                return Path(ws_root_str).resolve() / "state"
        return stage_dir / ".promote_state"
    target_root = Path(target_arg).resolve()
    if (target_root / "state").is_dir():
        return target_root / "state"
    return stage_dir / ".promote_state"


def cmd_apply(args: argparse.Namespace) -> None:
    stage_dir = Path(args.stage_dir).resolve()
    current_dir = stage_dir / "current"
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"
    manifest_path = stage_dir / "manifest.json"

    if not current_dir.exists() or not baseline_dir.exists():
        sys.stderr.write(f"Error: staging directories missing inside {stage_dir}.\n")
        sys.exit(1)

    manifest: dict[str, Any] = {}
    sources_meta: list[dict[str, Any]] = []
    fanout_map: dict[str, list[str]] = {}
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            sources_meta = manifest.get("sources", [])
            fanout_map = manifest.get("fanout_map", {}) or {}
        except Exception:
            manifest = {}
            sources_meta = []
            fanout_map = {}

    violations = audit_staged_tree(current_dir, skip_slop_lint=bool(getattr(args, "skip_slop_lint", False)))
    if violations:
        sys.stderr.write("STAGED TREE INTEGRITY / ANTI-SLOP GATE FAILED ON APPLY:\n")
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        sys.exit(1)

    force_unreviewed = bool(getattr(args, "force_unreviewed", False))
    force_cas = bool(getattr(args, "force_cas", False))
    live_attest = provenance_gate.compute_tree_attestation(current_dir)
    vsa_receipt = manifest.get("vsa_receipt")
    converged = bool(manifest.get("converged", False))
    receipt_ok = (
        converged
        and isinstance(vsa_receipt, dict)
        and vsa_receipt.get("approved_tree_sha256") == live_attest["tree_sha256"]
    )

    if not receipt_ok and not force_unreviewed:
        if not converged:
            sys.stderr.write(
                "CONVERGENCE GATE FAILED: Stage directory has not converged. "
                "Record a converged `snapshot-round` first or pass `--force-unreviewed`.\n"
            )
        else:
            approved_sha = (
                vsa_receipt.get("approved_tree_sha256")
                if isinstance(vsa_receipt, dict)
                else None
            )
            sys.stderr.write(
                "ATTESTATION RECEIPT MISMATCH: Staged tree changed after convergence "
                f"(approved={approved_sha}, current={live_attest['tree_sha256']}). "
                "Re-run `snapshot-round` or pass `--force-unreviewed`.\n"
            )
        sys.exit(2)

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

    promo_state_dir = _resolve_promotion_state_dir(stage_dir, sources_meta, args.target)
    audit_log_path = promo_state_dir / "audit_log.jsonl"

    if not receipt_ok and force_unreviewed and not args.dry_run:
        diff_digests = {
            rel: {
                "before": base_stats.get(rel, {}).get("sha256"),
                "after": curr_stats.get(rel, {}).get("sha256"),
            }
            for rel in sorted(set(to_copy) | set(deleted_rels))
        }
        provenance_gate._log_audit_event(
            audit_log_path,
            category="CODE_SYSTEM",
            tool="iterate_stage:UNREVIEWED_APPLY_OVERRIDE",
            target=str(stage_dir),
            summary=f"UNREVIEWED_APPLY_OVERRIDE ({len(diff_digests)} path(s)): {json.dumps(diff_digests)[:160]}",
            status="OK",
            mutated=True,
            extra={"diff_digests": diff_digests},
        )

    is_origin = _is_manifest_origin_target(sources_meta, args.target)
    target_baseline_map = manifest.get("target_baseline_hashes") or {}

    files_to_write: list[dict[str, Any]] = []
    applied: list[str] = []
    seen_applied: set[Path] = set()
    vault_staging_files: list[str] = []
    expected_baseline_hashes: dict[str, str | None] = {}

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
            applied.append(str(dst_file))
            actual_dst = dst_file.resolve() if dst_file.is_symlink() else dst_file
            files_to_write.append({"src": src_file, "dst": actual_dst})
            if is_origin:
                d_abs = os.path.abspath(str(actual_dst))
                if d_abs in target_baseline_map:
                    expected_baseline_hashes[d_abs] = target_baseline_map[d_abs]
                elif rel in base_stats:
                    expected_baseline_hashes[d_abs] = base_stats[rel]["sha256"]
                else:
                    expected_baseline_hashes[d_abs] = None

    files_to_delete: list[Path | str] = []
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
                removed.append(str(dst_file))
                files_to_delete.append(dst_file)
                if is_origin:
                    d_abs = os.path.abspath(str(dst_file))
                    if d_abs in target_baseline_map:
                        expected_baseline_hashes[d_abs] = target_baseline_map[d_abs]
                    elif rel in base_stats:
                        expected_baseline_hashes[d_abs] = base_stats[rel]["sha256"]

    promotion_id: str | None = None
    if not args.dry_run and (files_to_write or files_to_delete):
        try:
            promo_res = provenance_gate.transactional_promote_tree(
                files_to_write,
                files_to_delete,
                expected_baseline_hashes=expected_baseline_hashes,
                lock_path=promo_state_dir / "locks" / ".global_mutation.lock",
                snapshot_root=promo_state_dir / "locks" / ".promote_tmp",
                force_cas=force_cas,
                audit_log_path=audit_log_path,
            )
            promotion_id = promo_res.get("promotion_id")
        except provenance_gate.BaselineCASConflictError as exc:
            sys.stderr.write(f"DESTINATION CAS CONFLICT: {exc}. Re-stage or pass `--force-cas`.\n")
            sys.exit(2)

    print(json.dumps({
        "status": "DRY_RUN" if args.dry_run else "APPLIED",
        "target": args.target if args.target in ("origin", "manifest") else str(Path(args.target).resolve()),
        "files_count": len(applied),
        "files": applied,
        "removed_count": len(removed),
        "removed_files": removed,
        "vault_staging_files": vault_staging_files,
        "promotion_id": promotion_id,
        "unreviewed_override": bool(not receipt_ok and force_unreviewed),
    }, indent=2))
