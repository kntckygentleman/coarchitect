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
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import sys
from typing import Any

_ITER_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _ITER_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _ITER_SCRIPTS_DIR)

from iterate_stage_common import (  # noqa: E402, F401
    ALL_WORKSPACE_NAMES,
    ECOSYSTEM_ROOT,
    HIDDEN_UNICODE_RE,
    IGNORE_NAMES,
    MAX_BUNDLE_SHARD_CHARS,
    MAX_BUNDLE_SHARD_LINES,
    MAX_BUNDLE_SHARDS,
    SHARED_ECOSYSTEM_REL_PATHS,
    _detect_workspace_anchor,
    _format_diff_entry,
    _sync_shared_ecosystem_files_in_stage,
    _write_context_bundles,
    _write_round_diff_bundle,
    audit_staged_markdown,
    audit_staged_tree,
    collect_tree_stats,
    copy_filtered_tree,
    lint_markdown_slop,
    provenance_gate,
    set_facade_globals,
    sha256_file,
)
from audit.verifier_receipts import (  # noqa: E402
    PASS_VERDICTS,
    resolve_conversation_transcript,
    verify_verifier_claim,
)
from kernel.model_slots import _load_model_registry  # noqa: E402
from iterate_stage_apply import (  # noqa: E402, F401
    _atomic_copy_file,
    _is_manifest_origin_target,
    _match_shared_ecosystem_rel,
    _resolve_apply_destination,
    _resolve_fanout_destinations,
    _resolve_promotion_state_dir,
    cmd_apply,
)

set_facade_globals(globals())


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
    baseline_attest = provenance_gate.compute_tree_attestation(current_dir)
    target_baseline_hashes: dict[str, str | None] = {}
    for rel in baseline_stats:
        p_dst = _resolve_apply_destination(rel, sources_meta, "origin")
        f_dsts = _resolve_fanout_destinations(rel, p_dst, sources_meta, {}, "origin")
        for d_path in [p_dst, *f_dsts]:
            d_abs = os.path.abspath(str(d_path))
            if d_abs not in target_baseline_hashes:
                target_baseline_hashes[d_abs] = provenance_gate.sha256_file(d_path)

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
        "baseline_tree_sha256": baseline_attest["tree_sha256"],
        "baseline_hashes": {rel: info["sha256"] for rel, info in baseline_stats.items()},
        "target_baseline_hashes": target_baseline_hashes,
        "vsa_receipt": None,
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


def _resolve_active_audit_shards(manifest: dict[str, Any], prev_round_num: int) -> list[str]:
    if prev_round_num == 0:
        shards = manifest.get("round_1_context_bundle_paths") or []
        if shards:
            return [str(p) for p in shards if str(p).strip()]
        primary = str(manifest.get("round_1_context_bundle_path") or "").strip()
        return [primary] if primary else []
    diff_p = str(manifest.get("latest_diff_bundle_path") or "").strip()
    return [diff_p] if diff_p else []


def _normalize_critic_receipt_entries(
    verify_receipts_arg: str | None, critic_conv_ids: list[str]
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    if verify_receipts_arg and verify_receipts_arg != "auto":
        src_p = Path(verify_receipts_arg)
        if not src_p.is_file():
            raise FileNotFoundError(f"--verify-receipts file not found: {src_p}")
        raw = json.loads(src_p.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("seats"), list):
            entries.extend(dict(row) for row in raw["seats"] if isinstance(row, dict))
        elif isinstance(raw, dict):
            for seat, val in raw.items():
                if isinstance(val, dict):
                    entries.append({**val, "seat": str(val.get("seat") or seat)})
                elif isinstance(val, str) and val.strip():
                    s_val = val.strip()
                    key = "transcript_path" if (Path(s_val).is_file() or s_val.endswith(".jsonl")) else "conversation_id"
                    entries.append({"seat": str(seat), "verdict": "NO_CHANGES_REQUIRED", key: s_val})
    for idx, raw_cid in enumerate(critic_conv_ids, start=1):
        txt = raw_cid.strip()
        if not txt:
            continue
        seat_name, cid_val = (p.strip() for p in txt.split("=", 1)) if "=" in txt else (f"critic_{idx}", txt)
        matched = next((e for e in entries if str(e.get("seat") or "") == seat_name), None)
        if matched is not None:
            matched.setdefault("conversation_id", cid_val)
        else:
            entries.append({"seat": seat_name, "verdict": "NO_CHANGES_REQUIRED", "conversation_id": cid_val})
    return entries


def _verify_critic_receipts(
    *,
    stage_dir: Path,
    required_shards: list[str],
    verify_receipts_arg: str | None,
    critic_conv_ids: list[str],
    brain_dir: str | None,
) -> dict[str, Any]:
    entries = _normalize_critic_receipt_entries(verify_receipts_arg, critic_conv_ids)
    per_seat: dict[str, Any] = {}
    unverified_seats: list[str] = []
    brain_root = Path(brain_dir) if brain_dir else None

    for idx, row in enumerate(entries, start=1):
        seat = str(row.get("seat") or f"critic_{idx}").strip()
        verdict = str(row.get("verdict") or "NO_CHANGES_REQUIRED").strip()
        if verdict.lower() not in PASS_VERDICTS:
            per_seat[seat] = {"status": "NON_PASS_VERDICT", "accepted": True, "verdict": verdict, "reasons": []}
            continue
        t_raw = str(row.get("transcript_path") or row.get("transcript") or "").strip()
        t_path: Path | None = Path(t_raw) if t_raw else None
        if t_path is None:
            cid = str(row.get("conversation_id") or "").strip()
            if cid:
                t_path = resolve_conversation_transcript(cid, brain_root=brain_root)
        if not t_path or not t_path.is_file():
            unverified_seats.append(seat)
            per_seat[seat] = {
                "status": "UNVERIFIED_CLAIM", "accepted": False, "verdict": verdict,
                "missing_files": list(required_shards),
                "reasons": [f"Missing transcript for {seat} (cannot verify read_file coverage)"],
            }
            continue
        claim = {
            "verdict": verdict,
            "inspected_files": list(row.get("inspected_files") or []),
            "executed_checks": list(row.get("executed_checks") or []),
        }
        vres = verify_verifier_claim(claim, t_path, required_files=required_shards, workspace_root=str(stage_dir))
        payload = vres.to_dict()
        payload["transcript_path"] = str(t_path)
        per_seat[seat] = payload
        if not vres.accepted:
            unverified_seats.append(seat)

    return {
        "checked": len(entries), "required_shards": list(required_shards),
        "unverified_seats": unverified_seats, "all_verified": not unverified_seats, "per_seat": per_seat,
    }


def _resolve_workspace_root_for_registry(manifest: dict[str, Any]) -> str | None:
    for src in manifest.get("sources") or []:
        if isinstance(src, dict) and src.get("workspace_root"):
            cand = str(src["workspace_root"])
            if os.path.isdir(cand):
                return cand
    return None


def _build_cross_family_qc_bundle(
    *,
    stage_dir: Path,
    manifest: dict[str, Any],
    test_receipts: list[str] | None = None,
) -> dict[str, Any]:
    current_dir = stage_dir / "current"
    baseline_dir = stage_dir / "rounds" / "round_0_baseline"
    curr_stats = collect_tree_stats(current_dir)
    base_stats = collect_tree_stats(baseline_dir)
    attest = provenance_gate.compute_tree_attestation(current_dir)

    diff_chunks: list[str] = []
    for rel in sorted(set(curr_stats) | set(base_stats)):
        in_c = rel in curr_stats
        in_b = rel in base_stats
        if in_c and in_b and curr_stats[rel]["sha256"] == base_stats[rel]["sha256"]:
            continue
        rendered = _format_diff_entry(
            f"DELETED:{rel}" if not in_c else rel,
            old_dir=baseline_dir,
            new_dir=current_dir,
            old_prefix="baseline",
            new_prefix="current",
            context_lines=4,
        )
        if rendered:
            diff_chunks.append(rendered)

    receipt_blocks: list[str] = []
    for item in test_receipts or []:
        txt = item.strip()
        if not txt:
            continue
        rp = Path(txt)
        if rp.is_file():
            receipt_blocks.append(f"### Test Receipt: {rp.name}\n{rp.read_text(encoding='utf-8', errors='replace').strip()}")
        else:
            receipt_blocks.append(f"- {txt}")

    qc_bundle_path = stage_dir / "cross_family_qc_bundle.patch"
    lines = [
        "# CROSS-FAMILY BLIND QC BUNDLE (COLD DIFF + TEST RECEIPTS ONLY)",
        f"# Tree SHA-256: {attest['tree_sha256']}",
        f"# Changed Paths: {len(diff_chunks)}", "",
        "## 1. Unified Diff vs Baseline",
        *(diff_chunks or ["# No diff vs baseline."]), "",
        "## 2. Test Receipts",
        *(receipt_blocks or ["- No external test receipts attached."]),
    ]
    qc_bundle_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    reg = _load_model_registry(_resolve_workspace_root_for_registry(manifest))
    qc_spec = (reg.get("slots") or {}).get("slot_qc_independent") or {}
    return {
        "slot": "slot_qc_independent",
        "default_model": str(qc_spec.get("default") or "claude-opus-5-5-high"),
        "allowed_models": [str(m) for m in (qc_spec.get("allowed") or ())],
        "pinned_family": str(qc_spec.get("pinned_family") or "claude"),
        "qc_bundle_path": str(qc_bundle_path),
        "cold_prompt": (
            f"Read only {qc_bundle_path}. Audit the unified diff and test receipts cold for "
            "correctness, security, regression, and scope defects. Begin with NO_CHANGES_REQUIRED "
            "if zero hard defects exist."
        ),
    }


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

    prev_round_num = int(manifest.get("current_round", 0))
    active_audit_shards = _resolve_active_audit_shards(manifest, prev_round_num)
    verify_receipts_arg = getattr(args, "verify_receipts", None)
    critic_conv_ids = list(getattr(args, "critic_conv_id", None) or [])
    receipt_verification: dict[str, Any] | None = None
    if verify_receipts_arg is not None or critic_conv_ids:
        receipt_verification = _verify_critic_receipts(
            stage_dir=stage_dir,
            required_shards=active_audit_shards,
            verify_receipts_arg=verify_receipts_arg,
            critic_conv_ids=critic_conv_ids,
            brain_dir=getattr(args, "brain_dir", None),
        )

    next_round = prev_round_num + 1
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

    unverified_seats = list((receipt_verification or {}).get("unverified_seats") or [])
    receipt_gate_failed = bool(unverified_seats)
    zero_delta = len(changed_vs_prev) == 0
    halt_reason: str | None = None
    if receipt_gate_failed:
        converged_now = False
        halt_reason = "UNVERIFIED_CLAIM"
    elif force_continue or hard_defects > 0 or not zero_delta:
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

    vsa_receipt: dict[str, Any] | None = None
    if converged_now:
        attest = provenance_gate.compute_tree_attestation(current_dir)
        vsa_receipt = {
            "approved_tree_sha256": attest["tree_sha256"],
            "approved_round": next_round,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "per_file_sha256": {
                rel: meta["sha256"] for rel, meta in attest.get("files", {}).items()
            },
        }

    qc_metadata: dict[str, Any] | None = None
    if getattr(args, "cross_family_qc", False):
        qc_metadata = _build_cross_family_qc_bundle(
            stage_dir=stage_dir,
            manifest=manifest,
            test_receipts=list(getattr(args, "test_receipt", None) or []),
        )

    round_entry: dict[str, Any] = {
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
    if receipt_verification is not None:
        round_entry["receipt_verification"] = receipt_verification
    if qc_metadata is not None:
        round_entry["cross_family_qc"] = qc_metadata
    manifest["current_round"] = next_round
    manifest["converged"] = converged_now
    manifest["converged_at_round"] = next_round if converged_now else None
    manifest["halt_reason"] = halt_reason
    manifest["vsa_receipt"] = vsa_receipt
    manifest["latest_diff_bundle_path"] = str(diff_bundle_path)
    manifest["rounds"].append(round_entry)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    out_status = "UNVERIFIED_CLAIM" if receipt_gate_failed else ("CONVERGED_HALT" if converged_now else "SNAPSHOT_RECORDED")
    out_payload: dict[str, Any] = {
        "status": out_status,
        "round": next_round,
        "converged": converged_now,
        "halt_remaining_rounds": converged_now,
        "halt_reason": halt_reason,
        "converged_seats": converged_seats,
        "panel_size": panel_size,
        "hard_defects": hard_defects,
        "vsa_receipt_sha256": vsa_receipt["approved_tree_sha256"] if vsa_receipt else None,
        "snapshot_dir": str(round_dir),
        "current_dir": str(current_dir),
        "diff_bundle_path": str(diff_bundle_path),
        "files_changed_vs_prev": sorted(changed_vs_prev),
        "files_changed_vs_baseline": sorted(changed_vs_base),
        "slop_lint": "SKIPPED" if args.skip_slop_lint else "PASS",
    }
    if receipt_verification is not None:
        out_payload["receipt_verification"] = receipt_verification
        out_payload["unverified_seats"] = unverified_seats
    if qc_metadata is not None:
        out_payload["cross_family_qc"] = qc_metadata
    print(json.dumps(out_payload, indent=2))
    if receipt_gate_failed:
        sys.exit(1)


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
        manifest["vsa_receipt"] = None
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
    out_b: dict[str, Any] = {
        "stage_dir": str(stage_dir),
        "current_round": cur_round,
        "next_audit_round": cur_round + 1,
        "converged": bool(manifest.get("converged", False)),
        "active_mode": active_mode,
        "active_bundle_paths": active_paths,
        "round_1_context_bundle_paths": bundle_paths,
        "latest_diff_bundle_path": diff_path,
    }
    if getattr(args, "cross_family_qc", False):
        out_b["cross_family_qc"] = _build_cross_family_qc_bundle(
            stage_dir=stage_dir,
            manifest=manifest,
            test_receipts=list(getattr(args, "test_receipt", None) or []),
        )
    print(json.dumps(out_b, indent=2))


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
    p_snap.add_argument("--verify-receipts", nargs="?", const="auto", default=None, help="Verify critic NO_CHANGES_REQUIRED claims against transcript JSONL (panel JSON, seat->path/id map, or 'auto' with --critic-conv-id).")
    p_snap.add_argument("--critic-conv-id", action="append", default=[], help="Repeatable '<seat>=<conv_id>' or '<conv_id>' auto-resolved from ~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl.")
    p_snap.add_argument("--brain-dir", default=None, help="Optional override for ~/.gemini/antigravity/brain when resolving critic transcripts.")
    p_snap.add_argument("--cross-family-qc", action="store_true", help="Emit cross_family_qc_bundle.patch pinned to slot_qc_independent (Claude Opus/Sonnet 5.5).")
    p_snap.add_argument("--test-receipt", action="append", default=[], help="Repeatable test output file path or summary string embedded into cross_family_qc_bundle.patch.")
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
    p_bundle.add_argument("--cross-family-qc", action="store_true", help="Emit cross_family_qc_bundle.patch pinned to slot_qc_independent (Claude Opus/Sonnet 5.5).")
    p_bundle.add_argument("--test-receipt", action="append", default=[], help="Repeatable test output file path or summary string embedded into cross_family_qc_bundle.patch.")
    p_bundle.set_defaults(func=cmd_bundle)

    p_apply = sub.add_parser("apply", help="Apply modified and deleted staged files to a target directory or origin on explicit user request.")
    p_apply.add_argument("--stage-dir", required=True, help="Staging directory path.")
    p_apply.add_argument("--target", required=True, help="Target root directory, file path, or 'origin'.")
    p_apply.add_argument("--all-files", action="store_true", help="Copy all staged files, not only modified ones.")
    p_apply.add_argument("--dry-run", action="store_true", help="Preview files that would be applied or removed without writing.")
    p_apply.add_argument("--skip-slop-lint", action="store_true", help="Skip human-voice.md prose check during apply (AST/JSON/Unicode checks still run).")
    p_apply.add_argument("--force-unreviewed", action="store_true", help="Allow applying an unconverged or modified staged tree while recording diff digests to audit_log.jsonl.")
    p_apply.add_argument("--force-cas", action="store_true", help="Override touched-file destination CAS mismatch while recording override digests to audit_log.jsonl.")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
