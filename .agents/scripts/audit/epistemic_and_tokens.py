"""Epistemic status remediation, Turn-0 token telemetry, and stale taint pruning."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import json
import os
from pathlib import Path
import re
from typing import Any

from core_hooks import (
    REQUIRED_PERSONA_MARKERS,
    VALID_SEAT_IDENTITY_RE,
    append_locked_audit_entry,
    audit_state_files,
    git_head_short,
    now_local,
    prune_inactive_conv_reads,
    resolve_manifest_path,
    update_epistemic_manifest_atomic,
)
from workspace_hooks import load_workspace_config

from .common import _ws_root, read_all_entries


def cmd_epistemic(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    cfg = load_workspace_config(ws_root)
    tz_name = cfg.get("timezone")
    manifest_path = resolve_manifest_path(ws_root)

    if args.clear_taint or args.ack_incidents or args.drop_reply or args.ack_builds:
        if os.path.isfile(manifest_path):
            def _mutate_epistemic(data: dict[str, Any]) -> None:
                if args.clear_taint:
                    for c_rec in (data.get("conv_reads") or {}).values():
                        if isinstance(c_rec, dict):
                            c_rec["taint_sources"] = []
                            c_rec.pop("taint_inherited", None)
                if args.ack_incidents:
                    for inc in data.get("security_incidents") or []:
                        if isinstance(inc, dict):
                            inc["acknowledged"] = True
                    for c_rec in (data.get("conv_reads") or {}).values():
                        if isinstance(c_rec, dict) and c_rec.get("denial_flagged") and not c_rec.get("denial_acknowledged"):
                            c_rec["denial_acknowledged"] = True
                if args.drop_reply:
                    r_map = data.get("staged_replies") or {}
                    tgt = str(args.drop_reply).strip().upper()
                    for rid, rmeta in r_map.items():
                        if not isinstance(rmeta, dict):
                            continue
                        st = rmeta.get("status")
                        if rid.upper() == tgt and bool(rmeta.get("dropped_in_flight")):
                            rmeta.pop("dropped_in_flight", None)
                            rmeta["dropped_in_flight_acked"] = True
                        elif (tgt == "ALL" and st == "STAGED") or (
                            rid.upper() == tgt and st in ("STAGED", "SENDING", "SEND_UNKNOWN")
                        ):
                            rmeta["status"] = "DROPPED"
                            rmeta.pop("sending_ts", None)
                if args.ack_builds:
                    for c_rec in (data.get("conv_reads") or {}).values():
                        if isinstance(c_rec, dict) and c_rec.get("state_reconciled") is False:
                            c_rec["state_reconciled"] = True

            update_epistemic_manifest_atomic(manifest_path, _mutate_epistemic)
        flags_used = [
            f for f, on in (
                ("--clear-taint", bool(args.clear_taint)),
                ("--ack-incidents", bool(args.ack_incidents)),
                (f"--drop-reply {args.drop_reply}", bool(args.drop_reply)),
                ("--ack-builds", bool(args.ack_builds)),
            ) if on
        ]
        append_locked_audit_entry(
            os.path.join(ws_root, "state", "audit_log.jsonl"),
            {
                "ts": now_local(tz_name).isoformat(timespec="seconds"),
                "conv_id": os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "cli")[:12],
                "step_idx": None,
                "category": "CODE_SYSTEM",
                "tool": "audit_log.py:epistemic",
                "target": manifest_path,
                "summary": f"epistemic mutation ({', '.join(flags_used)})",
                "status": "OK",
                "sha256_before": None,
                "sha256_after": None,
                "bytes_after": None,
                "mutated": True,
                "git_head": git_head_short(ws_root),
            },
            tz_name=tz_name,
        )
        print(
            json.dumps(
                {
                    "status": "OK",
                    "cleared_taint": bool(args.clear_taint),
                    "acked_incidents": bool(args.ack_incidents),
                    "dropped_reply": args.drop_reply,
                    "acked_builds": bool(args.ack_builds),
                }
            )
        )
        return 0

    issues: list[str] = []
    raw_specs = cfg.get("state_files_to_audit") or []
    specs = [
        (
            str(it["label"]),
            os.path.join(ws_root, "state", str(it["label"])),
            int(it.get("max_lines") or 100),
            int(it.get("max_bytes") or 8000),
            int(it["max_stale_days"]) if it.get("max_stale_days") is not None else None,
        )
        for it in raw_specs
        if isinstance(it, dict) and it.get("label")
    ]
    audit_res = audit_state_files(specs, workspace_root=ws_root, tz_name=tz_name)
    if audit_res.get("additionalContext"):
        issues.append(str(audit_res["additionalContext"]))

    sys_p = os.path.join(ws_root, "SYSTEM_PROMPT.md")
    if os.path.isfile(sys_p):
        txt = Path(sys_p).read_text(encoding="utf-8", errors="replace")
        for marker in REQUIRED_PERSONA_MARKERS:
            if marker not in txt:
                issues.append(f"SYSTEM_PROMPT.md missing required marker: {marker}")

    for spec_rel in (
        ".agents/skills/council/references/personas.md",
        ".agents/skills/iterate/references/critic_panels.md",
    ):
        sp = os.path.join(ws_root, *spec_rel.split("/"))
        if os.path.isfile(sp):
            for ln in Path(sp).read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.startswith("# COUNCIL SEAT IDENTITY:") and not VALID_SEAT_IDENTITY_RE.match(ln):
                    issues.append(f"{spec_rel} invalid seat header: {ln}")

    status = "PASS" if not issues else "FAIL"
    print(json.dumps({"status": status, "issues": issues}, indent=2))
    return 0 if status == "PASS" else 1


def cmd_tokens(_args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    cfg = load_workspace_config(ws_root)
    files_to_measure = [
        "SYSTEM_PROMPT.md",
        ".agents/rules/human-voice.md",
        ".agents/rules/state-hydration.md",
        "state/operator_profile.md",
        "state/routing_matrix.md",
        "state/active_sprint.md",
    ]
    breakdown: dict[str, dict[str, int]] = {}
    total_chars = 0
    for rel in files_to_measure:
        p = os.path.join(ws_root, *rel.split("/"))
        if os.path.isfile(p):
            txt = Path(p).read_text(encoding="utf-8", errors="replace")
            chars = len(txt)
            est_tokens = max(1, round(chars / 4))
            breakdown[rel] = {"chars": chars, "est_tokens": est_tokens}
            total_chars += chars

    log_path = os.path.join(ws_root, "state", "audit_log.jsonl")
    entries, _ = read_all_entries(log_path)
    cutoff_7d = (now_local(cfg.get("timezone")) - timedelta(days=7)).isoformat()
    sub_models: Counter[str] = Counter()
    for e in entries:
        if e.get("category") == "SUBAGENT" and str(e.get("ts") or "") >= cutoff_7d:
            m = re.search(r"\[model=([^\]]+)\]", str(e.get("summary") or ""))
            sub_models[m.group(1) if m else "unknown"] += 1

    print(
        json.dumps(
            {
                "architect_name": cfg.get("architect_name", "Bootstrap"),
                "turn_0_total_chars": total_chars,
                "turn_0_est_tokens": round(total_chars / 4),
                "files": breakdown,
                "subagent_dispatches_7d": dict(sub_models),
            },
            indent=2,
        )
    )
    return 0


def cmd_clear_taint(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    manifest_path = resolve_manifest_path(ws_root)
    raw_days = int(args.before_days if args.before_days is not None else 7)
    if raw_days < 1:
        print(json.dumps({"status": "ERROR", "reason": "clear-taint requires --before-days >= 1 (use epistemic --clear-taint for immediate operator clearance)."}))
        return 2
    before_days = raw_days
    cutoff = now_local() - timedelta(days=before_days)
    cleared_count = 0
    pruned_count = 0

    if os.path.isfile(manifest_path):
        def _apply(data: dict[str, Any]) -> None:
            nonlocal cleared_count, pruned_count
            conv_map = data.get("conv_reads")
            if isinstance(conv_map, dict):
                for cmeta in conv_map.values():
                    if not isinstance(cmeta, dict):
                        continue
                    taints = cmeta.get("taint_sources") or []
                    if not taints:
                        continue
                    ref_s = str(cmeta.get("tainted_at") or cmeta.get("updated_at") or "")
                    is_old = False
                    if ref_s:
                        try:
                            from datetime import datetime

                            dt = datetime.fromisoformat(ref_s.replace("Z", "+00:00"))
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=cutoff.tzinfo)
                            is_old = dt < cutoff
                        except ValueError:
                            is_old = False
                    if is_old:
                        kept = [t for t in taints if t == "INJECTION_DETECTED_IN_RESPONSE"]
                        if len(kept) < len(taints):
                            cmeta["taint_sources"] = kept
                            if not kept:
                                cmeta.pop("taint_inherited", None)
                                cmeta.pop("tainted_at", None)
                                cmeta.pop("taint_user_input_sha256", None)
                            cleared_count += 1
            if getattr(args, "prune_conv_reads", False):
                pruned_count = len(prune_inactive_conv_reads(data, inactive_days=14))

        update_epistemic_manifest_atomic(manifest_path, _apply)
    if cleared_count > 0 or pruned_count > 0:
        append_locked_audit_entry(
            os.path.join(ws_root, "state", "audit_log.jsonl"),
            {
                "ts": now_local().isoformat(timespec="seconds"),
                "conv_id": os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "cli")[:12],
                "step_idx": None,
                "category": "CODE_SYSTEM",
                "tool": "audit_log.py:clear-taint",
                "target": manifest_path,
                "summary": f"clear-taint before_days={before_days} cleared={cleared_count} pruned={pruned_count}",
                "status": "OK",
                "sha256_before": None,
                "sha256_after": None,
                "bytes_after": None,
                "mutated": True,
                "git_head": git_head_short(ws_root),
            },
        )

    print(
        json.dumps(
            {
                "status": "OK",
                "before_days": before_days,
                "conversations_cleared": cleared_count,
                "conversations_pruned": pruned_count,
            },
            indent=2,
        )
    )
    return 0
