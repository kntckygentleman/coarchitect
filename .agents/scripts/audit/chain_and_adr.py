"""SHA-256 hash chain verification, query/summary/changelog, and atomic ADR rotation."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import timedelta
import json
import os
import re
from typing import Any

from core_hooks import (
    GENESIS_HASH,
    append_locked_audit_entry,
    compute_entry_hash,
    exclusive_file_lock,
    file_sha256_and_size,
    git_head_short,
    lint_markdown_slop,
    lint_security_payload,
    now_local,
)
from workspace_hooks import load_workspace_config

from .common import _ws_root, read_all_entries


def _verify_single_log(log_path: str, label: str = "workspace") -> dict[str, Any]:
    entries, errors = read_all_entries(log_path)
    if errors:
        return {"workspace": label, "status": "FAIL", "parse_errors": errors}
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        actual_prev = entry.get("prev_hash")
        recorded_hash = entry.get("hash") or entry.get("entry_hash")
        if idx == 1 and entry.get("rotated_checkpoint") is True and actual_prev and actual_prev != GENESIS_HASH:
            expected_prev = str(actual_prev)
        core = {k: v for k, v in entry.items() if k not in ("hash", "entry_hash")}
        recomputed = compute_entry_hash(core)
        if actual_prev != expected_prev:
            return {
                "workspace": label,
                "status": "FAIL",
                "entry_index": idx,
                "reason": "prev_hash chain break",
                "expected_prev": expected_prev[:16],
                "actual_prev": str(actual_prev)[:16],
            }
        if recorded_hash != recomputed:
            return {
                "workspace": label,
                "status": "FAIL",
                "entry_index": idx,
                "reason": "entry_hash tamper/mismatch",
                "recorded": str(recorded_hash)[:16],
                "recomputed": recomputed[:16],
            }
        expected_prev = str(recorded_hash)
    return {
        "workspace": label,
        "status": "OK",
        "verified_entries": len(entries),
        "head_hash": expected_prev[:16] if entries else "GENESIS",
    }


def cmd_verify(_args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    log_path = os.path.join(ws_root, "state", "audit_log.jsonl")
    rep = _verify_single_log(log_path, os.path.basename(ws_root.rstrip("/")) or "coarchitect")
    print(json.dumps(rep, indent=2))
    return 0 if rep["status"] == "OK" else 1


def cmd_summary(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    cfg = load_workspace_config(ws_root)
    cutoff = (now_local(cfg.get("timezone")) - timedelta(days=args.days)).isoformat()
    log_path = os.path.join(ws_root, "state", "audit_log.jsonl")
    entries, _ = read_all_entries(log_path)
    window = [e for e in entries if str(e.get("ts") or "") >= cutoff]
    cats = Counter(str(e.get("category") or "UNKNOWN") for e in window)
    mutated_files = sorted(
        {
            str(e.get("target") or "")
            for e in window
            if e.get("mutated") is True and e.get("category") in ("CODE_SYSTEM", "STATE_CACHE")
        }
    )
    print(
        json.dumps(
            {
                "window_days": args.days,
                "total_events": len(window),
                "by_category": dict(cats),
                "mutated_targets": mutated_files,
            },
            indent=2,
        )
    )
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    log_path = os.path.join(ws_root, "state", "audit_log.jsonl")
    entries, _ = read_all_entries(log_path)
    filtered: list[dict[str, Any]] = []
    for e in entries:
        cat = str(e.get("category") or "")
        if not args.include_reads and cat in ("READ_QUERY", "ARTIFACT_STAGE") and not e.get("mutated"):
            continue
        if args.category and cat.upper() != args.category.upper():
            continue
        filtered.append(e)
    for rec in filtered[-args.limit :]:
        print(json.dumps(rec, ensure_ascii=False))
    return 0


def cmd_changelog(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    log_path = os.path.join(ws_root, "state", "audit_log.jsonl")
    entries, _ = read_all_entries(log_path)
    by_day: dict[str, list[str]] = defaultdict(list)
    for e in entries:
        cat = str(e.get("category") or "")
        if cat not in ("CODE_SYSTEM", "ADR_DECISION") and not e.get("mutated"):
            continue
        day = str(e.get("ts") or "")[:10] or "unknown"
        tgt = os.path.basename(str(e.get("target") or ""))
        summ = str(e.get("summary") or "")
        line = f"- `{tgt}`: {summ}"
        if line not in by_day[day]:
            by_day[day].append(line)
    days_sorted = sorted(by_day.keys(), reverse=True)[: args.days]
    if not days_sorted:
        print("# Workspace Provenance Changelog\n\nNo recorded mutations yet.")
        return 0
    lines = ["# Workspace Provenance Changelog", ""]
    for d in days_sorted:
        lines.append(f"## {d}")
        lines.extend(by_day[d])
        lines.append("")
    print("\n".join(lines).rstrip())
    return 0


def cmd_record_adr(args: argparse.Namespace) -> int:
    import sys

    ws_root = _ws_root()
    cfg = load_workspace_config(ws_root)
    tz_name = cfg.get("timezone")
    today_iso = now_local(tz_name).date().isoformat()
    adr_path = os.path.join(ws_root, "state", "archive_decisions.md")
    decision_txt = str(getattr(args, "decision", "") or getattr(args, "summary", "") or "").strip()
    context_txt = str(getattr(args, "context", "") or "").strip()
    conseq_txt = str(getattr(args, "consequences", "") or getattr(args, "consequence", "") or "").strip()
    combined_text = f"{args.title}\n{context_txt}\n{decision_txt}\n{conseq_txt}"
    sec_err = lint_security_payload("archive_decisions.md", combined_text, check_stored_injection=True)
    if sec_err:
        sys.stderr.write(f"{sec_err}\n")
        return 1
    slop_err = lint_markdown_slop("archive_decisions.md", combined_text)
    if slop_err:
        sys.stderr.write(f"{slop_err}\n")
        return 1

    os.makedirs(os.path.dirname(adr_path), exist_ok=True)
    lock_path = f"{adr_path}.lock"
    with open(lock_path, "a+", encoding="utf-8") as lf:
        with exclusive_file_lock(lf):
            existing = ""
            if os.path.isfile(adr_path):
                with open(adr_path, "r", encoding="utf-8") as af:
                    existing = af.read()
            ov_path = os.path.join(os.path.dirname(adr_path), "archive", "decisions_overflow.md")
            ov_text = ""
            if os.path.isfile(ov_path):
                with open(ov_path, "a+", encoding="utf-8") as ovf:
                    with exclusive_file_lock(ovf):
                        ovf.seek(0)
                        ov_text = ovf.read()
            nums = [int(m) for m in re.findall(r"^- `ADR-(\d+)`", existing + "\n" + ov_text, re.MULTILINE)]
            next_num = (max(nums) + 1) if nums else 1
            adr_id = f"ADR-{next_num:04d}"
            sha_before, _ = file_sha256_and_size(adr_path)
            if not existing.strip():
                existing = (
                    "# ARCHITECTURAL DECISION RECORDS (COMPACT INDEX)\n"
                    f"**Last Updated:** {today_iso} | **Line Cap:** 150\n\n"
                )
            else:
                existing = re.sub(
                    r"(\*\*Last Updated:\*\*\s*)\d{4}-\d{2}-\d{2}",
                    rf"\g<1>{today_iso}",
                    existing,
                    count=1,
                )
            header_lines: list[str] = []
            entry_blocks: list[list[str]] = []
            footer_lines: list[str] = []
            saw_blank_after_entry = False
            for ln in existing.splitlines():
                if ln.startswith("- `ADR-"):
                    if footer_lines:
                        entry_blocks[-1].extend(footer_lines)
                        footer_lines = []
                    saw_blank_after_entry = False
                    entry_blocks.append([ln])
                elif not entry_blocks:
                    header_lines.append(ln)
                elif saw_blank_after_entry or not ln.strip():
                    saw_blank_after_entry = True
                    footer_lines.append(ln)
                else:
                    entry_blocks[-1].append(ln)
            parts = [f"- `{adr_id}` ({today_iso}) [{args.status.upper()}] **{args.title.strip()}.**"]
            if context_txt:
                parts.append(f"Context: {context_txt}")
            if decision_txt:
                parts.append(f"Decision: {decision_txt}")
            if conseq_txt:
                parts.append(f"Consequences: {conseq_txt}")
            entry_blocks.append([" ".join(parts)])
            overflow_blocks: list[list[str]] = []
            while len(entry_blocks) > 1 and (
                len(header_lines) + sum(len(b) for b in entry_blocks) + len(footer_lines) > 145
                or len(
                    ("\n".join(header_lines + [ln for b in entry_blocks for ln in b] + footer_lines) + "\n").encode("utf-8")
                )
                > 15500
            ):
                overflow_blocks.append(entry_blocks.pop(0))
            if overflow_blocks:
                os.makedirs(os.path.dirname(ov_path), exist_ok=True)
                with open(ov_path, "a+", encoding="utf-8") as of:
                    with exclusive_file_lock(of):
                        of.seek(0)
                        ov_existing_ids = set(re.findall(r"^- `(ADR-\d+)`", of.read(), re.MULTILINE))
                        to_write = [
                            b for b in overflow_blocks
                            if not (m_id := re.match(r"^- `(ADR-\d+)`", b[0])) or m_id.group(1) not in ov_existing_ids
                        ]
                        if to_write:
                            of.seek(0, os.SEEK_END)
                            of.write("\n".join(ln for b in to_write for ln in b) + "\n")
                            of.flush()
                            os.fsync(of.fileno())
            new_full = "\n".join(header_lines + [ln for b in entry_blocks for ln in b] + footer_lines) + "\n"
            tmp_adr = f"{adr_path}.tmp.{os.getpid()}"
            with open(tmp_adr, "w", encoding="utf-8") as tf:
                tf.write(new_full)
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_adr, adr_path)

    sha_after, bytes_after = file_sha256_and_size(adr_path)
    append_locked_audit_entry(
        os.path.join(ws_root, "state", "audit_log.jsonl"),
        {
            "ts": now_local(tz_name).isoformat(timespec="seconds"),
            "conv_id": "cli",
            "step_idx": None,
            "category": "ADR_DECISION",
            "tool": "audit_log.py:record-adr",
            "target": adr_id,
            "summary": f"{adr_id}: {args.title.strip()[:140]}",
            "status": "OK",
            "sha256_before": sha_before[:16] if sha_before else None,
            "sha256_after": sha_after[:16] if sha_after else None,
            "bytes_after": bytes_after,
            "mutated": True,
            "git_head": git_head_short(ws_root),
        },
        tz_name=tz_name,
    )
    print(json.dumps({"status": "OK", "adr_id": adr_id, "path": adr_path}, indent=2))
    return 0
