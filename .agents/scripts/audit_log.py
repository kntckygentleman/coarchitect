#!/usr/bin/env python3
"""Cross-Platform SHA-256 Provenance Verifier, Epistemic Auditor, ADR Recorder, & Harness CLI.

Subcommands:
- verify: Validate the canonical JSON SHA-256 hash chain across rotated .bak segments and state/audit_log.jsonl.
- summary: Aggregate tool executions, mutations, blocks, and subagent runs over a rolling window.
- query: Filter and inspect signal entries from state/audit_log.jsonl.
- changelog: Render a grouped Keep-a-Changelog view from CODE_SYSTEM and ADR_DECISION events.
- record-adr / adr: Validate against human-voice.md, append ADR-XXXX to state/archive_decisions.md, and log provenance.
- epistemic: Run congruence, state-cap, security-incident, and parity checks (--check, --clear-taint, --ack-incidents, --drop-reply, --ack-builds).
- tokens: Measure Turn-0 prompt/rule/state token footprint and 7-day subagent slot usage.
- harness-audit: Verify .git boundary, hook bindings, prompt voice, and secret guards in <35 ms.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from datetime import timedelta
import glob
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from core_hooks import (  # noqa: E402
    GENESIS_HASH,
    REQUIRED_PERSONA_MARKERS,
    VALID_SEAT_IDENTITY_RE,
    append_locked_audit_entry,
    audit_state_files,
    bold_colon_bullet_violation,
    compute_entry_hash,
    exclusive_file_lock,
    file_sha256_and_size,
    git_head_short,
    lint_markdown_slop,
    lint_security_payload,
    now_local,
    resolve_manifest_path,
    resolve_workspace_root,
    update_epistemic_manifest_atomic,
)
from workspace_hooks import load_workspace_config  # noqa: E402
import anti_wirehead  # noqa: E402

WORKSPACE_ROOT = resolve_workspace_root(__file__)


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
    log_path = os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
    rep = _verify_single_log(log_path, os.path.basename(WORKSPACE_ROOT.rstrip("/")) or "coarchitect")
    print(json.dumps(rep, indent=2))
    return 0 if rep["status"] == "OK" else 1


def cmd_summary(args: argparse.Namespace) -> int:
    cfg = load_workspace_config(WORKSPACE_ROOT)
    cutoff = (now_local(cfg.get("timezone")) - timedelta(days=args.days)).isoformat()
    log_path = os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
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
    log_path = os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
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
    log_path = os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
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
    cfg = load_workspace_config(WORKSPACE_ROOT)
    tz_name = cfg.get("timezone")
    today_iso = now_local(tz_name).date().isoformat()
    adr_path = os.path.join(WORKSPACE_ROOT, "state", "archive_decisions.md")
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
                    ("\n".join(header_lines + [l for b in entry_blocks for l in b] + footer_lines) + "\n").encode("utf-8")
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
                            of.write("\n".join(l for b in to_write for l in b) + "\n")
                            of.flush()
                            os.fsync(of.fileno())
            new_full = "\n".join(header_lines + [l for b in entry_blocks for l in b] + footer_lines) + "\n"
            tmp_adr = f"{adr_path}.tmp.{os.getpid()}"
            with open(tmp_adr, "w", encoding="utf-8") as tf:
                tf.write(new_full)
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_adr, adr_path)

    sha_after, bytes_after = file_sha256_and_size(adr_path)
    append_locked_audit_entry(
        os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl"),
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
            "git_head": git_head_short(WORKSPACE_ROOT),
        },
        tz_name=tz_name,
    )
    print(json.dumps({"status": "OK", "adr_id": adr_id, "path": adr_path}, indent=2))
    return 0


def cmd_epistemic(args: argparse.Namespace) -> int:
    cfg = load_workspace_config(WORKSPACE_ROOT)
    tz_name = cfg.get("timezone")
    manifest_path = resolve_manifest_path(WORKSPACE_ROOT)

    if args.clear_taint or args.ack_incidents or args.drop_reply or args.ack_builds:
        if os.path.isfile(manifest_path):
            def _mutate_epistemic(data: dict[str, Any]) -> None:
                if args.clear_taint:
                    for c_rec in (data.get("conv_reads") or {}).values():
                        if isinstance(c_rec, dict):
                            c_rec["taint_sources"] = []
                if args.ack_incidents:
                    for inc in data.get("security_incidents") or []:
                        if isinstance(inc, dict):
                            inc["acknowledged"] = True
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
            os.path.join(WORKSPACE_ROOT, "state", str(it["label"])),
            int(it.get("max_lines") or 100),
            int(it.get("max_bytes") or 8000),
            int(it["max_stale_days"]) if it.get("max_stale_days") is not None else None,
        )
        for it in raw_specs
        if isinstance(it, dict) and it.get("label")
    ]
    audit_res = audit_state_files(specs, workspace_root=WORKSPACE_ROOT, tz_name=tz_name)
    if audit_res.get("additionalContext"):
        issues.append(str(audit_res["additionalContext"]))

    sys_p = os.path.join(WORKSPACE_ROOT, "SYSTEM_PROMPT.md")
    if os.path.isfile(sys_p):
        txt = Path(sys_p).read_text(encoding="utf-8", errors="replace")
        for marker in REQUIRED_PERSONA_MARKERS:
            if marker not in txt:
                issues.append(f"SYSTEM_PROMPT.md missing required marker: {marker}")

    for spec_rel in (
        ".agents/skills/council/references/personas.md",
        ".agents/skills/iterate/references/critic_panels.md",
    ):
        sp = os.path.join(WORKSPACE_ROOT, *spec_rel.split("/"))
        if os.path.isfile(sp):
            for ln in Path(sp).read_text(encoding="utf-8", errors="replace").splitlines():
                if ln.startswith("# COUNCIL SEAT IDENTITY:") and not VALID_SEAT_IDENTITY_RE.match(ln):
                    issues.append(f"{spec_rel} invalid seat header: {ln}")

    status = "PASS" if not issues else "FAIL"
    print(json.dumps({"status": status, "issues": issues}, indent=2))
    return 0 if status == "PASS" else 1


def cmd_tokens(_args: argparse.Namespace) -> int:
    cfg = load_workspace_config(WORKSPACE_ROOT)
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
        p = os.path.join(WORKSPACE_ROOT, *rel.split("/"))
        if os.path.isfile(p):
            txt = Path(p).read_text(encoding="utf-8", errors="replace")
            chars = len(txt)
            est_tokens = max(1, round(chars / 4))
            breakdown[rel] = {"chars": chars, "est_tokens": est_tokens}
            total_chars += chars

    log_path = os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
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


def cmd_harness_audit(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    ws_dir = WORKSPACE_ROOT
    violations: list[str] = []
    checks: dict[str, bool] = {}

    git_ok = os.path.exists(os.path.join(ws_dir, ".git"))
    checks["git_boundary"] = git_ok
    if not git_ok:
        violations.append("missing .git boundary")

    gi_ok = False
    gi_p = os.path.join(ws_dir, ".gitignore")
    if os.path.isfile(gi_p):
        gi_txt = Path(gi_p).read_text(encoding="utf-8", errors="ignore")
        gi_ok = ".env" in gi_txt and ".mcp.json" in gi_txt
    checks["secret_ignores"] = gi_ok
    if not gi_ok:
        violations.append(".gitignore missing .env or .mcp.json exclusions")

    scripts_ok = True
    for rel_py in (
        ".agents/scripts/core_hooks.py",
        ".agents/scripts/kernel/__init__.py",
        ".agents/scripts/kernel/constants.py",
        ".agents/scripts/kernel/security_and_locks.py",
        ".agents/scripts/kernel/audit_chain.py",
        ".agents/scripts/kernel/outbound_gate.py",
        ".agents/scripts/kernel/pre_tool.py",
        ".agents/scripts/kernel/post_tool.py",
        ".agents/scripts/kernel/session_and_stop.py",
        ".agents/scripts/kernel/cli.py",
        ".agents/scripts/provenance_gate.py",
        ".agents/scripts/anti_wirehead.py",
        ".agents/scripts/wirehead/__init__.py",
        ".agents/scripts/wirehead/js_lint.py",
        ".agents/scripts/wirehead/static_lint.py",
        ".agents/scripts/wirehead/mutation_runner.py",
        ".agents/scripts/fast_read_guard.py",
        ".agents/scripts/workspace_hooks.py",
        ".agents/scripts/global_fallback_hooks.py",
        ".agents/scripts/audit_log.py",
    ):
        fp = os.path.join(ws_dir, *rel_py.split("/"))
        if not os.path.isfile(fp):
            scripts_ok = False
            violations.append(f"missing {rel_py}")
        else:
            try:
                ast.parse(Path(fp).read_text(encoding="utf-8"), filename=rel_py)
            except SyntaxError as exc:
                scripts_ok = False
                violations.append(f"SyntaxError in {rel_py}: {exc.msg}")
    checks["kernel_scripts"] = scripts_ok

    hooks_ok = True
    hooks_p = os.path.join(ws_dir, ".agents", "hooks.json")
    if os.path.isfile(hooks_p):
        try:
            hdata = json.loads(Path(hooks_p).read_text(encoding="utf-8"))
            has_star = False
            has_stop = False
            for cfg in (hdata.values() if isinstance(hdata, dict) else ()):
                if not isinstance(cfg, dict):
                    continue
                for grp in cfg.get("PreToolUse") or []:
                    if isinstance(grp, dict) and grp.get("matcher") == "*":
                        has_star = True
                if cfg.get("Stop"):
                    has_stop = True
            if not has_star or not has_stop:
                hooks_ok = False
                violations.append(".agents/hooks.json missing PreToolUse '*' or Stop binding")
        except Exception as exc:
            hooks_ok = False
            violations.append(f".agents/hooks.json parse error: {exc}")
    checks["hooks_schema"] = hooks_ok

    voice_ok = True
    for root, dirs, files in os.walk(ws_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".venv", "venv", "scratch")]
        for fn in files:
            if not fn.lower().endswith(".md"):
                continue
            fp = Path(root) / fn
            rel = fp.relative_to(ws_dir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            if fn != "human-voice.md":
                lint_tgt = "AGENTS_PROMPT.md" if fn == "AGENTS.md" else rel
                err = lint_markdown_slop(lint_tgt, txt)
                if err:
                    voice_ok = False
                    violations.append(f"{rel}: {err}")
            b_err = bold_colon_bullet_violation(txt)
            if b_err:
                voice_ok = False
                violations.append(f"{rel}: {b_err}")
    checks["markdown_anti_slop"] = voice_ok

    aw_ok = True
    try:
        aw_rep = anti_wirehead.audit_repository(ws_dir, mutate=False, days=7)
        if aw_rep["static_violation_count"] > 0 or aw_rep["ratchet_violation_count"] > 0:
            aw_ok = False
            for it in aw_rep.get("static_violations", [])[:3] + aw_rep.get("ratchet_violations", [])[:3]:
                violations.append(f"anti-wirehead {it['file']}:{it['line']} ({it['rule']})")
    except Exception as exc:
        aw_ok = False
        violations.append(f"anti-wirehead check error: {exc}")
    checks["anti_wirehead_static"] = aw_ok

    size_ok = True
    max_py_lines = 800
    allowlist: dict[str, int] = {}
    skip_size_dirs = {".git", "__pycache__", ".venv", "venv", "env", "node_modules", "scratch"}
    for root, dirs, files in os.walk(ws_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in skip_size_dirs]
        for fn in sorted(files):
            if not fn.endswith(".py"):
                continue
            fp = Path(root) / fn
            rel = fp.relative_to(ws_dir).as_posix()
            limit = int(allowlist.get(rel, max_py_lines))
            try:
                line_cnt = sum(1 for _ in fp.open("r", encoding="utf-8", errors="ignore"))
            except OSError:
                continue
            if line_cnt > limit:
                size_ok = False
                violations.append(f"{rel}: {line_cnt} lines exceeds {limit}-line module ceiling")
    checks["module_size_ceiling"] = size_ok

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = {
        "status": "PASS" if not violations else "FAIL",
        "elapsed_ms": elapsed_ms,
        "checks": checks,
        "violations": violations,
    }
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"# HARNESS AUDIT ({payload['status']} | {elapsed_ms} ms)")
        for k, v in checks.items():
            print(f"- {k}: `{v}`")
        if violations:
            print("\n## Violations")
            for v in violations:
                print(f"- {v}")
    if getattr(args, "check", False) and violations:
        return 1
    return 0


def cmd_anti_wirehead(args: argparse.Namespace) -> int:
    """Run static AST test/backdoor checks, HEAD ratchet checks, and optional sandboxed mutation audit."""
    cfg = load_workspace_config(WORKSPACE_ROOT)
    rep = anti_wirehead.audit_repository(
        WORKSPACE_ROOT,
        mutate=bool(getattr(args, "mutate", False)),
        max_mutants=int(getattr(args, "max_mutants", 24)),
        days=int(getattr(args, "days", 7)),
    )
    rep["evaluated_at"] = now_local(cfg.get("timezone")).isoformat(timespec="seconds")
    mut = rep.get("mutation") or {}
    summary: dict[str, Any] = {
        "evaluated_at": rep["evaluated_at"],
        "elapsed_ms": rep["elapsed_ms"],
        "status": rep["status"],
        "workspaces_audited": 1,
        "static_violation_count": rep["static_violation_count"],
        "ratchet_violation_count": rep["ratchet_violation_count"],
        "mutants_tested": int(mut.get("mutants_tested") or 0),
        "mutants_killed": int(mut.get("mutants_killed") or 0),
        "total_survived": int(mut.get("mutants_tested") or 0) - int(mut.get("mutants_killed") or 0),
        "critical_survived": int(mut.get("critical_survived") or 0),
        "changed_test_files_window": rep["changed_test_files_count"],
        "workspaces": [rep],
    }
    md_report = anti_wirehead.format_markdown_report(summary)
    if getattr(args, "write_status", False):
        state_dir = Path(WORKSPACE_ROOT) / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "anti_wirehead_status.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (state_dir / "anti_wirehead_report.md").write_text(md_report, encoding="utf-8")
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(summary, indent=2))
    else:
        sys.stdout.write(md_report)
    if getattr(args, "check", False) and summary["status"] != "PASS":
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Co-Architect Provenance, ADR, Epistemic, & Harness Audit CLI")
    sub = p.add_subparsers(dest="subcmd", required=True)

    s_ver = sub.add_parser("verify", help="Verify SHA-256 hash chain in state/audit_log.jsonl")
    s_ver.add_argument("--all-workspaces", "-a", action="store_true")

    s_sum = sub.add_parser("summary", help="Summarize recent audit activity")
    s_sum.add_argument("--days", type=int, default=14)
    s_sum.add_argument("--all-workspaces", "-a", action="store_true")

    s_qry = sub.add_parser("query", help="Query signal entries from audit_log.jsonl")
    s_qry.add_argument("--limit", type=int, default=25)
    s_qry.add_argument("--category", default="")
    s_qry.add_argument("--include-reads", action="store_true")
    s_qry.add_argument("--all-workspaces", "-a", action="store_true")

    s_chg = sub.add_parser("changelog", help="Render Keep-a-Changelog view from provenance events")
    s_chg.add_argument("--days", type=int, default=14)
    s_chg.add_argument("--all-workspaces", "-a", action="store_true")

    s_adr = sub.add_parser("record-adr", help="Record an Architectural Decision Record")
    s_adr.add_argument("--title", required=True)
    s_adr.add_argument("--context", default="")
    s_adr.add_argument("--decision", required=True)
    s_adr.add_argument("--consequences", required=True)
    s_adr.add_argument("--status", default="ACCEPTED")

    s_adr2 = sub.add_parser("adr", help="Alias for record-adr")
    s_adr2.add_argument("--title", required=True)
    s_adr2.add_argument("--context", default="")
    s_adr2.add_argument("--summary", required=True)
    s_adr2.add_argument("--consequence", default="")
    s_adr2.add_argument("--status", default="COMPLETED")

    s_epi = sub.add_parser("epistemic", help="Check state caps, persona congruence, and security manifest")
    s_epi.add_argument("--check", action="store_true")
    s_epi.add_argument("--clear-taint", action="store_true")
    s_epi.add_argument("--ack-incidents", action="store_true")
    s_epi.add_argument("--drop-reply", default="")
    s_epi.add_argument("--ack-builds", action="store_true")

    sub.add_parser("tokens", help="Measure Turn-0 token budget and 7-day subagent slot telemetry")

    s_ha = sub.add_parser("harness-audit", help="Verify git, hook, script, and anti-slop health")
    s_ha.add_argument("--check", action="store_true")
    s_ha.add_argument("--format", choices=("markdown", "json"), default="markdown")

    s_aw = sub.add_parser("anti-wirehead", help="Audit test integrity, HEAD ratchets, and AST mutants")
    s_aw.add_argument("--mutate", action="store_true")
    s_aw.add_argument("--max-mutants", type=int, default=24)
    s_aw.add_argument("--days", type=int, default=7)
    s_aw.add_argument("--write-status", action="store_true")
    s_aw.add_argument("--format", choices=("markdown", "json"), default="markdown")
    s_aw.add_argument("--check", action="store_true")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    dispatch = {
        "verify": cmd_verify,
        "summary": cmd_summary,
        "query": cmd_query,
        "changelog": cmd_changelog,
        "record-adr": cmd_record_adr,
        "adr": cmd_record_adr,
        "epistemic": cmd_epistemic,
        "tokens": cmd_tokens,
        "harness-audit": cmd_harness_audit,
        "anti-wirehead": cmd_anti_wirehead,
    }
    return dispatch[args.subcmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
