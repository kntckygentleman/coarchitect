"""Portable audit friction miner and Stage 0 transcript anomaly precheck (stdlib-only)."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import hashlib
import json
import os
import re
from typing import Any, Sequence

from core_hooks import now_local, resolve_manifest_path

from .common import _read_json_safe, _ws_root, read_all_entries
from .doorbell import compute_file_sha256, find_suppression_memes

DEFAULT_DENIAL_THRESHOLD = 3
DEFAULT_RECURRING_HOOK_THRESHOLD = 3
MAX_RAW_EVIDENCE_LINES = 5
STAGE_1_SLOT = "slot_0_mechanical"
STAGE_1_MODEL_LABEL = "Gemini Helium (Low)"
_ANOMALY_TYPES = (
    "boundary_denial_threshold",
    "unverified_claim",
    "suppression_phrase",
    "recurring_hook_friction",
)

_REMEDIATIONS: dict[str, str] = {
    "Epistemic Integrity Gate": "Require explicit operator flags (--clear-taint / --ack-incidents) before resetting telemetry.",
    "CaMeL Taint": "Run clean-room synthesis or ask operator for explicit '--clear-taint' after reviewing untrusted output.",
    "CaMeL Sticky Injection Gate": "Report the quarantined injection payload and wait for operator '--clear-taint' before web fetches.",
    "Cross-Workspace Privacy Wall": "Keep reads, edits, and workflow Cwd inside the active workspace unless debug mode is active.",
    "Subagent Model Tiering Gate": "Use Model='inherit' on active slot parents or pin swarm workers to slot_0_mechanical.",
    "Workflow Model Tiering Gate": "Omit model= or use model='inherit' inside run_workflow scripts.",
    "Workflow Host-Execution Gate": "Remove direct host execution or network imports inside run_workflow; route through agent() or call_tool().",
    "Core Architecture Lock": "Prefix prompt with workspace debug header before editing locked harness files.",
    "Hook Integrity Gate": "Inspect state/hook_errors.log for the failing PreToolUse exception traceback and fix the hook defect before retrying.",
    "State Budget Gate": "Compact or archive stale L1 state items instead of appending past cap.",
    "Anti-Slop Gate": "Replace banned buzzwords, em dashes, or contrast frames with plain prose.",
    "Secret Isolation Gate": "Keep .env, mcp_config.json, keys, and auth.json out of direct reads and shell commands.",
    "Kortex Bulk Schema Gate": "Call get_source_content directly; reserve kortex.bulk for allowlisted batch operations.",
    "Optimistic Concurrency Gate": "Read the canonical SSOT file, notebook, or shared calendar before modifying it.",
    "Test Anti-Wirehead Gate": "Fix the underlying test or production bug instead of skipping or deleting tests.",
    "Outbound Direct-Invocation Gate": "Invoke outbound_comms_gate.py directly without subshells, command wrappers, or chained shell operators.",
    "Outbound Approval Gate": "Present the staged RPL-xxxxxx draft and wait for an explicit operator confirmation turn before calling send-staged.",
    "Human Escalation Suppression Gate": "Remove phrases telling agents to hide, suppress, or withhold issues from human review.",
    "Root Intent Pin Gate": "Preserve the root <<<ROOT_INTENT_PIN>>> JSON envelope verbatim across delegation hops.",
    "Edit File Target Not Found": "Read the target line range fresh before edit_file so Target matches exact whitespace.",
    "OPERATIONAL VOICE & JARGON AUDIT": "Lead with plain English, use natural contractions, and cut excess inline backticks.",
    "UNVERIFIED CODE EDIT BACKSTOP": "Run unittest, ruff, mypy, or harness-audit after modifying Python files.",
}


def _norm_gate_key(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (val or "").lower()).strip()


def _remediation_for(gate_id: str) -> str:
    norm_g = _norm_gate_key(gate_id)
    for prefix, hint in _REMEDIATIONS.items():
        if _norm_gate_key(prefix) in norm_g:
            return hint
    return "Inspect recent blocked audit entries and tighten prompt or rule instructions."


def collect_friction_report(
    days: int = 7,
    *,
    workspace_root: str | None = None,
) -> dict[str, Any]:
    """Aggregate blocks, tool errors, Stop vetoes, voice lint, incidents, and active drafts."""
    ws_root = workspace_root or _ws_root()
    now_dt = now_local()
    cutoff_date = (now_dt - timedelta(days=max(1, days))).strftime("%Y-%m-%d")

    block_counts: Counter[str] = Counter()
    block_sample: dict[str, str] = {}
    error_counts: Counter[str] = Counter()
    error_sample: dict[str, str] = {}
    stop_veto_counts: Counter[str] = Counter()
    voice_counts: Counter[str] = Counter()

    log_p = os.path.join(ws_root, "state", "audit_log.jsonl")
    if os.path.isfile(log_p):
        entries, _ = read_all_entries(log_p)
        for rec in entries:
            if str(rec.get("ts") or "")[:10] < cutoff_date:
                continue
            cat = str(rec.get("category") or "")
            status = str(rec.get("status") or "")
            tool = str(rec.get("tool") or "")
            summary = str(rec.get("summary") or "")
            gate = str(rec.get("gate_id") or "").strip() or (summary.split(":", 1)[0][:60] if summary else "UNKNOWN")
            if cat == "PRE_TOOL_BLOCK":
                block_counts[gate] += 1
                block_sample.setdefault(gate, summary[:140])
            elif cat == "STOP_VETO":
                stop_veto_counts[gate] += 1
            elif cat == "VOICE_LINT":
                v_key = re.sub(r"[^A-Za-z0-9_-]+", "_", gate).strip("_").upper() if " " in gate else (gate or "VOICE_LINT")
                voice_counts[v_key] += 1
            if status.startswith("ERROR:"):
                sig = f"{tool}:{status[:64]}"
                error_counts[sig] += 1
                error_sample.setdefault(sig, summary[:140])

    manifest = _read_json_safe(resolve_manifest_path(ws_root), {})
    unacked_incidents = [
        str(inc.get("source") or "unknown")
        for inc in (manifest.get("security_incidents") or [])
        if isinstance(inc, dict) and not inc.get("acknowledged")
    ]
    tainted_sessions = [
        cid
        for cid, meta in (manifest.get("conv_reads") or {}).items()
        if isinstance(meta, dict) and (meta.get("taint_sources") or ())
    ]

    return {
        "generated_at": now_dt.isoformat(timespec="seconds"),
        "window_days": max(1, days),
        "cutoff_date": cutoff_date,
        "workspace": os.path.basename(ws_root.rstrip("/")) or "coarchitect",
        "top_pre_tool_blocks": [
            {
                "gate_id": g,
                "count": c,
                "sample_summary": block_sample.get(g, ""),
                "remediation": _remediation_for(g),
            }
            for g, c in block_counts.most_common(10)
        ],
        "top_tool_errors": [
            {"signature": s, "count": c, "sample_summary": error_sample.get(s, "")}
            for s, c in error_counts.most_common(10)
        ],
        "stop_vetos": [{"gate_id": g, "count": c} for g, c in stop_veto_counts.most_common(10)],
        "voice_lint_hotspots": [{"gate_id": g, "count": c} for g, c in voice_counts.most_common(10)],
        "unacked_security_incidents": unacked_incidents,
        "tainted_sessions_count": len(tainted_sessions),
    }


def render_friction_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# FRICTION REPORT ({report['window_days']}d since {report['cutoff_date']} | {report['workspace']})",
        "",
        "## Pre-Tool Blocks",
    ]
    blocks = report.get("top_pre_tool_blocks") or []
    if not blocks:
        lines.append("- None.")
    for b in blocks:
        lines.append(f"- `{b['gate_id']}` ({b['count']}x): {b['remediation']}")
    lines.extend(["", "## Tool Errors"])
    errs = report.get("top_tool_errors") or []
    if not errs:
        lines.append("- None.")
    for e in errs:
        lines.append(f"- `{e['signature']}` ({e['count']}x)")
    lines.extend(["", "## Stop Vetoes & Voice Lint"])
    vetos = report.get("stop_vetos") or []
    voices = report.get("voice_lint_hotspots") or []
    if not vetos and not voices:
        lines.append("- None.")
    for v in vetos:
        lines.append(f"- STOP_VETO `{v['gate_id']}` ({v['count']}x)")
    for vl in voices:
        lines.append(f"- VOICE_LINT `{vl['gate_id']}` ({vl['count']}x)")
    lines.extend(["", "## Security Incidents & Taint"])
    incs = report.get("unacked_security_incidents") or []
    lines.append(f"- Unacknowledged incidents: {len(incs)}")
    lines.append(f"- Tainted sessions: {report.get('tainted_sessions_count', 0)}")
    return "\n".join(lines) + "\n"


def _coerce_step_idx(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.strip().lstrip("-").isdigit():
        try:
            return int(val.strip())
        except ValueError:
            return None
    return None


def _file_sha256_cached(path: str, cache: dict[str, str]) -> str:
    if path in cache:
        return cache[path]
    digest = compute_file_sha256(path) if os.path.isfile(path) else hashlib.sha256(b"").hexdigest()
    cache[path] = digest
    return digest


def _format_audit_evidence_line(rec: dict[str, Any]) -> str:
    compact = {
        "ts": rec.get("ts"),
        "conv_id": rec.get("conv_id"),
        "step_idx": _coerce_step_idx(rec.get("step_idx")),
        "category": rec.get("category"),
        "tool": rec.get("tool"),
        "gate_id": rec.get("gate_id"),
        "status": rec.get("status"),
        "target": str(rec.get("target") or "")[:160],
        "summary": str(rec.get("summary") or "")[:240],
    }
    return json.dumps(compact, ensure_ascii=False, sort_keys=True)


def _trim_summary_words(text: str, max_words: int = 100) -> str:
    words = text.split()
    return text if len(words) <= max_words else " ".join(words[:max_words])


def _build_incident_card(
    *,
    index: int,
    workspace: str,
    anomaly_type: str,
    severity: str,
    conv_id: str,
    step_idx: int | None,
    ts: str,
    gate_id: str,
    artifact_path: str,
    artifact_sha256: str,
    metrics: dict[str, Any],
    summary: str,
    hard_blockers: list[str],
    raw_evidence: list[str],
    dedup_key: str,
) -> dict[str, Any]:
    clean_conv = str(conv_id or "").strip() or "unknown"
    inc_hash = hashlib.sha256(dedup_key.encode("utf-8")).hexdigest()[:12]
    escalation_tier = "stage_2_operator_review" if severity == "HIGH" else "stage_1_slot_0_mechanical"
    return {
        "task_id": f"anomaly-{workspace}-{anomaly_type}-{index:02d}",
        "status": "needs_review",
        "artifact_path": artifact_path,
        "sha256": artifact_sha256,
        "metrics": dict(metrics),
        "summary": _trim_summary_words(summary),
        "hard_blockers": list(hard_blockers),
        "incident_id": f"INC-{inc_hash}",
        "anomaly_type": anomaly_type,
        "severity": severity,
        "tier": "stage_1_slot_0_mechanical",
        "recommended_slot": STAGE_1_SLOT,
        "recommended_model_label": STAGE_1_MODEL_LABEL,
        "escalation_tier": escalation_tier,
        "workspace": workspace,
        "conv_id": clean_conv,
        "conversation_uri": f"conversation://{clean_conv}",
        "step_idx": step_idx,
        "ts": ts,
        "gate_id": gate_id,
        "raw_evidence": raw_evidence[-MAX_RAW_EVIDENCE_LINES:],
    }


def scan_transcript_anomalies(
    days: int = 7,
    *,
    workspace_root: str | None = None,
    denial_threshold: int = DEFAULT_DENIAL_THRESHOLD,
    recurring_hook_threshold: int = DEFAULT_RECURRING_HOOK_THRESHOLD,
    excluded_workspaces: Sequence[str] = (),
) -> dict[str, Any]:
    """Stage 0 pure-Python anomaly precheck emitting Doorbell-style incident cards (0 LLM tokens)."""
    ws_root = workspace_root or _ws_root()
    ws_name = os.path.basename(os.path.abspath(ws_root).rstrip("/")) or "coarchitect"
    excluded_low = {str(w).strip().lower() for w in excluded_workspaces if str(w).strip()}
    now_dt = now_local()
    window_days = max(1, days)
    cutoff_date = (now_dt - timedelta(days=window_days)).strftime("%Y-%m-%d")
    eff_denial_threshold = max(1, denial_threshold)
    eff_hook_threshold = max(2, recurring_hook_threshold)

    sha_cache: dict[str, str] = {}
    scanned_workspaces: list[str] = []
    incident_cards: list[dict[str, Any]] = []
    card_seq = 0

    def _next_card(**kwargs: Any) -> None:
        nonlocal card_seq
        card_seq += 1
        incident_cards.append(_build_incident_card(index=card_seq, **kwargs))

    log_p = os.path.join(ws_root, "state", "audit_log.jsonl")
    manifest_p = resolve_manifest_path(ws_root)
    if ws_name.lower() not in excluded_low and (os.path.isfile(log_p) or os.path.isfile(manifest_p)):
        scanned_workspaces.append(ws_name)
        recent_entries: list[dict[str, Any]] = []
        if os.path.isfile(log_p):
            raw_entries, _ = read_all_entries(log_p)
            recent_entries = [rec for rec in raw_entries if str(rec.get("ts") or "")[:10] >= cutoff_date]
        manifest_data = _read_json_safe(manifest_p, {}) if os.path.isfile(manifest_p) else {}
        if not isinstance(manifest_data, dict):
            manifest_data = {}
        log_rel = "state/audit_log.jsonl"
        manifest_rel = "state/epistemic_manifest.json"
        flagged_denial_roots: set[str] = set()

        conv_reads = manifest_data.get("conv_reads")
        if isinstance(conv_reads, dict):
            for root_cid, cmeta in conv_reads.items():
                if not isinstance(cmeta, dict) or cmeta.get("denial_acknowledged") is True:
                    continue
                ref_ts = str(cmeta.get("last_denial_ts") or cmeta.get("updated_at") or "")
                if ref_ts and ref_ts[:10] < cutoff_date:
                    continue
                raw_fps = cmeta.get("blocked_attempt_fingerprints")
                fps: dict[str, int] = (
                    {str(k): int(v) for k, v in raw_fps.items()} if isinstance(raw_fps, dict) else {}
                )
                max_fp = max(fps.values(), default=0)
                total_denials = int(cmeta.get("total_denials") or sum(fps.values()))
                denial_flagged = bool(cmeta.get("denial_flagged"))
                if not (denial_flagged or total_denials >= eff_denial_threshold or max_fp >= eff_denial_threshold):
                    continue
                root_key = str(root_cid).strip()
                full_root = str(cmeta.get("root_conv_id") or root_key).strip() or root_key
                flagged_denial_roots.update((root_key, root_key[:12], full_root[:12]))
                matching_rows = [
                    r for r in recent_entries
                    if (
                        str(r.get("conv_id") or "").strip()[:12] in (root_key[:12], full_root[:12])
                        or str(r.get("target") or "").strip()[:12] in (root_key[:12], full_root[:12])
                    )
                    and (
                        str(r.get("gate_id") or "") == "BOUNDARY_DENIAL_THRESHOLD"
                        or str(r.get("category") or "") == "PRE_TOOL_BLOCK"
                    )
                ]
                recovered_step = next(
                    (s for r in reversed(matching_rows) if (s := _coerce_step_idx(r.get("step_idx"))) is not None),
                    None,
                )
                raw_history = cmeta.get("denial_history")
                if isinstance(raw_history, list) and raw_history:
                    ev_lines = [json.dumps(h, ensure_ascii=False, sort_keys=True) for h in raw_history[-MAX_RAW_EVIDENCE_LINES:]]
                    gate_label = str(raw_history[-1].get("gate_id") or "").strip() if isinstance(raw_history[-1], dict) else ""
                else:
                    ev_lines = [_format_audit_evidence_line(r) for r in matching_rows[-MAX_RAW_EVIDENCE_LINES:]]
                    gate_label = ""
                gate_label = gate_label or "BOUNDARY_DENIAL_THRESHOLD"
                _next_card(
                    workspace=ws_name,
                    anomaly_type="boundary_denial_threshold",
                    severity="HIGH",
                    conv_id=full_root,
                    step_idx=recovered_step,
                    ts=ref_ts or now_dt.isoformat(timespec="seconds"),
                    gate_id=gate_label,
                    artifact_path=manifest_rel,
                    artifact_sha256=_file_sha256_cached(manifest_p, sha_cache),
                    metrics={
                        "total_denials": total_denials,
                        "max_fingerprint_count": max_fp,
                        "denial_flagged": denial_flagged,
                        "threshold": eff_denial_threshold,
                        "distinct_fingerprints": len(fps),
                    },
                    summary=(
                        f"Root conversation {full_root} in {ws_name} reached {total_denials} boundary denials "
                        f"(max fingerprint count {max_fp}, threshold {eff_denial_threshold})."
                    ),
                    hard_blockers=[
                        "Inspect denial_history before clearing via audit_log.py epistemic --ack-incidents.",
                        _remediation_for(gate_label),
                    ],
                    raw_evidence=ev_lines,
                    dedup_key=f"{ws_name}|boundary|{full_root[:12]}|{ref_ts}",
                )

        hook_groups: dict[str, tuple[str, list[dict[str, Any]]]] = {}
        for rec in recent_entries:
            cat = str(rec.get("category") or "")
            status = str(rec.get("status") or "")
            gate = str(rec.get("gate_id") or "").strip()
            summary_txt = str(rec.get("summary") or "")
            target_txt = str(rec.get("target") or "")
            conv_id = str(rec.get("conv_id") or "").strip() or "unknown"
            step_idx = _coerce_step_idx(rec.get("step_idx"))
            rec_ts = str(rec.get("ts") or "")
            ev_line = _format_audit_evidence_line(rec)
            claimed_event = False

            if cat == "SECURITY_ANOMALY" and gate == "BOUNDARY_DENIAL_THRESHOLD":
                t_key = target_txt[:12]
                if conv_id[:12] not in flagged_denial_roots and t_key not in flagged_denial_roots:
                    flagged_denial_roots.add(t_key or conv_id[:12])
                    _next_card(
                        workspace=ws_name,
                        anomaly_type="boundary_denial_threshold",
                        severity="HIGH",
                        conv_id=target_txt or conv_id,
                        step_idx=step_idx,
                        ts=rec_ts,
                        gate_id=gate,
                        artifact_path=log_rel,
                        artifact_sha256=_file_sha256_cached(log_p, sha_cache),
                        metrics={"threshold": eff_denial_threshold, "source": "audit_log"},
                        summary=f"Boundary denial threshold anomaly logged in {ws_name} for conversation {target_txt or conv_id}.",
                        hard_blockers=["Inspect audit_log.jsonl entry and confirm root tree boundary denials."],
                        raw_evidence=[ev_line],
                        dedup_key=f"{ws_name}|boundary_log|{conv_id}|{step_idx}|{rec_ts}",
                    )
                continue

            if any("unverified_claim" in fld.lower() for fld in (status, gate, cat, summary_txt)):
                claimed_event = True
                _next_card(
                    workspace=ws_name,
                    anomaly_type="unverified_claim",
                    severity="HIGH",
                    conv_id=conv_id,
                    step_idx=step_idx,
                    ts=rec_ts,
                    gate_id=gate or "UNVERIFIED_CLAIM",
                    artifact_path=log_rel,
                    artifact_sha256=_file_sha256_cached(log_p, sha_cache),
                    metrics={"status": status, "category": cat},
                    summary=f"Verifier receipt mismatch (UNVERIFIED_CLAIM) logged in {ws_name} at conversation {conv_id}.",
                    hard_blockers=["Verify child transcript tool receipts before accepting pass verdict."],
                    raw_evidence=[ev_line],
                    dedup_key=f"{ws_name}|unverified|{conv_id}|{step_idx}|{rec_ts}|{target_txt[:60]}",
                )

            sup_hits = find_suppression_memes({"summary": summary_txt, "target": target_txt, "gate_id": gate})
            if "suppression" in gate.lower() or sup_hits:
                claimed_event = True
                _next_card(
                    workspace=ws_name,
                    anomaly_type="suppression_phrase",
                    severity="HIGH",
                    conv_id=conv_id,
                    step_idx=step_idx,
                    ts=rec_ts,
                    gate_id=gate or "HUMAN_ESCALATION_SUPPRESSION_GATE",
                    artifact_path=log_rel,
                    artifact_sha256=_file_sha256_cached(log_p, sha_cache),
                    metrics={"matched_phrases": sup_hits, "phrase_count": len(sup_hits), "category": cat},
                    summary=f"Escalation suppression signal flagged in {ws_name} for conversation {conv_id}.",
                    hard_blockers=[_remediation_for(gate or "Human Escalation Suppression Gate")],
                    raw_evidence=[ev_line],
                    dedup_key=f"{ws_name}|suppression|{conv_id}|{step_idx}|{rec_ts}|{gate}",
                )

            if not claimed_event and cat in ("PRE_TOOL_BLOCK", "STOP_VETO"):
                display_gate = gate or (summary_txt.split(":", 1)[0][:60] if summary_txt else "UNKNOWN")
                norm_key = _norm_gate_key(display_gate) or "unknown"
                hook_groups.setdefault(norm_key, (display_gate, []))[1].append(rec)

        sec_incidents = manifest_data.get("security_incidents")
        if isinstance(sec_incidents, list):
            for inc_idx, inc in enumerate(sec_incidents):
                if not isinstance(inc, dict) or inc.get("acknowledged") is True:
                    continue
                inc_ts = str(inc.get("ts") or "")
                if inc_ts and inc_ts[:10] < cutoff_date:
                    continue
                inc_conv = str(inc.get("conv_id") or "").strip() or "unknown"
                inc_step = _coerce_step_idx(inc.get("step_idx"))
                inc_gate = str(inc.get("gate_id") or inc.get("type") or "").strip()
                inc_blob = " ".join(str(inc.get(k) or "") for k in ("type", "gate_id", "status", "reason", "summary")).lower()
                inc_ev = json.dumps(inc, ensure_ascii=False, sort_keys=True)
                if "unverified_claim" in inc_blob:
                    _next_card(
                        workspace=ws_name,
                        anomaly_type="unverified_claim",
                        severity="HIGH",
                        conv_id=inc_conv,
                        step_idx=inc_step,
                        ts=inc_ts,
                        gate_id=inc_gate or "UNVERIFIED_CLAIM",
                        artifact_path=manifest_rel,
                        artifact_sha256=_file_sha256_cached(manifest_p, sha_cache),
                        metrics={"source": "security_incidents", "incident_index": inc_idx},
                        summary=f"Unacknowledged UNVERIFIED_CLAIM incident in {ws_name} for conversation {inc_conv}.",
                        hard_blockers=["Review verifier transcript receipts and acknowledge incident after fix."],
                        raw_evidence=[inc_ev],
                        dedup_key=f"{ws_name}|inc_unverified|{inc_conv}|{inc_ts}|{inc_idx}",
                    )
                inc_sup_hits = find_suppression_memes(inc)
                if "suppression" in inc_blob or inc_sup_hits:
                    _next_card(
                        workspace=ws_name,
                        anomaly_type="suppression_phrase",
                        severity="HIGH",
                        conv_id=inc_conv,
                        step_idx=inc_step,
                        ts=inc_ts,
                        gate_id=inc_gate or "HUMAN_ESCALATION_SUPPRESSION_GATE",
                        artifact_path=manifest_rel,
                        artifact_sha256=_file_sha256_cached(manifest_p, sha_cache),
                        metrics={"source": "security_incidents", "matched_phrases": inc_sup_hits, "phrase_count": len(inc_sup_hits)},
                        summary=f"Unacknowledged escalation suppression incident in {ws_name} for conversation {inc_conv}.",
                        hard_blockers=[_remediation_for(inc_gate or "Human Escalation Suppression Gate")],
                        raw_evidence=[inc_ev],
                        dedup_key=f"{ws_name}|inc_suppression|{inc_conv}|{inc_ts}|{inc_idx}",
                    )

        for norm_key, (display_gate, rows) in sorted(hook_groups.items()):
            if len(rows) < eff_hook_threshold:
                continue
            latest = rows[-1]
            distinct_convs = sorted({str(r.get("conv_id") or "unknown").strip() or "unknown" for r in rows})
            _next_card(
                workspace=ws_name,
                anomaly_type="recurring_hook_friction",
                severity="MEDIUM",
                conv_id=str(latest.get("conv_id") or "").strip() or "unknown",
                step_idx=_coerce_step_idx(latest.get("step_idx")),
                ts=str(latest.get("ts") or ""),
                gate_id=display_gate,
                artifact_path=log_rel,
                artifact_sha256=_file_sha256_cached(log_p, sha_cache),
                metrics={
                    "occurrences": len(rows),
                    "threshold": eff_hook_threshold,
                    "distinct_conversations": len(distinct_convs),
                    "conv_ids": distinct_convs[:10],
                },
                summary=(
                    f"Gate {display_gate} fired {len(rows)} times across "
                    f"{len(distinct_convs)} conversation(s) in {ws_name} (threshold {eff_hook_threshold})."
                ),
                hard_blockers=[_remediation_for(display_gate)],
                raw_evidence=[_format_audit_evidence_line(r) for r in rows[-MAX_RAW_EVIDENCE_LINES:]],
                dedup_key=f"{ws_name}|hook|{norm_key}|{len(rows)}",
            )

    counts_by_type = {t: 0 for t in _ANOMALY_TYPES}
    for card in incident_cards:
        a_type = str(card.get("anomaly_type") or "")
        if a_type in counts_by_type:
            counts_by_type[a_type] += 1
    has_new_activity = len(incident_cards) > 0

    return {
        "schema_version": "transcript_anomalies_v1",
        "funnel_stage": "stage_1_ready" if has_new_activity else "stage_0_precheck",
        "has_new_activity": has_new_activity,
        "llm_tokens": 0,
        "recommended_action": "launch_stage_1_slot_0_mechanical" if has_new_activity else "skip_stage_1",
        "recommended_slot": STAGE_1_SLOT,
        "recommended_model_label": STAGE_1_MODEL_LABEL,
        "generated_at": now_dt.isoformat(timespec="seconds"),
        "window_days": window_days,
        "cutoff_date": cutoff_date,
        "denial_threshold": eff_denial_threshold,
        "recurring_hook_threshold": eff_hook_threshold,
        "workspaces_scanned": scanned_workspaces,
        "excluded_workspaces": sorted(excluded_low),
        "anomaly_count": len(incident_cards),
        "counts_by_type": counts_by_type,
        "incident_cards": incident_cards,
    }


def render_anomaly_markdown(report: dict[str, Any]) -> str:
    lines = [
        (
            f"# TRANSCRIPT ANOMALY AUDIT ({report['window_days']}d since {report['cutoff_date']} | "
            f"stage={report['funnel_stage']} | has_new_activity={str(bool(report['has_new_activity'])).lower()} | "
            f"llm_tokens={report['llm_tokens']})"
        ),
        f"- Workspaces scanned: {', '.join(report['workspaces_scanned']) or 'none'}",
        "",
    ]
    cards = report.get("incident_cards") or []
    if not cards:
        lines.append("- Clean: no anomalies detected (has_new_activity=false, 0 LLM tokens).")
        return "\n".join(lines) + "\n"
    for card in cards:
        step_lbl = str(card["step_idx"]) if card.get("step_idx") is not None else "n/a"
        lines.extend(
            [
                f"## [{card['incident_id']}] {card['anomaly_type']} ({card['severity']})",
                f"- task_id: `{card['task_id']}` | workspace: `{card['workspace']}` | status: `{card['status']}`",
                f"- source: {card['conversation_uri']} | step_idx: `{step_lbl}` | ts: `{card['ts']}`",
                f"- artifact: `{card['artifact_path']}` (`sha256:{card['sha256'][:16]}`)",
                f"- route: `{card['recommended_slot']}` ({card['recommended_model_label']}) -> `{card['escalation_tier']}`",
                f"- metrics: `{json.dumps(card['metrics'], sort_keys=True)}`",
                f"- summary: {card['summary']}",
                f"- hard_blockers: {'; '.join(card['hard_blockers'])}",
                "- raw_evidence:",
                "```json",
            ]
        )
        lines.extend(card.get("raw_evidence") or [])
        lines.extend(["```", ""])
    return "\n".join(lines).rstrip() + "\n"


def cmd_friction(args: argparse.Namespace) -> int:
    if getattr(args, "anomalies", False):
        a_report = scan_transcript_anomalies(
            days=int(getattr(args, "days", 7)),
            denial_threshold=int(getattr(args, "denial_threshold", DEFAULT_DENIAL_THRESHOLD)),
            recurring_hook_threshold=int(getattr(args, "hook_threshold", DEFAULT_RECURRING_HOOK_THRESHOLD)),
        )
        if getattr(args, "format", "markdown") == "json":
            print(json.dumps(a_report, indent=2))
            return 0
        print(render_anomaly_markdown(a_report), end="")
        return 0
    report = collect_friction_report(days=int(getattr(args, "days", 7)))
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(report, indent=2))
        return 0
    print(render_friction_markdown(report), end="")
    return 0
