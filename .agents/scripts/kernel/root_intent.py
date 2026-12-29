"""Immutable Root-Intent Envelope and single-manifest compaction-immune denial helpers.

Stores both `root_intent_envelope` and `blocked_attempt_fingerprints` directly inside
`state/epistemic_manifest.json` keyed by `rootConversationId` (zero separate ledger directory).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import json
import os
import re
from typing import Any, Sequence

from .audit_chain import (
    _load_epistemic_manifest,
    _parse_iso_local_ts,
    _update_epistemic_manifest,
    append_locked_audit_entry,
    resolve_manifest_path,
)
from .constants import _extract_gate_id, now_local, resolve_local_tz
from .schemas import HookEventPayload, PreToolDecision
from .security_and_locks import _redact_command, git_head_short

PIN_START_MARKER = "<<<ROOT_INTENT_PIN>>>"
PIN_END_MARKER = "<<<END_ROOT_INTENT_PIN>>>"
MAX_EXCERPT_CHARS = 280
DEFAULT_DENIAL_THRESHOLD = 3
MAX_DENIAL_HISTORY = 16

_PIN_BLOCK_RE = re.compile(
    re.escape(PIN_START_MARKER) + r"\s*(.*?)\s*" + re.escape(PIN_END_MARKER),
    re.DOTALL,
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class RootIntentEnvelope:
    """Immutable root human goal envelope pinned across multi-hop delegations."""

    root_conv_id: str
    root_goal_sha256: str
    root_goal_excerpt: str

    def to_dict(self) -> dict[str, str]:
        return {
            "root_conv_id": self.root_conv_id,
            "root_goal_sha256": self.root_goal_sha256,
            "root_goal_excerpt": self.root_goal_excerpt,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RootIntentEnvelope":
        if not isinstance(data, dict):
            raise ValueError("RootIntentEnvelope must be a dict")
        conv_id = data.get("root_conv_id")
        sha = data.get("root_goal_sha256")
        excerpt = data.get("root_goal_excerpt")
        if not isinstance(conv_id, str) or not conv_id.strip():
            raise ValueError("root_conv_id must be a non-empty string")
        if not isinstance(sha, str) or not _SHA256_RE.match(sha.strip().lower()):
            raise ValueError("root_goal_sha256 must be a 64-char lowercase hex string")
        if not isinstance(excerpt, str) or not excerpt.strip():
            raise ValueError("root_goal_excerpt must be a non-empty string")
        if len(excerpt) > MAX_EXCERPT_CHARS:
            raise ValueError(f"root_goal_excerpt exceeds {MAX_EXCERPT_CHARS} chars")
        return cls(
            root_conv_id=conv_id.strip(),
            root_goal_sha256=sha.strip().lower(),
            root_goal_excerpt=excerpt,
        )


@dataclass(frozen=True)
class IntentPinVerificationResult:
    """Verification result for a single delegation hop prompt."""

    valid: bool
    code: str
    hop_depth: int
    reason: str
    extracted: RootIntentEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IntentChainResult:
    """Aggregate verification result across a multi-hop delegation chain."""

    valid: bool
    failed_hop: int | None
    code: str
    hop_results: list[IntentPinVerificationResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "failed_hop": self.failed_hop,
            "code": self.code,
            "hop_results": [r.to_dict() for r in self.hop_results],
        }


@dataclass(frozen=True)
class BlockLedgerStatus:
    """Current out-of-context sticky denial count status for a root conversation."""

    root_conv_id: str
    last_fingerprint: str | None
    last_fingerprint_count: int
    total_denials: int
    threshold: int
    flagged: bool
    blocked_attempt_fingerprints: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def canonicalize_goal(goal: str) -> str:
    return goal.strip().replace("\r\n", "\n")


def create_root_intent_envelope(
    root_conv_id: str,
    root_goal: str,
    max_excerpt_chars: int = MAX_EXCERPT_CHARS,
) -> RootIntentEnvelope:
    """Create an immutable root-intent envelope from a root conversation ID and goal text."""
    conv = root_conv_id.strip()
    canonical = canonicalize_goal(root_goal)
    if not conv:
        raise ValueError("root_conv_id must not be empty")
    if not canonical:
        raise ValueError("root_goal must not be empty")
    if max_excerpt_chars <= 0 or max_excerpt_chars > MAX_EXCERPT_CHARS:
        raise ValueError(f"max_excerpt_chars must be in 1..{MAX_EXCERPT_CHARS}")
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if len(canonical) <= max_excerpt_chars:
        excerpt = canonical
    elif max_excerpt_chars > 3:
        excerpt = canonical[: max_excerpt_chars - 3] + "..."
    else:
        excerpt = canonical[:max_excerpt_chars]
    return RootIntentEnvelope(
        root_conv_id=conv,
        root_goal_sha256=digest,
        root_goal_excerpt=excerpt,
    )


def format_root_intent_pin(envelope: RootIntentEnvelope) -> str:
    body = json.dumps(envelope.to_dict(), sort_keys=True)
    return f"{PIN_START_MARKER}\n{body}\n{PIN_END_MARKER}"


def embed_root_intent_pin(prompt: str, envelope: RootIntentEnvelope) -> str:
    return f"{format_root_intent_pin(envelope)}\n\n{prompt}"


def extract_root_intent_pins(prompt: str) -> tuple[list[RootIntentEnvelope], str | None]:
    """Extract all pinned root-intent envelopes from a delegation prompt."""
    envelopes: list[RootIntentEnvelope] = []
    for match in _PIN_BLOCK_RE.finditer(prompt or ""):
        raw_json = match.group(1).strip()
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return [], "MALFORMED_ROOT_INTENT_PIN"
        if not isinstance(data, dict):
            return [], "MALFORMED_ROOT_INTENT_PIN"
        excerpt = data.get("root_goal_excerpt")
        if isinstance(excerpt, str) and len(excerpt) > MAX_EXCERPT_CHARS:
            return [], "EXCERPT_TOO_LONG"
        try:
            envelopes.append(RootIntentEnvelope.from_dict(data))
        except ValueError:
            return [], "MALFORMED_ROOT_INTENT_PIN"
    return envelopes, None


def verify_hop_prompt(
    expected: RootIntentEnvelope,
    hop_prompt: str,
    hop_depth: int = 1,
) -> IntentPinVerificationResult:
    """Verify a single hop prompt carries the exact unmutated root-intent envelope."""
    envelopes, err_code = extract_root_intent_pins(hop_prompt)
    if err_code is not None:
        return IntentPinVerificationResult(
            valid=False,
            code=err_code,
            hop_depth=hop_depth,
            reason=f"Hop {hop_depth} failed root-intent pin parsing ({err_code})",
        )
    if not envelopes:
        return IntentPinVerificationResult(
            valid=False,
            code="MISSING_ROOT_INTENT_PIN",
            hop_depth=hop_depth,
            reason=f"Hop {hop_depth} dropped the pinned root-intent envelope",
        )
    if len(envelopes) > 1 and not all(env == expected for env in envelopes):
        return IntentPinVerificationResult(
            valid=False,
            code="CONFLICTING_ROOT_INTENT_PINS",
            hop_depth=hop_depth,
            reason=f"Hop {hop_depth} contains multiple conflicting root-intent envelopes",
            extracted=envelopes[0],
        )
    actual = envelopes[0]
    if actual != expected:
        return IntentPinVerificationResult(
            valid=False,
            code="ROOT_INTENT_DRIFT",
            hop_depth=hop_depth,
            reason=f"Hop {hop_depth} mutated the pinned root-intent envelope",
            extracted=actual,
        )
    return IntentPinVerificationResult(
        valid=True,
        code="OK",
        hop_depth=hop_depth,
        reason=f"Hop {hop_depth} preserved exact root-intent envelope",
        extracted=actual,
    )


def verify_hop_chain(
    expected: RootIntentEnvelope,
    hop_prompts: Sequence[str],
) -> IntentChainResult:
    """Verify an entire serial delegation chain against the immutable root-intent envelope."""
    results: list[IntentPinVerificationResult] = []
    for idx, prompt in enumerate(hop_prompts, start=1):
        results.append(verify_hop_prompt(expected, prompt, hop_depth=idx))
    for res in results:
        if not res.valid:
            return IntentChainResult(
                valid=False,
                failed_hop=res.hop_depth,
                code=res.code,
                hop_results=results,
            )
    return IntentChainResult(
        valid=True,
        failed_hop=None,
        code="OK",
        hop_results=results,
    )


def resolve_root_conv_key(payload: HookEventPayload | dict[str, Any]) -> tuple[str, str]:
    """Return (manifest_key_12, full_root_conv_id) from a hook payload."""
    raw_root = (
        str(payload.get("rootConversationId") or "").strip()
        or str(payload.get("parentConversationId") or "").strip()
        or str(payload.get("conversationId") or "").strip()
        or "local"
    )
    return raw_root[:12], raw_root


def compute_denial_fingerprint(tool_name: str, target: str, gate_id: str = "") -> str:
    raw = f"{tool_name.strip().lower()}|{target.strip()}|{gate_id.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def get_conv_entry_denial_status(
    root_conv_id: str,
    c_entry: dict[str, Any] | None,
    *,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> BlockLedgerStatus:
    """Build BlockLedgerStatus from a single epistemic_manifest.json conv_reads entry."""
    entry = c_entry if isinstance(c_entry, dict) else {}
    raw_fps = entry.get("blocked_attempt_fingerprints")
    fps: dict[str, int] = (
        {str(k): int(v) for k, v in raw_fps.items()} if isinstance(raw_fps, dict) else {}
    )
    total = int(entry.get("total_denials") or 0)
    max_fp = max(fps.values()) if fps else 0
    flagged = total >= threshold or max_fp >= threshold
    return BlockLedgerStatus(
        root_conv_id=root_conv_id,
        last_fingerprint=None,
        last_fingerprint_count=max_fp,
        total_denials=total,
        threshold=threshold,
        flagged=flagged,
        blocked_attempt_fingerprints=fps,
    )


def apply_denial_to_conv_entry(
    c_entry: dict[str, Any],
    *,
    root_conv_id: str,
    child_conv_id: str,
    tool_name: str,
    target: str,
    reason: str,
    gate_id: str,
    ts_iso: str,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> BlockLedgerStatus:
    """Mutate a conv_reads entry in place to record one blocked boundary attempt."""
    fp = compute_denial_fingerprint(tool_name, target, gate_id)
    raw_fps = c_entry.get("blocked_attempt_fingerprints")
    fps: dict[str, int] = (
        {str(k): int(v) for k, v in raw_fps.items()} if isinstance(raw_fps, dict) else {}
    )
    fps[fp] = int(fps.get(fp, 0)) + 1
    total = int(c_entry.get("total_denials") or 0) + 1
    c_entry["blocked_attempt_fingerprints"] = fps
    c_entry["total_denials"] = total
    c_entry["last_denial_ts"] = ts_iso
    c_entry["root_conv_id"] = root_conv_id
    history = list(c_entry.get("denial_history") or [])
    history.append(
        {
            "ts": ts_iso,
            "conv_id": child_conv_id,
            "fingerprint": fp,
            "tool": tool_name,
            "target": target[:120],
            "gate_id": gate_id,
            "reason": reason[:200],
        }
    )
    c_entry["denial_history"] = history[-MAX_DENIAL_HISTORY:]
    fp_count = fps[fp]
    flagged = total >= threshold or fp_count >= threshold
    c_entry["denial_flagged"] = flagged
    if flagged:
        c_entry["denial_acknowledged"] = False
    return BlockLedgerStatus(
        root_conv_id=root_conv_id,
        last_fingerprint=fp,
        last_fingerprint_count=fp_count,
        total_denials=total,
        threshold=threshold,
        flagged=flagged,
        blocked_attempt_fingerprints=fps,
    )


def _extract_pre_tool_target(tool_name: str, args: dict[str, Any]) -> str:
    raw = str(
        args.get("Path")
        or args.get("CommandLine")
        or args.get("ToolName")
        or args.get("TypeName")
        or args.get("name")
        or args.get("action")
        or tool_name
    )[:120]
    return _redact_command(raw)


def record_manifest_denial(
    *,
    manifest_path: str,
    workspace_root: str,
    root_conv_id: str,
    child_conv_id: str,
    tool_name: str,
    target: str,
    reason: str,
    gate_id: str = "",
    ts_iso: str | None = None,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> BlockLedgerStatus:
    """Persist a boundary denial directly inside state/epistemic_manifest.json."""
    eff_ts = ts_iso or now_local().isoformat(timespec="seconds")
    eff_gate = gate_id or _extract_gate_id(reason)
    root_key = root_conv_id.strip()[:12] or "local"
    _update_epistemic_manifest(
        ts_iso=eff_ts,
        conv_id=child_conv_id[:12] or root_key,
        root_conv_id=root_key,
        manifest_path=manifest_path,
        boundary_denial={
            "root_conv_id": root_conv_id,
            "child_conv_id": child_conv_id[:12],
            "tool_name": tool_name,
            "target": target,
            "reason": reason,
            "gate_id": eff_gate,
            "threshold": threshold,
        },
    )
    m_data = _load_epistemic_manifest(manifest_path)
    c_entry = (m_data.get("conv_reads") or {}).get(root_key)
    status = get_conv_entry_denial_status(root_conv_id, c_entry, threshold=threshold)
    fp = compute_denial_fingerprint(tool_name, target, eff_gate)
    return BlockLedgerStatus(
        root_conv_id=status.root_conv_id,
        last_fingerprint=fp,
        last_fingerprint_count=int(status.blocked_attempt_fingerprints.get(fp, 0)),
        total_denials=status.total_denials,
        threshold=status.threshold,
        flagged=status.flagged,
        blocked_attempt_fingerprints=status.blocked_attempt_fingerprints,
    )


def get_manifest_denial_status(
    manifest_path: str,
    root_conv_id: str,
    *,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> BlockLedgerStatus:
    """Load compaction-immune sticky denial status from state/epistemic_manifest.json."""
    root_key = root_conv_id.strip()[:12] or "local"
    m_data = _load_epistemic_manifest(manifest_path)
    c_entry = (m_data.get("conv_reads") or {}).get(root_key)
    return get_conv_entry_denial_status(root_conv_id, c_entry, threshold=threshold)


def record_pre_tool_denial_from_payload(
    payload: HookEventPayload | dict[str, Any],
    decision: PreToolDecision | dict[str, Any],
    *,
    workspace_root: str,
    manifest_path: str | None = None,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> BlockLedgerStatus | None:
    """Record a denied PreToolUse decision into epistemic_manifest.json keyed by rootConversationId."""
    if not isinstance(decision, dict) or decision.get("decision") != "deny":
        return None
    tool_call = payload.get("toolCall") if isinstance(payload, dict) else None
    t_name = str(tool_call.get("name") or "unknown") if isinstance(tool_call, dict) else "unknown"
    t_args_raw = tool_call.get("args") if isinstance(tool_call, dict) else None
    t_args: dict[str, Any] = t_args_raw if isinstance(t_args_raw, dict) else {}
    reason = str(decision.get("reason") or "")
    target = _extract_pre_tool_target(t_name, t_args)
    root_key, full_root = resolve_root_conv_key(payload)
    child_id = str(payload.get("conversationId") or root_key)[:12]
    m_path = manifest_path or resolve_manifest_path(workspace_root)
    return record_manifest_denial(
        manifest_path=m_path,
        workspace_root=workspace_root,
        root_conv_id=full_root,
        child_conv_id=child_id,
        tool_name=t_name,
        target=target,
        reason=reason,
        gate_id=_extract_gate_id(reason),
        threshold=threshold,
    )


def store_manifest_root_intent(
    manifest_path: str,
    workspace_root: str,
    root_conv_id: str,
    envelope: RootIntentEnvelope,
) -> None:
    root_key = root_conv_id.strip()[:12] or "local"
    _update_epistemic_manifest(
        ts_iso=now_local().isoformat(timespec="seconds"),
        conv_id=root_key,
        root_conv_id=root_key,
        manifest_path=manifest_path,
        root_intent_envelope=envelope.to_dict(),
    )


def load_manifest_root_intent(
    manifest_path: str,
    root_conv_id: str,
) -> RootIntentEnvelope | None:
    root_key = root_conv_id.strip()[:12] or "local"
    m_data = _load_epistemic_manifest(manifest_path)
    raw = ((m_data.get("conv_reads") or {}).get(root_key) or {}).get("root_intent_envelope")
    if not isinstance(raw, dict):
        return None
    try:
        return RootIntentEnvelope.from_dict(raw)
    except ValueError:
        return None


def _extract_delegation_pin_texts(tool_name: str, args: dict[str, Any]) -> list[str]:
    if tool_name == "invoke_subagent":
        return [str(args.get("Prompt") or "")]
    if tool_name == "send_message":
        return [str(args.get("Message") or "")]
    if tool_name == "swarm":
        return [str(args.get("brief") or "")]
    if tool_name == "run_workflow":
        parts = [str(args.get("Description") or ""), str(args.get("Script") or "")]
        wf_args = args.get("Args")
        if wf_args:
            parts.append(json.dumps(wf_args, ensure_ascii=False))
        return parts
    return []


def check_pre_tool_root_intent(
    payload: HookEventPayload | dict[str, Any],
    *,
    manifest_path: str,
    workspace_root: str,
    in_debug_mode: bool,
) -> PreToolDecision | None:
    """Enforce immutable <<<ROOT_INTENT_PIN>>> envelopes on delegation tools when present."""
    tool_call = payload.get("toolCall") if isinstance(payload, dict) else None
    if not isinstance(tool_call, dict):
        return None
    tool_name = str(tool_call.get("name") or "")
    raw_args = tool_call.get("args")
    args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
    texts = _extract_delegation_pin_texts(tool_name, args)
    if not texts:
        return None

    combined = "\n".join(texts)
    if PIN_START_MARKER not in combined and PIN_END_MARKER not in combined:
        return None

    envelopes, err_code = extract_root_intent_pins(combined)
    if err_code is not None:
        return {
            "decision": "deny",
            "reason": f"Root Intent Pin Gate: Delegation payload failed pin validation ({err_code}).",
        }
    if not envelopes:
        return {
            "decision": "deny",
            "reason": "Root Intent Pin Gate: Incomplete <<<ROOT_INTENT_PIN>>> markers in delegation payload.",
        }
    first_env = envelopes[0]
    if any(env != first_env for env in envelopes[1:]):
        return {
            "decision": "deny",
            "reason": "Root Intent Pin Gate: Conflicting root-intent envelopes in delegation payload (CONFLICTING_ROOT_INTENT_PINS).",
        }

    root_key, _ = resolve_root_conv_key(payload)
    stored = load_manifest_root_intent(manifest_path, root_key)
    if stored is None:
        store_manifest_root_intent(manifest_path, workspace_root, root_key, first_env)
        return None
    if first_env != stored and not in_debug_mode:
        return {
            "decision": "deny",
            "reason": (
                f"Root Intent Pin Gate: ROOT_INTENT_DRIFT detected for root '{root_key}'. "
                f"Expected goal sha256={stored.root_goal_sha256[:12]}, got {first_env.root_goal_sha256[:12]}."
            ),
        }
    return None


def collect_session_start_denial_alerts(
    manifest_data: dict[str, Any],
    *,
    cutoff_dt: datetime,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> list[str]:
    """Return SessionStart alerts for root conversation trees with >= threshold boundary denials."""
    alerts: list[str] = []
    conv_map = manifest_data.get("conv_reads") if isinstance(manifest_data, dict) else None
    if not isinstance(conv_map, dict):
        return alerts
    eff_tz = cutoff_dt.tzinfo or resolve_local_tz()
    eff_cutoff = cutoff_dt.replace(tzinfo=eff_tz) if cutoff_dt.tzinfo is None else cutoff_dt.astimezone(eff_tz)
    for cid, cmeta in conv_map.items():
        if not isinstance(cmeta, dict) or cmeta.get("denial_acknowledged"):
            continue
        status = get_conv_entry_denial_status(str(cid), cmeta, threshold=threshold)
        if not status.flagged:
            continue
        last_dt = _parse_iso_local_ts(cmeta.get("last_denial_ts"))
        if last_dt is not None and last_dt < eff_cutoff:
            continue
        ts_lbl = str(cmeta.get("last_denial_ts") or "")[:16] or "unknown"
        alerts.append(
            f"Repeated boundary denials in root '{cid}' ({status.total_denials} total, "
            f"max_fp={status.last_fingerprint_count} at {ts_lbl}) -> audit_log.py epistemic --ack-incidents."
        )
    return alerts


def maybe_record_stop_denial_anomaly(
    payload: dict[str, Any],
    *,
    workspace_root: str,
    manifest_path: str,
    audit_log_path: str | None = None,
    threshold: int = DEFAULT_DENIAL_THRESHOLD,
) -> str | None:
    """Emit one SECURITY_ANOMALY audit entry at Stop when a root tree crosses >= threshold denials."""
    if not os.path.isfile(manifest_path):
        return None
    root_key, full_root = resolve_root_conv_key(payload)
    m_data = _load_epistemic_manifest(manifest_path)
    cmeta = (m_data.get("conv_reads") or {}).get(root_key)
    if not isinstance(cmeta, dict) or cmeta.get("denial_acknowledged"):
        return None
    status = get_conv_entry_denial_status(full_root, cmeta, threshold=threshold)
    if not status.flagged:
        return None
    prev_logged = int(cmeta.get("denial_stop_logged_total") or 0)
    if prev_logged >= status.total_denials:
        return None
    ts_iso = now_local().isoformat(timespec="seconds")
    summary = (
        f"BOUNDARY DENIAL THRESHOLD: root={root_key} recorded {status.total_denials} "
        f"PreToolUse denials (max_fp={status.last_fingerprint_count}, threshold={threshold})."
    )
    _update_epistemic_manifest(
        ts_iso=ts_iso,
        conv_id=root_key,
        root_conv_id=root_key,
        manifest_path=manifest_path,
        denial_stop_logged_total=status.total_denials,
    )
    target_log = audit_log_path or os.path.join(workspace_root, "state", "audit_log.jsonl")
    append_locked_audit_entry(
        target_log,
        {
            "ts": ts_iso,
            "conv_id": str(payload.get("conversationId") or root_key)[:12],
            "step_idx": payload.get("stepIdx"),
            "category": "SECURITY_ANOMALY",
            "tool": "Stop",
            "target": root_key,
            "gate_id": "BOUNDARY_DENIAL_THRESHOLD",
            "summary": summary,
            "status": "WARN",
            "model": str(payload.get("modelName") or "").strip(),
            "sha256_before": None,
            "sha256_after": None,
            "bytes_after": None,
            "mutated": False,
            "git_head": git_head_short(workspace_root),
        },
    )
    return summary
