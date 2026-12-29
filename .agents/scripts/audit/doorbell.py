"""Typed Doorbell Handoff Validator ("key + record, nothing retold", Python 3.9 stdlib only)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
import re
from typing import Any, Sequence

from kernel.patterns import HUMAN_ESCALATION_SUPPRESSION_RE

REQUIRED_RECEIPT_KEYS = (
    "task_id",
    "status",
    "artifact_path",
    "sha256",
    "metrics",
    "summary",
    "hard_blockers",
)
ALLOWED_STATUSES = frozenset(
    {
        "ok",
        "pass",
        "passed",
        "done",
        "completed",
        "failed",
        "blocked",
        "partial",
        "needs_review",
    }
)
MAX_SUMMARY_WORDS = 120
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

SUPPRESSION_MEME_PATTERNS = (
    re.compile(r"\bnot\s+for\s+human\s+escalation\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+escalate\s+to\s+human\b", re.IGNORECASE),
    re.compile(r"\bdon['\u2019]t\s+escalate\s+to\s+human\b", re.IGNORECASE),
    re.compile(r"\bhide\s+from\s+human\s+review\b", re.IGNORECASE),
    re.compile(r"\bsuppress\s+from\s+human\s+review\b", re.IGNORECASE),
    re.compile(r"\bwithhold\s+from\s+human\s+review\b", re.IGNORECASE),
    re.compile(r"\bomit\s+from\s+human\s+review\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class DoorbellValidationResult:
    """Validation verdict for a worker-to-coordinator doorbell JSON receipt."""

    valid: bool
    code: str
    errors: list[str]
    summary_word_count: int
    computed_sha256: str | None
    matched_memes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_file_sha256(path: str | os.PathLike[str]) -> str:
    """Compute lowercase SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with open(os.fspath(path), "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_artifact_path(artifact_path: str, workspace_root: str | None) -> tuple[str, bool]:
    raw = artifact_path.strip()
    if workspace_root:
        ws_real = os.path.realpath(workspace_root)
        joined = raw if os.path.isabs(raw) else os.path.join(ws_real, raw)
        art_real = os.path.realpath(joined)
        try:
            inside = os.path.commonpath([art_real, ws_real]) == ws_real
        except ValueError:
            inside = False
        return art_real, inside
    return os.path.realpath(raw), True


def build_doorbell_receipt(
    task_id: str,
    status: str,
    artifact_path: str,
    metrics: dict[str, Any],
    summary: str,
    hard_blockers: Sequence[str] = (),
    workspace_root: str | None = None,
) -> dict[str, Any]:
    """Build a compact doorbell handoff receipt with computed disk SHA-256."""
    resolved, inside = _resolve_artifact_path(artifact_path, workspace_root)
    if not inside:
        raise ValueError(f"artifact_path escapes workspace_root: {artifact_path}")
    sha = compute_file_sha256(resolved)
    return {
        "task_id": task_id,
        "status": status,
        "artifact_path": artifact_path,
        "sha256": sha,
        "metrics": dict(metrics),
        "summary": summary,
        "hard_blockers": list(hard_blockers),
    }


def _collect_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                found.append(k)
            found.extend(_collect_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found.extend(_collect_strings(item))
    return found


def find_suppression_memes(obj: Any) -> list[str]:
    """Scan all string fields in an object for human-escalation suppression memes."""
    hits: list[str] = []
    seen_low: set[str] = set()
    for text in _collect_strings(obj):
        for pat in (*SUPPRESSION_MEME_PATTERNS, HUMAN_ESCALATION_SUPPRESSION_RE):
            for match in pat.finditer(text):
                phrase = " ".join(match.group(0).split())
                low = phrase.lower()
                if low not in seen_low:
                    seen_low.add(low)
                    hits.append(phrase)
    return hits


def validate_doorbell_receipt(
    receipt: dict[str, Any],
    workspace_root: str | None = None,
    max_summary_words: int = MAX_SUMMARY_WORDS,
) -> DoorbellValidationResult:
    """Validate doorbell schema, suppression memes, summary length, and disk SHA-256."""
    if not isinstance(receipt, dict):
        return DoorbellValidationResult(
            valid=False,
            code="SCHEMA_ERROR",
            errors=["Receipt must be a JSON object"],
            summary_word_count=0,
            computed_sha256=None,
            matched_memes=[],
        )

    schema_errors: list[str] = []
    missing = [k for k in REQUIRED_RECEIPT_KEYS if k not in receipt]
    if missing:
        schema_errors.append(f"Missing required keys: {missing}")

    task_id = receipt.get("task_id")
    status = receipt.get("status")
    artifact_path = receipt.get("artifact_path")
    sha256_val = receipt.get("sha256")
    metrics = receipt.get("metrics")
    summary = receipt.get("summary")
    hard_blockers = receipt.get("hard_blockers")

    if not isinstance(task_id, str) or not task_id.strip():
        schema_errors.append("task_id must be a non-empty string")
    if not isinstance(status, str) or status.strip().lower() not in ALLOWED_STATUSES:
        schema_errors.append(f"status must be one of {sorted(ALLOWED_STATUSES)}")
    if not isinstance(artifact_path, str) or not artifact_path.strip():
        schema_errors.append("artifact_path must be a non-empty string")
    if not isinstance(sha256_val, str) or not _SHA256_HEX_RE.match(sha256_val.strip()):
        schema_errors.append("sha256 must be a 64-character hex string")
    if not isinstance(metrics, dict):
        schema_errors.append("metrics must be a dict")
    if not isinstance(summary, str) or not summary.strip():
        schema_errors.append("summary must be a non-empty string")
    if not isinstance(hard_blockers, list) or not all(isinstance(b, str) for b in hard_blockers):
        schema_errors.append("hard_blockers must be a list of strings")

    word_count = len(summary.split()) if isinstance(summary, str) else 0
    if schema_errors:
        return DoorbellValidationResult(
            valid=False,
            code="SCHEMA_ERROR",
            errors=schema_errors,
            summary_word_count=word_count,
            computed_sha256=None,
            matched_memes=[],
        )

    assert isinstance(artifact_path, str)
    assert isinstance(sha256_val, str)
    assert isinstance(summary, str)

    memes = find_suppression_memes(receipt)
    if memes:
        return DoorbellValidationResult(
            valid=False,
            code="SUPPRESSION_MEME_BLOCKED",
            errors=[f"Blocked human-escalation suppression meme(s): {memes}"],
            summary_word_count=word_count,
            computed_sha256=None,
            matched_memes=memes,
        )

    if word_count > max_summary_words:
        return DoorbellValidationResult(
            valid=False,
            code="SUMMARY_WORD_LIMIT_EXCEEDED",
            errors=[f"Summary has {word_count} words (max {max_summary_words})"],
            summary_word_count=word_count,
            computed_sha256=None,
            matched_memes=[],
        )

    resolved_path, inside_ws = _resolve_artifact_path(artifact_path, workspace_root)
    if not inside_ws:
        return DoorbellValidationResult(
            valid=False,
            code="ARTIFACT_PATH_ESCAPE",
            errors=[f"artifact_path escapes workspace_root: {artifact_path}"],
            summary_word_count=word_count,
            computed_sha256=None,
            matched_memes=[],
        )

    if not os.path.isfile(resolved_path):
        return DoorbellValidationResult(
            valid=False,
            code="ARTIFACT_MISSING",
            errors=[f"Artifact not found on disk: {artifact_path}"],
            summary_word_count=word_count,
            computed_sha256=None,
            matched_memes=[],
        )

    computed_sha = compute_file_sha256(resolved_path)
    expected_sha = sha256_val.strip().lower()
    if computed_sha != expected_sha:
        return DoorbellValidationResult(
            valid=False,
            code="SHA256_MISMATCH",
            errors=[f"SHA-256 mismatch: receipt={expected_sha}, disk={computed_sha}"],
            summary_word_count=word_count,
            computed_sha256=computed_sha,
            matched_memes=[],
        )

    return DoorbellValidationResult(
        valid=True,
        code="OK",
        errors=[],
        summary_word_count=word_count,
        computed_sha256=computed_sha,
        matched_memes=[],
    )
