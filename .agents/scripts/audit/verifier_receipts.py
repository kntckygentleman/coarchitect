"""Deterministic Verifier Receipt Gate for multi-agent verification claims (Python 3.9 stdlib only).

Supports both Antigravity's native `transcript.jsonl` / `transcript_full.jsonl` format
(`PLANNER_RESPONSE` steps with `tool_calls[]` paired positionally with sequential `GENERIC`
result steps, unwrapping JSON-quoted string arguments) and flat hook-event dicts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
from typing import Any, Iterable, Sequence

READ_TOOLS = frozenset({"read_file", "view_file"})
COMMAND_TOOLS = frozenset({"run_command", "run_shell_command", "execute_command"})
PASS_VERDICTS = frozenset({"no_changes_required", "pass", "passed", "approved", "ok", "lgtm"})

_PATH_ARG_KEYS = ("Path", "TargetFile", "AbsolutePath", "path", "target_file")
_CMD_ARG_KEYS = ("CommandLine", "command", "cmd")
_EXIT_CODE_RE = re.compile(r"Command exited with code (-?\d+)\.")
_TIMESTAMP_LINE_RE = re.compile(r"^(?:Created At|Completed At):[^\n]*\n?")
_ERROR_BODY_PREFIXES = (
    "Hook blocked",
    "Encountered error",
    "Tool call denied",
    "tool call denied",
)


@dataclass(frozen=True)
class ToolReceipt:
    """Single parsed tool-call receipt from a child or verifier transcript."""

    step_idx: int | None
    tool_name: str
    target: str
    had_error: bool
    exit_code: int | None
    raw_error: str


@dataclass
class TranscriptReceipts:
    """Aggregated non-error and errored read/command receipts extracted from a transcript."""

    read_files: set[str]
    errored_reads: set[str]
    executed_commands: list[str]
    errored_commands: list[str]
    total_records: int


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Result of cross-checking a verifier claim against transcript receipts."""

    accepted: bool
    status: str
    verdict: str
    missing_files: list[str]
    unverified_claimed_files: list[str]
    missing_checks: list[str]
    unverified_claimed_checks: list[str]
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _unwrap_tc_arg(val: Any) -> str:
    """Unwrap JSON-quoted string arguments emitted by Antigravity transcripts."""
    if val is None:
        return ""
    s = val if isinstance(val, str) else str(val)
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            parsed = json.loads(s)
            if isinstance(parsed, str):
                return parsed
        except json.JSONDecodeError:
            pass
    return s


def _strip_timestamp_headers(content: str) -> str:
    """Strip leading Created At / Completed At lines emitted at the top of GENERIC outputs."""
    body = content or ""
    for _ in range(4):
        m = _TIMESTAMP_LINE_RE.match(body)
        if not m:
            break
        body = body[m.end() :]
    return body.lstrip()


def _normalize_path(raw_path: str, workspace_root: str | None = None) -> str:
    cleaned = _unwrap_tc_arg(raw_path).strip().replace("\\", "/")
    if not cleaned:
        return ""
    if workspace_root:
        ws_real = os.path.realpath(workspace_root)
        if os.path.isabs(cleaned):
            cand_real = os.path.realpath(cleaned)
            try:
                if os.path.commonpath([cand_real, ws_real]) == ws_real:
                    rel = os.path.relpath(cand_real, ws_real).replace("\\", "/")
                    cleaned = rel
            except ValueError:
                pass
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _normalize_command(cmd: str) -> str:
    return " ".join(_unwrap_tc_arg(cmd).strip().split())


def _split_command_segments(cmd: str) -> list[str]:
    """Split shell command on && and ; outside single/double quotes."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and quote != "'":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch in ("'", '"'):
            if quote == ch:
                quote = None
            elif quote is None:
                quote = ch
            buf.append(ch)
            i += 1
            continue
        if quote is None:
            if ch == ";":
                seg = _normalize_command("".join(buf))
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                seg = _normalize_command("".join(buf))
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
        buf.append(ch)
        i += 1
    tail = _normalize_command("".join(buf))
    if tail:
        segments.append(tail)
    return segments


def _command_matches(required_cmd: str, observed_cmd: str) -> bool:
    req_norm = _normalize_command(required_cmd)
    if not req_norm:
        return False
    for seg in _split_command_segments(observed_cmd):
        if seg.startswith("cd ") or seg == "cd":
            continue
        if seg == req_norm or seg.startswith(req_norm + " "):
            return True
    return False


def _extract_first_str(mapping: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        if key not in mapping:
            continue
        val = _unwrap_tc_arg(mapping.get(key)).strip()
        if val:
            return val
    return ""


def _parse_exit_code(rec: dict[str, Any], content: str) -> int | None:
    raw_exit = rec.get("exitCode")
    if isinstance(raw_exit, int) and not isinstance(raw_exit, bool):
        return raw_exit
    raw_exit_alt = rec.get("exit_code")
    if isinstance(raw_exit_alt, int) and not isinstance(raw_exit_alt, bool):
        return raw_exit_alt
    match = _EXIT_CODE_RE.search(content)
    if match:
        return int(match.group(1))
    return None


def _coerce_args_dict(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str) and raw_args.strip().startswith("{"):
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


def _extract_tool_and_args(rec: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tool_call = rec.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name") or "").strip()
        return name, _coerce_args_dict(tool_call.get("args"))
    tool_name = str(rec.get("toolName") or rec.get("tool_name") or rec.get("name") or "").strip()
    if tool_name:
        args = rec.get("args")
        if args is None:
            args = rec.get("tool_args")
        return tool_name, _coerce_args_dict(args)
    return "", {}


def _result_record_had_error(res_rec: dict[str, Any], *, require_done_status: bool = False) -> bool:
    content = str(res_rec.get("content") or res_rec.get("output") or "")
    err_str = str(res_rec.get("error") or "").strip()
    status_upper = str(res_rec.get("status") or "").strip().upper()
    exit_code = _parse_exit_code(res_rec, content)
    body_head = _strip_timestamp_headers(content)
    status_bad = (bool(status_upper) and status_upper != "DONE") if require_done_status else (
        status_upper in {"ERROR", "FAILED", "CANCELED", "CANCELLED"}
    )
    return (
        bool(res_rec.get("hadError"))
        or bool(err_str)
        or status_bad
        or (exit_code is not None and exit_code != 0)
        or body_head.startswith(_ERROR_BODY_PREFIXES)
    )


def _record_tool_receipt(
    tool_name: str,
    args: dict[str, Any],
    *,
    had_error: bool,
    workspace_root: str | None,
    read_files: set[str],
    errored_reads: set[str],
    executed_commands: list[str],
    errored_commands: list[str],
) -> None:
    if tool_name in READ_TOOLS:
        raw_path = _extract_first_str(args, _PATH_ARG_KEYS)
        norm_path = _normalize_path(raw_path, workspace_root)
        if not norm_path:
            return
        if had_error:
            errored_reads.add(norm_path)
        else:
            read_files.add(norm_path)
    elif tool_name in COMMAND_TOOLS:
        raw_cmd = _extract_first_str(args, _CMD_ARG_KEYS)
        norm_cmd = _normalize_command(raw_cmd)
        if not norm_cmd:
            return
        if had_error:
            errored_commands.append(norm_cmd)
        else:
            executed_commands.append(norm_cmd)


def resolve_conversation_transcript(
    conv_id: str,
    brain_root: str | os.PathLike[str] | None = None,
) -> Path | None:
    """Resolve an Antigravity conversation ID (or unique prefix) to transcript_full/transcript JSONL."""
    cid = str(conv_id or "").strip()
    if not cid or "/" in cid or "\\" in cid or ".." in cid:
        return None
    root = Path(brain_root) if brain_root is not None else (Path.home() / ".gemini" / "antigravity" / "brain")
    if not root.is_dir():
        return None
    target_dir = root / cid
    if not target_dir.is_dir():
        matches = [p for p in sorted(root.iterdir()) if p.is_dir() and p.name.startswith(cid)]
        if len(matches) != 1:
            return None
        target_dir = matches[0]
    logs_dir = target_dir / ".system_generated" / "logs"
    for fname in ("transcript_full.jsonl", "transcript.jsonl"):
        cand = logs_dir / fname
        if cand.is_file():
            return cand
    return None


def _select_transcript_path(transcript: str | os.PathLike[str]) -> Path:
    path = Path(transcript)
    if path.name == "transcript.jsonl":
        full_cand = path.with_name("transcript_full.jsonl")
        if full_cand.is_file():
            return full_cand
    return path


def _iter_transcript_records(
    transcript: str | os.PathLike[str] | Iterable[dict[str, Any]],
) -> Iterable[dict[str, Any]]:
    if isinstance(transcript, (str, os.PathLike)):
        path = _select_transcript_path(transcript)
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    yield obj
    else:
        for item in transcript:
            if isinstance(item, dict):
                yield item


def parse_transcript_receipts(
    transcript: str | os.PathLike[str] | Iterable[dict[str, Any]],
    workspace_root: str | None = None,
) -> TranscriptReceipts:
    """Parse read_file/view_file and run_command receipts from native or flat JSONL transcripts."""
    read_files: set[str] = set()
    errored_reads: set[str] = set()
    executed_commands: list[str] = []
    errored_commands: list[str] = []

    records = list(_iter_transcript_records(transcript))
    total_records = len(records)

    for idx, rec in enumerate(records):
        rec_type = str(rec.get("type") or "").strip().upper()
        if rec_type == "PLANNER_RESPONSE" and isinstance(rec.get("tool_calls"), list):
            tool_calls = [tc for tc in rec["tool_calls"] if isinstance(tc, dict)]
            if not tool_calls:
                continue
            generic_results: list[dict[str, Any]] = []
            for follow in records[idx + 1 :]:
                f_type = str(follow.get("type") or "").strip().upper()
                if f_type in ("PLANNER_RESPONSE", "USER_INPUT"):
                    break
                if f_type == "GENERIC":
                    generic_results.append(follow)
            for offset, tc in enumerate(tool_calls):
                t_name = str(tc.get("name") or tc.get("toolName") or "").strip()
                if not t_name:
                    continue
                t_args = _coerce_args_dict(tc.get("args"))
                if offset >= len(generic_results):
                    had_error = True
                else:
                    had_error = _result_record_had_error(
                        generic_results[offset],
                        require_done_status=True,
                    )
                _record_tool_receipt(
                    t_name,
                    t_args,
                    had_error=had_error,
                    workspace_root=workspace_root,
                    read_files=read_files,
                    errored_reads=errored_reads,
                    executed_commands=executed_commands,
                    errored_commands=errored_commands,
                )
            continue

        if rec_type == "GENERIC":
            continue

        event = str(rec.get("event") or "").strip().lower()
        # A PreToolUse check is not proof that the tool actually ran.
        if event == "pre_tool_use":
            continue

        tool_name, args = _extract_tool_and_args(rec)
        if not tool_name:
            continue

        had_error = _result_record_had_error(rec, require_done_status=False)
        _record_tool_receipt(
            tool_name,
            args,
            had_error=had_error,
            workspace_root=workspace_root,
            read_files=read_files,
            errored_reads=errored_reads,
            executed_commands=executed_commands,
            errored_commands=errored_commands,
        )

    return TranscriptReceipts(
        read_files=read_files,
        errored_reads=errored_reads,
        executed_commands=executed_commands,
        errored_commands=errored_commands,
        total_records=total_records,
    )


def verify_verifier_claim(
    claim: dict[str, Any],
    transcript: str | os.PathLike[str] | Iterable[dict[str, Any]],
    required_files: Sequence[str] = (),
    required_checks: Sequence[str] = (),
    workspace_root: str | None = None,
) -> ReceiptVerificationResult:
    """Validate a verifier claim dict against non-error tool receipts in its transcript."""
    if not isinstance(claim, dict):
        return ReceiptVerificationResult(
            accepted=False,
            status="UNVERIFIED_CLAIM",
            verdict="",
            missing_files=[],
            unverified_claimed_files=[],
            missing_checks=[],
            unverified_claimed_checks=[],
            reasons=["Claim payload must be a dict"],
        )

    verdict = claim.get("verdict")
    inspected = claim.get("inspected_files")
    executed = claim.get("executed_checks")
    if (
        not isinstance(verdict, str)
        or not verdict.strip()
        or not isinstance(inspected, list)
        or not all(isinstance(x, str) for x in inspected)
        or not isinstance(executed, list)
        or not all(isinstance(x, str) for x in executed)
    ):
        return ReceiptVerificationResult(
            accepted=False,
            status="UNVERIFIED_CLAIM",
            verdict=str(verdict or ""),
            missing_files=[],
            unverified_claimed_files=[],
            missing_checks=[],
            unverified_claimed_checks=[],
            reasons=["Claim must contain string verdict, list[str] inspected_files, and list[str] executed_checks"],
        )

    verdict_norm = verdict.strip()
    if verdict_norm.lower() not in PASS_VERDICTS:
        return ReceiptVerificationResult(
            accepted=True,
            status="NON_PASS_VERDICT",
            verdict=verdict_norm,
            missing_files=[],
            unverified_claimed_files=[],
            missing_checks=[],
            unverified_claimed_checks=[],
            reasons=[],
        )

    try:
        receipts = parse_transcript_receipts(transcript, workspace_root=workspace_root)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return ReceiptVerificationResult(
            accepted=False,
            status="UNVERIFIED_CLAIM",
            verdict=verdict_norm,
            missing_files=[],
            unverified_claimed_files=[],
            missing_checks=[],
            unverified_claimed_checks=[],
            reasons=[f"Unable to parse verifier transcript receipts: {exc}"],
        )

    reasons: list[str] = []
    missing_files: list[str] = []
    unverified_claimed_files: list[str] = []
    missing_checks: list[str] = []
    unverified_claimed_checks: list[str] = []

    for req_f in required_files:
        norm_f = _normalize_path(req_f, workspace_root)
        if not norm_f or norm_f not in receipts.read_files:
            missing_files.append(req_f)
            reasons.append(f"Required file lacks non-error read receipt: {req_f}")

    for claimed_f in inspected:
        norm_f = _normalize_path(claimed_f, workspace_root)
        if not norm_f or norm_f not in receipts.read_files:
            unverified_claimed_files.append(claimed_f)
            reasons.append(f"Claimed inspected_file lacks non-error read receipt: {claimed_f}")

    for req_c in required_checks:
        if not any(_command_matches(req_c, obs) for obs in receipts.executed_commands):
            missing_checks.append(req_c)
            reasons.append(f"Required check lacks non-error run_command receipt: {req_c}")

    for claimed_c in executed:
        if not any(_command_matches(claimed_c, obs) for obs in receipts.executed_commands):
            unverified_claimed_checks.append(claimed_c)
            reasons.append(f"Claimed executed_check lacks non-error run_command receipt: {claimed_c}")

    if reasons:
        return ReceiptVerificationResult(
            accepted=False,
            status="UNVERIFIED_CLAIM",
            verdict=verdict_norm,
            missing_files=missing_files,
            unverified_claimed_files=unverified_claimed_files,
            missing_checks=missing_checks,
            unverified_claimed_checks=unverified_claimed_checks,
            reasons=reasons,
        )

    return ReceiptVerificationResult(
        accepted=True,
        status="VERIFIED",
        verdict=verdict_norm,
        missing_files=[],
        unverified_claimed_files=[],
        missing_checks=[],
        unverified_claimed_checks=[],
        reasons=[],
    )
