#!/usr/bin/env python3
"""Provider-Agnostic Inbox Triage, Tone Sampling, & Two-Step Outbound Gate CLI."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Any, Callable

_SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from core_hooks import (  # noqa: E402
    _load_epistemic_manifest,
    lint_markdown_slop,
    lint_security_payload,
    prune_staged_replies,
    resolve_workspace_root,
    update_epistemic_manifest_atomic,
)

WORKSPACE_ROOT = Path(resolve_workspace_root(__file__))
MANIFEST_PATH = WORKSPACE_ROOT / "state" / "epistemic_manifest.json"
VOICE_SAMPLE_TTL_SECONDS = 24 * 3600


def _manifest_path() -> Path:
    override = os.environ.get("COARCHITECT_MANIFEST_PATH", "").strip()
    if override:
        return Path(os.path.abspath(os.path.expanduser(override)))
    return MANIFEST_PATH


def mutate_manifest_locked(mutator: Callable[[dict[str, Any]], Any]) -> Any:
    """Atomically read-modify-write epistemic_manifest.json under an exclusive file lock."""
    return update_epistemic_manifest_atomic(str(_manifest_path()), mutator)


def _read_json_input(input_path: str | None) -> Any:
    if input_path and input_path != "-":
        raw = Path(input_path).read_text(encoding="utf-8")
    elif not sys.stdin.isatty():
        raw = sys.stdin.read()
    else:
        raw = ""
    if not raw.strip():
        return []
    return json.loads(raw)


def _normalize_messages(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("messages", "threads", "items"):
            if isinstance(payload.get(key), list):
                return [m for m in payload[key] if isinstance(m, dict)]
        return [payload]
    if isinstance(payload, list):
        return [m for m in payload if isinstance(m, dict)]
    return []


def _trim_words(text: str, max_words: int = 200) -> str:
    words = text.split()
    if len(words) <= max_words:
        return " ".join(words)
    return " ".join(words[:max_words]) + "..."


def _expire_old_staged(rpl_map: dict[str, Any], now_dt: datetime) -> None:
    for rec in rpl_map.values():
        if not isinstance(rec, dict) or rec.get("status") != "STAGED":
            continue
        old_ts = str(rec.get("ts") or rec.get("staged_at") or "")
        if not old_ts:
            continue
        try:
            o_dt = datetime.fromisoformat(old_ts.replace("Z", "+00:00"))
            if o_dt.tzinfo is None:
                o_dt = o_dt.replace(tzinfo=timezone.utc)
            if (now_dt - o_dt).total_seconds() > VOICE_SAMPLE_TTL_SECONDS:
                rec["status"] = "EXPIRED"
        except ValueError:
            pass
    prune_staged_replies(rpl_map)


def cmd_triage(args: argparse.Namespace) -> None:
    """Condense raw inbound message payloads into a compact <=200-word digest."""
    raw_items = _normalize_messages(_read_json_input(getattr(args, "input", None)))
    limit = max(1, int(getattr(args, "limit", 25)))
    voice_samples = (_load_epistemic_manifest(str(_manifest_path())).get("voice_samples") or {})
    threads: list[dict[str, Any]] = []
    digest_parts: list[str] = []
    for item in raw_items[:limit]:
        chat_id = str(item.get("chat_id") or item.get("thread_id") or item.get("id") or "thread")
        sender = str(item.get("sender") or item.get("from") or item.get("title") or "Unknown")
        channel = str(item.get("channel") or item.get("network") or "inbox")
        ts = str(item.get("ts") or item.get("timestamp") or "")
        body = str(item.get("text") or item.get("body") or item.get("snippet") or "").strip()
        snippet = _trim_words(body, 28)
        row: dict[str, Any] = {"chat_id": chat_id, "sender": sender, "channel": channel, "ts": ts, "snippet": snippet}
        if isinstance(voice_samples, dict) and isinstance(voice_samples.get(chat_id), dict):
            row["has_voice_sample"] = True
            row["tone_sample_count"] = int(voice_samples[chat_id].get("my_message_count") or 0)
        threads.append(row)
        digest_parts.append(f"[{channel}] {sender} ({chat_id}): {snippet}")
    summary = _trim_words(" | ".join(digest_parts), max_words=200) if digest_parts else "No unread items."
    print(json.dumps({"count": len(threads), "digest": summary, "threads": threads}, indent=2))


def cmd_voice_sample(args: argparse.Namespace) -> None:
    """Record operator tone samples from JSON thread history into epistemic_manifest.json."""
    items = _normalize_messages(_read_json_input(getattr(args, "input", None)))
    chat_id = str(args.chat_id)
    outgoing = [
        str(m.get("text") or m.get("body") or "").strip()
        for m in items
        if (m.get("is_sender") or str(m.get("direction") or "").lower() == "outbound")
        and str(m.get("text") or m.get("body") or "").strip()
    ]
    latest_ts = max(
        (str(m.get("ts") or m.get("timestamp") or "") for m in items),
        default="",
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    preview = outgoing[-min(5, len(outgoing)) :]

    def _save_sample(data: dict[str, Any]) -> dict[str, Any]:
        rec = {
            "sampled_at": now_iso,
            "latest_incoming_ts": latest_ts,
            "my_message_count": len(outgoing),
            "sample_preview": preview,
        }
        data.setdefault("voice_samples", {})[chat_id] = rec
        data["updated_at"] = now_iso
        return rec

    rec = mutate_manifest_locked(_save_sample)
    print(json.dumps({"chat_id": chat_id, **rec}, indent=2))


def cmd_stage_reply(args: argparse.Namespace) -> None:
    sec_err = lint_security_payload("stage-reply", args.text)
    if sec_err:
        sys.stderr.write(f"Error ({sec_err})\n")
        sys.exit(1)
    if getattr(args, "strict_slop", False):
        slop_err = lint_markdown_slop("stage-reply.md", args.text)
        if slop_err:
            sys.stderr.write(f"Error ({slop_err})\n")
            sys.exit(1)

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    digest = hashlib.sha256(f"{args.chat_id}:{args.text}:{now_iso}".encode("utf-8")).hexdigest()[:6]
    approval_id = f"RPL-{digest}"
    channel = str(getattr(args, "channel", "messaging") or "messaging")
    latest_ts = str(getattr(args, "latest_ts", "") or "")

    def _stage(data: dict[str, Any]) -> dict[str, Any]:
        rpl_map = data.setdefault("staged_replies", {})
        _expire_old_staged(rpl_map, now_dt)
        for old_rec in rpl_map.values():
            if isinstance(old_rec, dict) and old_rec.get("status") == "STAGED" and old_rec.get("chat_id") == args.chat_id:
                old_rec["status"] = "SUPERSEDED"
                old_rec["superseded_by"] = approval_id
        rec = {
            "approval_id": approval_id,
            "channel": channel,
            "chat_id": args.chat_id,
            "text": args.text,
            "reply_to_message_id": getattr(args, "reply_to", None),
            "latest_incoming_ts": latest_ts or None,
            "ts": now_iso,
            "staged_at": now_iso,
            "user_input_sha256": str(data.get("last_user_input_sha256") or ""),
            "status": "STAGED",
        }
        rpl_map[approval_id] = rec
        data["updated_at"] = now_iso
        return rec

    entry = mutate_manifest_locked(_stage)
    print(json.dumps(entry, indent=2))


def cmd_stage_email(args: argparse.Namespace) -> None:
    to_addr = str(getattr(args, "to", "") or "").strip()
    reply_id = getattr(args, "reply_message_id", None) or getattr(args, "thread_id", None)
    if not to_addr and not reply_id:
        sys.stderr.write("Error: 'stage-email' requires --to or --thread-id.\n")
        sys.exit(1)

    subject = str(getattr(args, "subject", "") or "")
    body = str(getattr(args, "body", "") or "")
    if not body.strip():
        sys.stderr.write("Error: 'stage-email' requires a non-empty --body (empty bodies can never be approved).\n")
        sys.exit(1)
    for lbl, val in (("stage-email-subject", subject), ("stage-email-body", body)):
        sec_err = lint_security_payload(lbl, val)
        if sec_err:
            sys.stderr.write(f"Error ({sec_err})\n")
            sys.exit(1)
    if getattr(args, "strict_slop", False):
        slop_err = lint_markdown_slop("stage-email.md", f"{subject}\n{body}")
        if slop_err:
            sys.stderr.write(f"Error ({slop_err})\n")
            sys.exit(1)

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    digest = hashlib.sha256(f"email:{to_addr}:{subject}:{body}:{now_iso}".encode("utf-8")).hexdigest()[:6]
    approval_id = f"RPL-{digest}"

    def _stage_email(data: dict[str, Any]) -> dict[str, Any]:
        rpl_map = data.setdefault("staged_replies", {})
        _expire_old_staged(rpl_map, now_dt)
        for old_rec in rpl_map.values():
            if not isinstance(old_rec, dict) or old_rec.get("status") != "STAGED":
                continue
            if old_rec.get("channel") == "email" and (
                (reply_id and old_rec.get("thread_id") == reply_id)
                or (to_addr and old_rec.get("to") == to_addr and old_rec.get("subject") == subject)
            ):
                old_rec["status"] = "SUPERSEDED"
                old_rec["superseded_by"] = approval_id
        rec = {
            "approval_id": approval_id,
            "channel": "email",
            "to": to_addr,
            "cc": str(getattr(args, "cc", "") or ""),
            "bcc": str(getattr(args, "bcc", "") or ""),
            "subject": subject,
            "body": body,
            "thread_id": reply_id,
            "reply_to_message_id": getattr(args, "reply_message_id", None),
            "ts": now_iso,
            "staged_at": now_iso,
            "user_input_sha256": str(data.get("last_user_input_sha256") or ""),
            "status": "STAGED",
        }
        rpl_map[approval_id] = rec
        data["updated_at"] = now_iso
        return rec

    entry = mutate_manifest_locked(_stage_email)
    print(json.dumps(entry, indent=2))


cmd_stage_gmail = cmd_stage_email


def cmd_send_staged(args: argparse.Namespace) -> None:
    def _claim_sending(data: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        rec = (data.get("staged_replies") or {}).get(args.approval_id)
        if not isinstance(rec, dict):
            return None, f"Error: approval_id '{args.approval_id}' not found in {_manifest_path()}.\n"
        if rec.get("status") != "STAGED":
            return None, f"Error: approval_id '{args.approval_id}' has status '{rec.get('status')}'.\n"
        exp_ts = str(rec.get("latest_incoming_ts") or "")
        cur_ts = str(getattr(args, "current_latest_ts", "") or "")
        if exp_ts and cur_ts and cur_ts > exp_ts and not getattr(args, "force_stale", False):
            return (
                None,
                f"Error (Stale-Draft Race Gate): Newer incoming message ({cur_ts} > {exp_ts}) "
                f"arrived after {args.approval_id} was staged. Re-read thread or pass --force-stale.\n",
            )
        rec["status"] = "SENDING"
        rec["sending_ts"] = datetime.now(timezone.utc).isoformat()
        data.setdefault("staged_replies", {})[args.approval_id] = rec
        return dict(rec), ""

    entry, claim_err = mutate_manifest_locked(_claim_sending)
    if entry is None:
        sys.stderr.write(claim_err)
        sys.exit(1)

    def _revert_staged(data: dict[str, Any]) -> None:
        r = (data.get("staged_replies") or {}).get(args.approval_id)
        if isinstance(r, dict) and r.get("status") == "SENDING":
            r["status"] = "STAGED"
            r.pop("sending_ts", None)

    def _mark_unknown(err_msg: str, rc: int | None = None) -> None:
        def _upd(data: dict[str, Any]) -> None:
            r = (data.get("staged_replies") or {}).get(args.approval_id)
            if isinstance(r, dict) and r.get("status") == "SENDING":
                r["status"] = "SEND_UNKNOWN"
                r["send_error"] = err_msg[:300]
                if rc is not None:
                    r["transport_returncode"] = rc
        mutate_manifest_locked(_upd)

    transport_out = ""
    transport_cmd = str(getattr(args, "transport_cmd", "") or "").strip()
    cfg_transport = os.environ.get("COARCHITECT_OUTBOUND_TRANSPORT_CMD", "").strip()
    allow_cli_transport = os.environ.get("COARCHITECT_ALLOW_CLI_TRANSPORT_CMD", "").strip() == "1"
    if transport_cmd and not allow_cli_transport and transport_cmd != cfg_transport:
        mutate_manifest_locked(_revert_staged)
        sys.stderr.write(
            "Error (Outbound Transport Gate): Arbitrary --transport-cmd execution is disabled unless "
            "COARCHITECT_OUTBOUND_TRANSPORT_CMD matches or COARCHITECT_ALLOW_CLI_TRANSPORT_CMD=1.\n"
        )
        sys.exit(1)
    effective_transport = transport_cmd or cfg_transport
    if effective_transport:
        try:
            argv = shlex.split(effective_transport)
            if not argv:
                raise ValueError("empty transport command")
        except ValueError as exc:
            mutate_manifest_locked(_revert_staged)
            sys.stderr.write(f"Error parsing transport command for {args.approval_id}: {exc}\n")
            sys.exit(1)
        try:
            proc = subprocess.run(
                argv,
                input=json.dumps(entry),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except OSError as exc:
            mutate_manifest_locked(_revert_staged)
            sys.stderr.write(f"Error launching transport for {args.approval_id}: {exc}\n")
            sys.exit(1)
        except subprocess.TimeoutExpired as exc:
            _mark_unknown(f"transport timed out after {exc.timeout}s")
            sys.stderr.write(
                f"Error (SEND_UNKNOWN): transport timed out for {args.approval_id}; "
                "verify manually before retrying or dropping.\n"
            )
            sys.exit(1)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:300]
            _mark_unknown(detail or f"transport exited {proc.returncode}", rc=proc.returncode)
            sys.stderr.write(
                f"Error (SEND_UNKNOWN) executing transport for {args.approval_id}: {detail}\n"
            )
            sys.exit(1)
        transport_out = proc.stdout.strip()[:300]

    sent_iso = datetime.now(timezone.utc).isoformat()

    def _mark_sent(data: dict[str, Any]) -> dict[str, Any]:
        rec = data.setdefault("staged_replies", {}).get(args.approval_id) or entry
        if rec.get("status") == "DROPPED":
            rec["dropped_in_flight"] = True
        rec["status"] = "SENT"
        rec["sent_ts"] = sent_iso
        rec["sent_at"] = sent_iso
        if transport_out:
            rec["transport_output"] = transport_out
        data["staged_replies"][args.approval_id] = rec
        data["updated_at"] = sent_iso
        return rec

    updated = mutate_manifest_locked(_mark_sent)
    print(json.dumps(updated, indent=2))


def cmd_list_staged(_args: argparse.Namespace) -> None:
    def _read_staged(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        rpl_map = data.get("staged_replies") or {}
        staged = [v for v in rpl_map.values() if isinstance(v, dict) and v.get("status") == "STAGED"]
        in_flight = [
            v
            for v in rpl_map.values()
            if isinstance(v, dict)
            and (v.get("status") in ("SENDING", "SEND_UNKNOWN") or bool(v.get("dropped_in_flight")))
        ]
        return staged, in_flight

    items, in_flight = mutate_manifest_locked(_read_staged)
    print(json.dumps({"count": len(items), "staged": items, "in_flight": in_flight}, indent=2))


def cmd_drop_staged(args: argparse.Namespace) -> None:
    target = str(args.approval_id).strip().upper()

    def _drop(data: dict[str, Any]) -> list[str]:
        dropped: list[str] = []
        rpl_map = data.get("staged_replies") or {}
        for rid, rec in rpl_map.items():
            if not isinstance(rec, dict):
                continue
            status = rec.get("status")
            if rid.upper() == target and bool(rec.get("dropped_in_flight")):
                rec.pop("dropped_in_flight", None)
                rec["dropped_in_flight_acked"] = True
                dropped.append(rid)
            elif (target == "ALL" and status == "STAGED") or (
                rid.upper() == target and status in ("STAGED", "SENDING", "SEND_UNKNOWN")
            ):
                rec["status"] = "DROPPED"
                rec.pop("sending_ts", None)
                dropped.append(rid)
        return dropped

    dropped_ids = mutate_manifest_locked(_drop)
    print(json.dumps({"status": "OK", "dropped": dropped_ids}, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Provider-agnostic inbox triage and two-step outbound approval CLI",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tri = sub.add_parser("triage", help="Condense JSON inbox messages into a <=200-word digest", allow_abbrev=False)
    p_tri.add_argument("--input", default="-", help="Path to JSON payload or '-' for stdin")
    p_tri.add_argument("--limit", type=int, default=25)
    p_tri.set_defaults(func=cmd_triage)

    p_vce = sub.add_parser("voice-sample", help="Sample operator outgoing messages from JSON history", allow_abbrev=False)
    p_vce.add_argument("--chat-id", required=True)
    p_vce.add_argument("--input", default="-", help="Path to JSON message list or '-' for stdin")
    p_vce.set_defaults(func=cmd_voice_sample)

    p_stg = sub.add_parser("stage-reply", help="Stage an outbound chat/SMS reply for confirmation", allow_abbrev=False)
    p_stg.add_argument("--chat-id", required=True)
    p_stg.add_argument("--text", required=True)
    p_stg.add_argument("--channel", default="messaging")
    p_stg.add_argument("--reply-to", default=None)
    p_stg.add_argument("--latest-ts", default="")
    p_stg.add_argument("--strict-slop", action="store_true")
    p_stg.set_defaults(func=cmd_stage_reply)

    for alias in ("stage-email", "stage-gmail"):
        p_eml = sub.add_parser(alias, help="Stage an outbound email draft for confirmation", allow_abbrev=False)
        p_eml.add_argument("--to", default="")
        p_eml.add_argument("--cc", default="")
        p_eml.add_argument("--bcc", default="")
        p_eml.add_argument("--subject", required=True)
        p_eml.add_argument("--body", required=True)
        p_eml.add_argument("--thread-id", default=None)
        p_eml.add_argument("--reply-message-id", default=None)
        p_eml.add_argument("--strict-slop", action="store_true")
        p_eml.set_defaults(func=cmd_stage_email)

    p_snd = sub.add_parser("send-staged", help="Finalize and transmit a confirmed RPL-xxxxxx draft", allow_abbrev=False)
    p_snd.add_argument("--approval-id", required=True)
    p_snd.add_argument("--current-latest-ts", default="")
    p_snd.add_argument("--force-stale", action="store_true")
    p_snd.add_argument("--transport-cmd", default="", help="Optional command receiving staged JSON on stdin")
    p_snd.set_defaults(func=cmd_send_staged)

    p_lst = sub.add_parser("list-staged", help="List currently STAGED approval receipts", allow_abbrev=False)
    p_lst.set_defaults(func=cmd_list_staged)

    p_drp = sub.add_parser("drop-staged", help="Cancel a staged receipt (or ALL)", allow_abbrev=False)
    p_drp.add_argument("--approval-id", required=True)
    p_drp.set_defaults(func=cmd_drop_staged)

    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
