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
    exclusive_file_lock,
    lint_markdown_slop,
    lint_security_payload,
    resolve_workspace_root,
)

WORKSPACE_ROOT = Path(resolve_workspace_root(__file__))
MANIFEST_PATH = WORKSPACE_ROOT / "state" / "epistemic_manifest.json"
VOICE_SAMPLE_TTL_SECONDS = 24 * 3600


def _manifest_path() -> Path:
    override = os.environ.get("COARCHITECT_MANIFEST_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return MANIFEST_PATH


def mutate_manifest_locked(mutator: Callable[[dict[str, Any]], Any]) -> Any:
    """Atomically read-modify-write epistemic_manifest.json under an exclusive file lock."""
    mpath = _manifest_path()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    with open(mpath, "a+", encoding="utf-8") as mf:
        with exclusive_file_lock(mf):
            mf.seek(0)
            raw = mf.read().strip()
            try:
                data = json.loads(raw) if raw else {}
                if not isinstance(data, dict):
                    data = {}
            except json.JSONDecodeError:
                data = {}
            result = mutator(data)
            mf.seek(0)
            mf.truncate()
            mf.write(json.dumps(data, indent=2) + "\n")
            mf.flush()
            os.fsync(mf.fileno())
            return result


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
    if len(rpl_map) > 64:
        keep_keys = list(rpl_map.keys())[-32:]
        for k in list(rpl_map.keys()):
            if k not in keep_keys:
                del rpl_map[k]


def cmd_triage(args: argparse.Namespace) -> None:
    """Condense raw inbound message payloads into a compact <=200-word digest."""
    raw_items = _normalize_messages(_read_json_input(getattr(args, "input", None)))
    limit = max(1, int(getattr(args, "limit", 25)))
    threads: list[dict[str, Any]] = []
    digest_parts: list[str] = []
    for item in raw_items[:limit]:
        chat_id = str(item.get("chat_id") or item.get("thread_id") or item.get("id") or "thread")
        sender = str(item.get("sender") or item.get("from") or item.get("title") or "Unknown")
        channel = str(item.get("channel") or item.get("network") or "inbox")
        ts = str(item.get("ts") or item.get("timestamp") or "")
        body = str(item.get("text") or item.get("body") or item.get("snippet") or "").strip()
        snippet = _trim_words(body, 28)
        threads.append({"chat_id": chat_id, "sender": sender, "channel": channel, "ts": ts, "snippet": snippet})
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
            "user_input_sha256": data.get("last_user_input_sha256") or "cli",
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
    for lbl, val in (("stage-email-subject", subject), ("stage-email-body", body)):
        sec_err = lint_security_payload(lbl, val)
        if sec_err:
            sys.stderr.write(f"Error ({sec_err})\n")
            sys.exit(1)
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
            "subject": subject,
            "body": body,
            "thread_id": reply_id,
            "ts": now_iso,
            "staged_at": now_iso,
            "user_input_sha256": data.get("last_user_input_sha256") or "cli",
            "status": "STAGED",
        }
        rpl_map[approval_id] = rec
        data["updated_at"] = now_iso
        return rec

    entry = mutate_manifest_locked(_stage_email)
    print(json.dumps(entry, indent=2))


cmd_stage_gmail = cmd_stage_email


def cmd_send_staged(args: argparse.Namespace) -> None:
    entry = mutate_manifest_locked(lambda d: (d.get("staged_replies") or {}).get(args.approval_id))
    if not isinstance(entry, dict):
        sys.stderr.write(f"Error: approval_id '{args.approval_id}' not found in {_manifest_path()}.\n")
        sys.exit(1)
    if entry.get("status") != "STAGED":
        sys.stderr.write(f"Error: approval_id '{args.approval_id}' has status '{entry.get('status')}'.\n")
        sys.exit(1)

    expected_ts = str(entry.get("latest_incoming_ts") or "")
    current_ts = str(getattr(args, "current_latest_ts", "") or "")
    if expected_ts and current_ts and current_ts > expected_ts and not getattr(args, "force_stale", False):
        sys.stderr.write(
            f"Error (Stale-Draft Race Gate): Newer incoming message ({current_ts} > {expected_ts}) "
            f"arrived after {args.approval_id} was staged. Re-read thread or pass --force-stale.\n"
        )
        sys.exit(1)

    transport_out = ""
    transport_cmd = str(getattr(args, "transport_cmd", "") or "").strip()
    if transport_cmd:
        argv = shlex.split(transport_cmd)
        proc = subprocess.run(
            argv,
            input=json.dumps(entry),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            sys.stderr.write(f"Error executing transport for {args.approval_id}: {(proc.stderr or proc.stdout).strip()[:300]}\n")
            sys.exit(1)
        transport_out = proc.stdout.strip()[:300]

    sent_iso = datetime.now(timezone.utc).isoformat()

    def _mark_sent(data: dict[str, Any]) -> dict[str, Any]:
        rec = data.setdefault("staged_replies", {}).get(args.approval_id) or entry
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
    def _read_staged(data: dict[str, Any]) -> list[dict[str, Any]]:
        rpl_map = data.get("staged_replies") or {}
        return [v for v in rpl_map.values() if isinstance(v, dict) and v.get("status") == "STAGED"]

    items = mutate_manifest_locked(_read_staged)
    print(json.dumps({"count": len(items), "staged": items}, indent=2))


def cmd_drop_staged(args: argparse.Namespace) -> None:
    target = str(args.approval_id).strip().upper()

    def _drop(data: dict[str, Any]) -> list[str]:
        dropped: list[str] = []
        rpl_map = data.get("staged_replies") or {}
        for rid, rec in rpl_map.items():
            if isinstance(rec, dict) and rec.get("status") == "STAGED":
                if target == "ALL" or rid.upper() == target:
                    rec["status"] = "DROPPED"
                    dropped.append(rid)
        return dropped

    dropped_ids = mutate_manifest_locked(_drop)
    print(json.dumps({"status": "OK", "dropped": dropped_ids}, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Provider-agnostic inbox triage and two-step outbound approval CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tri = sub.add_parser("triage", help="Condense JSON inbox messages into a <=200-word digest")
    p_tri.add_argument("--input", default="-", help="Path to JSON payload or '-' for stdin")
    p_tri.add_argument("--limit", type=int, default=25)
    p_tri.set_defaults(func=cmd_triage)

    p_vce = sub.add_parser("voice-sample", help="Sample operator outgoing messages from JSON history")
    p_vce.add_argument("--chat-id", required=True)
    p_vce.add_argument("--input", default="-", help="Path to JSON message list or '-' for stdin")
    p_vce.set_defaults(func=cmd_voice_sample)

    p_stg = sub.add_parser("stage-reply", help="Stage an outbound chat/SMS reply for confirmation")
    p_stg.add_argument("--chat-id", required=True)
    p_stg.add_argument("--text", required=True)
    p_stg.add_argument("--channel", default="messaging")
    p_stg.add_argument("--reply-to", default=None)
    p_stg.add_argument("--latest-ts", default="")
    p_stg.set_defaults(func=cmd_stage_reply)

    for alias in ("stage-email", "stage-gmail"):
        p_eml = sub.add_parser(alias, help="Stage an outbound email draft for confirmation")
        p_eml.add_argument("--to", default="")
        p_eml.add_argument("--cc", default="")
        p_eml.add_argument("--subject", required=True)
        p_eml.add_argument("--body", required=True)
        p_eml.add_argument("--thread-id", default=None)
        p_eml.add_argument("--reply-message-id", default=None)
        p_eml.set_defaults(func=cmd_stage_email)

    p_snd = sub.add_parser("send-staged", help="Finalize and transmit a confirmed RPL-xxxxxx draft")
    p_snd.add_argument("--approval-id", required=True)
    p_snd.add_argument("--current-latest-ts", default="")
    p_snd.add_argument("--force-stale", action="store_true")
    p_snd.add_argument("--transport-cmd", default="", help="Optional command receiving staged JSON on stdin")
    p_snd.set_defaults(func=cmd_send_staged)

    p_lst = sub.add_parser("list-staged", help="List currently STAGED approval receipts")
    p_lst.set_defaults(func=cmd_list_staged)

    p_drp = sub.add_parser("drop-staged", help="Cancel a staged receipt (or ALL)")
    p_drp.add_argument("--approval-id", required=True)
    p_drp.set_defaults(func=cmd_drop_staged)

    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
