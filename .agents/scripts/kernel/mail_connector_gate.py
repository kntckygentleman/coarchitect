"""Universal outbound mail and messaging connector gate (Python 3.9 stdlib only)."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parseaddr
import json
import os
import re
from typing import Any, Callable

MAIL_CONNECTOR_SERVER_ALIASES: dict[str, str] = {
    "gmail": "gmail",
    "googlemail": "gmail",
    "outlook": "outlook",
    "ms365": "ms365",
    "m365": "ms365",
    "microsoft365": "ms365",
    "office365": "ms365",
    "exchange": "ms365",
    "email": "email",
    "mail": "mail",
    "imap": "mail",
    "smtp": "mail",
    "messaging": "messaging",
    "slack": "slack",
}

EXCLUDED_MCP_SERVERS: frozenset[str] = frozenset({
    "beeper",
    "kortex",
    "gcalendar",
    "gdrive",
    "calendar",
    "drive",
})

OUTBOUND_ALLOWLIST_REL_PATH = ".agents/scripts/kernel/policy/outbound_allowlist.json"

_ALLOWLIST_SEND_ACTIONS: frozenset[str] = frozenset({
    "send",
    "send_mail",
    "send_email",
    "send_message",
    "users_messages_send",
})

_DEFAULT_ALLOWED_CONNECTORS: frozenset[str] = frozenset({
    "gmail",
    "outlook",
    "ms365",
    "email",
    "mail",
})

_CC_BCC_KEYS: tuple[str, ...] = (
    "cc",
    "cc_recipients",
    "ccRecipients",
    "cc_email",
    "ccEmail",
    "bcc",
    "bcc_recipients",
    "bccRecipients",
    "bcc_email",
    "bccEmail",
)

_TO_KEYS: tuple[str, ...] = (
    "to",
    "to_recipients",
    "toRecipients",
    "recipient",
    "recipients",
    "to_email",
    "toEmail",
)

_EMAIL_ADDR_RE = re.compile(r"^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$")

# V8/Node.js and Python compatible matcher fragment (no inline (?i) flag).
CLAUDE_MAIL_CONNECTOR_MATCHER_PART = (
    "mcp_.*"
    "|[Gg]mail[_.:-].*"
    "|[Oo]utlook[_.:-].*"
    "|[Ee]mail[_.:-].*"
    "|[Mm]ail[_.:-].*"
    "|[Mm][Ss]365[_.:-].*"
    "|[Mm]365[_.:-].*"
    "|[Oo]ffice365[_.:-].*"
    "|[Mm]icrosoft365[_.:-].*"
    "|[Ee]xchange[_.:-].*"
    "|[Mm]essaging[_.:-].*"
    "|[Ss]lack[_.:-].*"
    "|(?:send|reply|reply_all|forward|send_draft|delete|trash|archive|move|read|list|search|get|fetch)_e?mails?"
    "|(?:send|reply|replyAll|forward|delete|trash|archive|move|read|list|search|get|fetch)(?:Mail|Email)s?"
)

_PROVIDER_PREFIXED_TOOL_RE = re.compile(
    r"^(?:mcp[_.:-]+)?"
    r"(?P<srv>gmail|google[_-]?mail|outlook|ms365|m365|microsoft[_-]?365|office[_-]?365|exchange|email|mail|messaging|slack)"
    r"[_.:/-]+(?P<act>[A-Za-z][A-Za-z0-9_.:/-]*)$",
    re.IGNORECASE,
)

_VERB_FIRST_MAIL_TOOL_RE = re.compile(
    r"^(?:send|reply|reply_all|forward|send_draft|delete|trash|archive|move|"
    r"create_draft|update_draft|read|list|get|search|fetch)_"
    r"(?:e?mails?|mail_drafts?|email_drafts?)$"
)

_PROVIDER_STRIP_PREFIXES: tuple[str, ...] = (
    "google_mail_",
    "microsoft365_",
    "office365_",
    "messaging_",
    "exchange_",
    "outlook_",
    "gmail_",
    "ms365_",
    "m365_",
    "slack_",
    "email_",
    "mail_",
)

_DRAFT_ONLY_ACTIONS: frozenset[str] = frozenset({
    "create_draft",
    "update_draft",
    "save_draft",
    "draft_email",
    "draft_mail",
    "draft_message",
    "users_drafts_create",
    "users_drafts_update",
})

_READ_VERBS: frozenset[str] = frozenset({
    "get",
    "list",
    "search",
    "read",
    "fetch",
    "find",
    "query",
    "view",
    "show",
    "count",
    "download",
    "recent",
    "check",
})

_MUTATE_VERBS: frozenset[str] = frozenset({
    "send",
    "reply",
    "forward",
    "post",
    "delete",
    "trash",
    "remove",
    "purge",
    "edit",
    "update",
    "modify",
    "react",
    "add",
    "create",
    "start",
    "archive",
    "move",
    "upload",
    "schedule",
    "broadcast",
    "dispatch",
    "mark",
    "empty",
    "flag",
    "set",
})


def _to_snake_tokens(raw: str) -> str:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw.strip())
    return re.sub(r"[^A-Za-z0-9]+", "_", spaced).strip("_").lower()


def _strip_provider_prefix(norm_action: str) -> str:
    core_act = _to_snake_tokens(norm_action)
    for pref in _PROVIDER_STRIP_PREFIXES:
        if core_act.startswith(pref):
            return core_act[len(pref) :]
    return core_act


def canonicalize_mail_server(raw_server: str) -> str | None:
    """Map a server name or alias to its canonical mail/messaging family, or None."""
    norm = _to_snake_tokens(raw_server)
    if not norm:
        return None
    norm = (
        norm.replace("google_mail", "googlemail")
        .replace("microsoft_365", "microsoft365")
        .replace("office_365", "office365")
    )
    parts = [p for p in norm.split("_") if p]
    if any(p in EXCLUDED_MCP_SERVERS for p in parts):
        return None
    if norm in MAIL_CONNECTOR_SERVER_ALIASES:
        return MAIL_CONNECTOR_SERVER_ALIASES[norm]
    for p in parts:
        if p in MAIL_CONNECTOR_SERVER_ALIASES:
            return MAIL_CONNECTOR_SERVER_ALIASES[p]
    return None


def parse_non_mcp_mail_connector_tool(raw_tool: str) -> tuple[str, str] | None:
    """Parse non-mcp__ connector tool names into (canonical_server, action), or None."""
    name = (raw_tool or "").strip()
    if not name or name.startswith("mcp__"):
        return None
    pref_m = _PROVIDER_PREFIXED_TOOL_RE.match(name)
    if pref_m:
        canon_srv = canonicalize_mail_server(pref_m.group("srv"))
        if canon_srv is not None:
            return canon_srv, pref_m.group("act")
    norm = _to_snake_tokens(name)
    if _VERB_FIRST_MAIL_TOOL_RE.match(norm):
        return ("email" if "email" in norm else "mail"), norm
    return None


def resolve_mail_connector_call(
    tool_name: str,
    args: dict[str, Any] | None = None,
) -> tuple[str, str, str] | None:
    """Resolve Antigravity, mcp__*, or direct mail connector calls to (server, action, target)."""
    name = (tool_name or "").strip()
    if not name:
        return None
    call_args = args or {}

    if name == "call_mcp_tool":
        raw_srv = str(call_args.get("ServerName") or "").strip()
        raw_act = str(call_args.get("ToolName") or "").strip()
        if not raw_act:
            return None
        canon_srv = canonicalize_mail_server(raw_srv)
        if canon_srv is not None:
            return canon_srv, _to_snake_tokens(raw_act), f"{raw_srv}.{raw_act}"
        if raw_srv.lower() not in EXCLUDED_MCP_SERVERS:
            nested = parse_non_mcp_mail_connector_tool(raw_act)
            if nested is not None:
                return nested[0], _to_snake_tokens(nested[1]), f"{raw_srv}.{raw_act}"
        return None

    if name.startswith("mcp__") and name.count("__") >= 2:
        _, raw_srv, raw_act = name.split("__", 2)
        raw_srv = raw_srv.strip()
        raw_act = raw_act.strip()
        if not raw_act:
            return None
        canon_srv = canonicalize_mail_server(raw_srv)
        if canon_srv is not None:
            return canon_srv, _to_snake_tokens(raw_act), f"{raw_srv}.{raw_act}"
        if raw_srv.lower() not in EXCLUDED_MCP_SERVERS:
            nested = parse_non_mcp_mail_connector_tool(raw_act)
            if nested is not None:
                return nested[0], _to_snake_tokens(nested[1]), f"{raw_srv}.{raw_act}"
        return None

    direct = parse_non_mcp_mail_connector_tool(name)
    if direct is not None:
        return direct[0], _to_snake_tokens(direct[1]), name
    return None


def classify_mail_connector_action(norm_action: str) -> str:
    """Classify a normalized connector action into 'draft', 'read', 'mutate', or 'other'."""
    core_act = _strip_provider_prefix(norm_action)
    if not core_act:
        return "other"
    if core_act in _DRAFT_ONLY_ACTIONS:
        return "draft"
    tokens = [t for t in core_act.split("_") if t]
    if not tokens:
        return "other"
    if tokens[0] in _READ_VERBS:
        return "read"
    if any(t in _MUTATE_VERBS for t in tokens):
        return "mutate"
    return "other"


def is_inbound_mail_connector_read(
    tool_name: str,
    args: dict[str, Any] | None = None,
) -> tuple[str, str] | None:
    """Return (taint_source_label, display_target) for inbound mail/messaging read calls."""
    resolved = resolve_mail_connector_call(tool_name, args)
    if resolved is None:
        return None
    canon_srv, norm_act, display_target = resolved
    if classify_mail_connector_action(norm_act) == "read":
        return f"MCP_INBOUND_{canon_srv.upper()}", display_target
    return None


def _is_valid_email_token(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned or any(ch in cleaned for ch in ("\r", "\n")):
        return None
    _, addr = parseaddr(cleaned)
    candidate = addr.strip().lower()
    if not candidate or not _EMAIL_ADDR_RE.match(candidate):
        return None
    return candidate


def _coerce_positive_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num <= 0 or num != num:
        return None
    return num


def load_outbound_allowlist(
    workspace_root: str = "",
    allowlist_path: str = "",
) -> dict[str, Any] | None:
    """Load outbound_allowlist.json fail-closed; returns None when missing, disabled, or empty."""
    if not allowlist_path and not workspace_root:
        return None
    path = allowlist_path or os.path.join(workspace_root, *OUTBOUND_ALLOWLIST_REL_PATH.split("/"))
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("enabled") is False:
        return None

    default_cd = _coerce_positive_float(data.get("default_cooldown_hours", 24))
    if default_cd is None:
        return None

    raw_recipients = data.get("allowed_recipients")
    if not isinstance(raw_recipients, list):
        return None
    recipients_map: dict[str, float] = {}
    for entry in raw_recipients:
        raw_email: Any = None
        cd_hours = default_cd
        if isinstance(entry, str):
            raw_email = entry
        elif isinstance(entry, dict):
            raw_email = entry.get("email")
            if "cooldown_hours" in entry and entry["cooldown_hours"] is not None:
                parsed_cd = _coerce_positive_float(entry["cooldown_hours"])
                if parsed_cd is None:
                    continue
                cd_hours = parsed_cd
        if not isinstance(raw_email, str):
            continue
        if any(ch in raw_email for ch in (" ", "\t", ",", ";", "\r", "\n")):
            continue
        norm_email = raw_email.strip().lower()
        if "@" not in norm_email or not _EMAIL_ADDR_RE.match(norm_email):
            continue
        recipients_map[norm_email] = cd_hours

    raw_prefixes = data.get("allowed_subject_prefixes")
    if not isinstance(raw_prefixes, list):
        return None
    prefixes: list[str] = []
    for item in raw_prefixes:
        if not isinstance(item, str) or any(ch in item for ch in ("\r", "\n")):
            continue
        stripped = item.strip()
        if len(stripped) >= 3 and stripped not in prefixes:
            prefixes.append(stripped)

    raw_connectors = data.get("allowed_connectors")
    if raw_connectors is None:
        connectors = set(_DEFAULT_ALLOWED_CONNECTORS)
    elif isinstance(raw_connectors, list):
        connectors = {
            str(c).strip().lower()
            for c in raw_connectors
            if isinstance(c, str) and str(c).strip().lower() in _DEFAULT_ALLOWED_CONNECTORS
        }
    else:
        return None

    if not recipients_map or not prefixes or not connectors:
        return None
    return {
        "recipients": recipients_map,
        "prefixes": tuple(prefixes),
        "connectors": frozenset(connectors),
        "default_cooldown_hours": default_cd,
    }


def _extract_mail_payload(tool_name: str, args: dict[str, Any] | None) -> dict[str, Any]:
    raw_args = dict(args) if isinstance(args, dict) else {}
    if tool_name == "call_mcp_tool" and isinstance(raw_args.get("Arguments"), dict):
        return dict(raw_args["Arguments"])
    direct_keys = set(_TO_KEYS) | set(_CC_BCC_KEYS) | {"subject", "message"}
    if isinstance(raw_args.get("Arguments"), dict) and not (direct_keys & set(raw_args.keys())):
        return dict(raw_args["Arguments"])
    return raw_args


def _value_is_nonempty_header(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, tuple, set)):
        return any(_value_is_nonempty_header(item) for item in val)
    if isinstance(val, dict):
        return bool(val)
    return bool(val)


def _has_nonempty_cc_or_bcc(mail_args: dict[str, Any]) -> bool:
    containers = [mail_args]
    nested = mail_args.get("message")
    if isinstance(nested, dict):
        containers.append(nested)
    for box in containers:
        for key in _CC_BCC_KEYS:
            if key in box and _value_is_nonempty_header(box[key]):
                return True
    return False


def _parse_recipient_item(item: Any) -> tuple[list[str], bool]:
    if isinstance(item, str):
        if any(ch in item for ch in ("\r", "\n")):
            return [], False
        parts = [p.strip() for p in re.split(r"[,;]+", item) if p.strip()]
        if not parts:
            return [], True
        found: list[str] = []
        for part in parts:
            parsed = _is_valid_email_token(part)
            if parsed is None:
                return [], False
            found.append(parsed)
        return found, True
    if isinstance(item, dict):
        email_obj = item.get("emailAddress")
        raw_addr = (
            email_obj.get("address")
            if isinstance(email_obj, dict)
            else (item.get("address") if "address" in item else item.get("email"))
        )
        if not isinstance(raw_addr, str) or any(ch in raw_addr for ch in ("\r", "\n", ",", ";")):
            return [], False
        parsed = _is_valid_email_token(raw_addr)
        if parsed is None:
            return [], False
        return [parsed], True
    return [], False


def _extract_recipients(mail_args: dict[str, Any]) -> tuple[list[str], bool]:
    containers = [mail_args]
    nested = mail_args.get("message")
    if isinstance(nested, dict):
        containers.append(nested)
    collected: list[str] = []
    seen: set[str] = set()
    for box in containers:
        for key in _TO_KEYS:
            if key not in box or box[key] is None:
                continue
            val = box[key]
            if isinstance(val, (list, tuple, set)):
                for item in val:
                    parsed_items, ok = _parse_recipient_item(item)
                    if not ok:
                        return [], False
                    for addr in parsed_items:
                        if addr not in seen:
                            seen.add(addr)
                            collected.append(addr)
            else:
                parsed_items, ok = _parse_recipient_item(val)
                if not ok:
                    return [], False
                for addr in parsed_items:
                    if addr not in seen:
                        seen.add(addr)
                        collected.append(addr)
    if not collected:
        return [], False
    return collected, True


def _extract_subject(mail_args: dict[str, Any]) -> str:
    raw = mail_args.get("subject")
    if raw is None and isinstance(mail_args.get("message"), dict):
        raw = mail_args["message"].get("subject")
    if not isinstance(raw, str) or any(ch in raw for ch in ("\r", "\n")):
        return ""
    return raw.strip()


def _parse_iso_ts(raw_ts: Any, ref_tz: Any) -> datetime | None:
    if not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=ref_tz)
    return dt.astimezone(ref_tz)


def _check_and_record_allowlist_reminder(
    *,
    tool_name: str,
    args: dict[str, Any] | None,
    canon_srv: str,
    norm_act: str,
    display_target: str,
    workspace_root: str,
    allowlist_path: str,
    manifest_path: str,
    audit_log_path: str,
    conv_id: str,
    step_idx: Any,
    now_dt: datetime | None,
    manifest_updater: Callable[[str, Callable[[dict[str, Any]], Any]], Any] | None,
    audit_logger: Callable[[str, dict[str, Any]], Any] | None,
) -> tuple[bool, str]:
    policy = load_outbound_allowlist(workspace_root=workspace_root, allowlist_path=allowlist_path)
    if policy is None:
        return False, ""

    if canon_srv not in policy["connectors"] or _strip_provider_prefix(norm_act) not in _ALLOWLIST_SEND_ACTIONS:
        return False, "action is not a pre-approved reminder send"

    mail_args = _extract_mail_payload(tool_name, args)
    if _has_nonempty_cc_or_bcc(mail_args):
        return False, "CC and BCC must be empty for autonomous staff reminders"

    recipients, valid_rcpts = _extract_recipients(mail_args)
    if not valid_rcpts or not recipients or any(r not in policy["recipients"] for r in recipients):
        return False, "recipient is not on outbound_allowlist.json"

    subject = _extract_subject(mail_args)
    sub_low = subject.lower()
    matched_prefix = next((pref for pref in policy["prefixes"] if sub_low.startswith(pref.lower())), "")
    if not matched_prefix:
        return False, "subject does not match an approved reminder prefix"

    resolved_manifest = manifest_path or (
        os.path.join(workspace_root, "state", "epistemic_manifest.json") if workspace_root else ""
    )
    if not resolved_manifest:
        return False, "cooldown state unavailable"

    ref_now = now_dt or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    ts_iso = ref_now.isoformat(timespec="seconds")

    updater = manifest_updater
    if updater is None:
        try:
            import importlib

            for mod_name in (".audit_chain", ".epistemic_manifest"):
                try:
                    mod = importlib.import_module(mod_name, package=__package__)
                except ImportError:
                    continue
                cand = getattr(mod, "update_epistemic_manifest_atomic", None)
                if callable(cand):
                    updater = cand
                    break
        except Exception:
            updater = None
        if updater is None:
            return False, "cooldown state unavailable"

    def _reserve_cooldown(data: dict[str, Any]) -> tuple[bool, str]:
        sends = data.setdefault("outbound_allowlist_sends", {})
        if not isinstance(sends, dict):
            return False, "cooldown state unavailable"
        for rcpt in recipients:
            rec = sends.get(rcpt)
            if isinstance(rec, dict) and rec.get("last_sent_ts"):
                prev_dt = _parse_iso_ts(rec.get("last_sent_ts"), ref_now.tzinfo)
                cooldown_h = float(policy["recipients"][rcpt])
                if prev_dt is None:
                    return False, f"per-recipient cooldown active for {rcpt} (invalid timestamp)"
                elapsed_h = (ref_now - prev_dt).total_seconds() / 3600.0
                if elapsed_h < cooldown_h:
                    return False, f"per-recipient cooldown active for {rcpt} ({cooldown_h:g}h window)"
        for rcpt in recipients:
            sends[rcpt] = {
                "last_sent_ts": ts_iso,
                "subject": subject[:120],
                "connector": canon_srv,
                "conv_id": conv_id,
            }
        data["updated_at"] = ts_iso
        return True, ""

    try:
        reserved, reserve_err = updater(resolved_manifest, _reserve_cooldown)
    except Exception:
        return False, "cooldown state unavailable"
    if not reserved:
        return False, reserve_err

    resolved_log = audit_log_path or (
        os.path.join(workspace_root, "state", "audit_log.jsonl") if workspace_root else ""
    )
    if resolved_log:
        entry_core: dict[str, Any] = {
            "ts": ts_iso,
            "conv_id": conv_id,
            "step_idx": step_idx,
            "category": "EXTERNAL_ACTION",
            "tool": tool_name,
            "target": display_target,
            "summary": (
                f"AUTONOMOUS_STAFF_REMINDER approved via outbound_allowlist.json "
                f"(recipients={len(recipients)}, prefix={matched_prefix!r})"
            ),
            "status": "OK",
            "sha256_before": None,
            "sha256_after": None,
            "bytes_after": None,
            "mutated": True,
            "allowlist_recipients": recipients,
            "allowlist_prefix": matched_prefix,
        }
        logger = audit_logger
        if logger is None:
            try:
                import importlib

                mod_ac = importlib.import_module(".audit_chain", package=__package__)
                cand_log = getattr(mod_ac, "append_locked_audit_entry", None)
                if callable(cand_log):
                    logger = cand_log
            except Exception:
                logger = None
        if logger is not None:
            try:
                logger(resolved_log, entry_core)
            except Exception:
                pass
    return True, ""


def evaluate_mail_connector_pre_tool_gate(
    tool_name: str,
    args: dict[str, Any] | None = None,
    *,
    active_taint: list[str] | tuple[str, ...] = (),
    taint_loader: Callable[[], list[str]] | None = None,
    staging_cli: str = "outbound_comms_gate.py",
    workspace_root: str = "",
    allowlist_path: str = "",
    manifest_path: str = "",
    audit_log_path: str = "",
    conv_id: str = "local",
    step_idx: Any = None,
    now_dt: datetime | None = None,
    manifest_updater: Callable[[str, Callable[[dict[str, Any]], Any]], Any] | None = None,
    audit_logger: Callable[[str, dict[str, Any]], Any] | None = None,
) -> dict[str, Any] | None:
    """Block tainted outbound/draft calls and direct mutating mail/messaging connector calls."""
    resolved = resolve_mail_connector_call(tool_name, args)
    if resolved is None:
        return None
    canon_srv, norm_act, display_target = resolved
    action_kind = classify_mail_connector_action(norm_act)
    if action_kind not in ("mutate", "draft"):
        return None

    taints = list(taint_loader()) if taint_loader is not None else list(active_taint)
    if taints:
        return {
            "decision": "deny",
            "reason": (
                f"CaMeL Taint & Outbound Mail Connector Gate: Conversation has ingested untrusted "
                f"external content ({', '.join(taints)}). Outbound or mutating {canon_srv} connector "
                f"call '{display_target}' is blocked while tainted; clear via '--clear-taint' after "
                "operator review or stage in a clean confirmed turn."
            ),
        }

    if action_kind == "mutate":
        al_ok, al_reason = _check_and_record_allowlist_reminder(
            tool_name=tool_name,
            args=args,
            canon_srv=canon_srv,
            norm_act=norm_act,
            display_target=display_target,
            workspace_root=workspace_root,
            allowlist_path=allowlist_path,
            manifest_path=manifest_path,
            audit_log_path=audit_log_path,
            conv_id=conv_id,
            step_idx=step_idx,
            now_dt=now_dt,
            manifest_updater=manifest_updater,
            audit_logger=audit_logger,
        )
        if al_ok:
            return None
        stage_subcmd = "stage-reply" if canon_srv in ("messaging", "slack") else "stage-email"
        detail = f" [Allowlist rejected: {al_reason}]" if al_reason else ""
        return {
            "decision": "deny",
            "reason": (
                f"Outbound Mail & Messaging Connector Gate: Direct mutating {canon_srv} connector "
                f"call '{display_target}' is blocked.{detail} Stage outbound drafts via "
                f"'{staging_cli} {stage_subcmd}' to generate an approval_id (RPL-xxxxxx) and wait "
                "for human confirmation."
            ),
        }
    return None
