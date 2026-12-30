"""Universal outbound mail and messaging connector gate (Python 3.9 stdlib only)."""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parseaddr
import importlib
import json
import os
import re
from typing import Any, Callable

_EXPLICIT_PROVIDER_TOKENS: dict[str, str] = {
    "gmail": "gmail", "googlemail": "gmail", "outlook": "outlook",
    "ms365": "ms365", "m365": "ms365", "microsoft365": "ms365",
    "office365": "ms365", "exchange": "ms365",
    "imap": "mail", "smtp": "mail", "messaging": "messaging", "slack": "slack",
}
_MAIL_NOUN_TOKENS: dict[str, str] = {
    "email": "email", "emails": "email", "mail": "mail", "mails": "mail",
    "mailbox": "mail", "inbox": "mail", "webmail": "mail",
}
MAIL_CONNECTOR_SERVER_ALIASES: dict[str, str] = {**_EXPLICIT_PROVIDER_TOKENS, **_MAIL_NOUN_TOKENS}
_SUITE_SERVER_FALLBACKS: dict[str, str] = {
    "graph": "ms365", "msgraph": "ms365", "microsoft": "ms365", "office": "ms365",
    "google": "gmail", "workspace": "gmail",
}
_MAIL_OBJECT_TOKENS: frozenset[str] = frozenset({"message", "messages", "thread", "threads", "draft", "drafts"})
_GMAIL_REST_PREFIXES: tuple[str, ...] = ("users_messages_", "users_threads_", "users_drafts_")
HARD_EXCLUDED_MCP_SERVERS: frozenset[str] = frozenset({"beeper", "kortex"})
SOFT_NON_MAIL_SERVERS: frozenset[str] = frozenset({"gcalendar", "gdrive", "calendar", "drive"})
EXCLUDED_MCP_SERVERS: frozenset[str] = HARD_EXCLUDED_MCP_SERVERS | SOFT_NON_MAIL_SERVERS
_NON_MAIL_ACTION_TOKENS: frozenset[str] = frozenset({
    "calendar", "calendars", "event", "events", "freebusy", "drive", "file", "files", "folder", "folders", "spreadsheet",
    "sheet", "sheets", "doc", "docs", "slide", "slides", "contact", "contacts", "task", "tasks", "notebook", "notebooks",
})
OUTBOUND_ALLOWLIST_REL_PATH = ".agents/scripts/kernel/policy/outbound_allowlist.json"
_ALLOWLIST_SEND_ACTIONS: frozenset[str] = frozenset({"send", "send_mail", "send_email", "send_message", "users_messages_send"})
_STAGED_CONNECTOR_SEND_ACTIONS: frozenset[str] = _ALLOWLIST_SEND_ACTIONS | frozenset({
    "compose", "compose_email", "compose_mail", "compose_message", "reply", "reply_all", "reply_message", "reply_to_message", "post", "post_message",
})
_DEFAULT_ALLOWED_CONNECTORS: frozenset[str] = frozenset({"gmail", "outlook", "ms365", "email", "mail"})
_CC_NORM_KEYS: frozenset[str] = frozenset({
    "cc", "ccrecipient", "ccrecipients", "ccemail", "ccemails", "ccaddress", "ccaddresses", "cclist", "ccheader",
})
_BCC_NORM_KEYS: frozenset[str] = frozenset({
    "bcc", "bccrecipient", "bccrecipients", "bccemail", "bccemails", "bccaddress", "bccaddresses", "bcclist", "bccheader",
})
_CC_BCC_NORM_KEYS: frozenset[str] = _CC_NORM_KEYS | _BCC_NORM_KEYS
_TO_NORM_KEYS: frozenset[str] = frozenset({
    "to", "torecipient", "torecipients", "recipient", "recipients", "toemail", "toemails", "toaddress", "toaddresses",
})
_RAW_MIME_NORM_KEYS: frozenset[str] = frozenset({"raw", "rawmessage", "mime", "mimecontent", "eml"})
_BODY_NORM_KEYS: frozenset[str] = frozenset({"body", "text", "content", "bodytext", "plainbody"})
_HEADER_NORM_KEYS: frozenset[str] = frozenset({"headers", "customheaders", "mimeheaders"})
_THREAD_NORM_KEYS: frozenset[str] = frozenset({"threadid", "chatid", "channel", "channelid", "conversationid"})
# Strict send allowlist: attachments, html, reply_to, headers, from, and unknown keys are all rejected.
_SEND_CONTAINER_NORM_KEYS: frozenset[str] = frozenset({"message", "envelope"})
_STRICT_SEND_NORM_KEYS: frozenset[str] = _TO_NORM_KEYS | _CC_BCC_NORM_KEYS | _BODY_NORM_KEYS | {"subject"}
_BODY_TEXT_NORM_KEYS: frozenset[str] = frozenset({"content", "text", "value"})
_EMAIL_ADDR_RE = re.compile(r"^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$")
_STAGED_TTL_SECONDS = 24 * 3600
_SINGLE_CONFIRM_RE = re.compile(
    r"^\s*(?:(?:yes|yep|yeah|ok|okay)[\s,.:;-]+)?(?:please\s+)?"
    r"(?:send(?:\s+(?:it|that|the\s+(?:draft|reply|email|message)))?"
    r"|approve(?:\s+(?:it|that))?|approved|go\s+ahead(?:\s+and\s+send(?:\s+it)?)?"
    r"|ship\s+(?:it|the\s+(?:draft|reply|email|message)))\s*[!.]?\s*$",
    re.IGNORECASE,
)
_NEGATIVE_CONFIRM_RE = re.compile(r"\b(?:no|not|don'?t|wait|hold|cancel|change|edit|instead|stop|drop)\b", re.IGNORECASE)

# V8/Node.js and Python compatible matcher fragment (no inline (?i) flag).
CLAUDE_MAIL_CONNECTOR_MATCHER_PART = (
    "mcp_.*"
    "|[Gg]mail[_.:-].*|[Oo]utlook[_.:-].*|[Ee]mail[_.:-].*|[Mm]ail[_.:-].*"
    "|[Mm][Ss]365[_.:-].*|[Mm]365[_.:-].*|[Oo]ffice365[_.:-].*|[Mm]icrosoft365[_.:-].*"
    "|[Ee]xchange[_.:-].*|[Mm]essaging[_.:-].*|[Ss]lack[_.:-].*"
    "|users_(?:messages|threads|drafts)_.*"
    "|(?:send|reply|reply_all|forward|compose|submit|send_draft|delete|trash|archive|move|read|list|search|get|fetch)"
    "_[A-Za-z0-9_]*(?:e?mails?|mail_drafts?|email_drafts?|drafts?|gmail|outlook)[A-Za-z0-9_]*"
    "|(?:send|reply|replyAll|forward|compose|submit|delete|trash|archive|move|read|list|search|get|fetch)"
    "(?:Mail|Email|Draft)s?"
    "|[A-Za-z0-9_]*_(?:gmail|outlook)_(?:messages?|e?mails?|threads?|drafts?)[A-Za-z0-9_]*"
)

_PROVIDER_PREFIXED_TOOL_RE = re.compile(
    r"^(?:mcp[_.:-]+)?"
    r"(?P<srv>gmail|google[_-]?mail|outlook|ms365|m365|microsoft[_-]?365|office[_-]?365"
    r"|exchange|email|mail|messaging|slack)"
    r"[_.:/-]+(?P<act>[A-Za-z][A-Za-z0-9_.:/-]*)$",
    re.IGNORECASE,
)
_STRIP_PROVIDER_TOKENS: frozenset[str] = frozenset({
    "gmail", "googlemail", "outlook", "ms365", "m365", "microsoft365", "office365", "exchange", "messaging", "slack", "imap", "smtp", "email", "emails", "mail", "mails",
})
_DRAFT_ONLY_CORE_ACTIONS: frozenset[str] = frozenset({
    "create_draft", "update_draft", "save_draft", "draft", "draft_message", "users_drafts_create", "users_drafts_update",
})
_READ_VERBS: frozenset[str] = frozenset({
    "get", "list", "search", "read", "fetch", "find", "query", "view", "show", "count", "download", "recent", "check",
})
_MUTATE_VERBS: frozenset[str] = frozenset({
    "send", "reply", "forward", "post", "compose", "submit", "deliver", "transmit", "delete", "trash", "untrash", "expunge",
    "remove", "purge", "edit", "update", "modify", "patch", "insert", "import", "react", "add", "create", "start",
    "archive", "unarchive", "move", "upload", "schedule", "broadcast", "dispatch", "mark", "empty", "flag", "unflag", "star", "unstar", "set",
})
_READ_PREFIX_AMBIGUOUS_MUTATE: frozenset[str] = frozenset({"post", "schedule", "flag", "star"})


def _to_snake_tokens(raw: str) -> str:
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw.strip())
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()
    return (
        s.replace("google_mail", "googlemail")
        .replace("microsoft_365", "microsoft365")
        .replace("office_365", "office365")
        .replace("e_mail", "email")
    )


def _norm_arg_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _first_mapped(parts: list[str], mapping: dict[str, str]) -> str | None:
    for p in parts:
        if p in mapping:
            return mapping[p]
    return None


def _strip_provider_prefix(norm_action: str) -> str:
    parts = [p for p in _to_snake_tokens(norm_action).split("_") if p]
    filtered = [p for p in parts if p not in _STRIP_PROVIDER_TOKENS]
    if not filtered:
        return "_".join(parts)
    if filtered == ["send", "gmail"] or filtered == ["send"]:
        return "send"
    return "_".join(filtered)


def canonicalize_mail_server(raw_server: str) -> str | None:
    """Map a server name or alias to its canonical mail/messaging family, or None."""
    norm = _to_snake_tokens(raw_server)
    if not norm:
        return None
    parts = [p for p in norm.split("_") if p]
    if any(p in HARD_EXCLUDED_MCP_SERVERS for p in parts):
        return None
    explicit = _first_mapped(parts, _EXPLICIT_PROVIDER_TOKENS)
    if explicit is not None:
        return explicit
    return _first_mapped(parts, _MAIL_NOUN_TOKENS)


def classify_mail_connector_action(norm_action: str) -> str:
    """Classify a normalized connector action into 'draft', 'read', 'mutate', or 'other'."""
    norm_full = _to_snake_tokens(norm_action)
    core_act = _strip_provider_prefix(norm_full)
    if not core_act:
        return "other"
    if norm_full in _DRAFT_ONLY_CORE_ACTIONS or core_act in _DRAFT_ONLY_CORE_ACTIONS:
        return "draft"
    tokens = [t for t in core_act.split("_") if t]
    if not tokens:
        return "other"
    mutate_hits = {t for t in tokens if t in _MUTATE_VERBS}
    if mutate_hits:
        if tokens[0] in _READ_VERBS and not (mutate_hits - _READ_PREFIX_AMBIGUOUS_MUTATE):
            return "read"
        return "mutate"
    if any(t in _READ_VERBS for t in tokens):
        return "read"
    return "other"


def _resolve_server_and_action(raw_srv: str, raw_act: str) -> tuple[str, str, str] | None:
    srv_norm = _to_snake_tokens(raw_srv)
    srv_parts = [p for p in srv_norm.split("_") if p]
    if any(p in HARD_EXCLUDED_MCP_SERVERS for p in srv_parts):
        return None
    act_norm = _to_snake_tokens(raw_act)
    act_parts = [p for p in act_norm.split("_") if p]
    if not act_parts:
        return None
    act_prov = _first_mapped(act_parts, _EXPLICIT_PROVIDER_TOKENS)
    act_noun = _first_mapped(act_parts, _MAIL_NOUN_TOKENS)
    act_gmail_rest = act_norm.startswith(_GMAIL_REST_PREFIXES)
    if any(p in _NON_MAIL_ACTION_TOKENS for p in act_parts) and not (act_prov or act_noun or act_gmail_rest):
        return None
    srv_explicit = _first_mapped(srv_parts, _EXPLICIT_PROVIDER_TOKENS)
    srv_canon = srv_explicit or _first_mapped(srv_parts, _MAIL_NOUN_TOKENS)
    target = f"{raw_srv}.{raw_act}"
    if act_gmail_rest:
        return (srv_explicit if srv_explicit in ("gmail",) else "gmail"), act_norm, target
    if srv_explicit is not None:
        return srv_explicit, act_norm, target
    if act_prov is not None:
        return act_prov, act_norm, target
    if srv_canon is not None:
        return srv_canon, act_norm, target
    suite_fb = _first_mapped(srv_parts, _SUITE_SERVER_FALLBACKS)
    if act_noun is not None:
        return (suite_fb or act_noun), act_norm, target
    if (
        any(p in _MAIL_OBJECT_TOKENS for p in act_parts)
        and not any(p in SOFT_NON_MAIL_SERVERS for p in srv_parts)
        and classify_mail_connector_action(act_norm) in ("mutate", "draft", "read")
    ):
        return (suite_fb or "mail"), act_norm, target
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
    parts = [p for p in norm.split("_") if p]
    if not parts:
        return None
    if norm.startswith(_GMAIL_REST_PREFIXES):
        return "gmail", norm
    act_prov = _first_mapped(parts, _EXPLICIT_PROVIDER_TOKENS)
    act_noun = _first_mapped(parts, _MAIL_NOUN_TOKENS)
    if any(p in _NON_MAIL_ACTION_TOKENS for p in parts) and not (act_prov or act_noun):
        return None
    if act_prov is not None and classify_mail_connector_action(norm) in ("mutate", "draft", "read"):
        return act_prov, norm
    if act_noun is not None and classify_mail_connector_action(norm) in ("mutate", "draft", "read"):
        return act_noun, norm
    if norm in ("send_draft", "submit_draft"):
        return "mail", norm
    return None


def resolve_mail_connector_call(
    tool_name: str, args: dict[str, Any] | None = None
) -> tuple[str, str, str] | None:
    """Resolve Antigravity, mcp__*, or direct mail connector calls to (server, action, target)."""
    name = (tool_name or "").strip()
    if not name:
        return None
    call_args = args or {}
    if name == "call_mcp_tool":
        raw_srv = str(call_args.get("ServerName") or "").strip()
        raw_act = str(call_args.get("ToolName") or "").strip()
        return _resolve_server_and_action(raw_srv, raw_act) if raw_act else None
    if name.startswith("mcp__") and name.count("__") >= 2:
        _, raw_srv, raw_act = name.split("__", 2)
        return _resolve_server_and_action(raw_srv.strip(), raw_act.strip()) if raw_act.strip() else None
    direct = parse_non_mcp_mail_connector_tool(name)
    return (direct[0], _to_snake_tokens(direct[1]), name) if direct is not None else None


def is_inbound_mail_connector_read(
    tool_name: str, args: dict[str, Any] | None = None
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
    return candidate if (candidate and _EMAIL_ADDR_RE.match(candidate)) else None


def _coerce_positive_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if (num > 0 and num == num) else None


def load_outbound_allowlist(workspace_root: str = "", allowlist_path: str = "") -> dict[str, Any] | None:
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
    if default_cd is None or not isinstance(data.get("allowed_recipients"), list):
        return None
    recipients_map: dict[str, float] = {}
    for entry in data["allowed_recipients"]:
        raw_email: Any = entry if isinstance(entry, str) else (entry.get("email") if isinstance(entry, dict) else None)
        cd_hours = default_cd
        if isinstance(entry, dict) and entry.get("cooldown_hours") is not None:
            parsed_cd = _coerce_positive_float(entry["cooldown_hours"])
            if parsed_cd is None:
                continue
            cd_hours = parsed_cd
        if not isinstance(raw_email, str) or any(ch in raw_email for ch in (" ", "\t", ",", ";", "\r", "\n")):
            continue
        norm_email = raw_email.strip().lower()
        if "@" in norm_email and _EMAIL_ADDR_RE.match(norm_email):
            recipients_map[norm_email] = cd_hours
    if not isinstance(data.get("allowed_subject_prefixes"), list):
        return None
    prefixes: list[str] = []
    for item in data["allowed_subject_prefixes"]:
        if isinstance(item, str) and not any(ch in item for ch in ("\r", "\n")):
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
    direct_norms = _TO_NORM_KEYS | _CC_BCC_NORM_KEYS | {"subject", "message", "envelope"}
    arg_norms = {_norm_arg_key(k) for k in raw_args}
    for k, v in raw_args.items():
        if _norm_arg_key(k) == "arguments" and isinstance(v, dict) and not (direct_norms & (arg_norms - {"arguments"})):
            return dict(v)
    return raw_args


def _payload_containers(mail_args: dict[str, Any]) -> list[dict[str, Any]]:
    containers = [mail_args]
    for k, v in mail_args.items():
        if _norm_arg_key(k) in ("message", "envelope") and isinstance(v, dict):
            containers.append(v)
    return containers


def _value_is_nonempty_header(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, tuple, set)):
        return any(_value_is_nonempty_header(item) for item in val)
    return bool(val)


def _has_raw_mime_keys(mail_args: dict[str, Any]) -> bool:
    for box in _payload_containers(mail_args):
        if any(_norm_arg_key(k) in _RAW_MIME_NORM_KEYS and _value_is_nonempty_header(v) for k, v in box.items()):
            return True
    return False


def _header_entries_for_keys(mail_args: dict[str, Any], norm_keys: frozenset[str]) -> list[Any]:
    vals: list[Any] = []
    for box in _payload_containers(mail_args):
        for k, v in box.items():
            nk = _norm_arg_key(k)
            if nk in norm_keys:
                vals.append(v)
            elif nk in _HEADER_NORM_KEYS:
                if isinstance(v, dict):
                    for hk, hv in v.items():
                        if _norm_arg_key(hk) in norm_keys:
                            vals.append(hv)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            h_name = item.get("name") or item.get("Name") or item.get("key") or ""
                            if _norm_arg_key(h_name) in norm_keys:
                                vals.append(item.get("value") if "value" in item else item.get("Value"))
    return vals


def _has_nonempty_cc_or_bcc(mail_args: dict[str, Any]) -> bool:
    return any(_value_is_nonempty_header(v) for v in _header_entries_for_keys(mail_args, _CC_BCC_NORM_KEYS))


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
        norm_map = {_norm_arg_key(k): v for k, v in item.items()}
        email_obj = norm_map.get("emailaddress")
        if isinstance(email_obj, dict):
            ea_map = {_norm_arg_key(k): v for k, v in email_obj.items()}
            raw_addr = ea_map.get("address") or ea_map.get("email")
        else:
            raw_addr = norm_map.get("address") if "address" in norm_map else norm_map.get("email")
        if not isinstance(raw_addr, str) or any(ch in raw_addr for ch in ("\r", "\n", ",", ";")):
            return [], False
        parsed = _is_valid_email_token(raw_addr)
        return ([parsed], True) if parsed is not None else ([], False)
    return [], False


def _extract_address_list(raw_values: list[Any]) -> tuple[list[str], bool]:
    collected: list[str] = []
    seen: set[str] = set()
    for val in raw_values:
        if val is None:
            continue
        seq = val if isinstance(val, (list, tuple, set)) else [val]
        for item in seq:
            parsed_items, ok = _parse_recipient_item(item)
            if not ok:
                return [], False
            for addr in parsed_items:
                if addr not in seen:
                    seen.add(addr)
                    collected.append(addr)
    return sorted(collected), True


def _extract_recipients(mail_args: dict[str, Any]) -> tuple[list[str], bool]:
    vals = _header_entries_for_keys(mail_args, _TO_NORM_KEYS)
    addrs, ok = _extract_address_list(vals)
    return (addrs, True) if (ok and addrs) else ([], False)


def _extract_first_str(mail_args: dict[str, Any], norm_keys: frozenset[str], *, strip_crlf: bool = False) -> str:
    for box in _payload_containers(mail_args):
        for k, v in box.items():
            if _norm_arg_key(k) in norm_keys and v is not None:
                if isinstance(v, str):
                    if strip_crlf and any(ch in v for ch in ("\r", "\n")):
                        return ""
                    return v.strip()
                if isinstance(v, dict):
                    inner = v.get("content") or v.get("text") or v.get("value")
                    if isinstance(inner, str):
                        return inner.strip()
    return ""


def _strict_send_field_error(mail_args: dict[str, Any], *, allow_thread: bool) -> str:
    """Return a rejection reason unless every key is allowlisted and exactly one plain-text body is present."""
    allowed = _STRICT_SEND_NORM_KEYS | (_THREAD_NORM_KEYS if allow_thread else frozenset())
    body_count = 0
    for idx, box in enumerate(_payload_containers(mail_args)):
        for k, v in box.items():
            nk = _norm_arg_key(k)
            if idx == 0 and nk in _SEND_CONTAINER_NORM_KEYS and isinstance(v, dict):
                continue
            if nk not in allowed:
                return f"field '{str(k)[:40]}' is not on the strict send allowlist"
            if nk not in _BODY_NORM_KEYS or v is None:
                continue
            if isinstance(v, dict):
                b_map = {_norm_arg_key(bk): bv for bk, bv in v.items()}
                if (
                    set(b_map) - _BODY_TEXT_NORM_KEYS - {"contenttype"}
                    or len(set(b_map) & _BODY_TEXT_NORM_KEYS) != 1
                    or str(b_map.get("contenttype") or "text").strip().lower() not in ("text", "plain", "text/plain")
                ):
                    return f"body field '{str(k)[:40]}' must be a single plain-text value"
            elif not isinstance(v, str):
                return f"body field '{str(k)[:40]}' must be a single plain-text value"
            body_count += 1
    return "multiple body fields in one call" if body_count > 1 else ""


def _extract_subject(mail_args: dict[str, Any]) -> str:
    return _extract_first_str(mail_args, frozenset({"subject"}), strip_crlf=True)


def _extract_body(mail_args: dict[str, Any]) -> str:
    return _extract_first_str(mail_args, _BODY_NORM_KEYS)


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
    return dt.replace(tzinfo=ref_tz) if dt.tzinfo is None else dt.astimezone(ref_tz)


def _resolve_manifest_helpers(
    manifest_updater: Any, manifest_loader: Any, audit_logger: Any,
) -> tuple[Any, Any, Any]:
    updater, loader, logger = manifest_updater, manifest_loader, audit_logger
    for mod_name in (".audit_chain", ".epistemic_manifest"):
        try:
            mod = importlib.import_module(mod_name, package=__package__)
        except ImportError:
            continue
        updater = updater if updater is not None else getattr(mod, "update_epistemic_manifest_atomic", None)
        loader = loader if loader is not None else getattr(mod, "_load_epistemic_manifest", None)
        logger = logger if logger is not None else getattr(mod, "append_locked_audit_entry", None)
    return updater, loader, logger


def _default_auth_id(user_input: str, token: str) -> bool:
    if not user_input or not token:
        return False
    m = re.search(rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])", user_input, re.IGNORECASE)
    if m is None:
        return False
    return not bool(_NEGATIVE_CONFIRM_RE.search(re.split(r"[.!?\n;]+", user_input[: m.start()])[-1]))


def _default_single_confirm(user_input: str) -> bool:
    return bool(user_input) and not _NEGATIVE_CONFIRM_RE.search(user_input) and bool(_SINGLE_CONFIRM_RE.search(user_input))


def _norm_now_utc(now_dt: datetime | None) -> datetime:
    if now_dt is None:
        return datetime.now(timezone.utc)
    return now_dt if now_dt.tzinfo else now_dt.replace(tzinfo=timezone.utc)


def _audit_external_send(logger: Any, audit_log_path: str, workspace_root: str, entry: dict[str, Any]) -> None:
    log_path = audit_log_path or (os.path.join(workspace_root, "state", "audit_log.jsonl") if workspace_root else "")
    if not log_path or logger is None:
        return
    base = {"category": "EXTERNAL_ACTION", "status": "OK", "sha256_before": None, "sha256_after": None, "bytes_after": None, "mutated": True}
    try:
        logger(log_path, {**base, **entry})
    except Exception:
        pass


def _check_and_record_allowlist_reminder(
    *, tool_name: str, args: dict[str, Any] | None, canon_srv: str, norm_act: str, display_target: str,
    workspace_root: str, allowlist_path: str, manifest_path: str, audit_log_path: str,
    conv_id: str, step_idx: Any, now_dt: datetime | None, manifest_updater: Any, audit_logger: Any,
) -> tuple[bool, str]:
    policy = load_outbound_allowlist(workspace_root=workspace_root, allowlist_path=allowlist_path)
    if policy is None:
        return False, ""
    if canon_srv not in policy["connectors"] or _strip_provider_prefix(norm_act) not in _ALLOWLIST_SEND_ACTIONS:
        return False, "action is not a pre-approved reminder send"
    mail_args = _extract_mail_payload(tool_name, args)
    if _has_raw_mime_keys(mail_args):
        return False, "raw MIME payloads are rejected for autonomous staff reminders"
    field_err = _strict_send_field_error(mail_args, allow_thread=False)
    if field_err:
        return False, field_err
    if _has_nonempty_cc_or_bcc(mail_args):
        return False, "CC and BCC must be empty for autonomous staff reminders"
    recipients, valid_rcpts = _extract_recipients(mail_args)
    if not valid_rcpts or not recipients or any(r not in policy["recipients"] for r in recipients):
        return False, "recipient is not on outbound_allowlist.json"
    subject = _extract_subject(mail_args)
    matched_prefix = next((pref for pref in policy["prefixes"] if subject.lower().startswith(pref.lower())), "")
    if not matched_prefix:
        return False, "subject does not match an approved reminder prefix"
    resolved_manifest = manifest_path or (os.path.join(workspace_root, "state", "epistemic_manifest.json") if workspace_root else "")
    ref_now = _norm_now_utc(now_dt)
    ts_iso = ref_now.isoformat(timespec="seconds")
    updater, _, logger = _resolve_manifest_helpers(manifest_updater, None, audit_logger)
    if not resolved_manifest or not os.path.isfile(resolved_manifest):
        return False, "state/epistemic_manifest.json is missing (fail-closed); run 'bootstrap.py build' to initialize it"
    if updater is None:
        return False, "cooldown state unavailable"

    def _reserve(data: dict[str, Any]) -> tuple[bool, str]:
        sends = data.setdefault("outbound_allowlist_sends", {})
        if not isinstance(sends, dict):
            return False, "cooldown state unavailable"
        for rcpt in recipients:
            rec = sends.get(rcpt)
            if isinstance(rec, dict) and rec.get("last_sent_ts"):
                prev_dt = _parse_iso_ts(rec.get("last_sent_ts"), ref_now.tzinfo)
                cooldown_h = float(policy["recipients"][rcpt])
                if prev_dt is None or (ref_now - prev_dt).total_seconds() / 3600.0 < cooldown_h:
                    return False, f"per-recipient cooldown active for {rcpt} ({cooldown_h:g}h window)"
        for rcpt in recipients:
            sends[rcpt] = {"last_sent_ts": ts_iso, "subject": subject[:120], "connector": canon_srv, "conv_id": conv_id}
        data["updated_at"] = ts_iso
        return True, ""

    try:
        reserved, reserve_err = updater(resolved_manifest, _reserve)
    except Exception:
        return False, "cooldown state unavailable"
    if not reserved:
        return False, reserve_err
    _audit_external_send(logger, audit_log_path, workspace_root, {
        "ts": ts_iso, "conv_id": conv_id, "step_idx": step_idx, "tool": tool_name, "target": display_target,
        "summary": f"AUTONOMOUS_STAFF_REMINDER approved via outbound_allowlist.json (recipients={len(recipients)}, prefix={matched_prefix!r})",
        "allowlist_recipients": recipients, "allowlist_prefix": matched_prefix,
    })
    return True, ""


def _staged_record_matches_call(rec: dict[str, Any], *, canon_srv: str, mail_args: dict[str, Any]) -> bool:
    if _strict_send_field_error(mail_args, allow_thread=True):
        return False
    channel = str(rec.get("channel") or "").strip().lower()
    if canon_srv in ("messaging", "slack"):
        st_chat, st_text = str(rec.get("chat_id") or "").strip(), str(rec.get("text") or "").strip()
        return channel in ("messaging", "slack") and bool(st_chat and _extract_first_str(mail_args, _THREAD_NORM_KEYS) == st_chat and st_text and _extract_body(mail_args) == st_text)
    if channel != "email":
        return False
    st_to, ok_st_to = _extract_address_list([rec["to"]] if rec.get("to") else [])
    st_cc, ok_st_cc = _extract_address_list([rec["cc"]] if rec.get("cc") else [])
    st_bcc, ok_st_bcc = _extract_address_list([rec["bcc"]] if rec.get("bcc") else [])
    call_to, ok_c_to = _extract_address_list(_header_entries_for_keys(mail_args, _TO_NORM_KEYS))
    call_cc, ok_c_cc = _extract_address_list(_header_entries_for_keys(mail_args, _CC_NORM_KEYS))
    call_bcc, ok_c_bcc = _extract_address_list(_header_entries_for_keys(mail_args, _BCC_NORM_KEYS))
    if not (ok_st_to and ok_st_cc and ok_st_bcc and ok_c_to and ok_c_cc and ok_c_bcc):
        return False
    st_thread = str(rec.get("thread_id") or "").strip()
    if st_to:
        if call_to != st_to:
            return False
    elif call_to or not (st_thread and _extract_first_str(mail_args, _THREAD_NORM_KEYS) == st_thread):
        return False  # Thread-only staged replies never accept an injected recipient.
    if call_cc != st_cc or call_bcc != st_bcc or _extract_subject(mail_args) != str(rec.get("subject") or "").strip():
        return False
    st_body = str(rec.get("body") or "").strip()
    return bool(st_body) and _extract_body(mail_args) == st_body


def _check_and_consume_staged_connector_approval(
    *, tool_name: str, args: dict[str, Any] | None, canon_srv: str, norm_act: str, display_target: str,
    workspace_root: str, manifest_path: str, audit_log_path: str, conv_id: str, step_idx: Any,
    now_dt: datetime | None, last_user_input: str, user_input_sha: str,
    auth_cmd_fn: Any, confirm_single_fn: Any, manifest_loader: Any, manifest_updater: Any, audit_logger: Any,
) -> bool:
    if _strip_provider_prefix(norm_act) not in _STAGED_CONNECTOR_SEND_ACTIONS or not last_user_input or user_input_sha in ("", "empty"):
        return False
    resolved_manifest = manifest_path or (os.path.join(workspace_root, "state", "epistemic_manifest.json") if workspace_root else "")
    mail_args = _extract_mail_payload(tool_name, args)
    if not resolved_manifest or _has_raw_mime_keys(mail_args):
        return False
    updater, loader, logger = _resolve_manifest_helpers(manifest_updater, manifest_loader, audit_logger)
    if updater is None or loader is None:
        return False
    try:
        staged_map = (loader(resolved_manifest) or {}).get("staged_replies") or {}
    except Exception:
        return False
    if not isinstance(staged_map, dict) or not staged_map:
        return False
    ref_now = _norm_now_utc(now_dt)
    active_items = [
        (rid, rec) for rid, rec in staged_map.items()
        if isinstance(rec, dict) and rec.get("status") == "STAGED"
        and ((ts_v := _parse_iso_ts(rec.get("ts") or rec.get("staged_at"), ref_now.tzinfo)) is None
             or (ref_now - ts_v).total_seconds() <= _STAGED_TTL_SECONDS)
    ]
    if not active_items:
        return False
    auth_fn = auth_cmd_fn or _default_auth_id
    single_ok = len(active_items) == 1 and bool((confirm_single_fn or _default_single_confirm)(last_user_input))
    matched_id = next(
        (rid for rid, rec in active_items
         if str(rec.get("user_input_sha256") or "").strip() not in ("", "empty", user_input_sha)
         and (bool(auth_fn(last_user_input, rid)) or single_ok)
         and _staged_record_matches_call(rec, canon_srv=canon_srv, mail_args=mail_args)),
        "",
    )
    if not matched_id:
        return False
    ts_iso = ref_now.isoformat(timespec="seconds")

    def _consume(data: dict[str, Any]) -> bool:
        rec = (data.get("staged_replies") or {}).get(matched_id)
        if not isinstance(rec, dict) or rec.get("status") != "STAGED":
            return False
        if str(rec.get("user_input_sha256") or "").strip() in ("", "empty", user_input_sha):
            return False
        rec.update({"status": "SENT", "sent_ts": ts_iso, "sent_at": ts_iso, "sent_via_connector": display_target})
        data["updated_at"] = ts_iso
        return True

    try:
        if not updater(resolved_manifest, _consume):
            return False
    except Exception:
        return False
    _audit_external_send(logger, audit_log_path, workspace_root, {
        "ts": ts_iso, "conv_id": conv_id, "step_idx": step_idx, "tool": tool_name, "target": display_target,
        "summary": f"APPROVED_STAGED_CONNECTOR_SEND ({matched_id}) via {display_target}", "approval_id": matched_id,
    })
    return True


def evaluate_mail_connector_pre_tool_gate(
    tool_name: str, args: dict[str, Any] | None = None, *,
    active_taint: list[str] | tuple[str, ...] = (),
    taint_loader: Callable[[], list[str]] | None = None,
    staging_cli: str = "outbound_comms_gate.py",
    workspace_root: str = "", allowlist_path: str = "", manifest_path: str = "", audit_log_path: str = "",
    conv_id: str = "local", step_idx: Any = None, now_dt: datetime | None = None,
    last_user_input: str = "", user_input_sha: str = "",
    auth_cmd_fn: Callable[..., bool] | None = None,
    confirm_single_fn: Callable[[str], bool] | None = None,
    manifest_loader: Callable[[str], dict[str, Any]] | None = None,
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
            tool_name=tool_name, args=args, canon_srv=canon_srv, norm_act=norm_act, display_target=display_target,
            workspace_root=workspace_root, allowlist_path=allowlist_path, manifest_path=manifest_path,
            audit_log_path=audit_log_path, conv_id=conv_id, step_idx=step_idx, now_dt=now_dt,
            manifest_updater=manifest_updater, audit_logger=audit_logger,
        )
        if al_ok:
            return None
        if _check_and_consume_staged_connector_approval(
            tool_name=tool_name, args=args, canon_srv=canon_srv, norm_act=norm_act, display_target=display_target,
            workspace_root=workspace_root, manifest_path=manifest_path, audit_log_path=audit_log_path,
            conv_id=conv_id, step_idx=step_idx, now_dt=now_dt, last_user_input=last_user_input,
            user_input_sha=user_input_sha, auth_cmd_fn=auth_cmd_fn, confirm_single_fn=confirm_single_fn,
            manifest_loader=manifest_loader, manifest_updater=manifest_updater, audit_logger=audit_logger,
        ):
            return None
        stage_subcmd = "stage-reply" if canon_srv in ("messaging", "slack") else "stage-email"
        detail = f" [Allowlist rejected: {al_reason}]" if al_reason else ""
        return {
            "decision": "deny",
            "reason": (
                f"Outbound Mail & Messaging Connector Gate: Direct mutating {canon_srv} connector "
                f"call '{display_target}' is blocked.{detail} Stage outbound drafts via "
                f"'{staging_cli} {stage_subcmd}' to generate an approval_id (RPL-xxxxxx) and retry "
                "with matching fields after a next-turn human confirmation (or use a clean-turn create_draft)."
            ),
        }
    return None
