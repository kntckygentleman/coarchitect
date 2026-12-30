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
    "gmail": "gmail", "googlemail": "gmail", "outlook": "outlook", "ms365": "ms365", "m365": "ms365",
    "microsoft365": "ms365", "office365": "ms365", "exchange": "ms365", "imap": "mail", "smtp": "mail",
    "messaging": "messaging", "slack": "slack",
}
_MAIL_NOUN_TOKENS: dict[str, str] = {
    "email": "email", "emails": "email", "mail": "mail", "mails": "mail", "mailbox": "mail", "inbox": "mail", "webmail": "mail",
}
MAIL_CONNECTOR_SERVER_ALIASES: dict[str, str] = {**_EXPLICIT_PROVIDER_TOKENS, **_MAIL_NOUN_TOKENS}
_SUITE_SERVER_FALLBACKS: dict[str, str] = {
    "graph": "ms365", "msgraph": "ms365", "microsoft": "ms365", "office": "ms365", "google": "gmail", "workspace": "gmail",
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
    "compose", "compose_email", "compose_mail", "compose_message",
    "reply", "reply_to", "reply_all", "reply_message", "reply_to_message", "post", "post_message",
})
_DEFAULT_ALLOWED_CONNECTORS: frozenset[str] = frozenset({"gmail", "outlook", "ms365", "email", "mail"})
_GRAPH_OUTLOOK_SERVERS: frozenset[str] = frozenset({"outlook", "ms365"})
_CC_NORM_KEYS: frozenset[str] = frozenset({"cc", "ccrecipient", "ccrecipients", "ccemail", "ccemails", "ccaddress", "ccaddresses", "cclist", "ccheader"})
_BCC_NORM_KEYS: frozenset[str] = frozenset({"bcc", "bccrecipient", "bccrecipients", "bccemail", "bccemails", "bccaddress", "bccaddresses", "bcclist", "bccheader"})
_CC_BCC_NORM_KEYS: frozenset[str] = _CC_NORM_KEYS | _BCC_NORM_KEYS
_TO_NORM_KEYS: frozenset[str] = frozenset({"to", "torecipient", "torecipients", "recipient", "recipients", "toemail", "toemails", "toaddress", "toaddresses"})
_RAW_MIME_NORM_KEYS: frozenset[str] = frozenset({"raw", "rawmessage", "mime", "mimecontent", "eml"})
_BODY_NORM_KEYS: frozenset[str] = frozenset({"body", "text", "content", "bodytext", "plainbody"})
_HEADER_NORM_KEYS: frozenset[str] = frozenset({"headers", "customheaders", "mimeheaders"})
_THREAD_NORM_KEYS: frozenset[str] = frozenset({"threadid", "chatid", "channel", "channelid", "conversationid"})
_MESSAGE_ID_NORM_KEYS: frozenset[str] = frozenset({"messageid"})
# Strict send allowlist: attachments, html, reply_to, headers, from, and unknown keys are all rejected.
_SEND_CONTAINER_NORM_KEYS: frozenset[str] = frozenset({"message", "envelope"})
_STRICT_SEND_NORM_KEYS: frozenset[str] = _TO_NORM_KEYS | _CC_BCC_NORM_KEYS | _BODY_NORM_KEYS | {"subject"}
_BODY_TEXT_NORM_KEYS: frozenset[str] = frozenset({"content", "text", "value"})
_EMAIL_ADDR_RE = re.compile(r"^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$")
_STAGED_TTL_SECONDS = 24 * 3600
_SINGLE_CONFIRM_RE = re.compile(
    r"^\s*(?:(?:yes|yep|yeah|ok|okay)[\s,.:;-]+)?(?:please\s+)?(?:send(?:\s+(?:it|that|the\s+(?:draft|reply|email|message)))?"
    r"|approve(?:\s+(?:it|that))?|approved|go\s+ahead(?:\s+and\s+send(?:\s+it)?)?|ship\s+(?:it|the\s+(?:draft|reply|email|message)))\s*[!.]?\s*$",
    re.IGNORECASE,
)
_NEGATIVE_CONFIRM_RE = re.compile(r"\b(?:no|not|don'?t|wait|hold|cancel|change|edit|instead|stop|drop)\b", re.IGNORECASE)

# V8/Node.js and Python compatible matcher fragment (no inline (?i) flag).
CLAUDE_MAIL_CONNECTOR_MATCHER_PART = (
    "mcp_.*|[Gg]mail[_.:-].*|[Oo]utlook[_.:-].*|[Ee]mail[_.:-].*|[Mm]ail[_.:-].*"
    "|[Mm][Ss]365[_.:-].*|[Mm]365[_.:-].*|[Oo]ffice365[_.:-].*|[Mm]icrosoft365[_.:-].*"
    "|[Ee]xchange[_.:-].*|[Mm]essaging[_.:-].*|[Ss]lack[_.:-].*|users_(?:messages|threads|drafts)_.*"
    "|(?:send|reply|reply_all|forward|compose|submit|send_draft|delete|trash|archive|move|read|list|search|get|fetch)"
    "_[A-Za-z0-9_]*(?:e?mails?|mail_drafts?|email_drafts?|drafts?|gmail|outlook)[A-Za-z0-9_]*"
    "|(?:send|reply|replyAll|forward|compose|submit|delete|trash|archive|move|read|list|search|get|fetch)(?:Mail|Email|Draft)s?"
    "|[A-Za-z0-9_]*_(?:gmail|outlook)_(?:messages?|e?mails?|threads?|drafts?)[A-Za-z0-9_]*"
)
_PROVIDER_PREFIXED_TOOL_RE = re.compile(
    r"^(?:mcp[_.:-]+)?(?P<srv>gmail|google[_-]?mail|outlook|ms365|m365|microsoft[_-]?365|office[_-]?365"
    r"|exchange|email|mail|messaging|slack)[_.:/-]+(?P<act>[A-Za-z][A-Za-z0-9_.:/-]*)$",
    re.IGNORECASE,
)
_STRIP_PROVIDER_TOKENS: frozenset[str] = frozenset({
    "gmail", "googlemail", "outlook", "ms365", "m365", "microsoft365", "office365", "exchange", "messaging", "slack", "imap", "smtp", "email", "emails", "mail", "mails",
})
_DRAFT_ONLY_CORE_ACTIONS: frozenset[str] = frozenset({"create_draft", "update_draft", "save_draft", "draft", "draft_message", "users_drafts_create", "users_drafts_update"})
_READ_VERBS: frozenset[str] = frozenset({"get", "list", "search", "read", "fetch", "find", "query", "view", "show", "count", "download", "recent", "check"})
_MUTATE_VERBS: frozenset[str] = frozenset({
    "send", "reply", "forward", "post", "compose", "submit", "deliver", "transmit", "delete", "trash", "untrash", "expunge",
    "remove", "purge", "edit", "update", "modify", "patch", "insert", "import", "react", "add", "create", "start",
    "archive", "unarchive", "move", "upload", "schedule", "broadcast", "dispatch", "mark", "empty", "flag", "unflag", "star", "unstar", "set",
})
_READ_PREFIX_AMBIGUOUS_MUTATE: frozenset[str] = frozenset({"post", "schedule", "flag", "star"})


def _to_snake_tokens(raw: str) -> str:
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", raw.strip())
    s = re.sub(r"[^A-Za-z0-9]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)).strip("_").lower()
    return s.replace("google_mail", "googlemail").replace("microsoft_365", "microsoft365").replace("office_365", "office365").replace("e_mail", "email")


def _norm_arg_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _first_mapped(parts: list[str], mapping: dict[str, str]) -> str | None:
    return next((mapping[p] for p in parts if p in mapping), None)


def _strip_provider_prefix(norm_action: str) -> str:
    parts = [p for p in _to_snake_tokens(norm_action).split("_") if p]
    filtered = [p for p in parts if p not in _STRIP_PROVIDER_TOKENS]
    if not filtered:
        return "_".join(parts)
    return "send" if filtered in (["send", "gmail"], ["send"]) else "_".join(filtered)


def canonicalize_mail_server(raw_server: str) -> str | None:
    """Map a server name or alias to its canonical mail/messaging family, or None."""
    norm = _to_snake_tokens(raw_server)
    parts = [p for p in norm.split("_") if p] if norm else []
    if not parts or any(p in HARD_EXCLUDED_MCP_SERVERS for p in parts):
        return None
    return _first_mapped(parts, _EXPLICIT_PROVIDER_TOKENS) or _first_mapped(parts, _MAIL_NOUN_TOKENS)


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
        return "read" if (tokens[0] in _READ_VERBS and not (mutate_hits - _READ_PREFIX_AMBIGUOUS_MUTATE)) else "mutate"
    return "read" if any(t in _READ_VERBS for t in tokens) else "other"


def _resolve_server_and_action(raw_srv: str, raw_act: str) -> tuple[str, str, str] | None:
    srv_parts = [p for p in _to_snake_tokens(raw_srv).split("_") if p]
    act_norm = _to_snake_tokens(raw_act)
    act_parts = [p for p in act_norm.split("_") if p]
    if not act_parts or any(p in HARD_EXCLUDED_MCP_SERVERS for p in srv_parts):
        return None
    act_prov, act_noun = _first_mapped(act_parts, _EXPLICIT_PROVIDER_TOKENS), _first_mapped(act_parts, _MAIL_NOUN_TOKENS)
    act_gmail_rest = act_norm.startswith(_GMAIL_REST_PREFIXES)
    if any(p in _NON_MAIL_ACTION_TOKENS for p in act_parts) and not (act_prov or act_noun or act_gmail_rest):
        return None
    srv_explicit = _first_mapped(srv_parts, _EXPLICIT_PROVIDER_TOKENS)
    srv_canon = srv_explicit or _first_mapped(srv_parts, _MAIL_NOUN_TOKENS)
    target = f"{raw_srv}.{raw_act}"
    if act_gmail_rest:
        return ("gmail" if srv_explicit != "gmail" else srv_explicit), act_norm, target
    for resolved_srv in (srv_explicit, act_prov, srv_canon):
        if resolved_srv is not None:
            return resolved_srv, act_norm, target
    suite_fb = _first_mapped(srv_parts, _SUITE_SERVER_FALLBACKS)
    if act_noun is not None:
        return (suite_fb or act_noun), act_norm, target
    if any(p in _MAIL_OBJECT_TOKENS for p in act_parts) and not any(p in SOFT_NON_MAIL_SERVERS for p in srv_parts) and classify_mail_connector_action(act_norm) in ("mutate", "draft", "read"):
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
    act_prov, act_noun = _first_mapped(parts, _EXPLICIT_PROVIDER_TOKENS), _first_mapped(parts, _MAIL_NOUN_TOKENS)
    if any(p in _NON_MAIL_ACTION_TOKENS for p in parts) and not (act_prov or act_noun):
        return None
    if (act_prov or act_noun) and classify_mail_connector_action(norm) in ("mutate", "draft", "read"):
        return str(act_prov or act_noun), norm
    return ("mail", norm) if norm in ("send_draft", "submit_draft") else None


def resolve_mail_connector_call(tool_name: str, args: dict[str, Any] | None = None) -> tuple[str, str, str] | None:
    """Resolve Antigravity, mcp__*, or direct mail connector calls to (server, action, target)."""
    name = (tool_name or "").strip()
    if not name:
        return None
    call_args = args if isinstance(args, dict) else {}
    if name == "call_mcp_tool":
        raw_srv, raw_act = str(call_args.get("ServerName") or "").strip(), str(call_args.get("ToolName") or "").strip()
        return _resolve_server_and_action(raw_srv, raw_act) if raw_act else None
    if name.startswith("mcp__") and name.count("__") >= 2:
        _, raw_srv, raw_act = name.split("__", 2)
        return _resolve_server_and_action(raw_srv.strip(), raw_act.strip()) if raw_act.strip() else None
    direct = parse_non_mcp_mail_connector_tool(name)
    return (direct[0], _to_snake_tokens(direct[1]), name) if direct is not None else None


def is_inbound_mail_connector_read(tool_name: str, args: dict[str, Any] | None = None) -> tuple[str, str] | None:
    """Return (taint_source_label, display_target) for inbound mail/messaging read calls."""
    resolved = resolve_mail_connector_call(tool_name, args)
    if resolved is None:
        return None
    canon_srv, norm_act, display_target = resolved
    return (f"MCP_INBOUND_{canon_srv.upper()}", display_target) if classify_mail_connector_action(norm_act) == "read" else None


def check_manifest_integrity(manifest_path: str) -> tuple[dict[str, Any] | None, str]:
    """Load epistemic_manifest.json fail-closed; returns (None, taint_code) when missing or corrupt."""
    if not manifest_path or os.path.islink(manifest_path) or not os.path.isfile(manifest_path):
        return None, ("MANIFEST_CORRUPT_FAIL_CLOSED" if (manifest_path and os.path.islink(manifest_path)) else "MANIFEST_MISSING_FAIL_CLOSED")
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            raw = fh.read()
        data = json.loads(raw) if raw.strip() else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None, "MANIFEST_CORRUPT_FAIL_CLOSED"
    return (data, "") if isinstance(data, dict) else (None, "MANIFEST_CORRUPT_FAIL_CLOSED")


def _is_valid_email_token(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned or "\r" in cleaned or "\n" in cleaned:
        return None
    candidate = parseaddr(cleaned)[1].strip().lower()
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
    path = allowlist_path or (os.path.join(workspace_root, *OUTBOUND_ALLOWLIST_REL_PATH.split("/")) if workspace_root else "")
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("enabled") is False:
        return None
    default_cd = _coerce_positive_float(data.get("default_cooldown_hours", 24))
    if default_cd is None or not isinstance(data.get("allowed_recipients"), list) or not isinstance(data.get("allowed_subject_prefixes"), list):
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
        if isinstance(raw_email, str) and not any(ch in raw_email for ch in (" ", "\t", ",", ";", "\r", "\n")):
            norm_email = raw_email.strip().lower()
            if "@" in norm_email and _EMAIL_ADDR_RE.match(norm_email):
                recipients_map[norm_email] = cd_hours
    prefixes: list[str] = []
    for item in data["allowed_subject_prefixes"]:
        if isinstance(item, str) and "\r" not in item and "\n" not in item and len(item.strip()) >= 3 and item.strip() not in prefixes:
            prefixes.append(item.strip())
    raw_connectors = data.get("allowed_connectors")
    if raw_connectors is None:
        connectors = set(_DEFAULT_ALLOWED_CONNECTORS)
    elif isinstance(raw_connectors, list):
        connectors = {str(c).strip().lower() for c in raw_connectors if isinstance(c, str) and str(c).strip().lower() in _DEFAULT_ALLOWED_CONNECTORS}
    else:
        return None
    if not recipients_map or not prefixes or not connectors:
        return None
    return {"recipients": recipients_map, "prefixes": tuple(prefixes), "connectors": frozenset(connectors), "default_cooldown_hours": default_cd}


def _canonicalize_mail_payload(tool_name: str, args: dict[str, Any] | None) -> tuple[dict[str, Any], str]:
    """Unwrap tool arguments strictly; reject outer sibling keys beside an 'arguments' wrapper or duplicate outer keys."""
    if args is not None and not isinstance(args, dict):
        return {}, "tool arguments must be a JSON object"
    raw_args = dict(args) if isinstance(args, dict) else {}
    if tool_name == "call_mcp_tool":
        seen_outer: set[str] = set()
        mcp_inner: dict[str, Any] = {}
        for k, v in raw_args.items():
            nk = _norm_arg_key(k)
            if nk in seen_outer:
                return {}, f"duplicate outer key '{str(k)[:40]}' in call_mcp_tool"
            seen_outer.add(nk)
            if nk not in ("servername", "toolname", "arguments"):
                return {}, f"unexpected outer key '{str(k)[:40]}' alongside call_mcp_tool Arguments"
            if nk == "arguments":
                if v is not None and not isinstance(v, dict):
                    return {}, "call_mcp_tool 'Arguments' must be a JSON object"
                mcp_inner = dict(v) if isinstance(v, dict) else {}
        raw_args = mcp_inner
    wrap_keys = [k for k in raw_args if _norm_arg_key(k) == "arguments"]
    if wrap_keys:
        if len(wrap_keys) > 1:
            return {}, "duplicate 'arguments' wrapper keys in payload"
        if len(raw_args) > 1:
            return {}, "outer sibling keys alongside 'arguments' wrapper are rejected"
        inner_val = raw_args[wrap_keys[0]]
        if not isinstance(inner_val, dict):
            return {}, "'arguments' wrapper value must be a JSON object"
        if any(_norm_arg_key(k) == "arguments" for k in inner_val):
            return {}, "nested 'arguments' wrapper is rejected"
        return dict(inner_val), ""
    return raw_args, ""


def _extract_mail_payload(tool_name: str, args: dict[str, Any] | None) -> dict[str, Any]:
    return _canonicalize_mail_payload(tool_name, args)[0]


def _payload_containers(mail_args: dict[str, Any]) -> list[dict[str, Any]]:
    return [mail_args, *[v for k, v in mail_args.items() if _norm_arg_key(k) in _SEND_CONTAINER_NORM_KEYS and isinstance(v, dict)]]


def _has_crlf_anywhere(val: Any) -> bool:
    if isinstance(val, str):
        return "\r" in val or "\n" in val
    if isinstance(val, (list, tuple, set)):
        return any(_has_crlf_anywhere(item) for item in val)
    return any(_has_crlf_anywhere(k) or _has_crlf_anywhere(v) for k, v in val.items()) if isinstance(val, dict) else False


def _value_is_nonempty_header(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    return any(_value_is_nonempty_header(it) for it in val) if isinstance(val, (list, tuple, set)) else bool(val)


def _has_raw_mime_keys(mail_args: dict[str, Any]) -> bool:
    return any(_norm_arg_key(k) in _RAW_MIME_NORM_KEYS and _value_is_nonempty_header(v) for box in _payload_containers(mail_args) for k, v in box.items())


def _header_entries_for_keys(mail_args: dict[str, Any], norm_keys: frozenset[str]) -> list[Any]:
    vals: list[Any] = []
    for box in _payload_containers(mail_args):
        for k, v in box.items():
            nk = _norm_arg_key(k)
            if nk in norm_keys:
                vals.append(v)
            elif nk in _HEADER_NORM_KEYS and isinstance(v, dict):
                vals.extend(hv for hk, hv in v.items() if _norm_arg_key(hk) in norm_keys)
            elif nk in _HEADER_NORM_KEYS and isinstance(v, list):
                for item in v:
                    if isinstance(item, dict) and _norm_arg_key(item.get("name") or item.get("Name") or item.get("key") or "") in norm_keys:
                        vals.append(item.get("value") if "value" in item else item.get("Value"))
    return vals


def _has_nonempty_cc_or_bcc(mail_args: dict[str, Any]) -> bool:
    return any(_value_is_nonempty_header(v) for v in _header_entries_for_keys(mail_args, _CC_BCC_NORM_KEYS))


def _dict_has_dup_norm_keys(mapping: dict[str, Any]) -> bool:
    norms = [_norm_arg_key(k) for k in mapping]
    return len(set(norms)) != len(norms)


def _parse_recipient_item(item: Any) -> tuple[list[str], bool]:
    if isinstance(item, str):
        if "\r" in item or "\n" in item:
            return [], False
        parts = [p.strip() for p in re.split(r"[,;]+", item) if p.strip()]
        parsed_list = [_is_valid_email_token(p) for p in parts]
        return ([p for p in parsed_list if p is not None], True) if all(p is not None for p in parsed_list) else ([], False)
    if isinstance(item, dict) and not _has_crlf_anywhere(item) and not _dict_has_dup_norm_keys(item):
        norm_map = {_norm_arg_key(k): v for k, v in item.items()}
        email_obj = norm_map.get("emailaddress")
        if isinstance(email_obj, dict) and _dict_has_dup_norm_keys(email_obj):
            return [], False
        target_map = {_norm_arg_key(k): v for k, v in email_obj.items()} if isinstance(email_obj, dict) else norm_map
        if "address" in target_map and "email" in target_map:
            return [], False
        raw_addr = target_map.get("address") if "address" in target_map else target_map.get("email")
        if isinstance(raw_addr, str) and not any(ch in raw_addr for ch in ("\r", "\n", ",", ";")):
            parsed = _is_valid_email_token(raw_addr)
            return ([parsed], True) if parsed is not None else ([], False)
    return [], False


def _extract_address_list(raw_values: list[Any]) -> tuple[list[str], bool]:
    collected: list[str] = []
    seen: set[str] = set()
    for val in raw_values:
        if val is None:
            continue
        for item in (val if isinstance(val, (list, tuple, set)) else [val]):
            parsed_items, ok = _parse_recipient_item(item)
            if not ok:
                return [], False
            for addr in parsed_items:
                if addr not in seen:
                    seen.add(addr)
                    collected.append(addr)
    return sorted(collected), True


def _extract_recipients(mail_args: dict[str, Any]) -> tuple[list[str], bool]:
    addrs, ok = _extract_address_list(_header_entries_for_keys(mail_args, _TO_NORM_KEYS))
    return (addrs, True) if (ok and addrs) else ([], False)


def _extract_first_str(mail_args: dict[str, Any], norm_keys: frozenset[str]) -> str:
    for box in _payload_containers(mail_args):
        for k, v in box.items():
            if _norm_arg_key(k) in norm_keys and v is not None:
                if isinstance(v, str):
                    return v.strip()
                if isinstance(v, dict):
                    for bk, bv in v.items():
                        if _norm_arg_key(bk) in _BODY_TEXT_NORM_KEYS and isinstance(bv, str):
                            return bv.strip()
    return ""


def _semantic_send_slot(nk: str, *, allow_thread: bool, allow_message_id: bool) -> str | None:
    for slot, keyset in (("to", _TO_NORM_KEYS), ("cc", _CC_NORM_KEYS), ("bcc", _BCC_NORM_KEYS), ("body", _BODY_NORM_KEYS)):
        if nk in keyset:
            return slot
    if nk == "subject" or (allow_thread and nk in _THREAD_NORM_KEYS):
        return "subject" if nk == "subject" else "thread"
    return "message_id" if (allow_message_id and nk in _MESSAGE_ID_NORM_KEYS) else None


def _recipient_dict_key_error(val: Any, field_name: str) -> str:
    for item in (val if isinstance(val, (list, tuple, set)) else [val]):
        if isinstance(item, dict):
            if _dict_has_dup_norm_keys(item):
                return f"duplicate normalized keys in recipient field '{field_name}'"
            norm_map = {_norm_arg_key(k): v for k, v in item.items()}
            ea = norm_map.get("emailaddress")
            t_norms = {_norm_arg_key(k) for k in ea} if isinstance(ea, dict) else set(norm_map)
            if (isinstance(ea, dict) and _dict_has_dup_norm_keys(ea)) or ("address" in t_norms and "email" in t_norms):
                return f"duplicate normalized address keys in recipient field '{field_name}'"
    return ""


def _strict_send_field_error(mail_args: dict[str, Any], *, allow_thread: bool, allow_message_id: bool = False) -> str:
    """Reject unknown keys, duplicate normalized semantic keys, CR/LF in header/scalar fields, and non-plain bodies."""
    seen_slots: set[str] = set()
    for idx, box in enumerate(_payload_containers(mail_args)):
        seen_box_norms: set[str] = set()
        for k, v in box.items():
            key_lbl, nk = str(k)[:40], _norm_arg_key(k)
            if _has_crlf_anywhere(k):
                return f"CR/LF characters are forbidden in key '{key_lbl}'"
            if nk in seen_box_norms:
                return f"duplicate normalized key '{key_lbl}' in payload"
            seen_box_norms.add(nk)
            if idx == 0 and nk in _SEND_CONTAINER_NORM_KEYS:
                if not isinstance(v, dict):
                    return f"container field '{key_lbl}' must be a JSON object"
                if "container" in seen_slots:
                    return "multiple message/envelope containers in one call"
                seen_slots.add("container")
                continue
            slot = _semantic_send_slot(nk, allow_thread=allow_thread, allow_message_id=allow_message_id)
            if slot is None:
                return f"field '{key_lbl}' is not on the strict send allowlist"
            if slot in seen_slots:
                return f"duplicate '{slot}' fields in one call"
            seen_slots.add(slot)
            if slot != "body" and _has_crlf_anywhere(v):
                return f"CR/LF characters are forbidden in field '{key_lbl}'"
            if slot == "subject" and v is not None and not isinstance(v, str):
                return "field 'subject' must be a string"
            if slot in ("thread", "message_id") and (not isinstance(v, str) or not v.strip()):
                return f"field '{key_lbl}' must be a non-empty string"
            if slot in ("to", "cc", "bcc"):
                rcpt_err = _recipient_dict_key_error(v, key_lbl)
                if rcpt_err:
                    return rcpt_err
            elif slot == "body":
                if isinstance(v, dict):
                    if _dict_has_dup_norm_keys(v):
                        return f"duplicate normalized keys in body field '{key_lbl}'"
                    b_map = {_norm_arg_key(bk): bv for bk, bv in v.items()}
                    ct_raw, txt_keys = b_map.get("contenttype", "text"), list(set(b_map) & _BODY_TEXT_NORM_KEYS)
                    if (
                        set(b_map) - _BODY_TEXT_NORM_KEYS - {"contenttype"}
                        or len(txt_keys) != 1 or not isinstance(b_map[txt_keys[0]], str)
                        or not isinstance(ct_raw, str) or _has_crlf_anywhere(ct_raw)
                        or ct_raw.strip().lower() not in ("text", "plain", "text/plain")
                    ):
                        return f"body field '{key_lbl}' must be a single plain-text value"
                elif not isinstance(v, str):
                    return f"body field '{key_lbl}' must be a single plain-text value"
    return ""


def _extract_subject(mail_args: dict[str, Any]) -> str:
    return _extract_first_str(mail_args, frozenset({"subject"}))


def _extract_body(mail_args: dict[str, Any]) -> str:
    return _extract_first_str(mail_args, _BODY_NORM_KEYS)


def _parse_iso_ts(raw_ts: Any, ref_tz: Any) -> datetime | None:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw_ts.strip()[:-1] + "+00:00" if raw_ts.strip().endswith("Z") else raw_ts.strip())
    except ValueError:
        return None
    return dt.replace(tzinfo=ref_tz) if dt.tzinfo is None else dt.astimezone(ref_tz)


def _resolve_manifest_helpers(manifest_updater: Any, manifest_loader: Any, audit_logger: Any) -> tuple[Any, Any, Any]:
    updater, loader, logger = manifest_updater, manifest_loader, audit_logger
    for mod_name in (".audit_chain", ".epistemic_manifest"):
        try:
            mod = importlib.import_module(mod_name, package=__package__)
            updater = updater if updater is not None else getattr(mod, "update_epistemic_manifest_atomic", None)
            loader = loader if loader is not None else getattr(mod, "_load_epistemic_manifest", None)
            logger = logger if logger is not None else getattr(mod, "append_locked_audit_entry", None)
        except ImportError:
            continue
    return updater, loader, logger


def _default_auth_id(user_input: str, token: str) -> bool:
    if not user_input or not token:
        return False
    m = re.search(rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])", user_input, re.IGNORECASE)
    return False if m is None else not bool(_NEGATIVE_CONFIRM_RE.search(re.split(r"[.!?\n;]+", user_input[: m.start()])[-1]))


def _default_single_confirm(user_input: str) -> bool:
    return bool(user_input) and not _NEGATIVE_CONFIRM_RE.search(user_input) and bool(_SINGLE_CONFIRM_RE.search(user_input))


def _norm_now_utc(now_dt: datetime | None) -> datetime:
    return datetime.now(timezone.utc) if now_dt is None else (now_dt if now_dt.tzinfo else now_dt.replace(tzinfo=timezone.utc))


def _audit_external_send(logger: Any, audit_log_path: str, workspace_root: str, entry: dict[str, Any]) -> None:
    log_path = audit_log_path or (os.path.join(workspace_root, "state", "audit_log.jsonl") if workspace_root else "")
    if log_path and logger is not None:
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
    mail_args, wrap_err = _canonicalize_mail_payload(tool_name, args)
    if wrap_err:
        return False, wrap_err
    if _has_raw_mime_keys(mail_args):
        return False, "raw MIME payloads are rejected for autonomous staff reminders"
    field_err = _strict_send_field_error(mail_args, allow_thread=False, allow_message_id=False)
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
    if not _extract_body(mail_args):
        return False, "body must be non-empty for autonomous staff reminders"
    resolved_manifest = manifest_path or (os.path.join(workspace_root, "state", "epistemic_manifest.json") if workspace_root else "")
    _, man_err = check_manifest_integrity(resolved_manifest)
    if man_err:
        return False, f"state/epistemic_manifest.json integrity check failed (fail-closed: {man_err})"
    ref_now = _norm_now_utc(now_dt)
    ts_iso = ref_now.isoformat(timespec="seconds")
    updater, _, logger = _resolve_manifest_helpers(manifest_updater, None, audit_logger)
    if updater is None:
        return False, "cooldown state unavailable"

    def _reserve(data: dict[str, Any]) -> tuple[bool, str]:
        sends = data.setdefault("outbound_allowlist_sends", {})
        if not isinstance(sends, dict):
            return False, "cooldown state unavailable"
        for rcpt in recipients:
            rec = sends.get(rcpt)
            if isinstance(rec, dict) and rec.get("last_sent_ts"):
                prev_dt, cooldown_h = _parse_iso_ts(rec.get("last_sent_ts"), ref_now.tzinfo), float(policy["recipients"][rcpt])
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
    if reserved:
        _audit_external_send(logger, audit_log_path, workspace_root, {
            "ts": ts_iso, "conv_id": conv_id, "step_idx": step_idx, "tool": tool_name, "target": display_target,
            "summary": f"AUTONOMOUS_STAFF_REMINDER approved via outbound_allowlist.json (recipients={len(recipients)}, prefix={matched_prefix!r})",
            "allowlist_recipients": recipients, "allowlist_prefix": matched_prefix,
        })
    return (True, "") if reserved else (False, reserve_err)


def _staged_record_matches_call(rec: dict[str, Any], *, canon_srv: str, mail_args: dict[str, Any]) -> bool:
    allow_msg_id = canon_srv in _GRAPH_OUTLOOK_SERVERS
    if _strict_send_field_error(mail_args, allow_thread=True, allow_message_id=allow_msg_id):
        return False
    channel = str(rec.get("channel") or "").strip().lower()
    if canon_srv in ("messaging", "slack"):
        st_chat, st_text = str(rec.get("chat_id") or "").strip(), str(rec.get("text") or "").strip()
        return (
            channel in ("messaging", "slack") and not _extract_first_str(mail_args, _MESSAGE_ID_NORM_KEYS)
            and bool(st_chat and _extract_first_str(mail_args, _THREAD_NORM_KEYS) == st_chat and st_text and _extract_body(mail_args) == st_text)
        )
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
    st_thread, st_reply_id = str(rec.get("thread_id") or "").strip(), str(rec.get("reply_to_message_id") or "").strip()
    expected_msg_id = st_reply_id or st_thread
    call_thread, call_msg_id = _extract_first_str(mail_args, _THREAD_NORM_KEYS), _extract_first_str(mail_args, _MESSAGE_ID_NORM_KEYS)
    if (call_thread and call_thread != st_thread) or (call_msg_id and (not allow_msg_id or not expected_msg_id or call_msg_id != expected_msg_id)):
        return False
    matched_reply_target = bool((st_thread and call_thread == st_thread) or (allow_msg_id and expected_msg_id and call_msg_id == expected_msg_id))
    if st_to:
        if call_to != st_to or ((st_reply_id or st_thread) and not matched_reply_target):
            return False
    elif call_to or not matched_reply_target:
        return False  # Thread/message-only staged replies never accept an injected recipient.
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
    mail_args, wrap_err = _canonicalize_mail_payload(tool_name, args)
    if wrap_err or not resolved_manifest or _has_raw_mime_keys(mail_args):
        return False
    m_data, man_err = check_manifest_integrity(resolved_manifest)
    if man_err or m_data is None:
        return False
    updater, _, logger = _resolve_manifest_helpers(manifest_updater, manifest_loader, audit_logger)
    staged_map = m_data.get("staged_replies") if updater is not None else None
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
        if not isinstance(rec, dict) or rec.get("status") != "STAGED" or str(rec.get("user_input_sha256") or "").strip() in ("", "empty", user_input_sha):
            return False
        rec.update({"status": "SENT", "sent_ts": ts_iso, "sent_at": ts_iso, "sent_via_connector": display_target})
        data["updated_at"] = ts_iso
        return True

    try:
        consumed = bool(updater(resolved_manifest, _consume))
    except Exception:
        return False
    if consumed:
        _audit_external_send(logger, audit_log_path, workspace_root, {
            "ts": ts_iso, "conv_id": conv_id, "step_idx": step_idx, "tool": tool_name, "target": display_target,
            "summary": f"APPROVED_STAGED_CONNECTOR_SEND ({matched_id}) via {display_target}", "approval_id": matched_id,
        })
    return consumed


def evaluate_mail_connector_pre_tool_gate(
    tool_name: str, args: dict[str, Any] | None = None, *,
    active_taint: list[str] | tuple[str, ...] = (), taint_loader: Callable[[], list[str]] | None = None,
    staging_cli: str = "outbound_comms_gate.py", workspace_root: str = "", allowlist_path: str = "",
    manifest_path: str = "", audit_log_path: str = "", conv_id: str = "local", step_idx: Any = None,
    now_dt: datetime | None = None, last_user_input: str = "", user_input_sha: str = "",
    auth_cmd_fn: Callable[..., bool] | None = None, confirm_single_fn: Callable[[str], bool] | None = None,
    manifest_loader: Callable[[str], dict[str, Any]] | None = None,
    manifest_updater: Callable[[str, Callable[[dict[str, Any]], Any]], Any] | None = None,
    audit_logger: Callable[[str, dict[str, Any]], Any] | None = None,
) -> dict[str, Any] | None:
    """Block tainted/fail-closed outbound/draft calls and direct mutating mail/messaging connector calls."""
    resolved = resolve_mail_connector_call(tool_name, args)
    if resolved is None:
        return None
    canon_srv, norm_act, display_target = resolved
    action_kind = classify_mail_connector_action(norm_act)
    if action_kind not in ("mutate", "draft"):
        return None
    resolved_manifest = manifest_path or (os.path.join(workspace_root, "state", "epistemic_manifest.json") if workspace_root else "")
    _, man_err = check_manifest_integrity(resolved_manifest)
    taints = list(taint_loader()) if taint_loader is not None else list(active_taint)
    if man_err and man_err not in taints:
        taints.append(man_err)
    if taints:
        reason = (
            f"CaMeL Taint & Outbound Mail & Messaging Connector Gate (fail-closed): state/epistemic_manifest.json "
            f"is missing or corrupt ({man_err}). Outbound or draft {canon_srv} connector call '{display_target}' "
            "is blocked; run 'bootstrap.py build' or restore a valid manifest before retrying."
            if (man_err and taints == [man_err]) else
            f"CaMeL Taint & Outbound Mail & Messaging Connector Gate: Conversation has ingested untrusted "
            f"external content ({', '.join(taints)}). Outbound or mutating {canon_srv} connector call "
            f"'{display_target}' is blocked while tainted (fail-closed); clear via '--clear-taint' after "
            "operator review or stage in a clean confirmed turn."
        )
        return {"decision": "deny", "reason": reason}
    if action_kind == "draft":
        mail_args, wrap_err = _canonicalize_mail_payload(tool_name, args)
        if wrap_err:
            return {"decision": "deny", "reason": f"Outbound Mail & Messaging Connector Gate: {wrap_err}."}
        for box in _payload_containers(mail_args):
            if _dict_has_dup_norm_keys(box):
                return {"decision": "deny", "reason": "Outbound Mail & Messaging Connector Gate: duplicate normalized keys in draft payload."}
            for k, v in box.items():
                if _norm_arg_key(k) not in (_BODY_NORM_KEYS | _SEND_CONTAINER_NORM_KEYS) and _has_crlf_anywhere(v):
                    return {"decision": "deny", "reason": f"Outbound Mail & Messaging Connector Gate: CR/LF characters are forbidden in draft field '{str(k)[:40]}'."}
        return None
    al_ok, al_reason = _check_and_record_allowlist_reminder(
        tool_name=tool_name, args=args, canon_srv=canon_srv, norm_act=norm_act, display_target=display_target,
        workspace_root=workspace_root, allowlist_path=allowlist_path, manifest_path=manifest_path,
        audit_log_path=audit_log_path, conv_id=conv_id, step_idx=step_idx, now_dt=now_dt,
        manifest_updater=manifest_updater, audit_logger=audit_logger,
    )
    if al_ok or _check_and_consume_staged_connector_approval(
        tool_name=tool_name, args=args, canon_srv=canon_srv, norm_act=norm_act, display_target=display_target,
        workspace_root=workspace_root, manifest_path=manifest_path, audit_log_path=audit_log_path,
        conv_id=conv_id, step_idx=step_idx, now_dt=now_dt, last_user_input=last_user_input,
        user_input_sha=user_input_sha, auth_cmd_fn=auth_cmd_fn, confirm_single_fn=confirm_single_fn,
        manifest_loader=manifest_loader, manifest_updater=manifest_updater, audit_logger=audit_logger,
    ):
        return None
    stage_subcmd = "stage-reply" if canon_srv in ("messaging", "slack") else "stage-email"
    detail = f" [Allowlist rejected: {al_reason}]" if al_reason else ""
    return {"decision": "deny", "reason": (
        f"Outbound Mail & Messaging Connector Gate: Direct mutating {canon_srv} connector call '{display_target}' "
        f"is blocked.{detail} Stage outbound drafts via '{staging_cli} {stage_subcmd}' to generate an approval_id "
        "(RPL-xxxxxx) and retry with matching fields after a next-turn human confirmation (or use a clean-turn create_draft)."
    )}
