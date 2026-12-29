"""Universal outbound mail and messaging connector gate (Python 3.9 stdlib only)."""

from __future__ import annotations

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
    core_act = _to_snake_tokens(norm_action)
    for pref in _PROVIDER_STRIP_PREFIXES:
        if core_act.startswith(pref):
            core_act = core_act[len(pref) :]
            break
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


def evaluate_mail_connector_pre_tool_gate(
    tool_name: str,
    args: dict[str, Any] | None = None,
    *,
    active_taint: list[str] | tuple[str, ...] = (),
    taint_loader: Callable[[], list[str]] | None = None,
    staging_cli: str = "outbound_comms_gate.py",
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
        stage_subcmd = "stage-reply" if canon_srv in ("messaging", "slack") else "stage-email"
        return {
            "decision": "deny",
            "reason": (
                f"Outbound Mail & Messaging Connector Gate: Direct mutating {canon_srv} connector "
                f"call '{display_target}' is blocked. Stage outbound drafts via "
                f"'{staging_cli} {stage_subcmd}' to generate an approval_id (RPL-xxxxxx) and wait "
                "for human confirmation."
            ),
        }
    return None
