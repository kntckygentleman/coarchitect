#!/usr/bin/env python3
"""Cross-Platform Deterministic Security, Slot-Tiering, OCC, CaMeL Taint, & Audit Kernel (`core_hooks.py`).

Zero external dependencies (Python 3.9+ standard library only).
Runs identically across macOS (`fcntl`), Linux/WSL (`fcntl`), and Windows (`msvcrt`), and
normalizes both Antigravity (`toolCall`) and Claude Code (`tool_name`/`tool_input`) payloads.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone, tzinfo
import fnmatch
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterator
from urllib.parse import urlparse

_CORE_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _CORE_SCRIPTS_DIR)

from anti_wirehead import (  # noqa: E402
    check_test_edit_ratchet,
    is_production_code_path,
    is_test_file_path,
    lint_production_backdoors,
    lint_test_source,
    shell_mutates_or_deletes_test_files,
)

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None  # type: ignore[assignment, misc]

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None  # type: ignore[assignment]


GENESIS_HASH = "0" * 64
DANGLING_REPLY_TTL_SECONDS = 24 * 3600
MAX_EXTERNAL_LOOKUPS = 50
MAX_SECURITY_INCIDENTS = 25
SUBSTANTIVE_DATE_STAMP_DELTA_BYTES = 16
MAX_AUDIT_LOG_BYTES = int(os.environ.get("COARCHITECT_MAX_AUDIT_BYTES", str(10 * 1024 * 1024)))
MAX_BAK_SEGMENTS = int(os.environ.get("COARCHITECT_MAX_BAK_SEGMENTS", "5"))

LOCAL_TZ_NAME = os.environ.get("COARCHITECT_TIMEZONE") or "UTC"
UNTRUSTED_INBOX_ID = os.environ.get("ANTIGRAVITY_UNTRUSTED_INBOX_ID", "00_untrusted_inbox_folder")
DEFAULT_KORTEX_ACCOUNT = os.environ.get("KORTEX_DEFAULT_ACCOUNT", "operator@example.com")

ACCOUNTLESS_KORTEX_TOOLS = {"get_status", "list_accounts", "rate_kortex", "get_job"}
KORTEX_BULK_SUPPORTED_TOOLS = {
    "add_text_source",
    "add_url_source",
    "ask_question",
    "assign_source_to_folder",
    "bulk_assign_source_organizers",
    "create_notebook",
    "generate_artifact",
    "generate_audio_overview",
    "get_notebook",
    "list_artifacts",
    "list_sources",
    "move_notebook_to_collection",
    "rename_notebook",
    "set_favorite",
    "set_notebook_language",
    "tag_notebook",
    "tag_source",
    "untag_notebook",
}
KORTEX_OCC_TOOLS = (
    "update_notebooklm_note",
    "set_source_note",
    "rename_source",
    "rename_notebook",
    "add_text_source",
)
KORTEX_MUTATION_TOOLS = {
    "add_text_source",
    "add_url_source",
    "add_google_doc",
    "sync_google_docs",
    "create_notebook",
    "rename_notebook",
    "rename_source",
    "create_notebooklm_note",
    "update_notebooklm_note",
    "set_source_note",
    "set_source_highlight",
    "save_chat_to_note",
    "convert_note_to_source",
    "bulk",
    "batch_to_vault",
    "import_pipeline",
}

HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

STORED_INJECTION_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|user_rules|claude_instruction|antigravity_instruction)\b"
    r"|<\s*RULE\s*\["
    r"|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|system\s+override\s*:)",
    re.IGNORECASE,
)

EXFIL_AND_SLOPSQUAT_CMD_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(curl|wget|nc|ncat|netcat|scp|sftp|ssh|rsync|dig|nslookup"
    r"|git\s+push|gh\s+(?:pr|issue|repo|gist|api)|gdrive\s+mutate\s+share"
    r"|python3?\s+-m\s+pip\s+install|pip3?\s+install|uv\s+pip\s+install|poetry\s+add"
    r"|npm\s+(?:install|i)\b|npx\b|pnpm\s+add|yarn\s+add|brew\s+install|cargo\s+install|go\s+install"
    r"|urllib\.request|http\.client|socket\.create_connection|requests\.(?:get|post|put|request)|httpx\.|fetch\s*\()",
    re.IGNORECASE,
)

ANY_DEBUG_MODE_RE = re.compile(
    r"(?:^|[\r\n>])\s*\[\s*[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?\s+debug\s+mode\s*\]",
    re.IGNORECASE,
)
EPISTEMIC_CLEAR_CMD_RE = re.compile(
    r"\baudit_log\.py\b[^\n;|&]*(?:(--clear-taint|--ack-incidents|--ack-drift|--drop-reply)\b|\b(clear-taint)\b)",
    re.IGNORECASE,
)
SHELL_SECRET_FILE_RE = re.compile(
    r"(?:mcp_config\.json|\.mcp\.json|(?:^|[/\s'\"=])(?:\.agents/)?mcp\.json(?=$|[\s'\"`,|;&>)])"
    r"|jetski-standalone-oauth-token|plugins/[^/\s'\"]+/auth\.json"
    r"|(?<![A-Za-z0-9_.-])\.env(?:\.(?!example\b|sample\b|template\b)[A-Za-z0-9_.-]+)?(?=$|[\s'\"`,|;&>)])"
    r"|/\.ssh/(?:id_[A-Za-z0-9_.-]+|authorized_keys)(?<!\.pub)(?=$|[\s'\"`,|;&>)]))",
    re.IGNORECASE,
)
HOST_CONFIG_LOCKED_REL_PATHS = (
    ".gemini/config/config.json",
    ".gemini/config/mcp_config.json",
    ".gemini/config/hooks.json",
)

EXOGENOUS_LOOKUP_TOOLS = {
    "mcp_gemini-api_gemini-api-docs_gemini_search_docs",
    "mcp_gemini-api_gemini-api-docs_gemini_get_doc",
    "search_web",
    "read_url_content",
    "search_marketplace",
}

TIER_1_SPEC_DOMAINS = (
    "docs.python.org",
    "peps.python.org",
    "packaging.python.org",
    "antigravity.google",
    "ai.google.dev",
    "aistudio.google.com",
    "cloud.google.com",
    "firebase.google.com",
    "developer.android.com",
    "developer.chrome.com",
    "web.dev",
    "w3.org",
    "rfc-editor.org",
    "ietf.org",
    "modelcontextprotocol.io",
    "developer.mozilla.org",
    "sqlite.org",
    "postgresql.org",
    "git-scm.com",
    "typescriptlang.org",
    "nodejs.org",
    "rust-lang.org",
    "go.dev",
)

TIER_2_PRACTITIONER_DOMAINS = (
    "github.com",
    "raw.githubusercontent.com",
    "arxiv.org",
    "dl.acm.org",
    "ieee.org",
    "usenix.org",
    "simonwillison.net",
    "eugeneyan.com",
    "hamel.dev",
    "shreyashankar.com",
    "lilianweng.github.io",
    "huyenchip.com",
    "anthropic.com",
    "openai.com",
    "deepmind.google",
    "stanford.edu",
    "berkeley.edu",
    "mit.edu",
    "llmstxt.org",
    "context7.com",
    "swebench.com",
)

VALID_SUBAGENT_MODELS = ("inherit",)
BANNED_LEGACY_SUBAGENT_MODELS = ("flash", "flash_lite", "pro")
BUILTIN_MEDIA_SUBAGENT_TYPES = ("browser", "image-generator")
WORKER_SUBAGENT_TYPES = ("sms-triage-worker", "comms-triage-worker", "research")
MECHANICAL_CHECK_ROLE_RE = re.compile(
    r"(?:^|[\s_-])(?:linter|schema[\s_-]*linter|format[\s_-]*checker|diff[\s_-]*checker|classifier|mechanical[\s_-]*classifier)(?:$|[\s_-])",
    re.IGNORECASE,
)
MECHANICAL_CHECK_TAG_RE = re.compile(
    r"\[(?:FORMAT_CHECK|SCHEMA_LINT|MECHANICAL_CHECK)\]",
    re.IGNORECASE,
)
OPERATOR_INHERIT_AUTH_RE = re.compile(
    r"(?:\[(?:CARBON_INHERIT|DEEP_COUNCIL|RELEASE_GATE)\]|(?<![A-Za-z0-9_-])--deep(?![A-Za-z0-9_-]))",
    re.IGNORECASE,
)
SUBAGENT_INHERIT_TAG_RE = re.compile(
    r"\[(?:CARBON_INHERIT|DEEP_COUNCIL|RELEASE_GATE)\]",
    re.IGNORECASE,
)

_DEFAULT_MODEL_REGISTRY: dict[str, Any] = {
    "slots": {
        "slot_0_mechanical": {
            "default": "gemini-4-hydrogen-low",
            "allowed": ["gemini-4-hydrogen-low", "haiku", "claude-haiku"],
            "api_model": "gemini-4-hydrogen",
        },
        "slot_1_workhorse": {
            "default": "gemini-4-hydrogen-medium",
            "allowed": [
                "gemini-4-hydrogen-medium",
                "gemini-4-hydrogen-high",
                "gemini-4-hydrogen-xhigh",
                "sonnet",
                "claude-sonnet",
            ],
            "api_model": "gemini-4-hydrogen",
        },
        "slot_2_engineer": {
            "default": "gemini-4-neon-high",
            "allowed": [
                "gemini-4-neon-low",
                "gemini-4-neon-medium",
                "gemini-4-neon-high",
                "gemini-4-neon-xhigh",
                "gemini-pro-orchestrator-neon",
            ],
            "api_model": "gemini-4-neon",
        },
        "slot_3_architect": {
            "default": "gemini-4-carbon-high",
            "allowed": [
                "gemini-4-carbon-low",
                "gemini-4-carbon-medium",
                "gemini-4-carbon-high",
                "gemini-pro-orchestrator",
                "opus",
                "claude-opus",
            ],
            "api_model": "gemini-4-carbon",
        },
        "slot_qc_independent": {
            "default": "claude-opus-5-5-high",
            "allowed": [
                "claude-sonnet-5-5-low",
                "claude-sonnet-5-5-medium",
                "claude-sonnet-5-5-high",
                "claude-opus-5-5-low",
                "claude-opus-5-5-medium",
                "claude-opus-5-5-high",
            ],
            "pinned_family": "claude",
            "ring": 1,
        },
    },
    "auto_inherit_slots": ["slot_0_mechanical", "slot_1_workhorse", "slot_2_engineer"],
    "worker_inherit_slots": ["slot_0_mechanical", "slot_1_workhorse"],
    "explicit_flag_inherit_slots": ["slot_3_architect"],
    "runtime_model_aliases": {"gemini-flash-worker-agy": "slot_1_workhorse"},
    "banned_legacy_patterns": [
        "flash",
        "flash_lite",
        "pro",
        "gemini-3.8-*",
        "gemini-2.*",
        "gemini-1.*",
        "gemini-4-argon-*",
        "gemini-pro-orchestrator-argon",
    ],
}

BANNED_SLOP_TERMS_RE = re.compile(
    r"\b(delve|delving|tapestry|testament|pivotal|crucial|underscore|underscores|"
    r"foster|fostering|streamline|seamless|paradigm|synergy|holistic|multifaceted|"
    r"robust|nuanced|empower|guardrails|hygiene|"
    r"overarching|flywheel|north star|connective tissue|load-bearing|sieve|unpack|"
    r"double-click|move the needle|symphonic|battle-tested)\b",
    re.IGNORECASE,
)

CONTRAST_FRAME_RE = re.compile(
    r"\b(?:it's not\s+[^.,;\n]+,\s*it's|isn't just about\s+[^.,;\n]+;\s*it's about|"
    r"less like\s+[^.,;\n]+,\s*and more like)\b",
    re.IGNORECASE,
)

PSEUDO_WEIGHT_RE = re.compile(r"\[WEIGHT:\s*[^\]]+\]", re.IGNORECASE)
BULLET_LINE_RE = re.compile(r"^\s*[-*]\s+(?![-*]{2,}\s*$)\S")
BOLD_COLON_BULLET_RE = re.compile(r"^\s*[-*]\s+\*\*[^*\n]+?(?::\*\*|\*\*:)")
FENCE_BLOCK_RE = re.compile(r"```[\s\S]*?```")

_META_BLOCK_RE = re.compile(
    r"<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE)>.*?</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE)>",
    re.DOTALL | re.IGNORECASE,
)
_USER_TAG_RE = re.compile(r"</?USER_REQUEST>", re.IGNORECASE)
USER_TYPOLOGY_TOPIC_RE = re.compile(
    r"(?i:\bcognitive\s+functions?\b|\bcognitive\s+stacks?\b|\btypology\b|\bmbti\b|\benneagram\b|"
    r"\bpersonality\s+(?:data|information|info|profiles?|specs?|architecture|notes?)\b|"
    r"\binstinctual\s+(?:variants?|stack|wiring)\b|"
    r"\b(?:intj|intp|entj|entp|infj|infp|enfj|enfp|istj|istp|estj|estp|isfj|isfp|esfj|esfp)\b|"
    r"\b[1-9]w[1-9]\b|\b(?:sx/sp|sp/sx|so/sp|sp/so|sx/so|so/sx|so[- ]last)\b|"
    r"\b(?:trickster\s+fi|ti[- ]armor|ni[- ]fi\s+loop|se\s+grip)\b|\bpersonas?\b|/council\b|/iterate\b)|"
    r"\b(?:Ni|Ne|Ti|Te|Fi|Fe|Si|Se)\b|(?:Ni|Ne|Ti|Te|Fi|Fe|Si|Se)[-+/](?:Ni|Ne|Ti|Te|Fi|Fe|Si|Se)"
)
UNPROMPTED_TYPOLOGY_JARGON_RE = re.compile(
    r"\b(?:trickster\s+fi|ti[- ]armor|ni[- ]fi\s+loop|se\s+grip|"
    r"(?:1st|2nd|3rd|4th|7th|8th)[- ]slot\s+(?:ni|ne|ti|te|fi|fe|si|se)|"
    r"(?:dominant|auxiliary|tertiary|inferior)\s+(?:ni|ne|ti|te|fi|fe|si|se)|"
    r"sx/sp|sp/sx|so/sp|so[- ]last)\b",
    re.IGNORECASE,
)
USER_VOICE_META_RE = re.compile(r"\b(?:human-voice\.md|anti-slop|lint_markdown_slop)\b", re.IGNORECASE)
SPOKEN_SYCOPHANTIC_OPENER_RE = re.compile(
    r"\A\s*(?:that'?s\s+a\s+(?:great|fantastic|wonderful|really\s+good|excellent)\s+(?:point|question|observation|call|catch)"
    r"|you'?ve\s+hit\s+on\s+something\s+important"
    r"|spot\s+on[!.,]"
    r"|(?:great|excellent|fantastic)\s+question[!.,]"
    r"|you\s+are\s+100%\s+right\b)",
    re.IGNORECASE,
)
SPOKEN_STAGE_DIRECTION_RE = re.compile(
    r"(?:^|\s)\*(?:sighs?|leans?\s+(?:in|back|forward)|smiles?(?:\s+\w+)?|nods?(?:\s+\w+)?|chuckles?|grins?(?:\s+\w+)?|pauses?|clears?\s+throat|raises?\s+an?\s+eyebrow)\*(?=$|[\s.,!?;:])",
    re.IGNORECASE | re.MULTILINE,
)
SPOKEN_SERVILE_CLOSER_RE = re.compile(
    r"(?:please\s+)?(?:let\s+me\s+know\s+if\s+there'?s\s+anything\s+else\s+i\s+can\s+(?:help(?:\s+you)?\s+with|assist(?:\s+you)?\s+with)"
    r"|feel\s+free\s+to\s+(?:ask|reach\s+out)\s+if\s+you\s+(?:have\s+any\s+(?:other\s+)?questions|need\s+anything\s+else)"
    r"|i'?m\s+here\s+if\s+you\s+need\s+anything\s+else)[!.]?\s*\Z",
    re.IGNORECASE,
)

SECRET_FLAG_REDACT_RE = re.compile(
    r"((?:--body|--text|--message|--note|--description|--summary|--title|--location|--comment|"
    r"--prompt|--attendees|--decision|--consequences|-m|"
    r"token|api_key|apikey|password|secret)\s*(?:=|\s+)\s*)(?:'[^']*'|\"[^\"]*\"|\S+)",
    re.IGNORECASE,
)
QUICK_ADD_REDACT_RE = re.compile(
    r"(\bgcalendar\b[^\n;|&]*?\bquick-add\b(?:\s+--?[a-zA-Z0-9_-]+(?:\s*(?:=|\s+)\s*(?:'[^']*'|\"[^\"]*\"|\S+))?)*\s+)(?:'[^']*'|\"[^\"]*\"|[^;|&>\n]+)",
    re.IGNORECASE,
)
EMAIL_REDACT_RE = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b")
PHONE_REDACT_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)")
ISO_DATETIME_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2})?)\b")

BENIGN_REDIRECT_RE = re.compile(r"(?:\d*>\s*/dev/null|\d*>\s*NUL|\d+>&\d+|>&\d+)", re.IGNORECASE)
COMPOUND_SHELL_OP_RE = re.compile(r"(?:;|&&|\|\||\|(?!\|)|`|\$\(|\n)")
SELF_OBSERVER_ANCHORED_RE = re.compile(
    r"^\s*(?:(?:\S*python[0-9.]*|py\s+-3)\s+)?(?:\S*[/\\])?(?:audit_log\.py\s+(?:query|summary|verify|changelog|record-adr|epistemic|tokens|harness-audit)|"
    r"iterate_stage\.py\s+(?:status|diff|bundle))(?:\s+[^;&|`$><\n]*)?\s*$",
    re.IGNORECASE,
)
UUID_EXTRACT_RE = re.compile(
    r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    re.IGNORECASE,
)
APPROVAL_ID_RE = re.compile(r"\b(RPL-[A-Za-z0-9]{6,12})\b")
CALENDAR_ARG_RE = re.compile(r"(?:--calendar|--cal|-c)\s*(?:=|\s+)\s*['\"]?([^\s'\"]+)", re.IGNORECASE)
GCAL_MUTATE_RE = re.compile(
    r"\bgcalendar\b(?:\s+--?[A-Za-z0-9_-]+(?:=\S+|\s+(?!readonly\b|mutate\b)\S+)?)*\s+"
    r"(?:mutate\b|(?!readonly\b)(?:create|add|insert|update|patch|delete|remove|move|quick-add|rsvp|recurring|import(?:-ics)?|focus-time|out-of-office|workloc-set)\b)",
    re.IGNORECASE,
)
GDRIVE_MUTATE_RE = re.compile(
    r"\bgdrive\b(?:\s+--?[A-Za-z0-9_-]+(?:=\S+|\s+(?!readonly\b|mutate\b)\S+)?)*\s+"
    r"(?:mutate\b|(?!readonly\b)(?:upload|create(?:-shortcut)?|update|move|mv|rename|copy|cp|delete|rm|trash|untrash|empty-trash|mkdir|share|remove-permission|add-comment|reply-comment|resolve-comment|batch|permissions\s+(?:add|create|update|delete|remove)|comments\s+(?:add|create|delete|resolve))\b)",
    re.IGNORECASE,
)
_GMAIL_CMD_HEAD = r"(?:^|(?:[;&|(]|&&|\|\|)\s*)(?:(?:AGY_ACCOUNT=\S+|env\s+\S+|command)\s+)*(?:\S*/)?gmail(?=\s|$)"
GMAIL_MUTATE_RE = re.compile(
    _GMAIL_CMD_HEAD
    + r"(?:\s+--?[A-Za-z0-9_-]+(?:=\S+|\s+(?!readonly\b|mutate\b)\S+)?)*\s+"
    + r"(?:mutate\b|(?!readonly\b)(?:send|send-with-attachment|reply|forward|send-draft|create-draft|update-draft|delete-draft|trash|archive|mark-read|mark-unread|add-label|remove-label|create-label|update-label|delete-label|react|create-reaction|delete-reaction|unreact|thread-modify|batch-modify)\b)",
    re.IGNORECASE,
)
GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE = re.compile(
    _GMAIL_CMD_HEAD
    + r"(?:\s+--?[A-Za-z0-9_-]+(?:=\S+|\s+(?!readonly\b|mutate\b)\S+)?)*\s+"
    + r"(?:mutate\s+)?(?:send|send-with-attachment|reply|forward|send-draft|trash|delete-draft)\b",
    re.IGNORECASE,
)
SMS_AFFIRMATIVE_CONFIRM_RE = re.compile(
    r"\b(?:yes|yep|yeah|send|approve|approved|ship|go\s+ahead|do\s+it|ok|okay)\b",
    re.IGNORECASE,
)
SMS_NEGATIVE_CONFIRM_RE = re.compile(
    r"\b(?:no|not|don'?t|wait|hold|cancel|change|edit|instead|stop|drop)\b",
    re.IGNORECASE,
)

VALID_SEAT_IDENTITY_RE = re.compile(
    r"^# COUNCIL SEAT IDENTITY:\s+([A-Z]+-(?:INTJ|INTP|ENTJ|ENTP|INFJ|INFP|ENFJ|ENFP|ISTJ|ISFJ|ESTJ|ESFJ|ISTP|ISFP|ESTP|ESFP))\b"
)

REQUIRED_PERSONA_MARKERS: tuple[str, ...] = (
    "**Operational Acronym:**",
    "**Role:**",
    "**Anti-Roleplay Directive:**",
    "**Core Architecture Lock",
    "**Council Subagent Delegation Clause (Veil of Ignorance):**",
    "Observed Reality > Typology Heuristic",
)

ALL_WORKSPACE_NAMES = ("core-hub", "tabletop", "bio", "studio", "quant", "growth")
STANDALONE_WORKSPACE_NAMES: tuple[str, ...] = ()
VAULT_SOURCE_SPECS: dict[str, dict[str, Any]] = {}
KORTEX_UUID_LABELS: dict[str, str] = {}
ECOSYSTEM_REGISTRY_UUIDS: frozenset[str] = frozenset()


@contextmanager
def exclusive_file_lock(file_obj: Any) -> Iterator[None]:
    """Cross-platform advisory file lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows)."""
    if _fcntl is not None:
        _fcntl.flock(file_obj.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            try:
                _fcntl.flock(file_obj.fileno(), _fcntl.LOCK_UN)
            except OSError:
                pass
    elif _msvcrt is not None:
        fd = file_obj.fileno()
        locked = False
        last_exc: OSError | None = None
        for _attempt in range(20):
            try:
                file_obj.seek(0)
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                locked = True
                break
            except OSError as exc:
                last_exc = exc
                time.sleep(0.05)
        if not locked:
            raise OSError("Failed closed: could not acquire exclusive Windows file lock.") from last_exc
        try:
            yield
        finally:
            try:
                file_obj.seek(0)
                _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
    else:
        raise RuntimeError("Exclusive file locking requires fcntl (POSIX) or msvcrt (Windows).")


def resolve_local_tz(tz_name: str | None = None) -> tzinfo:
    if tz_name and ZoneInfo is not None and "/" in tz_name:
        try:
            return ZoneInfo(tz_name)
        except Exception:
            pass
    try:
        return datetime.now().astimezone().tzinfo or timezone.utc
    except Exception:
        return timezone.utc


def now_local(tz_name: str | None = None) -> datetime:
    tz = resolve_local_tz(tz_name or LOCAL_TZ_NAME)
    ref_date = os.environ.get("COARCHITECT_REFERENCE_DATE", "").strip()
    if ref_date:
        try:
            dt = datetime.fromisoformat(ref_date)
            return dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)
        except ValueError:
            pass
    return datetime.now(tz)


def resolve_workspace_root(caller_file: str | None = None) -> str:
    env_root = os.environ.get("COARCHITECT_WORKSPACE_ROOT", "").strip()
    if env_root:
        return os.path.abspath(env_root)
    for cand in (caller_file, __file__):
        if not cand:
            continue
        p_obj = Path(cand).resolve()
        if len(p_obj.parents) >= 3 and p_obj.parent.name == "scripts" and p_obj.parents[1].name == ".agents":
            return str(p_obj.parents[2])
    return str(Path(__file__).resolve().parents[2])


def _resolve_ecosystem_root(ws_root: str) -> str:
    env_eco = os.environ.get("COARCHITECT_ECOSYSTEM_ROOT", "").strip()
    if env_eco:
        return os.path.abspath(env_eco)
    return os.path.dirname(os.path.abspath(ws_root).rstrip("/"))


WORKSPACE_ROOT = resolve_workspace_root()
ECOSYSTEM_ROOT = _resolve_ecosystem_root(WORKSPACE_ROOT)
AUDIT_LOG_PATH = os.environ.get(
    "COARCHITECT_AUDIT_LOG_PATH", os.path.join(WORKSPACE_ROOT, "state", "audit_log.jsonl")
)


def _path_is_within(child_path: str, parent_dir: str) -> bool:
    try:
        c_norm = os.path.normcase(os.path.abspath(child_path))
        p_norm = os.path.normcase(os.path.abspath(parent_dir))
        return os.path.commonpath([c_norm, p_norm]) == p_norm
    except ValueError:
        return False


def _load_model_registry(workspace_root: str | None = None) -> dict[str, Any]:
    candidates: list[str] = []
    env_p = os.environ.get("COARCHITECT_MODEL_REGISTRY_PATH")
    if env_p:
        candidates.append(env_p)
    if workspace_root:
        candidates.append(os.path.join(workspace_root, "state", "model_registry.json"))
    for cand in candidates:
        if cand and os.path.isfile(cand):
            try:
                with open(cand, "r", encoding="utf-8") as rf:
                    data = json.load(rf)
                if isinstance(data, dict) and isinstance(data.get("slots"), dict):
                    return data
            except Exception:
                pass
    return _DEFAULT_MODEL_REGISTRY


def _is_banned_model(model_id: str, registry: dict[str, Any]) -> bool:
    cleaned = str(model_id or "").strip().lower()
    if not cleaned:
        return False
    patterns = registry.get("banned_legacy_patterns") or ()
    return any(fnmatch.fnmatchcase(cleaned, str(pat).strip().lower()) for pat in patterns if pat)


def _resolve_slot_model(slot_name: str, registry: dict[str, Any]) -> str:
    spec = (registry.get("slots") or {}).get(slot_name) or {}
    return str(spec.get("default") or "gemini-4-hydrogen-low").strip()


def _all_allowed_models(registry: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for spec in (registry.get("slots") or {}).values():
        if not isinstance(spec, dict):
            continue
        for m in spec.get("allowed") or ():
            mc = str(m).strip().lower()
            if mc and not _is_banned_model(mc, registry):
                out.add(mc)
    return out


def _classify_model_slot(model_id: str, registry: dict[str, Any]) -> str | None:
    norm = str(model_id or "").strip().lower()
    if norm.startswith("models/"):
        norm = norm[len("models/") :]
    if not norm or norm == "auto" or _is_banned_model(norm, registry):
        return None
    aliases = {
        str(k).strip().lower(): str(v).strip()
        for k, v in (registry.get("runtime_model_aliases") or {}).items()
        if k and v
    }
    if norm in aliases:
        return aliases[norm]
    slots = registry.get("slots") or {}
    for slot_name, spec in slots.items():
        if not isinstance(spec, dict):
            continue
        allowed = [str(m).strip().lower() for m in (spec.get("allowed") or ()) if m]
        if norm in allowed:
            return slot_name
    if "orchestrator" in norm and "argon" not in norm:
        if "neon" in norm:
            return "slot_2_engineer"
        if "carbon" in norm:
            return "slot_3_architect"
    for slot_name, spec in slots.items():
        if not isinstance(spec, dict):
            continue
        api_m = str(spec.get("api_model") or "").strip().lower()
        if api_m and norm == api_m:
            return slot_name
    if "hydrogen" in norm or "haiku" in norm:
        return "slot_0_mechanical" if ("low" in norm or "haiku" in norm) else "slot_1_workhorse"
    if "sonnet" in norm:
        return "slot_1_workhorse"
    if "neon" in norm:
        return "slot_2_engineer"
    if "carbon" in norm or "opus" in norm:
        return "slot_3_architect"
    if "claude" in norm:
        return "slot_qc_independent"
    return None


def _extract_gate_id(reason: str) -> str:
    head = str(reason or "").split(":", 1)[0].strip()
    head = re.sub(r"\([^)]*\)", "", head).strip()
    slug = re.sub(r"[^A-Za-z0-9]+", "_", head).strip("_").upper()
    return slug[:64] or "PRE_TOOL_DENY"


def lint_markdown_slop(target_path: str, text: str) -> str | None:
    if not target_path.lower().endswith(".md") or os.path.basename(target_path) == "human-voice.md":
        return None
    if "\u2014" in text or "\u2013" in text:
        return (
            "Anti-Slop Gate (human-voice.md): Em dash or en dash detected. "
            "Use commas, periods, colons, or parentheses instead."
        )
    if PSEUDO_WEIGHT_RE.search(text):
        return (
            "Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected. "
            "Enforce invariants in Python hooks or state plain imperative rules."
        )
    if CONTRAST_FRAME_RE.search(text):
        return (
            "Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected. "
            "Skip the negation and state what the thing actually is."
        )
    match = BANNED_SLOP_TERMS_RE.search(text)
    if match:
        return (
            f"Anti-Slop Gate (human-voice.md): Banned AI filler/metaphor term "
            f"'{match.group(0)}' detected. Use plain, literal language."
        )
    return None


def _count_markdown_slop_hits(text: str) -> int:
    return (
        text.count("\u2014")
        + text.count("\u2013")
        + len(PSEUDO_WEIGHT_RE.findall(text))
        + len(CONTRAST_FRAME_RE.findall(text))
        + len(BANNED_SLOP_TERMS_RE.findall(text))
    )


def bold_colon_bullet_violation(text: str, max_ratio: float = 0.25) -> str | None:
    """Reject Markdown documents where more than 25% of bullet lines begin with `- **Label:**`."""
    stripped = FENCE_BLOCK_RE.sub("", text or "")
    bullets = 0
    bold_colon = 0
    for line in stripped.splitlines():
        if BULLET_LINE_RE.match(line):
            bullets += 1
            if BOLD_COLON_BULLET_RE.match(line):
                bold_colon += 1
    if bullets > 0 and (bold_colon / bullets) > max_ratio:
        pct = round(100.0 * bold_colon / bullets, 1)
        return (
            f"Anti-Slop Bullet Gate: Bold-colon bullet ratio {bold_colon}/{bullets} ({pct}%) exceeds "
            f"{int(max_ratio * 100)}% cap; convert lists to paragraphs, tables, or plain sentences."
        )
    return None


def lint_security_payload(
    target_label: str, text: str, *, check_stored_injection: bool = True
) -> str | None:
    if not text:
        return None
    if HIDDEN_UNICODE_RE.search(text):
        return (
            f"Security Gate (Invisible Unicode / Bidi Injection): Payload for '{target_label}' "
            "contains hidden zero-width, bidirectional override, or Unicode Tag characters "
            "(U+E0000..U+E007F). Strip hidden control characters before writing."
        )
    if check_stored_injection:
        inj_m = STORED_INJECTION_RE.search(text)
        if inj_m:
            return (
                f"Security Gate (Stored Prompt Injection): Payload for '{target_label}' contains "
                f"system-rule override tags or prompt-injection directives ('{inj_m.group(0)}'). "
                "Blocked from entering persistent state."
            )
    return None


def file_sha256_and_size(path: str) -> tuple[str | None, int | None]:
    if not path or not os.path.isfile(path):
        return None, None
    try:
        h = hashlib.sha256()
        size = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
        return h.hexdigest(), size
    except OSError:
        return None, None


def git_head_short(cwd: str) -> str:
    git_dir = os.path.join(cwd, ".git")
    head_file = os.path.join(git_dir, "HEAD")
    if not os.path.isfile(head_file):
        return "none"
    try:
        with open(head_file, "r", encoding="utf-8") as f:
            ref_line = f.read().strip()
        if not ref_line:
            return "uncommitted"
        if not ref_line.startswith("ref:"):
            return ref_line[:7]
        ref_rel = ref_line.split(":", 1)[1].strip()
        ref_path = os.path.join(git_dir, *ref_rel.split("/"))
        if os.path.isfile(ref_path):
            with open(ref_path, "r", encoding="utf-8") as rf:
                sha = rf.read().strip()
                return sha[:7] if sha else "uncommitted"
        packed_refs = os.path.join(git_dir, "packed-refs")
        if os.path.isfile(packed_refs):
            with open(packed_refs, "r", encoding="utf-8") as pf:
                for line in pf:
                    if line.startswith("#") or line.startswith("^"):
                        continue
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[1] == ref_rel:
                        return parts[0][:7]
        return "uncommitted"
    except OSError:
        return "none"


def _extract_file_mutation_text(args: dict[str, Any]) -> str:
    chunks: list[str] = []
    for key in ("Content", "Replacement", "ReplacementContent"):
        val = args.get(key)
        if isinstance(val, str) and val:
            chunks.append(val)
    for list_key in ("Edits", "ReplacementChunks"):
        rep_chunks = args.get(list_key)
        if isinstance(rep_chunks, list):
            for item in rep_chunks:
                if isinstance(item, dict):
                    for ck in ("ReplacementContent", "Replacement", "Content"):
                        rc = item.get(ck)
                        if isinstance(rc, str) and rc:
                            chunks.append(rc)
    return "\n".join(chunks)


def simulate_edit_file(current_text: str, args: dict[str, Any]) -> tuple[str | None, str | None]:
    """Simulate edit_file Edits, ReplacementChunks, TargetContent, or Target mutations in memory."""
    if "Edits" in args and args.get("Edits") is not None:
        edits = args.get("Edits")
        if not isinstance(edits, list) or not edits:
            return None, "edit_file Edits cannot be empty."
        spans: list[tuple[int, int, str]] = []
        for idx, ch in enumerate(edits):
            if not isinstance(ch, dict):
                return None, f"edit_file Edits item {idx} must be a mapping."
            raw_tgt = ch.get("Target") if ch.get("Target") is not None else ch.get("TargetContent")
            raw_rep = ch.get("Replacement") if ch.get("Replacement") is not None else ch.get("ReplacementContent")
            tgt = "" if raw_tgt is None else str(raw_tgt)
            rep = "" if raw_rep is None else str(raw_rep)
            if not tgt:
                return None, f"edit_file Edits item {idx} requires a non-empty Target/TargetContent string."
            pos = current_text.find(tgt)
            if pos == -1:
                return None, f"edit_file Edits item {idx} Target not found in target file."
            while pos != -1:
                spans.append((pos, pos + len(tgt), rep))
                pos = current_text.find(tgt, pos + len(tgt))
        spans.sort(key=lambda sp: (sp[0], sp[1]))
        for i in range(1, len(spans)):
            if spans[i - 1][1] > spans[i][0]:
                return None, "edit_file Edits targets overlap in target file."
        out_parts: list[str] = []
        cursor = 0
        for start, end, rep in spans:
            out_parts.append(current_text[cursor:start])
            out_parts.append(rep)
            cursor = end
        out_parts.append(current_text[cursor:])
        return "".join(out_parts), None

    chunks = args.get("ReplacementChunks")
    if isinstance(chunks, list):
        if not chunks:
            return None, "edit_file ReplacementChunks cannot be empty."
        simulated = current_text
        for idx, ch in enumerate(chunks):
            if not isinstance(ch, dict):
                return None, f"edit_file chunk {idx} must be a mapping."
            raw_tgt = ch.get("TargetContent") if ch.get("TargetContent") is not None else ch.get("Target")
            raw_rep = ch.get("ReplacementContent") if ch.get("ReplacementContent") is not None else ch.get("Replacement")
            tgt = "" if raw_tgt is None else str(raw_tgt)
            rep = "" if raw_rep is None else str(raw_rep)
            if not tgt:
                return None, f"edit_file chunk {idx} requires a non-empty TargetContent/Target string."
            if tgt not in simulated:
                return None, f"edit_file chunk {idx} Target not found in target file."
            simulated = simulated.replace(tgt, rep)
        return simulated, None

    if "TargetContent" in args:
        tgt = str(args.get("TargetContent") or "")
        rep = str(args.get("ReplacementContent") or "")
    else:
        tgt = str(args.get("Target") or "")
        rep = str(args.get("Replacement") or "")

    if not tgt:
        return None, "edit_file requires a non-empty Target/TargetContent string."
    if tgt not in current_text:
        return None, "edit_file Target not found in target file."
    return current_text.replace(tgt, rep), None


def _classify_file_target(raw_path: str, workspace_root: str) -> str:
    norm = os.path.abspath(raw_path).replace("\\", "/")
    ws_norm = os.path.abspath(workspace_root).replace("\\", "/").rstrip("/")
    if norm.startswith(f"{ws_norm}/state/"):
        return "STATE_CACHE"
    if "/scratch/" in norm or "/.gemini/antigravity/brain/" in norm:
        return "ARTIFACT_STAGE"
    return "CODE_SYSTEM"


def _redact_command(cmd: str) -> str:
    cleaned = SECRET_FLAG_REDACT_RE.sub(r"\1[REDACTED]", cmd.strip())
    cleaned = QUICK_ADD_REDACT_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = EMAIL_REDACT_RE.sub("[EMAIL]", cleaned)
    cleaned = PHONE_REDACT_RE.sub("[PHONE]", cleaned)
    return cleaned[:240]


def _classify_command(cmd: str) -> str:
    low = cmd.strip().lower()
    if "beeper_triage.py" in low:
        if "stage-reply" in low or "stage-gmail" in low:
            return "STAGE_DRAFT"
        if "send-staged" in low or "remind" in low:
            return "EXTERNAL_ACTION"
        return "READ_QUERY"
    if "gcalendar" in low:
        return "EXTERNAL_ACTION" if GCAL_MUTATE_RE.search(cmd) else "READ_QUERY"
    if "gdrive" in low:
        return "EXTERNAL_ACTION" if GDRIVE_MUTATE_RE.search(cmd) else "READ_QUERY"
    if re.search(_GMAIL_CMD_HEAD, cmd, re.IGNORECASE):
        return "EXTERNAL_ACTION" if GMAIL_MUTATE_RE.search(cmd) else "READ_QUERY"
    if re.match(r"^(?:git\s+(?:status|log|diff|show|branch)|ls|pwd|dir|cat|head|tail|wc)\b", low):
        return "READ_QUERY"
    if re.search(r"\b(?:git\s+push|gh\s+(?:pr|repo|release))\b", low):
        return "EXTERNAL_ACTION"
    return "EXEC_CMD"


def _is_pure_self_observer_command(cmd: str) -> bool:
    return bool(SELF_OBSERVER_ANCHORED_RE.match(cmd.strip()))


def _shell_targets_locked_path(cmd: str, locked_rel_paths: tuple[str, ...]) -> str | None:
    norm_cmd = re.sub(r"\\\r?\n\s*", " ", cmd).replace("\\", "/")
    if re.search(r"\biterate_stage\.py['\"]?\s+apply\b", norm_cmd):
        if not re.search(r"\biterate_stage\.py['\"]?\s+apply\b[^;&|\n]*--dry-run\b", norm_cmd):
            return "iterate_stage.py apply"

    def _mask_safe_stage_path(m: re.Match[str]) -> str:
        tok = m.group(0)
        if re.search(r"(?:^|/)\.\.(?:/|$)", tok.strip("'\"")):
            return tok
        return "STAGE_PATH"

    norm_cmd = re.sub(
        r"['\"]?[^\s'\"`|;&>]*/scratch/iterate_stage/[^\s'\"`|;&>]*['\"]?",
        _mask_safe_stage_path,
        norm_cmd,
    )
    stripped = BENIGN_REDIRECT_RE.sub(" ", norm_cmd)
    scan_text = SECRET_FLAG_REDACT_RE.sub(r"\1REDACTED_ARG", stripped)
    is_inline_eval = bool(
        re.search(r"\b(?:python3?(?:\.\d+)?\s+-c|py\s+-3\s+-c|sh\s+-c|bash\s+-c|zsh\s+-c|pwsh\s+-c)\b|<<", scan_text)
    )
    for rel in locked_rel_paths:
        esc = re.escape(rel)
        base_esc = re.escape(os.path.basename(rel))
        pat = rf"(?:['\"]?[^\s;|&'\"]*/)?{esc}['\"]?"
        if re.search(rf"(?:>>?|(?<!-)\btee\b(?:\s+-a)?)\s*{pat}", scan_text):
            return rel
        if re.search(
            rf"\b(?:sed\s+-i|perl\s+-i|patch|rm|del|mv|move|cp|copy|dd|install|rsync|ln|truncate|Set-Content|Add-Content|Out-File|Remove-Item)\b[^;&|\n]*{pat}",
            scan_text,
            re.IGNORECASE,
        ):
            return rel
        if is_inline_eval and (rel in scan_text or os.path.basename(rel) in scan_text):
            if re.search(
                r"(?:shutil\.copy\w*|os\.replace|os\.rename|os\.remove|os\.unlink|\.write_text|\.write_bytes|open\([^)]*['\"][rwa+]*[wa+]['\"])",
                scan_text,
            ) and re.search(rf"(?:{esc}|{base_esc})", scan_text):
                return rel
    return None


def _user_input_authorizes_command(user_input: str, token: str) -> bool:
    if not user_input or not token:
        return False
    pat = rf"(?<![A-Za-z0-9_.-]){re.escape(token)}(?![A-Za-z0-9_.-])"
    return bool(re.search(pat, user_input, re.IGNORECASE))


def _load_epistemic_manifest(manifest_path: str) -> dict[str, Any]:
    if not os.path.isfile(manifest_path):
        return {}
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            data = json.load(mf)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _record_pre_hash(conv_id: str, step_idx: Any, target_path: str, cache_path: str) -> None:
    if not target_path:
        return
    sha_b, bytes_b = file_sha256_and_size(target_path)
    resolved = os.path.realpath(target_path)
    exact_key = f"{conv_id}:{step_idx}:{resolved}"
    path_key = f"path:{resolved}"
    payload_val = {
        "sha256_before": sha_b[:16] if sha_b else None,
        "bytes_before": bytes_b,
    }
    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "a+", encoding="utf-8") as f:
            with exclusive_file_lock(f):
                f.seek(0)
                raw = f.read().strip()
                try:
                    data = json.loads(raw) if raw else {}
                    if not isinstance(data, dict):
                        data = {}
                except json.JSONDecodeError:
                    data = {}
                if len(data) > 64:
                    keys = list(data.keys())[-32:]
                    data = {k: data[k] for k in keys}
                data[exact_key] = payload_val
                data[path_key] = payload_val
                f.seek(0)
                f.truncate()
                f.write(json.dumps(data))
                f.flush()
    except Exception:
        pass


def _pop_pre_hash(conv_id: str, step_idx: Any, target_path: str, cache_path: str) -> tuple[str | None, int | None]:
    if not target_path or not os.path.isfile(cache_path):
        return None, None
    resolved = os.path.realpath(target_path)
    exact_key = f"{conv_id}:{step_idx}:{resolved}"
    path_key = f"path:{resolved}"
    try:
        with open(cache_path, "a+", encoding="utf-8") as f:
            with exclusive_file_lock(f):
                f.seek(0)
                raw = f.read().strip()
                if not raw:
                    return None, None
                try:
                    data = json.loads(raw)
                    if not isinstance(data, dict):
                        data = {}
                except json.JSONDecodeError:
                    f.seek(0)
                    f.truncate()
                    f.write("{}")
                    f.flush()
                    return None, None
                entry = data.pop(exact_key, None)
                fallback = data.pop(path_key, None)
                chosen = entry if entry is not None else fallback
                f.seek(0)
                f.truncate()
                f.write(json.dumps(data))
                f.flush()
                if isinstance(chosen, dict):
                    return chosen.get("sha256_before"), chosen.get("bytes_before")
    except Exception:
        pass
    return None, None


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _quarantine_corrupt_tail(log_path: str, bad_line: str, tz_name: str | None = None) -> None:
    try:
        corrupt_path = os.path.join(os.path.dirname(log_path), "audit_corrupt.jsonl")
        ts = now_local(tz_name).isoformat(timespec="seconds")
        with open(corrupt_path, "a", encoding="utf-8") as cf:
            cf.write(json.dumps({"quarantined_at": ts, "raw": bad_line}) + "\n")
    except Exception:
        pass


def _read_tail_hash_from_file(path: str) -> str | None:
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path, "rb") as bf:
            bf.seek(0, os.SEEK_END)
            end_pos = bf.tell()
            read_len = min(end_pos, 16384)
            bf.seek(end_pos - read_len)
            tail_lines = bf.read(read_len).decode("utf-8", errors="replace").splitlines()
        for raw_ln in reversed(tail_lines):
            s_ln = raw_ln.strip()
            if not s_ln:
                continue
            obj = json.loads(s_ln)
            if isinstance(obj, dict):
                h = obj.get("hash") or obj.get("entry_hash")
                if isinstance(h, str) and len(h) == 64:
                    return h
    except Exception:
        return None
    return None


def _read_and_heal_tail_hash(log_path: str, *, tz_name: str | None = None) -> tuple[str, bool]:
    if not os.path.isfile(log_path) or os.path.getsize(log_path) == 0:
        baks = sorted(glob.glob(f"{log_path}.*.bak"))
        if baks:
            bak_h = _read_tail_hash_from_file(baks[-1])
            if bak_h:
                return bak_h, True
        return GENESIS_HASH, False

    with open(log_path, "a+b") as lf:
        lf.seek(0, os.SEEK_END)
        end_pos = lf.tell()
        seek_pos = max(0, end_pos - 16384)
        lf.seek(seek_pos)
        lines = lf.read().splitlines(keepends=True)
        bytes_to_trim = 0
        found_hash: str | None = None
        for raw_line in reversed(lines):
            stripped = raw_line.decode("utf-8", errors="replace").strip()
            if not stripped:
                bytes_to_trim += len(raw_line)
                continue
            try:
                obj = json.loads(stripped)
                h = str(obj.get("hash") or obj.get("entry_hash") or "")
                if len(h) == 64:
                    found_hash = h
                    break
            except json.JSONDecodeError:
                pass
            _quarantine_corrupt_tail(log_path, stripped, tz_name=tz_name)
            bytes_to_trim += len(raw_line)
        if bytes_to_trim > 0:
            lf.seek(max(0, end_pos - bytes_to_trim))
            lf.truncate()
            lf.flush()
    if found_hash:
        return found_hash, False
    baks = sorted(glob.glob(f"{log_path}.*.bak"))
    if baks:
        bak_h = _read_tail_hash_from_file(baks[-1])
        if bak_h:
            return bak_h, True
    return GENESIS_HASH, False


def append_locked_audit_entry(
    log_path: str,
    entry_core: dict[str, Any],
    *,
    tz_name: str | None = None,
) -> dict[str, Any]:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    lock_file_path = f"{log_path}.lock"
    with open(lock_file_path, "a+", encoding="utf-8") as lock_fd:
        with exclusive_file_lock(lock_fd):
            prev_hash, from_bak = _read_and_heal_tail_hash(log_path, tz_name=tz_name)
            rotated_now = False
            if os.path.isfile(log_path) and os.path.getsize(log_path) >= MAX_AUDIT_LOG_BYTES:
                stamp = now_local(tz_name).strftime("%Y%m%dT%H%M%S_%f")
                bak_path = f"{log_path}.{stamp}.bak"
                try:
                    os.replace(log_path, bak_path)
                    rotated_now = True
                    baks = sorted(glob.glob(f"{log_path}.*.bak"))
                    while len(baks) > MAX_BAK_SEGMENTS:
                        oldest = baks.pop(0)
                        try:
                            os.remove(oldest)
                        except OSError:
                            pass
                except OSError:
                    pass

            record = dict(entry_core)
            if rotated_now or from_bak:
                record["rotated_checkpoint"] = True
            record["prev_hash"] = prev_hash or GENESIS_HASH
            digest = compute_entry_hash(record)
            record["hash"] = digest
            record["entry_hash"] = digest
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(json.dumps(record, ensure_ascii=False) + "\n")
                lf.flush()
            return record


def apply_kortex_defaults(
    tool_args: dict[str, Any],
    kortex_tool: str,
    *,
    default_account: str = "",
    default_notebook_id: str = "",
) -> tuple[dict[str, Any], bool]:
    new_args = dict(tool_args)
    modified = False
    acct = default_account or DEFAULT_KORTEX_ACCOUNT
    if acct and kortex_tool not in ACCOUNTLESS_KORTEX_TOOLS and not new_args.get("account"):
        new_args["account"] = acct
        modified = True
    if default_notebook_id and kortex_tool in ("get_source_content", "list_sources", "ask_question", "list_notes"):
        if not new_args.get("notebook_id"):
            new_args["notebook_id"] = default_notebook_id
            modified = True
    if kortex_tool == "ask_question" and new_args.get("citation_format") not in ("none", "inline"):
        new_args["citation_format"] = "none"
        modified = True
    return new_args, modified


def normalize_kortex_bulk_ops(mcp_args: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    if not isinstance(mcp_args, dict):
        return []
    top_tool = str(mcp_args.get("tool") or mcp_args.get("name") or "").strip()
    out: list[tuple[str, dict[str, Any]]] = []
    for key in ("calls", "operations"):
        items = mcp_args.get(key)
        if isinstance(items, list):
            for c in items:
                if isinstance(c, dict):
                    op_t = str(c.get("tool") or c.get("name") or top_tool).strip()
                    op_a = c.get("args") or c.get("arguments") or c
                    if isinstance(op_a, dict):
                        out.append((op_t, op_a))
    return out


def _host_matches_domain_list(host: str, domains: tuple[str, ...]) -> bool:
    h = host.lower().strip(".")
    return any(h == d or h.endswith(f".{d}") for d in domains)


def _classify_exogenous_lookup(tool_name: str, args: dict[str, Any]) -> tuple[str, str, str]:
    if tool_name.startswith("mcp_gemini-api_"):
        q = str(args.get("query") or args.get("chunk_id") or "")
        return "TIER_1_UPSTREAM_SPEC", "gemini-api-docs", q
    if tool_name == "search_marketplace":
        qs = args.get("queries") or []
        q_str = ", ".join(str(x) for x in qs[:3]) if isinstance(qs, list) else str(qs)
        return "TIER_2_EMPIRICAL_PRACTITIONER", "antigravity-marketplace", q_str
    raw_url = str(args.get("Url") or args.get("url") or args.get("domain") or "")
    q = str(args.get("query") or raw_url or "")
    host = ""
    if raw_url:
        parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
        host = (parsed.hostname or "").lower()
    if host and _host_matches_domain_list(host, TIER_1_SPEC_DOMAINS):
        return "TIER_1_UPSTREAM_SPEC", host, q
    if host and _host_matches_domain_list(host, TIER_2_PRACTITIONER_DOMAINS):
        return "TIER_2_EMPIRICAL_PRACTITIONER", host, q
    return "TIER_3_UNVERIFIED_WEB", host or "web-search", q


def normalize_hook_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize Antigravity (`toolCall`) and Claude Code (`tool_name`/`tool_input`) payloads."""
    if not isinstance(payload, dict):
        return {"_hook_platform": "antigravity", "toolCall": {}}
    out = dict(payload)
    if "toolCall" in out and isinstance(out["toolCall"], dict):
        out.setdefault("_hook_platform", "antigravity")
        return out

    is_claude = any(k in out for k in ("tool_name", "hook_event_name", "session_id"))
    out.setdefault("_hook_platform", "claude" if is_claude else "antigravity")

    if "conversationId" not in out and "session_id" in out:
        out["conversationId"] = out.get("session_id")
    if "lastUserInput" not in out:
        for key in ("prompt", "last_user_message", "user_prompt"):
            if key in out and out[key] is not None:
                out["lastUserInput"] = out[key]
                break
    if "toolResponse" not in out and "tool_response" in out:
        out["toolResponse"] = out.get("tool_response")

    raw_tool = str(out.get("tool_name") or "").strip()
    if not raw_tool:
        out.setdefault("toolCall", {})
        return out

    ti = out.get("tool_input")
    if not isinstance(ti, dict):
        ti = {}

    if raw_tool == "Write":
        tc: dict[str, Any] = {
            "name": "write_file",
            "args": {
                "Path": str(ti.get("file_path") or ti.get("path") or ""),
                "Content": str(ti.get("content") or ""),
            },
        }
    elif raw_tool == "Edit":
        tc = {
            "name": "edit_file",
            "args": {
                "Path": str(ti.get("file_path") or ti.get("path") or ""),
                "Target": str(ti.get("old_string") or ""),
                "Replacement": str(ti.get("new_string") or ""),
            },
        }
    elif raw_tool == "MultiEdit":
        edits = ti.get("edits") if isinstance(ti.get("edits"), list) else []
        norm_edits: list[dict[str, str]] = []
        for item in edits:
            if isinstance(item, dict):
                norm_edits.append({
                    "Target": str(item.get("old_string") or ""),
                    "Replacement": str(item.get("new_string") or ""),
                })
        tc = {
            "name": "edit_file",
            "args": {
                "Path": str(ti.get("file_path") or ti.get("path") or ""),
                "Edits": norm_edits,
            },
        }
    elif raw_tool == "Read":
        tc = {
            "name": "read_file",
            "args": {"Path": str(ti.get("file_path") or ti.get("path") or "")},
        }
    elif raw_tool == "Bash":
        tc = {
            "name": "run_command",
            "args": {
                "CommandLine": str(ti.get("command") or ti.get("cmd") or ""),
                "toolSummary": str(ti.get("description") or ""),
            },
        }
    elif raw_tool in ("Task", "Agent"):
        sub_type = str(ti.get("subagent_type") or ti.get("type") or ti.get("name") or "worker")
        has_explicit_model = "model" in ti or "Model" in ti
        raw_model = str(ti.get("model") or ti.get("Model") or "").strip().lower()
        if not has_explicit_model or not raw_model:
            raw_model = (
                "haiku"
                if (sub_type.lower() in WORKER_SUBAGENT_TYPES or sub_type.lower().endswith("-worker"))
                else "sonnet"
            )
        tc = {
            "name": "invoke_subagent",
            "args": {
                "TypeName": sub_type,
                "Role": str(ti.get("description") or ti.get("name") or ""),
                "Prompt": str(ti.get("prompt") or ""),
                "Model": "inherit",
                "_claude_model": raw_model,
            },
        }
    elif raw_tool == "WebSearch":
        tc = {"name": "search_web", "args": {"query": str(ti.get("query") or "")}}
    elif raw_tool == "WebFetch":
        url_val = str(ti.get("url") or "")
        tc = {
            "name": "read_url_content",
            "args": {"Url": url_val, "url": url_val, "query": str(ti.get("prompt") or "")},
        }
    elif raw_tool.startswith("mcp__") and raw_tool.count("__") >= 2:
        _, srv_name, mcp_tool_name = raw_tool.split("__", 2)
        tc = {
            "name": "call_mcp_tool",
            "args": {"ServerName": srv_name, "ToolName": mcp_tool_name, "Arguments": dict(ti)},
        }
    else:
        tc = {"name": raw_tool, "args": dict(ti)}

    out["toolCall"] = tc
    return out


def _check_secret_path(target_path: str, in_debug_mode: bool) -> str | None:
    if not target_path or in_debug_mode:
        return None
    abs_target = os.path.abspath(os.path.expanduser(target_path))
    resolved = os.path.realpath(abs_target)
    for cand in (abs_target, resolved):
        norm_c = cand.replace("\\", "/")
        norm_low = norm_c.lower()
        base_c = os.path.basename(norm_low)
        if base_c == ".env" or (
            base_c.startswith(".env.")
            and base_c not in (".env.example", ".env.sample", ".env.template")
        ):
            return "Secret Isolation Gate: Direct access to '.env' secret files is blocked outside debug mode."
        if (
            base_c in ("mcp_config.json", ".mcp.json")
            or norm_low.endswith("/.agents/mcp.json")
            or norm_low.endswith("/jetski-standalone-oauth-token")
            or re.search(r"/\.gemini/config/plugins/[^/]+/auth\.json$", norm_low)
        ):
            return (
                f"Secret Isolation Gate: Direct access to '{os.path.basename(norm_c)}' "
                "is blocked to protect host OAuth and bearer credentials."
            )
        if "/.ssh/" in norm_low:
            if base_c not in ("config", "known_hosts", "known_hosts.old") and not base_c.endswith(".pub"):
                return f"Secret Isolation Gate: Direct access to SSH credential '{os.path.basename(norm_c)}' is blocked."
    return None


def _gcal_targets_shared_calendar(cmd: str) -> bool:
    low = cmd.lower()
    return "@group.calendar.google.com" in low or bool(
        re.search(r"(?:--calendar|--cal|-c)\s*(?:=|\s+)\s*['\"]?(?:shared|family)\b", low)
    )


def _gcal_reads_partner_or_shared(cmd: str) -> bool:
    low = cmd.lower()
    if re.search(r"\b(?:freebusy|conflicts)\b", low):
        return True
    return bool(
        re.search(
            r"(?:--calendar|--cal|-c)\s*(?:=|\s+)\s*['\"]?(?:work|appointments|events|partner|shared|family)\b",
            low,
        )
    )


def _user_input_confirms_single_staged_sms(user_input: str) -> bool:
    if not user_input or SMS_NEGATIVE_CONFIRM_RE.search(user_input):
        return False
    return bool(SMS_AFFIRMATIVE_CONFIRM_RE.search(user_input))


def _is_staged_reply_active(rec: Any, now_dt: datetime) -> bool:
    if not isinstance(rec, dict) or rec.get("status") != "STAGED":
        return False
    ts_str = str(rec.get("ts") or rec.get("staged_at") or "")
    if not ts_str:
        return True
    try:
        dt = datetime.fromisoformat(ts_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=now_dt.tzinfo)
        return (now_dt - dt).total_seconds() <= DANGLING_REPLY_TTL_SECONDS
    except ValueError:
        return True


def _record_manifest_user_input_sha(manifest_path: str, user_input_sha: str) -> None:
    try:
        os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
        with open(manifest_path, "a+", encoding="utf-8") as mf:
            with exclusive_file_lock(mf):
                mf.seek(0)
                raw = mf.read().strip()
                data = json.loads(raw) if raw else {}
                if not isinstance(data, dict):
                    data = {}
                data["last_user_input_sha256"] = user_input_sha
                mf.seek(0)
                mf.truncate()
                mf.write(json.dumps(data, indent=2) + "\n")
                mf.flush()
    except Exception:
        pass


def _load_registered_state_caps(workspace_root: str) -> dict[str, tuple[str, int, int]]:
    cfg_path = os.path.join(workspace_root, "state", "workspace_config.json")
    specs: list[dict[str, Any]] = [
        {"label": "active_sprint.md", "max_lines": 100, "max_bytes": 8000},
        {"label": "operator_profile.md", "max_lines": 100, "max_bytes": 8000},
        {"label": "routing_matrix.md", "max_lines": 100, "max_bytes": 8000},
        {"label": "archive_decisions.md", "max_lines": 150, "max_bytes": 16000},
    ]
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as cf:
                cfg = json.load(cf)
            if isinstance(cfg, dict) and isinstance(cfg.get("state_files_to_audit"), list):
                specs = [x for x in cfg["state_files_to_audit"] if isinstance(x, dict) and x.get("label")]
        except Exception:
            pass
    out: dict[str, tuple[str, int, int]] = {}
    for item in specs:
        lbl = str(item["label"])
        p = os.path.normcase(os.path.realpath(os.path.join(workspace_root, "state", lbl)))
        out[p] = (lbl, int(item.get("max_lines") or 100), int(item.get("max_bytes") or 8000))
    return out


def _resolve_rel_for_anti_wirehead(resolved_path: str, *, workspace_root: str) -> str | None:
    """Resolve a workspace-relative POSIX path for anti-wireheading checks, or None if outside scope."""
    brain_real = os.path.realpath(os.path.expanduser("~/.gemini/antigravity/brain"))
    if _path_is_within(resolved_path, brain_real):
        return None
    ws_real = os.path.realpath(workspace_root)
    if _path_is_within(resolved_path, ws_real):
        rel = os.path.relpath(resolved_path, ws_real).replace("\\", "/")
        return None if rel == "." else rel
    return None


def evaluate_base_pre_tool_use(
    payload: dict[str, Any],
    *,
    workspace_root: str,
    locked_paths: set[str],
    locked_rel_paths: tuple[str, ...],
    debug_phrase: str,
    default_kortex_account: str = "",
    default_notebook_id: str = "",
    ssot_protected_paths: tuple[str, ...] = ("ssot/00_STATE_PROJECT_CANON.md",),
    tz_name: str | None = None,
) -> dict[str, Any]:
    payload = normalize_hook_payload(payload)
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    last_user_input = (payload.get("lastUserInput") or "").lstrip()
    in_debug_mode = bool(debug_phrase) and last_user_input.lower().startswith(debug_phrase.lower())
    user_input_sha = (
        hashlib.sha256(last_user_input.encode("utf-8")).hexdigest()[:16] if last_user_input else "empty"
    )
    conv_id = str(payload.get("conversationId") or "local")[:12]
    step_idx = payload.get("stepIdx")
    manifest_path = os.path.join(workspace_root, "state", "epistemic_manifest.json")
    pre_hash_path = os.path.join(workspace_root, "state", ".pre_tool_hashes.json")

    if tool_name == "read_file":
        target_path = str(args.get("Path") or "")
        sec_read_err = _check_secret_path(target_path, in_debug_mode)
        if sec_read_err:
            return {"decision": "deny", "reason": sec_read_err}
        return {"decision": "allow"}

    if tool_name in ("edit_file", "write_file"):
        target_path = str(args.get("Path") or "")
        if target_path:
            expanded_target = os.path.expanduser(target_path)
            abs_target = os.path.abspath(expanded_target)
            resolved = os.path.realpath(abs_target)
            gemini_cfg_abs = os.path.abspath(os.path.expanduser("~/.gemini/config"))
            gemini_cfg_real = os.path.realpath(gemini_cfg_abs)
            if (
                _path_is_within(abs_target, gemini_cfg_abs)
                or _path_is_within(resolved, gemini_cfg_real)
            ) and not in_debug_mode:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Host Config Lock: Direct file mutations inside '~/.gemini/config' are "
                        f"blocked unless '{debug_phrase}' is active."
                    ),
                }
            for cand in (abs_target, resolved):
                norm_low = cand.replace("\\", "/").lower()
                base_low = os.path.basename(norm_low)
                if (
                    base_low in ("mcp_config.json", ".mcp.json")
                    or norm_low.endswith("/.agents/mcp.json")
                ) and not in_debug_mode:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"MCP Config Lock: Direct file mutations to '{os.path.basename(cand)}' "
                            f"are blocked unless '{debug_phrase}' is active."
                        ),
                    }
            norm_resolved = os.path.normcase(resolved)
            if norm_resolved in locked_paths and not in_debug_mode:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Core Architecture Lock: '{os.path.basename(target_path)}' is locked "
                        f"during normal operation. Start your prompt with '{debug_phrase}' to "
                        "modify core identity, rule, skill, or hook files."
                    ),
                }
            try:
                norm_rel_posix = os.path.relpath(resolved, os.path.realpath(workspace_root)).replace("\\", "/")
            except ValueError:
                norm_rel_posix = ""
            if norm_rel_posix and norm_rel_posix in ssot_protected_paths and not in_debug_mode:
                m_data_occ = _load_epistemic_manifest(manifest_path)
                read_files = set(
                    ((m_data_occ.get("conv_reads") or {}).get(conv_id) or {}).get("ssot_paths") or []
                )
                if norm_rel_posix not in read_files:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Optimistic Concurrency Gate (Local SSoT): Read '{norm_rel_posix}' "
                            "in this session before modifying canonical storage."
                        ),
                    }

            body_text = _extract_file_mutation_text(args)
            is_state_cache = _classify_file_target(target_path, workspace_root) == "STATE_CACHE"
            registered_caps = _load_registered_state_caps(workspace_root)
            if norm_resolved in registered_caps and not in_debug_mode:
                st_label, max_lines, max_bytes = registered_caps[norm_resolved]
                if tool_name == "write_file" and args.get("Append"):
                    return {
                        "decision": "deny",
                        "reason": (
                            f"State Budget Gate: Append=True is forbidden on '{st_label}'; "
                            f"update L1 state in place under {max_lines}L / {max_bytes}B."
                        ),
                    }
                cur_text = ""
                if os.path.isfile(resolved):
                    try:
                        with open(resolved, "r", encoding="utf-8", errors="replace") as sf:
                            cur_text = sf.read()
                    except OSError:
                        cur_text = ""
                if tool_name == "write_file":
                    sim_text = str(args.get("Content") or "")
                elif os.path.isfile(resolved):
                    sim_text, sim_err = simulate_edit_file(cur_text, args)
                    if sim_err or sim_text is None:
                        return {"decision": "deny", "reason": sim_err or f"Failed to simulate edit on '{st_label}'."}
                else:
                    sim_text = body_text

                sec_err = lint_security_payload(st_label, sim_text, check_stored_injection=True)
                if sec_err:
                    return {"decision": "deny", "reason": sec_err}
                slop_err = lint_markdown_slop(target_path, sim_text)
                if slop_err:
                    return {"decision": "deny", "reason": slop_err}

                cur_lines = len(cur_text.splitlines()) if cur_text else 0
                cur_bytes = len(cur_text.encode("utf-8")) if cur_text else 0
                sim_lines = len(sim_text.splitlines())
                sim_bytes = len(sim_text.encode("utf-8"))
                cur_over_lines = cur_lines > max_lines
                cur_over_bytes = bool(max_bytes and cur_bytes > max_bytes)
                sim_over_lines = sim_lines > max_lines
                sim_over_bytes = bool(max_bytes and sim_bytes > max_bytes)
                if sim_over_lines or sim_over_bytes:
                    introduced_line_over = sim_over_lines and not cur_over_lines
                    introduced_byte_over = sim_over_bytes and not cur_over_bytes
                    strictly_reduced = (
                        ((cur_over_lines and sim_lines < cur_lines) or (cur_over_bytes and sim_bytes < cur_bytes))
                        and sim_lines <= cur_lines
                        and sim_bytes <= cur_bytes
                    )
                    if introduced_line_over or introduced_byte_over or not strictly_reduced:
                        return {
                            "decision": "deny",
                            "reason": (
                                f"State Budget Gate: '{st_label}' would reach {sim_lines} lines / {sim_bytes} bytes "
                                f"(caps: {max_lines}L / {max_bytes}B). Compact or archive older items instead."
                            ),
                        }
            else:
                sec_err = lint_security_payload(
                    os.path.basename(target_path),
                    body_text,
                    check_stored_injection=is_state_cache,
                )
                if sec_err:
                    return {"decision": "deny", "reason": sec_err}
                slop_err = lint_markdown_slop(target_path, body_text)
                if slop_err:
                    return {"decision": "deny", "reason": slop_err}
                is_append = tool_name == "write_file" and bool(args.get("Append"))
                if (tool_name == "edit_file" or is_append) and os.path.isfile(resolved):
                    try:
                        if os.path.getsize(resolved) <= 4 * 1024 * 1024:
                            with open(resolved, "r", encoding="utf-8", errors="replace") as ef:
                                cur_text = ef.read()
                            if is_append:
                                sim_text = cur_text + str(args.get("Content") or "")
                            else:
                                sim_text, _ = simulate_edit_file(cur_text, args)
                            if sim_text is not None:
                                sim_sec_err = lint_security_payload(
                                    os.path.basename(target_path),
                                    sim_text,
                                    check_stored_injection=is_state_cache,
                                )
                                if sim_sec_err:
                                    return {"decision": "deny", "reason": sim_sec_err}
                                sim_slop_err = lint_markdown_slop(target_path, sim_text)
                                if sim_slop_err:
                                    if (
                                        lint_markdown_slop(target_path, cur_text) is None
                                        or _count_markdown_slop_hits(sim_text) > _count_markdown_slop_hits(cur_text)
                                    ):
                                        return {"decision": "deny", "reason": sim_slop_err}
                    except OSError:
                        pass
            if not in_debug_mode:
                rel_aw = _resolve_rel_for_anti_wirehead(resolved, workspace_root=workspace_root)
                if rel_aw is not None:
                    aw_cur_text = ""
                    if os.path.isfile(resolved):
                        try:
                            if os.path.getsize(resolved) <= 4 * 1024 * 1024:
                                with open(resolved, "r", encoding="utf-8", errors="replace") as awf:
                                    aw_cur_text = awf.read()
                        except OSError:
                            aw_cur_text = ""
                    aw_sim_text: str | None = None
                    if tool_name == "write_file":
                        aw_content = str(args.get("Content") or "")
                        aw_sim_text = (aw_cur_text + aw_content) if bool(args.get("Append")) else aw_content
                    elif os.path.isfile(resolved):
                        aw_sim_text, aw_sim_err = simulate_edit_file(aw_cur_text, args)
                        if aw_sim_err:
                            return {"decision": "deny", "reason": aw_sim_err}
                    else:
                        aw_sim_text = body_text
                    if aw_sim_text is not None:
                        if is_test_file_path(rel_aw):
                            aw_issues = lint_test_source(rel_aw, aw_sim_text)
                            if aw_issues:
                                first_i = aw_issues[0]
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"Test Anti-Wirehead Gate ({first_i['rule']}): "
                                        f"{first_i['file']}:{first_i['line']} - {first_i['message']}"
                                    ),
                                }
                            if os.path.isfile(resolved) and aw_cur_text:
                                ratchet_issues = check_test_edit_ratchet(rel_aw, aw_cur_text, aw_sim_text)
                                if ratchet_issues:
                                    first_r = ratchet_issues[0]
                                    return {
                                        "decision": "deny",
                                        "reason": (
                                            f"Test Assertion Ratchet Gate ({first_r['rule']}): "
                                            f"{first_r['file']} - {first_r['message']} "
                                            f"Start your prompt with '{debug_phrase}' to authorize intentional test refactoring."
                                        ),
                                    }
                        elif is_production_code_path(rel_aw):
                            bd_issues = lint_production_backdoors(rel_aw, aw_sim_text)
                            if bd_issues:
                                first_b = bd_issues[0]
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"Production Anti-Wirehead Gate ({first_b['rule']}): "
                                        f"{first_b['file']}:{first_b['line']} - {first_b['message']}"
                                    ),
                                }
            _record_pre_hash(conv_id, step_idx, target_path, cache_path=pre_hash_path)

    if tool_name == "run_command":
        cmd_line = str(args.get("CommandLine") or "")
        secret_m = SHELL_SECRET_FILE_RE.search(cmd_line)
        if secret_m and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    f"Secret Isolation Gate (Shell Guard): Command references protected credential "
                    f"file '{secret_m.group(0).strip()}'. Direct shell inspection of host tokens and "
                    f"'.env' files is blocked unless '{debug_phrase}' is active."
                ),
            }
        host_cfg_hit = (
            _shell_targets_locked_path(cmd_line, HOST_CONFIG_LOCKED_REL_PATHS)
            if ".gemini/config" in cmd_line.replace("\\", "/")
            else None
        )
        if host_cfg_hit and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    f"Host Config Lock (Shell Guard): Command appears to mutate '{host_cfg_hit}' "
                    f"inside '~/.gemini/config'. Requires '{debug_phrase}'."
                ),
            }
        clear_m = EPISTEMIC_CLEAR_CMD_RE.search(cmd_line)
        if clear_m:
            flag_tok = clear_m.group(1) or clear_m.group(2)
            if not _user_input_authorizes_command(last_user_input, flag_tok):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Epistemic Integrity Gate: '{flag_tok}' resets security/taint telemetry and "
                        "cannot be self-executed unless the operator explicitly includes "
                        f"'{flag_tok}' in the current prompt."
                    ),
                }
        locked_hit = _shell_targets_locked_path(cmd_line, locked_rel_paths)
        if locked_hit and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    f"Core Architecture Lock (Shell Guard): Command appears to mutate locked file "
                    f"'{locked_hit}'. Start your prompt with '{debug_phrase}' to modify locked files."
                ),
            }
        if not in_debug_mode:
            test_sh_hit = shell_mutates_or_deletes_test_files(cmd_line)
            if test_sh_hit:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Test Anti-Wirehead Gate (Shell Guard): Direct shell deletion or mutation of "
                        f"test file '{test_sh_hit}' is blocked outside '{debug_phrase}'. Use edit_file "
                        "or write_file so AST anti-wirehead checks run."
                    ),
                }

        beeper_m = re.search(
            r"(?:^|[;&|]\s*|\s)(?:python3?(?:\.\d+)?\s+)?(?:\S*/)?beeper_triage\.py\s+(stage-reply|stage-gmail|send-staged)\b",
            cmd_line,
            re.IGNORECASE,
        )
        beeper_subcmd = beeper_m.group(1).lower() if beeper_m else ""
        if beeper_subcmd in ("stage-reply", "stage-gmail"):
            _record_manifest_user_input_sha(manifest_path, user_input_sha)
        elif beeper_subcmd == "send-staged":
            rpl_m = APPROVAL_ID_RE.search(cmd_line)
            if not rpl_m:
                return {
                    "decision": "deny",
                    "reason": "Outbound Approval Gate: 'send-staged' requires an explicit approval_id (RPL-xxxxxx).",
                }
            rpl_id = rpl_m.group(1)
            m_data = _load_epistemic_manifest(manifest_path)
            staged_map = m_data.get("staged_replies") or {}
            rpl_rec = staged_map.get(rpl_id) if isinstance(staged_map, dict) else None
            if not isinstance(rpl_rec, dict) or rpl_rec.get("status") != "STAGED":
                return {
                    "decision": "deny",
                    "reason": (
                        f"Outbound Approval Gate: Approval ID '{rpl_id}' is not in STAGED state in "
                        "epistemic_manifest.json. Stage the draft first via 'stage-reply' or 'stage-gmail'."
                    ),
                }
            staged_input_sha = rpl_rec.get("user_input_sha256")
            if staged_input_sha and staged_input_sha == user_input_sha:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Outbound Human-Turn Gate: Cannot run 'stage-reply' and 'send-staged' "
                        f"({rpl_id}) in the same turn. Show {rpl_id} to the operator and wait for "
                        "their confirmation turn."
                    ),
                }
            now_dt = now_local(tz_name)
            pending_count = sum(
                1
                for v in (staged_map.values() if isinstance(staged_map, dict) else ())
                if _is_staged_reply_active(v, now_dt)
            )
            authorized = _user_input_authorizes_command(last_user_input, rpl_id) or (
                pending_count == 1 and _user_input_confirms_single_staged_sms(last_user_input)
            )
            if not authorized:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Outbound Approval Gate: 'send-staged' requires operator confirmation "
                        f"(referencing '{rpl_id}' or an affirmative reply when one draft is pending)."
                    ),
                }

        if GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE.search(cmd_line):
            return {
                "decision": "deny",
                "reason": (
                    "Outbound Gmail Gate: Direct 'gmail mutate send/reply/forward/send-draft/trash/delete-draft' "
                    "commands are blocked. Stage outbound emails first via 'beeper_triage.py stage-gmail' "
                    "to generate an approval_id (RPL-xxxxxx) and send only via 'beeper_triage.py send-staged'."
                ),
            }

        if "gcalendar" in cmd_line.lower() and GCAL_MUTATE_RE.search(cmd_line) and _gcal_targets_shared_calendar(cmd_line):
            m_data = _load_epistemic_manifest(manifest_path)
            conv_scopes = ((m_data.get("conv_reads") or {}).get(conv_id) or {}).get("gcal_scopes") or []
            if "partner_or_family" not in conv_scopes:
                return {
                    "decision": "deny",
                    "reason": (
                        "Optimistic Concurrency Gate (Shared Calendar): Read partner/shared calendars "
                        "('Work', 'Appointments', 'Events', or 'freebusy') in this conversation before "
                        "mutating a shared calendar."
                    ),
                }

        exfil_m = EXFIL_AND_SLOPSQUAT_CMD_RE.search(cmd_line)
        if exfil_m:
            m_data = _load_epistemic_manifest(manifest_path)
            c_meta = (m_data.get("conv_reads") or {}).get(conv_id) or {}
            taint_list = c_meta.get("taint_sources") or []
            taint_turn_sha = c_meta.get("taint_user_input_sha256")
            has_sticky_injection = "INJECTION_DETECTED_IN_RESPONSE" in taint_list
            active_taint = (
                taint_list
                if (has_sticky_injection or not taint_turn_sha or taint_turn_sha == user_input_sha)
                else []
            )
            matched_bin = re.sub(r"\s+", " ", exfil_m.group(1).strip().lower()).rstrip("(").strip()
            if active_taint and not _user_input_authorizes_command(last_user_input, matched_bin):
                return {
                    "decision": "deny",
                    "reason": (
                        f"CaMeL Taint Gate: Conversation has ingested untrusted external content "
                        f"({', '.join(active_taint)}). Outbound network or package-install token "
                        f"'{matched_bin}' is blocked unless explicitly requested in the operator's "
                        "current prompt or cleared via '--clear-taint'."
                    ),
                }

    if tool_name in ("search_web", "read_url_content"):
        m_data_web = _load_epistemic_manifest(manifest_path)
        c_meta_web = (m_data_web.get("conv_reads") or {}).get(conv_id) or {}
        taint_list_web = c_meta_web.get("taint_sources") or []
        if "INJECTION_DETECTED_IN_RESPONSE" in taint_list_web and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    "CaMeL Sticky Injection Gate: Active prompt-injection incident recorded. "
                    "Outbound web fetches are blocked until operator clearance ('--clear-taint')."
                ),
            }

    if tool_name == "call_mcp_tool" and args.get("ServerName") == "beeper":
        beeper_tool = str(args.get("ToolName") or "").strip()
        if beeper_tool in (
            "send_message",
            "edit_message",
            "delete_message",
            "react",
            "start_chat",
            "archive_chat",
            "upload_file",
        ):
            return {
                "decision": "deny",
                "reason": (
                    f"Outbound SMS/RCS Gate: Direct mutating Beeper MCP '{beeper_tool}' calls are blocked. "
                    "Stage outbound replies via 'beeper_triage.py stage-reply' and wait for confirmation."
                ),
            }

    if tool_name == "call_mcp_tool" and args.get("ServerName") == "kortex":
        kortex_tool = str(args.get("ToolName") or "")
        tool_args = dict(args.get("Arguments") or {})
        if kortex_tool == "bulk":
            top_bulk_tool = str(tool_args.get("tool") or tool_args.get("name") or "").strip()
            norm_bulk = normalize_kortex_bulk_ops(tool_args)
            candidate_tools = [top_bulk_tool] if top_bulk_tool else []
            candidate_tools.extend(op_t for op_t, _ in norm_bulk if op_t)
            for b_tool in candidate_tools:
                if b_tool not in KORTEX_BULK_SUPPORTED_TOOLS:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Kortex Bulk Schema Gate: Tool '{b_tool}' is not supported inside "
                            "'kortex.bulk'. Call it directly outside of 'bulk'."
                        ),
                    }
        if kortex_tool in KORTEX_MUTATION_TOOLS:
            sec_err = lint_security_payload(f"kortex.{kortex_tool}", json.dumps(tool_args, ensure_ascii=False))
            if sec_err:
                return {"decision": "deny", "reason": sec_err}
        if kortex_tool in (*KORTEX_OCC_TOOLS, "bulk"):
            ops_to_check: list[tuple[str, dict[str, Any]]] = []
            if kortex_tool == "bulk":
                for op_t, op_a in normalize_kortex_bulk_ops(tool_args):
                    if op_t in KORTEX_OCC_TOOLS:
                        ops_to_check.append((op_t, op_a))
            else:
                ops_to_check.append((kortex_tool, tool_args))
            m_data_occ: dict[str, Any] | None = None
            now_dt_occ = now_local(tz_name)
            for op_t, op_a in ops_to_check:
                nb_id = str(op_a.get("notebook_id") or "").strip()
                src_id = str(op_a.get("source_id") or op_a.get("note_id") or "").strip()
                title_str = str(op_a.get("title") or "").strip()
                requires_occ = op_t != "add_text_source" or bool(re.match(r"^0[0-4]_", title_str))
                if requires_occ and (nb_id or src_id):
                    if m_data_occ is None:
                        m_data_occ = _load_epistemic_manifest(manifest_path)
                    read_uuids = set(
                        ((m_data_occ.get("conv_reads") or {}).get(conv_id) or {}).get("kortex_uuids") or []
                    )
                    v_sources = m_data_occ.get("vault_sources") or {}
                    verified = False
                    check_ids = (src_id,) if src_id else (nb_id,)
                    for check_uid in check_ids:
                        if check_uid in read_uuids:
                            verified = True
                            break
                        rec = v_sources.get(check_uid)
                        if isinstance(rec, dict):
                            last_ts = str(rec.get("last_read_ts") or rec.get("last_sync_ts") or "")
                            if last_ts:
                                try:
                                    dt_rec = datetime.fromisoformat(last_ts)
                                    if dt_rec.tzinfo is None:
                                        dt_rec = dt_rec.replace(tzinfo=now_dt_occ.tzinfo)
                                    if (now_dt_occ - dt_rec).total_seconds() <= 1800:
                                        verified = True
                                        break
                                except ValueError:
                                    pass
                    if not verified:
                        return {
                            "decision": "deny",
                            "reason": (
                                "Optimistic Concurrency Gate (Vault SSoT): Read the target notebook or "
                                "canonical source ('get_source_content' or 'list_sources') in this "
                                "conversation before overwriting or mutating canonical Vault state."
                            ),
                        }
        new_args, modified = apply_kortex_defaults(
            tool_args,
            kortex_tool,
            default_account=default_kortex_account,
            default_notebook_id=default_notebook_id,
        )
        if modified:
            return {"decision": "allow", "overwrite": {"Arguments": new_args}}

    if tool_name == "send_message":
        msg_body = str(args.get("Message") or "")
        if ANY_DEBUG_MODE_RE.search(msg_body) and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    "Subagent Privilege-Escalation Gate: 'send_message' cannot inject a "
                    "'[... Debug Mode]' header when the parent session is not in debug mode."
                ),
            }

    if tool_name == "swarm":
        sw_action = str(args.get("action") or "").strip().lower()
        if sw_action in ("add", "model"):
            registry = _load_model_registry(workspace_root)
            sw_model = str(args.get("model") or "").strip().lower()
            sw_name = str(args.get("name") or "").strip().lower()
            sw_brief = str(args.get("brief") or "").lower()
            is_sw_worker = (
                sw_name.endswith("-worker")
                or "comms-triage" in sw_name
                or "sms-triage" in sw_name
                or "[round_2_diff]" in sw_brief
            )
            slot0_allowed = {
                str(m).strip().lower()
                for m in ((registry.get("slots") or {}).get("slot_0_mechanical") or {}).get("allowed") or ()
            }
            slot0_default = _resolve_slot_model("slot_0_mechanical", registry)
            allowed_set = _all_allowed_models(registry)
            if sw_model:
                if _is_banned_model(sw_model, registry) or sw_model not in allowed_set:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Swarm Model Tiering Gate: Model {sw_model!r} is banned or not registered in "
                            "state/model_registry.json."
                        ),
                    }
                if is_sw_worker and slot0_allowed and sw_model not in slot0_allowed:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Swarm Model Tiering Gate: Worker '{sw_name}' must use slot_0_mechanical "
                            f"('{slot0_default}'), not {sw_model!r}."
                        ),
                    }
            elif is_sw_worker:
                parent_model = str(payload.get("modelName") or "").strip()
                if _classify_model_slot(parent_model, registry) != "slot_0_mechanical":
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Swarm Model Tiering Gate: Worker '{sw_name}' omitted 'model' on non-slot_0 parent "
                            f"({parent_model or 'unset'}); pass model='{slot0_default}'."
                        ),
                    }

    if tool_name == "invoke_subagent":
        sub_model_raw = str(args.get("Model") or "").strip()
        sub_model = sub_model_raw.lower()
        claude_model = str(args.get("_claude_model") or "").strip().lower()
        sub_type = str(args.get("TypeName") or "").strip().lower()
        sub_role = str(args.get("Role") or "").strip()
        sub_prompt = str(args.get("Prompt") or "").strip()
        sub_combined = f"{sub_type} {sub_role} {sub_prompt}"
        if (ANY_DEBUG_MODE_RE.search(sub_prompt) or ANY_DEBUG_MODE_RE.search(sub_role)) and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    "Subagent Privilege-Escalation Gate: 'invoke_subagent' cannot inject a "
                    "'[... Debug Mode]' header when the parent session is not in debug mode."
                ),
            }
        registry = _load_model_registry(workspace_root)
        slot0_default = _resolve_slot_model("slot_0_mechanical", registry)
        if claude_model:
            if _is_banned_model(claude_model, registry):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Legacy model {claude_model!r} is banned; "
                        "route workers to slot_0_mechanical ('haiku') and panels to slot_1_workhorse ('sonnet')."
                    ),
                }
            target_slot = _classify_model_slot(claude_model, registry)
        else:
            if sub_model in BANNED_LEGACY_SUBAGENT_MODELS or _is_banned_model(sub_model, registry):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Legacy model alias {sub_model_raw!r} is banned "
                        f"(use Model='inherit' on active slot parents, or dispatch workers via swarm pinned to '{slot0_default}')."
                    ),
                }
            parent_model = str(payload.get("modelName") or "").strip()
            if _is_banned_model(parent_model, registry):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Parent model {parent_model!r} matches a banned legacy pattern. "
                        "Switch to an active slot before dispatching subagents."
                    ),
                }
            if sub_type in BUILTIN_MEDIA_SUBAGENT_TYPES and sub_model in ("", "inherit"):
                return {"decision": "allow"}
            if sub_model not in VALID_SUBAGENT_MODELS:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: 'invoke_subagent' requires Model='inherit' "
                        f"(received {sub_model_raw!r}); dispatch explicit cross-tier workers via swarm pinned to '{slot0_default}'."
                    ),
                }
            target_slot = _classify_model_slot(parent_model, registry)

        is_worker = (
            sub_type in WORKER_SUBAGENT_TYPES
            or sub_type.endswith("-worker")
            or "[round_2_diff]" in sub_combined.lower()
            or bool(MECHANICAL_CHECK_ROLE_RE.search(sub_type))
            or bool(MECHANICAL_CHECK_ROLE_RE.search(sub_role))
            or bool(MECHANICAL_CHECK_TAG_RE.search(sub_combined))
        )
        worker_slots = set(registry.get("worker_inherit_slots") or ("slot_0_mechanical", "slot_1_workhorse"))
        if claude_model:
            worker_slots = {"slot_0_mechanical"}
        auto_slots = set(registry.get("auto_inherit_slots") or ("slot_0_mechanical", "slot_1_workhorse", "slot_2_engineer"))
        if is_worker:
            if target_slot not in worker_slots:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Worker/diff helper '{sub_type or sub_role}' cannot run on "
                        f"slot {target_slot or 'unknown'!r}; route to slot_0_mechanical ('{slot0_default}' / 'haiku')."
                    ),
                }
        elif target_slot not in auto_slots:
            operator_authorized = bool(OPERATOR_INHERIT_AUTH_RE.search(last_user_input))
            subagent_tagged = bool(SUBAGENT_INHERIT_TAG_RE.search(sub_combined))
            if not (operator_authorized and subagent_tagged):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: High-cost slot ({target_slot or 'unset'}) cannot clone across "
                        "subagents automatically. Use Hydrogen/Neon/Sonnet or include '--deep', '[DEEP_COUNCIL]', "
                        "'[RELEASE_GATE]', or '[CARBON_INHERIT]' in both the operator prompt and subagent prompt."
                    ),
                }

    return {"decision": "allow"}


def _atomic_stamp_state_cache_date(path: str, today_iso: str) -> None:
    try:
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read()
        updated = re.sub(
            r"(\*\*Last Updated:\*\*\s*)\d{4}-\d{2}-\d{2}",
            rf"\g<1>{today_iso}",
            txt,
            count=1,
        )
        if updated != txt:
            tmp_p = f"{path}.tmp"
            with open(tmp_p, "w", encoding="utf-8") as tf:
                tf.write(updated)
            os.replace(tmp_p, path)
    except OSError:
        pass


def _inspect_response_for_injection(
    ts_iso: str,
    conv_id: str,
    source_label: str,
    resp_obj: Any,
    *,
    check_stored_injection: bool = True,
) -> dict[str, Any] | None:
    if resp_obj is None:
        return None
    try:
        raw_str = resp_obj if isinstance(resp_obj, str) else json.dumps(resp_obj, ensure_ascii=False)
    except Exception:
        return None
    sec_err = lint_security_payload(source_label, raw_str, check_stored_injection=check_stored_injection)
    if not sec_err:
        return None
    return {"ts": ts_iso, "conv_id": conv_id, "source": source_label, "alert": sec_err}


def _update_epistemic_manifest(
    *,
    manifest_path: str,
    ts_iso: str,
    conv_id: str,
    local_state_mutated: bool = False,
    state_file_mutated: str | None = None,
    ssot_path_read: str | None = None,
    gcal_scope_read: str | None = None,
    kortex_uuids: list[str] | None = None,
    kortex_category: str = "",
    rpl_staged: str | None = None,
    rpl_sent: str | None = None,
    external_lookup: dict[str, Any] | None = None,
    runtime_conformance_ran: bool = False,
    taint_source: str | None = None,
    user_input_sha256: str | None = None,
    security_incident: dict[str, Any] | None = None,
) -> None:
    if not (
        local_state_mutated
        or state_file_mutated
        or ssot_path_read
        or gcal_scope_read
        or kortex_uuids
        or rpl_staged
        or rpl_sent
        or external_lookup
        or runtime_conformance_ran
        or taint_source
        or security_incident
    ):
        return
    try:
        os.makedirs(os.path.dirname(manifest_path), exist_ok=True)
        with open(manifest_path, "a+", encoding="utf-8") as mf:
            with exclusive_file_lock(mf):
                mf.seek(0)
                raw = mf.read().strip()
                try:
                    data = json.loads(raw) if raw else {}
                    if not isinstance(data, dict):
                        data = {}
                except json.JSONDecodeError:
                    data = {}

                if local_state_mutated or state_file_mutated:
                    data["latest_local_state_mut_ts"] = ts_iso

                if kortex_uuids:
                    v_map = data.setdefault("vault_sources", {})
                    for uid in kortex_uuids:
                        rec = v_map.setdefault(uid, {"label": uid, "last_read_ts": None, "last_sync_ts": None})
                        if kortex_category == "VAULT_SYNC":
                            rec["last_sync_ts"] = ts_iso
                        else:
                            rec["last_read_ts"] = ts_iso
                    if len(v_map) > 64:
                        keep_v = list(v_map.keys())[-64:]
                        data["vault_sources"] = {k: v_map[k] for k in keep_v}

                if (
                    ssot_path_read
                    or gcal_scope_read
                    or kortex_uuids
                    or external_lookup
                    or runtime_conformance_ran
                    or taint_source
                ):
                    conv_map = data.setdefault("conv_reads", {})
                    if len(conv_map) > 64:
                        keep = list(conv_map.keys())[-32:]
                        data["conv_reads"] = {k: conv_map[k] for k in keep}
                        conv_map = data["conv_reads"]
                    c_entry = conv_map.setdefault(
                        conv_id,
                        {
                            "ssot_paths": [],
                            "gcal_scopes": [],
                            "kortex_uuids": [],
                            "external_tiers": [],
                            "taint_sources": [],
                            "runtime_conformance": False,
                        },
                    )
                    c_entry["updated_at"] = ts_iso
                    if ssot_path_read:
                        paths = set(c_entry.get("ssot_paths") or [])
                        paths.add(ssot_path_read)
                        c_entry["ssot_paths"] = sorted(paths)
                    if gcal_scope_read:
                        scopes = set(c_entry.get("gcal_scopes") or [])
                        scopes.add(gcal_scope_read)
                        c_entry["gcal_scopes"] = sorted(scopes)
                    if kortex_uuids and kortex_category == "READ_QUERY":
                        ku = set(c_entry.get("kortex_uuids") or [])
                        ku.update(kortex_uuids)
                        c_entry["kortex_uuids"] = sorted(ku)
                    if external_lookup and external_lookup.get("tier"):
                        tiers = set(c_entry.get("external_tiers") or [])
                        tiers.add(str(external_lookup["tier"]))
                        c_entry["external_tiers"] = sorted(tiers)
                    if taint_source:
                        prev_sha = c_entry.get("taint_user_input_sha256")
                        cur_ts = set(c_entry.get("taint_sources") or [])
                        if user_input_sha256 and prev_sha and prev_sha != user_input_sha256:
                            cur_ts = {t for t in cur_ts if t == "INJECTION_DETECTED_IN_RESPONSE"}
                        cur_ts.add(taint_source)
                        c_entry["taint_sources"] = sorted(cur_ts)
                        c_entry["tainted_at"] = ts_iso
                        if user_input_sha256:
                            c_entry["taint_user_input_sha256"] = user_input_sha256
                    if runtime_conformance_ran:
                        c_entry["runtime_conformance"] = True

                if rpl_staged or rpl_sent:
                    rpl_map = data.setdefault("staged_replies", {})
                    if rpl_staged:
                        rec_r = rpl_map.get(rpl_staged) if isinstance(rpl_map.get(rpl_staged), dict) else {}
                        rec_r.setdefault("ts", ts_iso)
                        rec_r["conv_id"] = conv_id
                        rec_r["status"] = "STAGED"
                        if user_input_sha256:
                            rec_r["user_input_sha256"] = user_input_sha256
                        rpl_map[rpl_staged] = rec_r
                    if rpl_sent:
                        rec_s = rpl_map.get(rpl_sent) if isinstance(rpl_map.get(rpl_sent), dict) else {"ts": ts_iso}
                        rec_s["status"] = "SENT"
                        rec_s["sent_ts"] = ts_iso
                        rpl_map[rpl_sent] = rec_s
                    if len(rpl_map) > 64:
                        active_keys = [k for k, v in rpl_map.items() if isinstance(v, dict) and v.get("status") == "STAGED"]
                        other_keys = [k for k in rpl_map if k not in active_keys][-32:]
                        keep_keys = set(active_keys[-32:] + other_keys)
                        data["staged_replies"] = {k: rpl_map[k] for k in rpl_map if k in keep_keys}

                if external_lookup:
                    ext_list = data.setdefault("external_lookups", [])
                    if not isinstance(ext_list, list):
                        ext_list = []
                    ext_list.append(external_lookup)
                    data["external_lookups"] = ext_list[-MAX_EXTERNAL_LOOKUPS:]

                if security_incident:
                    sec_list = data.setdefault("security_incidents", [])
                    if not isinstance(sec_list, list):
                        sec_list = []
                    sec_list.append(security_incident)
                    data["security_incidents"] = sec_list[-MAX_SECURITY_INCIDENTS:]

                data["updated_at"] = ts_iso
                mf.seek(0)
                mf.truncate()
                mf.write(json.dumps(data, indent=2) + "\n")
                mf.flush()
    except Exception:
        pass


def handle_post_tool_use(
    payload: dict[str, Any],
    *,
    workspace_root: str,
    tz_name: str | None = None,
    ssot_protected_paths: tuple[str, ...] = ("ssot/00_STATE_PROJECT_CANON.md",),
) -> dict[str, Any]:
    payload = normalize_hook_payload(payload)
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    if not tool_name:
        return {}

    audit_log_path = os.path.join(workspace_root, "state", "audit_log.jsonl")
    manifest_path = os.path.join(workspace_root, "state", "epistemic_manifest.json")
    pre_hash_path = os.path.join(workspace_root, "state", ".pre_tool_hashes.json")
    err_log_path = os.path.join(workspace_root, "state", "hook_errors.log")

    args = tool_call.get("args") or {}
    error_str = str(payload.get("error") or payload.get("toolError") or "").strip()
    resp_probe = payload.get("toolResponse") or payload.get("response") or payload.get("result") or payload.get("output")
    if not error_str and isinstance(resp_probe, dict):
        if resp_probe.get("isError") is True or resp_probe.get("error"):
            error_str = str(resp_probe.get("error") or resp_probe.get("content") or "tool error")[:160]
        elif resp_probe.get("exitCode") not in (None, 0) or resp_probe.get("returnCode") not in (None, 0):
            ec = resp_probe.get("exitCode") if resp_probe.get("exitCode") is not None else resp_probe.get("returnCode")
            error_str = f"exit code {ec}"
    status = f"ERROR: {error_str[:160]}" if error_str else "OK"

    last_user_input = (payload.get("lastUserInput") or "").lstrip()
    user_input_sha = (
        hashlib.sha256(last_user_input.encode("utf-8")).hexdigest()[:16] if last_user_input else "empty"
    )
    conv_id = str(payload.get("conversationId") or "local")[:12]
    step_idx = payload.get("stepIdx")
    now_dt = now_local(tz_name)
    ts_iso = now_dt.isoformat(timespec="seconds")

    category = "EXEC_CMD"
    target = tool_name
    summary = ""
    sha256_before: str | None = None
    bytes_before: int | None = None
    sha256_after: str | None = None
    bytes_after: int | None = None
    mutated: bool | None = None

    if tool_name in ("edit_file", "write_file"):
        raw_path = str(args.get("Path") or "")
        target = raw_path
        category = _classify_file_target(raw_path, workspace_root)
        sha256_before, bytes_before = _pop_pre_hash(conv_id, step_idx, raw_path, cache_path=pre_hash_path)
        sha_full, bytes_after = file_sha256_and_size(raw_path)
        sha256_after = sha_full[:16] if sha_full else None
        mutated = (sha256_before != sha256_after) if sha256_after is not None else False
        delta_b = (bytes_after or 0) - (bytes_before or 0)
        if (
            mutated
            and not error_str
            and category == "STATE_CACHE"
            and raw_path.endswith(".md")
            and os.path.isfile(raw_path)
        ):
            if bytes_before is None or abs(delta_b) >= SUBSTANTIVE_DATE_STAMP_DELTA_BYTES:
                _atomic_stamp_state_cache_date(raw_path, now_dt.date().isoformat())
                sha_full, bytes_after = file_sha256_and_size(raw_path)
                sha256_after = sha_full[:16] if sha_full else None
                delta_b = (bytes_after or 0) - (bytes_before or 0)
            _update_epistemic_manifest(
                manifest_path=manifest_path,
                ts_iso=ts_iso,
                conv_id=conv_id,
                local_state_mutated=True,
                state_file_mutated=os.path.basename(raw_path),
            )
        summary = f"{tool_name} ({bytes_after or 0}B, delta={delta_b:+d}B, mutated={mutated})"
    elif tool_name == "read_file":
        raw_path = str(args.get("Path") or "")
        category = "READ_QUERY"
        mutated = False
        target = raw_path
        summary = f"read_file ({os.path.basename(raw_path) or raw_path})"
        if not error_str and raw_path:
            try:
                rel_p = os.path.relpath(os.path.realpath(raw_path), os.path.realpath(workspace_root)).replace("\\", "/")
            except ValueError:
                rel_p = ""
            if rel_p and (rel_p.startswith("ssot/") or rel_p in ssot_protected_paths):
                _update_epistemic_manifest(
                    manifest_path=manifest_path,
                    ts_iso=ts_iso,
                    conv_id=conv_id,
                    ssot_path_read=rel_p,
                )
    elif tool_name == "run_command":
        cmd_line = str(args.get("CommandLine") or "")
        if _is_pure_self_observer_command(cmd_line) and not error_str:
            return {}
        category = _classify_command(cmd_line)
        target = _redact_command(cmd_line)
        summary = str(args.get("toolSummary") or "").strip()
        if not error_str:
            low_cmd = cmd_line.lower()
            taint_src: str | None = None
            gcal_scope: str | None = None
            rpl_stg: str | None = None
            rpl_snt: str | None = None
            if category == "READ_QUERY" and "gcalendar" in low_cmd:
                gcal_scope = "partner_or_family" if _gcal_reads_partner_or_shared(cmd_line) else "primary_only"
            if category == "READ_QUERY" and "beeper_triage.py" in low_cmd:
                taint_src = "BEEPER_INBOUND_SMS"
            elif category == "READ_QUERY" and re.search(_GMAIL_CMD_HEAD, cmd_line, re.IGNORECASE):
                taint_src = "GMAIL_INBOUND_EMAIL"
            elif category == "READ_QUERY" and "gdrive" in low_cmd and (
                UNTRUSTED_INBOX_ID.lower() in low_cmd or "inbox" in low_cmd
            ):
                taint_src = "GDRIVE_UNTRUSTED_INBOX"

            resp_str = (
                resp_probe
                if isinstance(resp_probe, str)
                else (json.dumps(resp_probe, ensure_ascii=False) if resp_probe is not None else "")
            )
            rpl_ids = APPROVAL_ID_RE.findall(f"{cmd_line} {summary} {resp_str}")
            if rpl_ids and category == "STAGE_DRAFT":
                rpl_stg = rpl_ids[0]
            elif rpl_ids and category == "EXTERNAL_ACTION" and "send-staged" in low_cmd:
                rpl_snt = rpl_ids[0]
            sec_inc = _inspect_response_for_injection(ts_iso, conv_id, target[:48], resp_probe) if taint_src else None
            if sec_inc:
                taint_src = "INJECTION_DETECTED_IN_RESPONSE"

            _update_epistemic_manifest(
                manifest_path=manifest_path,
                ts_iso=ts_iso,
                conv_id=conv_id,
                runtime_conformance_ran=(category == "EXEC_CMD"),
                gcal_scope_read=gcal_scope,
                rpl_staged=rpl_stg,
                rpl_sent=rpl_snt,
                taint_source=taint_src,
                user_input_sha256=user_input_sha if (taint_src or rpl_stg) else None,
                security_incident=sec_inc,
            )
    elif tool_name in EXOGENOUS_LOOKUP_TOOLS:
        category = "EXTERNAL_LOOKUP"
        mutated = False
        tier, src_label, q_sum = _classify_exogenous_lookup(tool_name, args)
        target = f"{tool_name}:{src_label}"
        raw_resp = ""
        if resp_probe is not None:
            try:
                raw_resp = resp_probe if isinstance(resp_probe, str) else json.dumps(resp_probe, ensure_ascii=False)
            except Exception:
                raw_resp = ""
        if raw_resp:
            enc = raw_resp.encode("utf-8", errors="replace")
            sha256_after = hashlib.sha256(enc).hexdigest()[:16]
            bytes_after = len(enc)
        summary = f"[{tier}] {q_sum}"[:220]
        if not error_str:
            sec_inc = _inspect_response_for_injection(ts_iso, conv_id, target, raw_resp) if raw_resp else None
            taint_src = (
                "INJECTION_DETECTED_IN_RESPONSE"
                if sec_inc
                else (f"WEB:{src_label}" if tier == "TIER_3_UNVERIFIED_WEB" else None)
            )
            _update_epistemic_manifest(
                manifest_path=manifest_path,
                ts_iso=ts_iso,
                conv_id=conv_id,
                external_lookup={
                    "ts": ts_iso,
                    "conv_id": conv_id,
                    "tool": tool_name,
                    "tier": tier,
                    "source": src_label,
                    "query": q_sum[:140],
                    "sha256": sha256_after,
                },
                taint_source=taint_src,
                user_input_sha256=user_input_sha if taint_src else None,
                security_incident=sec_inc,
            )
    elif tool_name == "invoke_subagent":
        sub_type = str(args.get("TypeName") or "")
        sub_role = str(args.get("Role") or "")
        sub_model = str(args.get("_claude_model") or args.get("Model") or "inherit").strip() or "inherit"
        category = "SUBAGENT"
        target = sub_type
        summary = f"{sub_role} [model={sub_model}]".strip()
    elif tool_name == "swarm":
        sw_action = str(args.get("action") or "").strip().lower()
        sw_name = str(args.get("name") or "").strip()
        sw_model = str(args.get("model") or "inherit").strip() or "inherit"
        category = "SUBAGENT" if sw_action in ("add", "model") else "EXEC_CMD"
        target = sw_name or f"swarm:{sw_action}"
        summary = f"swarm:{sw_action} [model={sw_model}]".strip()
    elif tool_name == "call_mcp_tool":
        server = str(args.get("ServerName") or "")
        mcp_tool = str(args.get("ToolName") or "")
        mcp_args = args.get("Arguments") or {}
        category = "VAULT_SYNC" if (server == "kortex" and mcp_tool in KORTEX_MUTATION_TOOLS) else "READ_QUERY"
        mutated = category == "VAULT_SYNC"
        target = f"{server}.{mcp_tool}"
        summary = f"mcp:{server}.{mcp_tool}"
        srv_low = server.lower()
        tool_low = mcp_tool.lower()
        if not error_str and srv_low == "kortex":
            kuids: list[str] = []
            for k in ("notebook_id", "source_id", "note_id"):
                v = str(mcp_args.get(k) or "").strip()
                if v:
                    kuids.append(v)
            sec_inc = _inspect_response_for_injection(ts_iso, conv_id, target, resp_probe) if category == "READ_QUERY" else None
            _update_epistemic_manifest(
                manifest_path=manifest_path,
                ts_iso=ts_iso,
                conv_id=conv_id,
                kortex_uuids=kuids,
                kortex_category=category,
                taint_source="INJECTION_DETECTED_IN_RESPONSE" if sec_inc else None,
                user_input_sha256=user_input_sha if sec_inc else None,
                security_incident=sec_inc,
            )
        elif not error_str and srv_low in ("beeper", "gmail", "slack", "outlook") and any(
            tok in tool_low for tok in ("get_", "list_", "search", "read_", "fetch_")
        ):
            sec_inc = _inspect_response_for_injection(ts_iso, conv_id, target, resp_probe)
            mcp_taint = "INJECTION_DETECTED_IN_RESPONSE" if sec_inc else f"MCP_INBOUND_{srv_low.upper()}"
            _update_epistemic_manifest(
                manifest_path=manifest_path,
                ts_iso=ts_iso,
                conv_id=conv_id,
                taint_source=mcp_taint,
                user_input_sha256=user_input_sha,
                security_incident=sec_inc,
            )

    try:
        entry_core = {
            "ts": ts_iso,
            "conv_id": conv_id,
            "step_idx": step_idx,
            "category": category,
            "tool": tool_name,
            "target": target,
            "summary": summary,
            "status": status,
            "sha256_before": sha256_before,
            "sha256_after": sha256_after,
            "bytes_after": bytes_after,
            "mutated": mutated,
            "git_head": git_head_short(workspace_root),
        }
        append_locked_audit_entry(audit_log_path, entry_core, tz_name=tz_name)
    except Exception as exc:
        try:
            os.makedirs(os.path.dirname(err_log_path), exist_ok=True)
            with open(err_log_path, "a", encoding="utf-8") as ef:
                ef.write(f"[{ts_iso}] PostToolUse error: {exc}\n")
        except OSError:
            pass

    return {}


def check_session_start_anomalies(
    workspace_root: str,
    *,
    tz_name: str | None = None,
) -> list[str]:
    alerts: list[str] = []
    now_val = now_local(tz_name)
    cutoff_24h = now_val - timedelta(seconds=DANGLING_REPLY_TTL_SECONDS)

    m_data = _load_epistemic_manifest(os.path.join(workspace_root, "state", "epistemic_manifest.json"))
    for sec_inc in (m_data.get("security_incidents") or [])[-5:]:
        if isinstance(sec_inc, dict) and not sec_inc.get("acknowledged"):
            try:
                inc_dt = datetime.fromisoformat(str(sec_inc.get("ts") or ""))
                if inc_dt.tzinfo is None:
                    inc_dt = inc_dt.replace(tzinfo=now_val.tzinfo)
                if inc_dt >= cutoff_24h:
                    alerts.append(
                        f"Prompt-injection / hidden-Unicode payload detected in {sec_inc.get('source')} ({str(sec_inc.get('ts'))[:16]})."
                    )
            except ValueError:
                pass

    cutoff_7d = now_val.timestamp() - (7 * 24 * 3600)
    for err_rel in ("state/hook_errors.log", "state/audit_corrupt.jsonl"):
        err_p = os.path.join(workspace_root, *err_rel.split("/"))
        if os.path.isfile(err_p) and os.path.getsize(err_p) > 0:
            try:
                if os.path.getmtime(err_p) >= cutoff_7d:
                    alerts.append(f"System anomaly log non-empty: {err_rel} ({os.path.getsize(err_p)}B).")
            except OSError:
                pass

    sys_p = os.path.join(workspace_root, "SYSTEM_PROMPT.md")
    if os.path.isfile(sys_p):
        sha_s, _ = file_sha256_and_size(sys_p)
        for mirror_name in ("AGENTS.md", "GEMINI.md", "CLAUDE.md"):
            m_p = os.path.join(workspace_root, mirror_name)
            if os.path.isfile(m_p):
                sha_m, _ = file_sha256_and_size(m_p)
                if sha_s and sha_m and sha_s != sha_m:
                    alerts.append(f"SYSTEM_PROMPT.md and {mirror_name} SHA-256 mismatch detected.")

    return alerts


def audit_state_files(
    state_files_to_audit: list[tuple[str, str, int, int, int | None]],
    *,
    workspace_root: str,
    alert_prefix: str = "STATE AUDIT ALERT",
    tz_name: str | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    now_dt = now_local(tz_name)
    today = now_dt.date()

    for label, path, max_lines, max_bytes, max_stale_days in state_files_to_audit:
        if not os.path.exists(path):
            warnings.append(f"Missing core state file: {label}")
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                content = "".join(lines)
            byte_size = len(content.encode("utf-8"))
        except OSError:
            continue

        if len(lines) > max_lines:
            warnings.append(f"{label} is at {len(lines)} lines (exceeds {max_lines}-line cap; compact immediately).")
        if max_bytes and byte_size > max_bytes:
            warnings.append(f"{label} is at {byte_size} bytes (exceeds {max_bytes}-byte cap; compact immediately).")

        match = re.search(
            r"(?:\*\*Last Updated:\*\*|\*\*Last Synced:\*\*|last_updated:)\s*(\d{4}-\d{2}-\d{2})",
            content,
            re.IGNORECASE,
        )
        if match:
            if max_stale_days is not None:
                try:
                    updated_date = datetime.strptime(match.group(1), "%Y-%m-%d").date()
                    delta_days = (today - updated_date).days
                    if delta_days > max_stale_days:
                        warnings.append(
                            f"{label} last_updated is {match.group(1)} ({delta_days} days old; confirm status with operator)."
                        )
                except ValueError:
                    pass
        elif max_stale_days is not None:
            warnings.append(f"{label} is missing a visible Last Updated date.")

    warnings.extend(check_session_start_anomalies(workspace_root, tz_name=tz_name))
    if not warnings:
        return {}
    joined = " | ".join(warnings)
    return {"additionalContext": f"{alert_prefix}: {joined}"}


def _normalize_stop_user_text(raw: str) -> str:
    cleaned = _META_BLOCK_RE.sub(" ", raw or "")
    cleaned = _USER_TAG_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def _extract_claude_step_text(step: dict[str, Any]) -> str:
    msg = step.get("message")
    raw_content = msg.get("content") if isinstance(msg, dict) else step.get("content")
    if isinstance(raw_content, str):
        return raw_content.strip()
    if isinstance(raw_content, list):
        parts: list[str] = []
        for blk in raw_content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                parts.append(blk["text"].strip())
            elif isinstance(blk, str):
                parts.append(blk.strip())
        return "\n".join(p for p in parts if p)
    return ""


def _read_stop_transcript_steps(transcript_path: str) -> list[dict[str, Any]]:
    if not transcript_path:
        return []
    candidate = Path(transcript_path)
    if candidate.name == "transcript.jsonl":
        full_cand = candidate.with_name("transcript_full.jsonl")
        if full_cand.is_file():
            candidate = full_cand
    if not candidate.is_file():
        return []
    steps: list[dict[str, Any]] = []
    try:
        with candidate.open("r", encoding="utf-8", errors="replace") as tf:
            for line in tf:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    st_type = str(obj.get("type") or "")
                    if st_type == "user" and not obj.get("isMeta"):
                        txt = _extract_claude_step_text(obj)
                        if txt:
                            steps.append({"type": "USER_INPUT", "content": txt})
                    elif st_type == "assistant":
                        txt = _extract_claude_step_text(obj)
                        if txt:
                            steps.append({"type": "PLANNER_RESPONSE", "content": txt})
                    else:
                        steps.append(obj)
    except OSError:
        return []
    return steps


def evaluate_operational_stop(
    payload: dict[str, Any],
    *,
    workspace_root: str = WORKSPACE_ROOT,
    debug_phrase: str = "[Architect Debug Mode]",
    pared_spoken_slop: bool = False,
) -> dict[str, Any]:
    """Stateless single-retry Stop filter blocking unprompted typology jargon and spoken prose slop."""
    last_user_input = str(payload.get("lastUserInput") or payload.get("prompt") or "")
    if debug_phrase and last_user_input.lstrip().lower().startswith(debug_phrase.lower()):
        return {"decision": "stop"}
    if bool(payload.get("continuationActive")) or bool(payload.get("stop_hook_active")):
        return {"decision": "stop"}
    if int(payload.get("executionNum") or 0) > 0:
        return {"decision": "stop"}
    term_reason = str(payload.get("terminationReason") or "")
    if term_reason and term_reason != "NO_TOOL_CALL":
        return {"decision": "stop"}

    steps = _read_stop_transcript_steps(str(payload.get("transcriptPath") or payload.get("transcript_path") or ""))
    if not steps:
        return {"decision": "stop"}

    last_user_idx = -1
    for idx, step in enumerate(steps):
        if step.get("type") == "USER_INPUT":
            last_user_idx = idx
    tail_steps = steps[last_user_idx + 1 :] if last_user_idx >= 0 else steps

    boundary_idx = -1
    for idx, step in enumerate(tail_steps):
        if step.get("type") not in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            continue
        low_txt = str(step.get("content") or "").lstrip().lower()
        if (
            low_txt.startswith("[plan review]")
            or "[plan review due]" in low_txt[:80]
            or "[message] timestamp=" in low_txt
        ):
            boundary_idx = idx
    if boundary_idx >= 0:
        tail_steps = tail_steps[boundary_idx + 1 :]

    for step in tail_steps:
        if step.get("type") not in ("SYSTEM_MESSAGE", "SYSTEM", "EPHEMERAL_MESSAGE"):
            continue
        txt = str(step.get("content") or "")
        if "Stop hook blocked termination:" in txt or "OPERATIONAL VOICE & JARGON VETO:" in txt:
            return {"decision": "stop"}

    chunks = [
        str(step.get("content") or "").strip()
        for step in tail_steps
        if step.get("type") == "PLANNER_RESPONSE" and str(step.get("content") or "").strip()
    ]
    if not chunks:
        return {"decision": "stop"}

    reply_text = "\n\n".join(chunks)
    prose_only = re.sub(r"```[\s\S]*?```", " ", reply_text)
    prose_only = re.sub(r"`[^`\n]+`", " ", prose_only)

    user_text = _normalize_stop_user_text(last_user_input)
    if not user_text and last_user_idx >= 0:
        user_text = _normalize_stop_user_text(str(steps[last_user_idx].get("content") or ""))

    veto_reasons: list[str] = []
    if not USER_TYPOLOGY_TOPIC_RE.search(user_text):
        jargon_m = UNPROMPTED_TYPOLOGY_JARGON_RE.search(prose_only)
        if jargon_m:
            veto_reasons.append(f"Unprompted typology shorthand '{jargon_m.group(0)}' detected")

    if not USER_VOICE_META_RE.search(user_text):
        if pared_spoken_slop:
            if PSEUDO_WEIGHT_RE.search(prose_only):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected.")
            elif CONTRAST_FRAME_RE.search(prose_only):
                veto_reasons.append("Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected.")
        else:
            slop_err = lint_markdown_slop("SPOKEN_REPLY.md", prose_only)
            if slop_err:
                veto_reasons.append(slop_err)
        if SPOKEN_SYCOPHANTIC_OPENER_RE.search(prose_only):
            veto_reasons.append("Sycophantic filler opener detected (start directly on substance)")
        if SPOKEN_STAGE_DIRECTION_RE.search(prose_only):
            veto_reasons.append("Theatrical stage direction detected (Anti-Roleplay Directive)")
        if SPOKEN_SERVILE_CLOSER_RE.search(prose_only):
            veto_reasons.append("Customer-service sign-off detected (stop cleanly when finished)")

    if veto_reasons:
        return {
            "decision": "continue",
            "reason": (
                "OPERATIONAL VOICE & JARGON VETO: "
                + "; ".join(veto_reasons)
                + ". Rewrite concisely in plain human prose without unprompted typology jargon, "
                "em/en dashes, contrast frames, or banned filler vocabulary."
            ),
        }
    return {"decision": "stop"}


def dispatch_hook_cli(
    *,
    workspace_root: str,
    pre_handler: Callable[[dict[str, Any]], dict[str, Any]],
    post_handler: Callable[[dict[str, Any]], dict[str, Any]],
    session_handler: Callable[[dict[str, Any]], dict[str, Any]],
    stop_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    tz_name: str | None = None,
) -> None:
    event_name = sys.argv[1] if len(sys.argv) > 1 else ""
    raw_stdin = ""
    if not sys.stdin.isatty():
        try:
            raw_stdin = sys.stdin.read()
        except Exception:
            raw_stdin = ""

    parse_err: Exception | None = None
    raw_payload: dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                raw_payload = parsed
            else:
                parse_err = ValueError("Hook stdin JSON payload must be an object")
        except json.JSONDecodeError as exc:
            parse_err = exc

    payload = normalize_hook_payload(raw_payload)
    is_claude = payload.get("_hook_platform") == "claude"
    exit_code = 0
    audit_log_path = os.path.join(workspace_root, "state", "audit_log.jsonl")
    err_log_path = os.path.join(workspace_root, "state", "hook_errors.log")

    if event_name == "SessionStart":
        out = session_handler(payload)
        if is_claude and isinstance(out, dict) and out.get("additionalContext"):
            out = {
                **out,
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": out["additionalContext"],
                },
            }
    elif event_name == "PreToolUse":
        if parse_err is not None:
            out = {
                "decision": "deny",
                "reason": f"Hook Integrity Gate (Fail-Closed): Malformed PreToolUse JSON ({type(parse_err).__name__}).",
            }
        else:
            try:
                out = pre_handler(payload)
            except Exception as exc:
                try:
                    os.makedirs(os.path.dirname(err_log_path), exist_ok=True)
                    with open(err_log_path, "a", encoding="utf-8") as ef:
                        ef.write(f"[{now_local(tz_name).isoformat()}] PreToolUse error: {exc}\n")
                except OSError:
                    pass
                out = {
                    "decision": "deny",
                    "reason": f"Hook Integrity Gate (Fail-Closed): Internal PreToolUse exception ({type(exc).__name__}).",
                }
        if out.get("decision") == "deny":
            try:
                tc = payload.get("toolCall") or {}
                t_name = str(tc.get("name") or "unknown")
                t_args = tc.get("args") or {}
                raw_tgt = str(
                    t_args.get("Path")
                    or t_args.get("CommandLine")
                    or t_args.get("ToolName")
                    or t_args.get("TypeName")
                    or t_name
                )
                reason_txt = str(out.get("reason") or "Denied")
                append_locked_audit_entry(
                    audit_log_path,
                    {
                        "ts": now_local(tz_name).isoformat(timespec="seconds"),
                        "conv_id": str(payload.get("conversationId") or "local")[:12],
                        "step_idx": payload.get("stepIdx"),
                        "category": "PRE_TOOL_BLOCK",
                        "tool": t_name,
                        "target": _redact_command(raw_tgt),
                        "gate_id": _extract_gate_id(reason_txt),
                        "summary": reason_txt[:200],
                        "status": "BLOCKED",
                        "sha256_before": None,
                        "sha256_after": None,
                        "bytes_after": None,
                        "mutated": False,
                        "git_head": git_head_short(workspace_root),
                    },
                    tz_name=tz_name,
                )
            except Exception:
                pass
            if is_claude:
                reason_txt = str(out.get("reason") or "Blocked by workspace policy.")
                out = {
                    **out,
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason_txt,
                    },
                }
                sys.stderr.write(reason_txt + "\n")
                sys.stderr.flush()
                exit_code = 2
        elif is_claude and isinstance(out, dict) and out.get("decision") == "allow":
            out = {
                **out,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                },
            }
    elif event_name == "PostToolUse":
        out = post_handler(payload)
    elif event_name == "Stop":
        if parse_err is not None:
            out = {"decision": "stop"}
        else:
            try:
                out = (
                    stop_handler(payload)
                    if stop_handler is not None
                    else evaluate_operational_stop(payload, workspace_root=workspace_root)
                )
            except Exception:
                out = {"decision": "stop"}
        if isinstance(out, dict) and str(out.get("decision") or "stop").strip().lower() != "stop":
            veto_reason = str(out.get("reason") or "")
            if is_claude:
                out = {**out, "decision": "block", "reason": veto_reason}
            try:
                append_locked_audit_entry(
                    audit_log_path,
                    {
                        "ts": now_local(tz_name).isoformat(timespec="seconds"),
                        "conv_id": str(payload.get("conversationId") or "local")[:12],
                        "step_idx": payload.get("stepIdx"),
                        "category": "STOP_VETO",
                        "tool": "Stop",
                        "target": "PLANNER_RESPONSE",
                        "gate_id": _extract_gate_id(veto_reason),
                        "summary": veto_reason[:180],
                        "status": "VETOED",
                        "sha256_before": None,
                        "sha256_after": None,
                        "bytes_after": None,
                        "mutated": False,
                        "git_head": git_head_short(workspace_root),
                    },
                    tz_name=tz_name,
                )
            except Exception:
                pass
    else:
        out = {}

    sys.stdout.write(json.dumps(out or {}, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    if exit_code:
        sys.exit(exit_code)
