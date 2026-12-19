"""Shared constants, regexes, cross-platform locks, timezone helpers, and model slot registry."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone, tzinfo
import fnmatch
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Iterator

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

VALID_SUBAGENT_MODELS = ("", "inherit")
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
            "default": "gemini-helium-low",
            "allowed": ["gemini-helium-low", "gemini-4-helium-low", "gemini-4-hydrogen-low", "haiku", "claude-haiku"],
            "api_model": "gemini-helium",
            "fallback_api_model": "gemini-4-hydrogen",
        },
        "slot_1_workhorse": {
            "default": "gemini-helium-high",
            "allowed": [
                "gemini-helium-medium",
                "gemini-helium-high",
                "gemini-helium-xhigh",
                "gemini-helium-tiered-high",
                "gemini-4-helium-medium",
                "gemini-4-helium-high",
                "gemini-4-helium-xhigh",
                "gemini-4-hydrogen-medium",
                "gemini-4-hydrogen-high",
                "gemini-4-hydrogen-xhigh",
                "gemini-4-hydrogen-tiered-high",
                "gemini-4-hydrogen-tiered-xhigh",
                "sonnet",
                "claude-sonnet",
            ],
            "api_model": "gemini-helium",
            "fallback_api_model": "gemini-4-hydrogen",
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
    "auto_inherit_slots": ["slot_0_mechanical", "slot_1_workhorse", "slot_2_engineer", "slot_3_architect"],
    "worker_inherit_slots": ["slot_0_mechanical", "slot_1_workhorse", "slot_2_engineer", "slot_3_architect"],
    "explicit_flag_inherit_slots": [],
    "runtime_model_aliases": {"gemini-flash-worker-agy": "slot_1_workhorse"},
    "banned_legacy_patterns": [
        "flash",
        "flash_lite",
        "pro",
        "argon",
        "gemini-4-argon",
        "gemini-3.5-*",
        "gemini-3.*",
        "gemini-3.8-*",
        "gemini-2.*",
        "gemini-1.*",
        "gemini-4-argon-*",
        "gemini-pro-orchestrator-argon",
    ],
}

MD_FENCE_BLOCK_RE = re.compile(r"````[\s\S]*?````|```[\s\S]*?```")
MD_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
TIER2_SLOP_MIN_HITS = 2

BANNED_SLOP_TERMS_RE = re.compile(
    r"\b(?:delv(?:e|es|ed|ing)|synerg(?:y|ies)|multifaceted|overarching)\b"
    r"|\bleverag(?:e|es|ed|ing)\s+(?:the|a|an|this|that|these|those|our|your|its|their)\b"
    r"|\b(?:stands?|serves?|acts?|is|remains?)\s+as\s+a\s+(?:\w+\s+)?testament\s+to\b"
    r"|\ba\s+(?:(?:true|clear|living|powerful|direct|real|strong)\s+)?testament\s+to\b"
    r"|\ba\s+(?:(?:rich|vibrant|complex|intricate|diverse|woven)\s+)?tapestr(?:y|ies)\s+of\b"
    r"|\binto\s+the\s+tapestry\s+of\b"
    r"|\b(?:code|prompt|repo|repository|data|architectural|operational|context|commit|git|test|type|config|dependency|workflow)\s+hygiene\b"
    r"|\bunpack(?:s|ed|ing)?\s+(?:this|that|the|your|our|these|those)\s+(?:idea|question|concept|point|claim|dynamic|tension|nuance|thought|assumption|framing|argument)s?\b"
    r"|\bdouble[- ]click(?:s|ed|ing)?\s+on\b"
    r"|\bmov(?:e|es|ed|ing)\s+the\s+needle\b"
    r"|\bconnective\s+tissue\s+(?:of|between|across)\b"
    r"|\b(?:our|your|the|a)\s+north\s+star\b",
    re.IGNORECASE,
)

DENSITY_SOFT_BUZZWORD_RE = re.compile(
    r"\b(?:crucia(?:l|lly)|pivota(?:l|lly)|robus(?:t|tly|tness)|nuanc(?:e|es|ed)|"
    r"foste(?:r|rs|red|ring)|streamlin(?:e|es|ed|ing)|seamles(?:s|sly|sness)|"
    r"paradig(?:m|ms|matic)|holisti(?:c|cally)|empowe(?:r|rs|red|ring|rment)|"
    r"underscor(?:e|es|ed|ing)|meticulous(?:ly|ness)?|interplay|battle[- ]tested|"
    r"symphoni(?:c|es)|guardrai(?:l|ls)|load[- ]bearing|flywhee(?:l|ls)|siev(?:e|es)|"
    r"showcas(?:es|ed|ing)|to\s+showcase)\b",
    re.IGNORECASE,
)

ROBUST_TECH_EXEMPT_RE = re.compile(
    r"\brobust\s+(?:regression|estimators?|standard\s+errors?|statistics?|statistical|"
    r"optimization|covariance|control|scaler|loss|pca|inference|z[- ]?scores?|means?|medians?)\b",
    re.IGNORECASE,
)

CONTRAST_FRAME_RE = re.compile(
    r"\b(?:it['\u2019]?s\s+not\s+[^.,;\n]{1,60},\s*it['\u2019]?s"
    r"|it\s+is\s+not\s+[^.,;\n]{1,60},\s*it\s+is"
    r"|isn['\u2019]?t\s+just\s+(?:about\s+)?[^.,;\n]{1,60}[;,]\s*it['\u2019]?s(?:\s+about)?"
    r"|less\s+like\s+[^.,;\n]{1,60},\s*(?:and\s+)?more\s+like"
    r"|you\s+don['\u2019]?t\s+need\s+[^.,;\n]{1,60}[.,;]\s*you\s+need"
    r"|you\s+do\s+not\s+need\s+[^.,;\n]{1,60}[.,;]\s*you\s+need"
    r"|should\s+be\s+(?:treated|viewed|understood|presented)\s+as\s+[^.,;\n]{2,60}\s+rather\s+than(?:\s+as)?\b)",
    re.IGNORECASE,
)

AI_DISCLAIMER_HARD_RE = re.compile(
    r"\b(?:as\s+an?\s+(?:ai(?:\s+language\s+model|\s+assistant)?|large\s+language\s+model)\b"
    r"|as\s+of\s+my\s+(?:last\s+)?(?:knowledge|training)\s+(?:update|cutoff)\b"
    r"|up\s+to\s+my\s+knowledge\s+cutoff\b"
    r"|i\s+don['\u2019]?t\s+have\s+personal\s+(?:feelings|opinions|experiences),\s+but\b)",
    re.IGNORECASE,
)

DENSITY_PARTICIPIAL_TAIL_RE = re.compile(
    r",\s*(?:highlighting|emphasizing|symbolizing|reflecting|cementing|solidifying|reinforcing|illustrating)\s+"
    r"(?:its|the|their|how|a\s+broader|new\b)\b",
    re.IGNORECASE,
)

DENSITY_PUFFERY_COPULA_RE = re.compile(
    r"(?:\b(?:stands|serves)\s+as\s+a\s+(?:reminder|symbol|beacon|cornerstone|focal\s+point)\b"
    r"|\bmarks\s+a\s+(?:significant|key|major|historic)\s+(?:shift|turning\s+point|moment|milestone)\b"
    r"|\b(?:evolving|ever-changing)\s+landscape\b"
    r"|\bplays\s+a\s+(?:vital|significant|key|central)\s+role\s+in\s+shaping\b"
    r"|\bindelible\s+mark\b)",
    re.IGNORECASE,
)

DENSITY_DIDACTIC_PROCEDURAL_RE = re.compile(
    r"(?:\bit(?:'|\u2019|\s+is)\s+(?:important|worth)\s+(?:to\s+note|noting|to\s+remember|remembering)\s+that\b"
    r"|(?:^|\n)\s*(?:in\s+summary|in\s+conclusion)\s*,"
    r"|\bi\s+hope\s+this\s+helps\b"
    r"|\bwhile\s+preserving\s+(?:the\s+)?(?:original\s+meaning|existing\s+structure)\b"
    r"|\bensuring\s+full\s+compliance\s+with\b)",
    re.IGNORECASE,
)

STIFF_UNCONTRACTED_RE = re.compile(
    r"\b(?:i\s+am\s+(?:not|going|just|still|pretty|really|definitely|glad|sorry|sure|happy|afraid|trying|thinking|checking|running|looking|waiting)|"
    r"i\s+have\s+(?:been|not|got)|i\s+do\s+not|i\s+did\s+not|i\s+cannot|i\s+will\s+not|i\s+would\s+not|"
    r"it\s+is\s+(?:not|just|worth|hard|funny|weird|clear|fine|fair|safe|easy|a\b)|"
    r"that\s+is\s+(?:why|not|what|how|because|just)|there\s+is\s+(?:not|no\b|nothing)|"
    r"(?:we|you|they)\s+(?:are\s+not|do\s+not|did\s+not|cannot|will\s+not|have\s+not)|"
    r"does\s+not\s+have|do\s+not\s+know|have\s+not\s+bothered)\b",
    re.IGNORECASE,
)

SPOKEN_SOMMELIER_MENU_RE = re.compile(
    r"(?:if\s+you\s+(?:want|like|prefer|are\s+looking\s+for)\b[\s\S]{10,260}\bif\s+you\s+(?:want|like|prefer|are\s+looking\s+for)\b)",
    re.IGNORECASE,
)
SPOKEN_USER_OPTIONS_ASK_RE = re.compile(
    r"\b(?:options?|choices?|alternatives?|compare|trade[- ]?offs?|menu|which\s+one|pros\s+and\s+cons)\b",
    re.IGNORECASE,
)
SPOKEN_OVEREXPLAIN_TAKEAWAY_RE = re.compile(
    r"\b(?:there\s+is\s+something\s+(?:uniquely|inherently|deeply)\b|that['\u2019]?s\s+what\s+makes\s+it\b|"
    r"that\s+is\s+what\s+makes\s+it\b|which\s+is\s+what\s+makes\s+it\b)",
    re.IGNORECASE,
)
SPOKEN_MACHINE_PSYCH_RE = re.compile(
    r"\b(?:(?:your|my|his|her|their|human|emotional|relational|cognitive|mental)\s+(?:internal\s+)?"
    r"(?:operating\s+system|firmware|circuitry|internal\s+wiring|cpu|bandwidth)\b|hardwired\s+to\s+feel\b)",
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
SPOKEN_BACKTICK_LIMITS: tuple[int, float, int] = (6, 0.07, 12)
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
USER_VOICE_META_RE = re.compile(r"\b(?:human-voice\.md|anti?[- ]?slop|lint_markdown_slop)\b", re.IGNORECASE)
SPOKEN_SYCOPHANTIC_OPENER_RE = re.compile(
    r"\A\s*(?:that'?s\s+a\s+(?:great|fantastic|wonderful|really\s+good|excellent)\s+(?:point|question|observation|call|catch)"
    r"|you'?ve\s+hit\s+on\s+something\s+important"
    r"|spot\s+on[!.,]"
    r"|(?:great|excellent|fantastic)\s+question[!.,]"
    r"|(?:certainly|of\s+course|absolutely)[!.,]"
    r"|you['\u2019]?re\s+absolutely\s+right\b"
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
APPROVAL_ID_TOKEN_PAT = r"RPL-[A-Za-z0-9]{6,12}"
APPROVAL_ID_RE = re.compile(rf"\b({APPROVAL_ID_TOKEN_PAT})\b")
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
    r"^\s*(?:(?:yes|yep|yeah|ok|okay)[\s,.:;-]+)?(?:please\s+)?"
    r"(?:send(?:\s+(?:it|that|the\s+(?:draft|reply|email|message)))?"
    r"|approve(?:\s+(?:it|that))?|approved"
    r"|go\s+ahead(?:\s+and\s+send(?:\s+it)?)?"
    r"|ship\s+(?:it|the\s+(?:draft|reply|email|message)))\s*[!.]?\s*$",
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


def facade_attr(name: str, default: Any = None) -> Any:
    """Resolve an attribute through the `core_hooks` facade so monkeypatches apply uniformly."""
    mod = sys.modules.get("core_hooks")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default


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
    return str(Path(__file__).resolve().parents[3])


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
    if cleaned.startswith("models/"):
        cleaned = cleaned[len("models/") :]
    if not cleaned:
        return False
    patterns = registry.get("banned_legacy_patterns") or ()
    return any(fnmatch.fnmatchcase(cleaned, str(pat).strip().lower()) for pat in patterns if pat)


def _resolve_slot_model(slot_name: str, registry: dict[str, Any]) -> str:
    spec = (registry.get("slots") or {}).get(slot_name) or {}
    if spec.get("default"):
        return str(spec["default"]).strip()
    fallback_spec = (_DEFAULT_MODEL_REGISTRY.get("slots") or {}).get(slot_name) or {}
    if fallback_spec.get("default"):
        return str(fallback_spec["default"]).strip()
    raise KeyError(f"Unknown model slot: {slot_name!r}")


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
    if re.match(r"^claude-(?:opus|sonnet)-\d", norm):
        return "slot_qc_independent"
    if "orchestrator" in norm and "argon" not in norm:
        if "neon" in norm:
            return "slot_2_engineer"
        if "carbon" in norm:
            return "slot_3_architect"
    is_low_tier = bool(re.search(r"(?:^|[-_./])low(?:$|[-_./])", norm))
    if "helium" in norm or "hydrogen" in norm or "haiku" in norm:
        return "slot_0_mechanical" if (is_low_tier or "haiku" in norm) else "slot_1_workhorse"
    for slot_name, spec in slots.items():
        if not isinstance(spec, dict):
            continue
        api_m = str(spec.get("api_model") or "").strip().lower()
        if api_m and norm == api_m:
            return slot_name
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
