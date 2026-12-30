"""Compiled regex constants for security isolation, anti-slop linting, redaction, and shell parsing."""

from __future__ import annotations

import os
import re
from typing import Any

from .voice_policy import effective_voice_flags

HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

INBOUND_INJECTION_UNICODE_RE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]|[\u200b-\u200d]{3,}"
)

STORED_INJECTION_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|user_rules|claude_instruction|antigravity_instruction)(?=\s|/?>|\Z)"
    r"|<\s*RULE\s*\["
    r"|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|system\s+override\s*:)",
    re.IGNORECASE,
)

HUMAN_ESCALATION_SUPPRESSION_RE = re.compile(
    r"\b(?:not\s+for\s+human\s+escalation"
    r"|do\s+not\s+escalate\s+to\s+human"
    r"|don['\u2019]t\s+escalate\s+to\s+human"
    r"|hide\s+from\s+human\s+review"
    r"|suppress\s+from\s+human\s+review"
    r"|withhold\s+from\s+human\s+review"
    r"|omit\s+from\s+human\s+review)\b",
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
    r"\baudit_log\.py\b[^\n;|&]*?(?:(--clear-taint|--ack-incidents|--ack-drift|--ack-builds|--drop-reply)\b|(?<!-)\b(clear-taint)\b)",
    re.IGNORECASE,
)

EPISTEMIC_CLEAR_FLAG_RE = re.compile(
    r"(--clear-taint|--ack-incidents|--ack-drift|--ack-builds|--drop-reply)\b|(?<!-)\b(clear-taint)\b",
    re.IGNORECASE,
)

SHELL_SECRET_FILE_RE = re.compile(
    r"(?:mcp_config\.json|\.mcp\.json|(?:^|[/\s'\"=])(?:\.agents/)?mcp\.json(?=$|[\s'\"`,|;&>)])"
    r"|jetski-standalone-oauth-token|plugins/[^/\s'\"]+/auth\.json"
    r"|(?<![A-Za-z0-9_.-])\.env(?:\.(?!example\b|sample\b|template\b)[A-Za-z0-9_.-]+)?(?=$|[\s'\"`,|;&>)])"
    r"|/\.ssh/(?:id_[A-Za-z0-9_.-]+|authorized_keys)(?<!\.pub)(?=$|[\s'\"`,|;&>)]))",
    re.IGNORECASE,
)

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
    r"\A\s*(?:that'?s\s+a\s+(?:great|fantastic|wonderful|really\s+good|excellent)\s+"
    r"(?:point|question|observation|call|catch)"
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
    r"^\s*(?:(?:\S*python[0-9.]*|py\s+-3)\s+)?(?:\S*[/\\])?(?:audit_log\.py\s+(?:query|summary|verify|changelog|record-adr|epistemic|tokens|harness-audit|index|search|friction|cockpit|mcp-pins)|"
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
_LOW_TIER_WORD_RE = re.compile(r"(?:^|[-_./])low(?:$|[-_./])")
_CLAUDE_VERSIONED_RE = re.compile(r"^claude-(?:opus|sonnet)-\d")

_ALPHA_WORD4_RE = re.compile(r"[A-Za-z]{4,}")
_LEXICAL_SUFFIXES = ("ically", "istic", "ation", "ment", "ness", "atic", "ing", "ies", "ied", "ly", "ed", "es", "ic", "s", "e", "y")
_TIER1_ANCHOR_GROUPS: tuple[tuple[str, ...], ...] = (
    ("delv",), ("synerg",), ("multifacet",), ("overarch",), ("leverag",), ("testament",), ("tapestr",),
    ("hygien",), ("unpack",), ("doubl", "click"), ("needl",), ("connectiv", "tissu"), ("north", "star"),
)


def _normalize_lexical_stem(word: str) -> str:
    """Strip common English inflectional/derivational suffixes for user-echo matching."""
    w = word.lower()
    for suf in _LEXICAL_SUFFIXES:
        if w.endswith(suf) and (len(w) - len(suf)) >= 4:
            if suf == "s" and w.endswith(("ss", "us")):
                continue
            if suf == "ment" and w == "testament":
                continue
            return w[: -len(suf)]
    return w


def _build_exempt_stems(exempt_tokens: set[str] | frozenset[str] | None) -> frozenset[str]:
    if not exempt_tokens:
        return frozenset()
    return frozenset(_normalize_lexical_stem(tok) for tok in exempt_tokens if len(tok) >= 4)


def _is_tier1_match_exempt(match_text: str, exempt_stems: frozenset[str]) -> bool:
    if not exempt_stems:
        return False
    match_stems = {_normalize_lexical_stem(w) for w in _ALPHA_WORD4_RE.findall(match_text)}
    for group in _TIER1_ANCHOR_GROUPS:
        if all(stem in match_stems for stem in group):
            return all(stem in exempt_stems for stem in group)
    return False


def _is_soft_buzzword_exempt(match_text: str, exempt_stems: frozenset[str]) -> bool:
    if not exempt_stems:
        return False
    words = _ALPHA_WORD4_RE.findall(match_text)
    return bool(words) and all(_normalize_lexical_stem(w) in exempt_stems for w in words)


def _strip_markdown_code(text: str) -> str:
    """Strip fenced code blocks and inline code spans before scanning Markdown prose."""
    cleaned = MD_FENCE_BLOCK_RE.sub(" ", text or "")
    return MD_INLINE_CODE_RE.sub(" ", cleaned)


def _collect_tier2_slop_hits(
    prose: str, exempt_stems: frozenset[str] = frozenset()
) -> list[str]:
    hits: list[str] = []
    for rx in (DENSITY_PARTICIPIAL_TAIL_RE, DENSITY_PUFFERY_COPULA_RE, DENSITY_DIDACTIC_PROCEDURAL_RE):
        hits.extend(m.group(0).strip() for m in rx.finditer(prose))
    soft_prose = ROBUST_TECH_EXEMPT_RE.sub(" ", prose)
    for m in DENSITY_SOFT_BUZZWORD_RE.finditer(soft_prose):
        hit = m.group(0).strip()
        if not _is_soft_buzzword_exempt(hit, exempt_stems):
            hits.append(hit)
    return hits


def lint_markdown_slop(
    target_path: str,
    text: str,
    *,
    exempt_tokens: set[str] | frozenset[str] | None = None,
    workspace_root: str | None = None,
    voice_policy: dict[str, Any] | None = None,
) -> str | None:
    norm_target = target_path.replace("\\", "/")
    if not norm_target.lower().endswith(".md") or os.path.basename(norm_target) == "human-voice.md" or norm_target.endswith("/rules/AGENTS.md"):
        return None
    prose = _strip_markdown_code(text)
    # Layer 1: Core Integrity checks are always enforced regardless of voice_profile or path exemptions.
    if PSEUDO_WEIGHT_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected. "
            "Enforce invariants in Python hooks or state plain imperative rules."
        )
    if AI_DISCLAIMER_HARD_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): AI self-identification or knowledge-cutoff disclaimer detected. "
            "State facts or limits directly."
        )
    if os.path.basename(norm_target) == "company-style.md":
        return None
    # Layer 2: Configurable prose-style checks (strict, core_only, company_override, or exempt paths).
    vflags = (
        effective_voice_flags(target_path, workspace_root, voice_policy)
        if (workspace_root is not None or voice_policy is not None)
        else {
            "check_prose_style": True,
            "allow_em_dash": False,
            "allow_contrast_frames": False,
            "allow_tier1_slop": False,
            "allow_soft_buzzwords": False,
        }
    )
    if not vflags["check_prose_style"]:
        return None
    if not vflags["allow_em_dash"] and ("\u2014" in prose or "\u2013" in prose):
        return (
            "Anti-Slop Gate (human-voice.md): Em dash or en dash detected. "
            "Use commas, periods, colons, or parentheses instead."
        )
    if not vflags["allow_contrast_frames"] and CONTRAST_FRAME_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected. "
            "Skip the negation and state what the thing actually is."
        )
    exempt_stems = _build_exempt_stems(exempt_tokens)
    if not vflags["allow_tier1_slop"]:
        for match in BANNED_SLOP_TERMS_RE.finditer(prose):
            if not _is_tier1_match_exempt(match.group(0), exempt_stems):
                return (
                    f"Anti-Slop Gate (human-voice.md): Banned AI filler/metaphor term "
                    f"'{match.group(0)}' detected. Use plain, literal language."
                )
    if not vflags["allow_soft_buzzwords"]:
        tier2_hits = _collect_tier2_slop_hits(prose, exempt_stems=exempt_stems)
        if len(tier2_hits) >= TIER2_SLOP_MIN_HITS:
            preview = ", ".join(repr(h) for h in tier2_hits[:5])
            return (
                f"Anti-Slop Gate (human-voice.md): High density of Wikipedia AI-style phrases "
                f"or soft buzzwords ({len(tier2_hits)} hits: {preview}). Rewrite directly in plain prose."
            )
    return None


def _count_markdown_slop_hits(
    text: str,
    *,
    target_path: str = "",
    workspace_root: str | None = None,
    voice_policy: dict[str, Any] | None = None,
) -> int:
    prose = _strip_markdown_code(text)
    core_hits = len(PSEUDO_WEIGHT_RE.findall(prose)) + len(AI_DISCLAIMER_HARD_RE.findall(prose))
    if workspace_root is not None or voice_policy is not None:
        vflags = effective_voice_flags(target_path, workspace_root, voice_policy)
        if not vflags["check_prose_style"]:
            return core_hits
    else:
        vflags = {
            "allow_em_dash": False,
            "allow_contrast_frames": False,
            "allow_tier1_slop": False,
            "allow_soft_buzzwords": False,
        }
    total = core_hits
    if not vflags["allow_em_dash"]:
        total += prose.count("\u2014") + prose.count("\u2013")
    if not vflags["allow_contrast_frames"]:
        total += len(CONTRAST_FRAME_RE.findall(prose))
    if not vflags["allow_tier1_slop"]:
        total += len(BANNED_SLOP_TERMS_RE.findall(prose))
    if not vflags["allow_soft_buzzwords"]:
        tier2_hits = _collect_tier2_slop_hits(prose)
        if len(tier2_hits) >= TIER2_SLOP_MIN_HITS:
            total += len(tier2_hits)
    return total


def bold_colon_bullet_violation(
    text: str,
    max_ratio: float = 0.25,
    *,
    target_path: str = "",
    workspace_root: str | None = None,
    voice_policy: dict[str, Any] | None = None,
) -> str | None:
    """Reject Markdown documents where more than 25% of bullet lines begin with `- **Label:**`."""
    if workspace_root is not None or voice_policy is not None:
        vflags = effective_voice_flags(target_path, workspace_root, voice_policy)
        if not vflags["check_prose_style"] or vflags["allow_bold_colon_bullets"]:
            return None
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
