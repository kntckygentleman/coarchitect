"""Anti-slop linting, security payload scanning, edit simulation, payload normalization, and lock helpers."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
import re
from typing import Any
from urllib.parse import urlparse

from .constants import (
    ACCOUNTLESS_KORTEX_TOOLS, AI_DISCLAIMER_HARD_RE, APPROVAL_ID_RE, APPROVAL_ID_TOKEN_PAT, BANNED_SLOP_TERMS_RE,
    BENIGN_REDIRECT_RE, BOLD_COLON_BULLET_RE, BULLET_LINE_RE, CONTRAST_FRAME_RE,
    DANGLING_REPLY_TTL_SECONDS, DEFAULT_KORTEX_ACCOUNT, DENSITY_DIDACTIC_PROCEDURAL_RE,
    DENSITY_PARTICIPIAL_TAIL_RE, DENSITY_PUFFERY_COPULA_RE, DENSITY_SOFT_BUZZWORD_RE,
    EMAIL_REDACT_RE, FENCE_BLOCK_RE, GCAL_MUTATE_RE, GDRIVE_MUTATE_RE, GMAIL_MUTATE_RE,
    HIDDEN_UNICODE_RE, MD_FENCE_BLOCK_RE, MD_INLINE_CODE_RE, PHONE_REDACT_RE, PSEUDO_WEIGHT_RE,
    QUICK_ADD_REDACT_RE, ROBUST_TECH_EXEMPT_RE, SECRET_FLAG_REDACT_RE, SELF_OBSERVER_ANCHORED_RE,
    SMS_AFFIRMATIVE_CONFIRM_RE, SMS_NEGATIVE_CONFIRM_RE, STORED_INJECTION_RE, TIER2_SLOP_MIN_HITS,
    TIER_1_SPEC_DOMAINS, TIER_2_PRACTITIONER_DOMAINS, WORKER_SUBAGENT_TYPES, _GMAIL_CMD_HEAD,
    _path_is_within, exclusive_file_lock,
)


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
) -> str | None:
    norm_target = target_path.replace("\\", "/")
    if not norm_target.lower().endswith(".md") or os.path.basename(norm_target) == "human-voice.md" or norm_target.endswith("/rules/AGENTS.md"):
        return None
    prose = _strip_markdown_code(text)
    if "\u2014" in prose or "\u2013" in prose:
        return (
            "Anti-Slop Gate (human-voice.md): Em dash or en dash detected. "
            "Use commas, periods, colons, or parentheses instead."
        )
    if PSEUDO_WEIGHT_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): Unparsed '[WEIGHT: ...]' tag detected. "
            "Enforce invariants in Python hooks or state plain imperative rules."
        )
    if CONTRAST_FRAME_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): Negative-positive contrast frame detected. "
            "Skip the negation and state what the thing actually is."
        )
    if AI_DISCLAIMER_HARD_RE.search(prose):
        return (
            "Anti-Slop Gate (human-voice.md): AI self-identification or knowledge-cutoff disclaimer detected. "
            "State facts or limits directly."
        )
    exempt_stems = _build_exempt_stems(exempt_tokens)
    for match in BANNED_SLOP_TERMS_RE.finditer(prose):
        if not _is_tier1_match_exempt(match.group(0), exempt_stems):
            return (
                f"Anti-Slop Gate (human-voice.md): Banned AI filler/metaphor term "
                f"'{match.group(0)}' detected. Use plain, literal language."
            )
    tier2_hits = _collect_tier2_slop_hits(prose, exempt_stems=exempt_stems)
    if len(tier2_hits) >= TIER2_SLOP_MIN_HITS:
        preview = ", ".join(repr(h) for h in tier2_hits[:5])
        return (
            f"Anti-Slop Gate (human-voice.md): High density of Wikipedia AI-style phrases "
            f"or soft buzzwords ({len(tier2_hits)} hits: {preview}). Rewrite directly in plain prose."
        )
    return None


def _count_markdown_slop_hits(text: str) -> int:
    prose = _strip_markdown_code(text)
    tier2_hits = _collect_tier2_slop_hits(prose)
    tier2_penalty = len(tier2_hits) if len(tier2_hits) >= TIER2_SLOP_MIN_HITS else 0
    return (
        prose.count("\u2014") + prose.count("\u2013")
        + len(PSEUDO_WEIGHT_RE.findall(prose)) + len(CONTRAST_FRAME_RE.findall(prose))
        + len(AI_DISCLAIMER_HARD_RE.findall(prose)) + len(BANNED_SLOP_TERMS_RE.findall(prose))
        + tier2_penalty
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
    if "outbound_comms_gate.py" in low:
        if any(tok in low for tok in ("stage-reply", "stage-email", "stage-gmail")):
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


def _user_input_authorizes_command(user_input: str, token: str, case_sensitive: bool = False) -> bool:
    if not user_input or not token:
        return False
    norm = user_input.replace("\u2019", "'").replace("\u2018", "'").replace("\u2014", " - ").replace("\u2013", " - ")
    pat = rf"(?<![A-Za-z0-9_.-]){re.escape(token)}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_])"
    matches = list(re.finditer(pat, norm, 0 if case_sensitive else re.IGNORECASE))
    if not matches:
        return False
    neg_words = (
        r"(?:do\s+not|don't|dont|can't|cannot|cant|won't|wont|shouldn't|shouldnt|wouldn't|wouldnt"
        r"|couldn't|couldnt|nevermind|never\s+mind|never|not|no|nope|avoid|without|refuse|abort|skip"
        r"|keep|leave|cancel|stop|wait|hold\s+off)"
    )
    clause_split = rf"(?:[.!?](?=\s|$)|[;\n]+)|(?:,\s+|\band\s+|\bbut\s+)(?={neg_words}\b)"
    neg_re = re.compile(rf"\b{neg_words}\b", re.IGNORECASE)
    outer_us_re = re.compile(r"(?<![A-Za-z0-9_])_+|_+(?![A-Za-z0-9_])")
    sib_re = re.compile(
        rf"^(?:(?:\s*,\s*(?:(?:and|or)\s+)?|\s+(?:and|or)\s+|\s+)(?:{APPROVAL_ID_TOKEN_PAT}|ALL)\b)*",
        re.IGNORECASE,
    )
    id_list_pat = rf"{APPROVAL_ID_TOKEN_PAT}(?:(?:\s*,\s*(?:(?:and|or)\s+)?|\s+(?:and|or)\s+){APPROVAL_ID_TOKEN_PAT})*"
    preserve_clause_re = re.compile(
        rf"^(?:\s*[,.;:!?\n]\s*|\s+)(?:(?:and|or|but)\s+)?(?:please\s+)?"
        rf"(?:(?:do\s+not|don't|dont|never)\s+(?:touch|drop|drop-staged|send|delete|cancel|clear)"
        rf"|(?:skip|keep|leave)(?:\s+(?:touch|drop|drop-staged|send|delete|cancel|clear))?)\s+"
        rf"(?P<ids>{id_list_pat})(?=$|\s*(?:[,.;:!?\n)]|(?:and|or|but)\b))",
        re.IGNORECASE,
    )
    tok_up = token.upper()
    for m in matches:
        local_prefix = re.split(clause_split, norm[: m.start()], flags=re.IGNORECASE)[-1]
        if neg_re.search(outer_us_re.sub(" ", local_prefix)):
            return False
        after_raw = norm[m.end() :]
        sm = sib_re.match(after_raw)
        sib_span = sm.group(0) if sm else ""
        tail = after_raw[len(sib_span) :]
        prior_ids = {
            x.upper()
            for x in re.findall(rf"{APPROVAL_ID_TOKEN_PAT}|ALL", norm[m.start() : m.end()] + sib_span, re.IGNORECASE)
        }
        if tok_up != "ALL" and "ALL" not in prior_ids:
            while True:
                pm = preserve_clause_re.match(tail)
                if not pm:
                    break
                p_ids = {x.upper() for x in re.findall(APPROVAL_ID_TOKEN_PAT, pm.group("ids"), re.IGNORECASE)}
                rem = tail[pm.end() :]
                if (p_ids & prior_ids) or not (re.fullmatch(r"[\s.!?;\n)]*", rem) or preserve_clause_re.match(rem)):
                    break
                tail = rem
        if neg_re.search(outer_us_re.sub(" ", tail)):
            return False
    return True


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
            base_c in ("mcp_config.json", ".mcp.json", "auth.json")
            or base_c.endswith((".pem", ".key", ".p12", ".pfx"))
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
        from .audit_chain import update_epistemic_manifest_atomic

        update_epistemic_manifest_atomic(
            manifest_path, lambda d: d.__setitem__("last_user_input_sha256", user_input_sha)
        )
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
