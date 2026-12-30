"""Two-layer writing policy loader separating Core Integrity from configurable company style."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any

VALID_VOICE_PROFILES: tuple[str, ...] = ("strict", "core_only", "company_override")
COMPANY_STYLE_REL_PATH = ".agents/rules/company-style.md"

_DIRECTIVE_ALIASES: dict[str, str] = {
    "allow_em_dash": "allow_em_dash",
    "allow_dashes": "allow_em_dash",
    "allow_uncontracted": "allow_uncontracted",
    "allow_formal_phrasing": "allow_uncontracted",
    "allow_contrast_frames": "allow_contrast_frames",
    "allow_tier1_slop": "allow_tier1_slop",
    "allow_soft_buzzwords": "allow_soft_buzzwords",
    "allow_tier2_buzzwords": "allow_soft_buzzwords",
    "allow_bold_colon_bullets": "allow_bold_colon_bullets",
    "allow_backtick_density": "allow_backtick_density",
    "allow_all_prose_style": "allow_all_prose_style",
}

_DIRECTIVE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*)?([a-z][a-z0-9_]+)(?:\*\*)?\s*:\s*(true|false|yes|no|on|off)\b",
    re.IGNORECASE,
)
_EXEMPT_INLINE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*)?exempt_paths(?:\*\*)?\s*:\s*(.*)$",
    re.IGNORECASE,
)
_BULLET_PATH_RE = re.compile(r"^\s*[-*]\s+`?([^`\s][^`]*)`?\s*$")
_PLAIN_EM_DASH_ALLOW_RE = re.compile(
    r"\b(?:allow(?:s|ed|ing)?|use|permit(?:s|ted|ting)?)\s+(?:em|en)(?:\s+or\s+(?:em|en))?\s*[- ]?dash(?:es)?\b"
    r"|\bem\s*[- ]?dash(?:es)?\s+(?:are|is)\s+(?:allowed|permitted|required|standard)\b",
    re.IGNORECASE,
)
_PLAIN_UNCONTRACTED_ALLOW_RE = re.compile(
    r"\b(?:formal\s+uncontracted|uncontracted\s+phrasing|avoid\s+contractions|"
    r"no\s+contractions|do\s+not\s+use\s+contractions|formal\s+phrasing)\b",
    re.IGNORECASE,
)
_TRUE_VALUES = frozenset({"true", "yes", "on"})


def _clean_path_pattern(raw: str) -> str:
    pat = raw.strip().strip("`'\"").replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    return pat.lstrip("/")


def parse_company_style_overrides(text: str) -> dict[str, Any]:
    """Parse explicit directives, exempt paths, and plain-English style overrides from company-style.md."""
    directives: dict[str, bool] = {}
    exempt_paths: list[str] = []
    in_exempt_list = False

    for line in (text or "").splitlines():
        m_dir = _DIRECTIVE_RE.match(line)
        if m_dir:
            key_low = m_dir.group(1).strip().lower()
            canon = _DIRECTIVE_ALIASES.get(key_low)
            if canon is not None:
                directives[canon] = m_dir.group(2).strip().lower() in _TRUE_VALUES
                in_exempt_list = False
                continue

        m_ex = _EXEMPT_INLINE_RE.match(line)
        if m_ex:
            rest = m_ex.group(1).strip()
            if rest and not rest.startswith("#"):
                for part in re.split(r"[,;]+", rest):
                    cleaned = _clean_path_pattern(part)
                    if cleaned and cleaned not in exempt_paths:
                        exempt_paths.append(cleaned)
                in_exempt_list = False
            else:
                in_exempt_list = True
            continue

        if in_exempt_list:
            m_bul = _BULLET_PATH_RE.match(line)
            if m_bul:
                cleaned = _clean_path_pattern(m_bul.group(1))
                if cleaned and cleaned not in exempt_paths:
                    exempt_paths.append(cleaned)
                continue
            if line.strip():
                in_exempt_list = False

    if "allow_em_dash" not in directives and _PLAIN_EM_DASH_ALLOW_RE.search(text or ""):
        directives["allow_em_dash"] = True
    if "allow_uncontracted" not in directives and _PLAIN_UNCONTRACTED_ALLOW_RE.search(text or ""):
        directives["allow_uncontracted"] = True

    return {
        "directives": directives,
        "exempt_paths": tuple(exempt_paths),
    }


def _dedupe_patterns(items: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in items:
        cleaned = _clean_path_pattern(raw)
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return tuple(out)


def load_voice_policy(workspace_root: str | None) -> dict[str, Any]:
    """Load voice_profile, voice_exempt_paths, and optional company-style.md overrides."""
    ws_str = str(workspace_root or "").strip()
    cfg_profile = ""
    cfg_exempts: list[str] = []
    company_style_present = False
    parsed_style: dict[str, Any] = {"directives": {}, "exempt_paths": ()}

    if ws_str:
        cfg_p = Path(ws_str) / "state" / "workspace_config.json"
        if cfg_p.is_file():
            try:
                cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
                if isinstance(cfg, dict):
                    raw_prof = str(cfg.get("voice_profile") or "").strip().lower()
                    if raw_prof in VALID_VOICE_PROFILES:
                        cfg_profile = raw_prof
                    raw_ex = cfg.get("voice_exempt_paths")
                    if isinstance(raw_ex, list):
                        cfg_exempts = [str(x) for x in raw_ex if isinstance(x, str) and x.strip()]
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        style_p = Path(ws_str) / COMPANY_STYLE_REL_PATH
        if style_p.is_file():
            try:
                style_text = style_p.read_text(encoding="utf-8", errors="replace")
                company_style_present = True
                parsed_style = parse_company_style_overrides(style_text)
            except OSError:
                pass

    if cfg_profile:
        voice_profile = cfg_profile
    elif company_style_present:
        voice_profile = "company_override"
    else:
        voice_profile = "strict"

    overrides: dict[str, bool] = {}
    if voice_profile == "company_override" and company_style_present:
        overrides = {
            "allow_em_dash": True,
            "allow_uncontracted": True,
            "allow_bold_colon_bullets": True,
            "allow_contrast_frames": False,
            "allow_tier1_slop": False,
            "allow_soft_buzzwords": False,
            "allow_backtick_density": False,
            "allow_all_prose_style": False,
        }
        for key, val in (parsed_style.get("directives") or {}).items():
            overrides[key] = bool(val)

    merged_exempts = _dedupe_patterns(list(cfg_exempts) + list(parsed_style.get("exempt_paths") or ()))
    return {
        "voice_profile": voice_profile,
        "company_style_present": company_style_present,
        "exempt_paths": merged_exempts,
        "overrides": overrides,
    }


def _normalize_target_rel(target_path: str, workspace_root: str | None) -> str:
    raw = str(target_path or "").strip()
    if not raw:
        return ""
    norm_raw = raw.replace("\\", "/")
    is_abs = os.path.isabs(raw) or norm_raw.startswith("/") or bool(re.match(r"^[A-Za-z]:/", norm_raw))
    if workspace_root:
        try:
            ws_real = os.path.realpath(workspace_root)
            cand = raw if is_abs else os.path.join(ws_real, raw)
            rel = os.path.relpath(os.path.realpath(cand), ws_real).replace("\\", "/")
            if rel in ("", ".", "..") or rel.startswith("../"):
                return ""
            return _clean_path_pattern(rel)
        except ValueError:
            return ""
    if is_abs:
        return ""
    cleaned = _clean_path_pattern(norm_raw)
    if cleaned in ("", ".", "..") or cleaned.startswith("../"):
        return ""
    return cleaned


def _anchored_posix_glob_match(rel: str, pat: str) -> bool:
    """Compile a workspace-root-anchored POSIX glob (* stays inside one directory segment)."""
    i = 0
    n = len(pat)
    parts: list[str] = ["^"]
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                i += 2
                if i < n and pat[i] == "/":
                    parts.append("(?:.+/)?")
                    i += 1
                else:
                    parts.append(".*")
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return bool(re.match("".join(parts), rel))


def is_path_voice_exempt(
    target_path: str,
    workspace_root: str | None,
    exempt_paths: tuple[str, ...] | list[str],
) -> bool:
    """Return True when target_path matches any workspace-anchored prose-style exemption glob."""
    if not exempt_paths:
        return False
    rel = _normalize_target_rel(target_path, workspace_root)
    if not rel:
        return False
    for raw_pat in exempt_paths:
        pat = _clean_path_pattern(raw_pat)
        if not pat:
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if not prefix or rel == prefix or rel.startswith(prefix + "/"):
                return True
        elif _anchored_posix_glob_match(rel, pat):
            return True
    return False


def effective_voice_flags(
    target_path: str,
    workspace_root: str | None,
    policy: dict[str, Any] | None = None,
) -> dict[str, bool]:
    """Return Layer 2 prose-style flags; Core Integrity checks stay always on elsewhere."""
    pol = policy if policy is not None else load_voice_policy(workspace_root)
    exempt_paths = pol.get("exempt_paths") or ()
    path_exempt = is_path_voice_exempt(target_path, workspace_root, exempt_paths)
    profile = str(pol.get("voice_profile") or "strict")

    if profile == "core_only" or path_exempt:
        return {
            "check_prose_style": False,
            "allow_em_dash": True,
            "allow_uncontracted": True,
            "allow_contrast_frames": True,
            "allow_tier1_slop": True,
            "allow_soft_buzzwords": True,
            "allow_bold_colon_bullets": True,
            "allow_backtick_density": True,
            "path_exempt": path_exempt,
        }

    if profile == "company_override" and bool(pol.get("company_style_present")):
        ov = pol.get("overrides") or {}
        all_off = bool(ov.get("allow_all_prose_style"))
        return {
            "check_prose_style": not all_off,
            "allow_em_dash": all_off or bool(ov.get("allow_em_dash")),
            "allow_uncontracted": all_off or bool(ov.get("allow_uncontracted")),
            "allow_contrast_frames": all_off or bool(ov.get("allow_contrast_frames")),
            "allow_tier1_slop": all_off or bool(ov.get("allow_tier1_slop")),
            "allow_soft_buzzwords": all_off or bool(ov.get("allow_soft_buzzwords")),
            "allow_bold_colon_bullets": all_off or bool(ov.get("allow_bold_colon_bullets")),
            "allow_backtick_density": all_off or bool(ov.get("allow_backtick_density")),
            "path_exempt": False,
        }

    return {
        "check_prose_style": True,
        "allow_em_dash": False,
        "allow_uncontracted": False,
        "allow_contrast_frames": False,
        "allow_tier1_slop": False,
        "allow_soft_buzzwords": False,
        "allow_bold_colon_bullets": False,
        "allow_backtick_density": False,
        "path_exempt": False,
    }
