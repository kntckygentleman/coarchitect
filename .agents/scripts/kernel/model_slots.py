"""Model registry loader, slot classifier, model label formatter, and gate ID helper."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from typing import Any

from .patterns import _CLAUDE_VERSIONED_RE, _LOW_TIER_WORD_RE


def _constants_mod() -> Any:
    from . import constants

    return constants


def _load_model_registry(workspace_root: str | None = None) -> dict[str, Any]:
    c = _constants_mod()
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
    return c._DEFAULT_MODEL_REGISTRY


def _is_banned_model(model_id: str, registry: dict[str, Any]) -> bool:
    cleaned = str(model_id or "").strip().lower()
    if cleaned.startswith("models/"):
        cleaned = cleaned[len("models/") :]
    if not cleaned:
        return False
    patterns = registry.get("banned_legacy_patterns") or ()
    return any(fnmatch.fnmatchcase(cleaned, str(pat).strip().lower()) for pat in patterns if pat)


def _resolve_slot_model(slot_name: str, registry: dict[str, Any]) -> str:
    c = _constants_mod()
    spec = (registry.get("slots") or {}).get(slot_name) or {}
    if spec.get("default"):
        return str(spec["default"]).strip()
    fallback_spec = (c._DEFAULT_MODEL_REGISTRY.get("slots") or {}).get(slot_name) or {}
    if fallback_spec.get("default"):
        return str(fallback_spec["default"]).strip()
    raise KeyError(f"Unknown model slot: {slot_name!r}")


def _format_subagent_model_label(model_id: str) -> str:
    """Convert a registry slug (e.g. 'gemini-helium-low') into the invoke_subagent Model enum label."""
    parts = [p for p in str(model_id or "").strip().lower().split("-") if p]
    if len(parts) >= 4 and parts[0] == "gemini" and parts[1] == "4":
        parts = [parts[0], *parts[2:]]
    if len(parts) >= 3 and parts[-1] in ("low", "medium", "high", "xhigh"):
        tier = "XHigh" if parts[-1] == "xhigh" else parts[-1].capitalize()
        name = " ".join(p.capitalize() for p in parts[:-1])
        return f"{name} ({tier})"
    return " ".join(p.capitalize() for p in parts) if parts else "inherit"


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
    if _CLAUDE_VERSIONED_RE.match(norm):
        return "slot_qc_independent"
    if "orchestrator" in norm and "argon" not in norm:
        if "neon" in norm:
            return "slot_2_engineer"
        if "carbon" in norm:
            return "slot_3_architect"
    is_low_tier = bool(_LOW_TIER_WORD_RE.search(norm))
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
