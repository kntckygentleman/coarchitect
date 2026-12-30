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


def evaluate_swarm_and_subagent_slot_gate(
    tool_name: str,
    args: dict[str, Any],
    payload: dict[str, Any],
    *,
    workspace_root: str,
    in_debug_mode: bool,
    any_debug_mode_re: re.Pattern[str],
    banned_legacy: tuple[str, ...] | frozenset[str] | set[str],
    valid_sub_models: tuple[str, ...] | frozenset[str] | set[str],
    builtin_media_types: tuple[str, ...] | frozenset[str] | set[str],
    is_banned_fn: Any = None,
) -> tuple[dict[str, Any] | None, bool]:
    """Validate swarm and invoke_subagent model tiering and debug-header escalation.

    Returns (decision_dict_or_None, should_sync_child_taint).
    """
    banned_check = is_banned_fn if callable(is_banned_fn) else _is_banned_model

    if tool_name == "swarm":
        sw_action = str(args.get("action") or "").strip().lower()
        sw_brief_raw = str(args.get("brief") or "")
        sw_name_raw = str(args.get("name") or "")
        if (any_debug_mode_re.search(sw_brief_raw) or any_debug_mode_re.search(sw_name_raw)) and not in_debug_mode:
            return (
                {
                    "decision": "deny",
                    "reason": (
                        "Subagent Privilege-Escalation Gate: 'swarm' cannot inject a "
                        "'[... Debug Mode]' header when the parent session is not in debug mode."
                    ),
                },
                False,
            )
        if sw_action in ("add", "model"):
            registry = _load_model_registry(workspace_root)
            sw_model = str(args.get("model") or "").strip().lower()
            sw_name = sw_name_raw.strip().lower()
            sw_brief = sw_brief_raw.lower()
            is_sw_worker = (
                bool(re.search(r"(?:^|[-_])(?:worker|triage|scanner|digest)(?:$|[-_])", sw_name))
                or "[round_2_diff]" in sw_brief
            )
            slot0_allowed = {
                str(m).strip().lower()
                for m in ((registry.get("slots") or {}).get("slot_0_mechanical") or {}).get("allowed") or ()
            }
            slot0_default = _resolve_slot_model("slot_0_mechanical", registry)
            allowed_set = _all_allowed_models(registry)
            if sw_model:
                if banned_check(sw_model, registry) or sw_model not in allowed_set:
                    return (
                        {
                            "decision": "deny",
                            "reason": (
                                f"Swarm Model Tiering Gate: Model {sw_model!r} is banned or not registered in "
                                "state/model_registry.json."
                            ),
                        },
                        False,
                    )
                if is_sw_worker and slot0_allowed and sw_model not in slot0_allowed:
                    return (
                        {
                            "decision": "deny",
                            "reason": (
                                f"Swarm Model Tiering Gate: Worker '{sw_name}' must use slot_0_mechanical "
                                f"('{slot0_default}'), not {sw_model!r}."
                            ),
                        },
                        False,
                    )
            elif is_sw_worker:
                parent_model = str(payload.get("modelName") or "").strip()
                if _classify_model_slot(parent_model, registry) != "slot_0_mechanical":
                    return (
                        {
                            "decision": "deny",
                            "reason": (
                                f"Swarm Model Tiering Gate: Worker '{sw_name}' omitted 'model' on non-slot_0 parent "
                                f"({parent_model or 'unset'}); pass model='{slot0_default}'."
                            ),
                        },
                        False,
                    )
        return None, False

    if tool_name == "invoke_subagent":
        sub_model_raw = str(args.get("Model") or "").strip()
        sub_model = sub_model_raw.lower()
        claude_model = str(args.get("_claude_model") or "").strip().lower()
        sub_type = str(args.get("TypeName") or "").strip().lower()
        sub_role = str(args.get("Role") or "").strip()
        sub_prompt = str(args.get("Prompt") or "").strip()
        if (any_debug_mode_re.search(sub_prompt) or any_debug_mode_re.search(sub_role)) and not in_debug_mode:
            return (
                {
                    "decision": "deny",
                    "reason": (
                        "Subagent Privilege-Escalation Gate: 'invoke_subagent' cannot inject a "
                        "'[... Debug Mode]' header when the parent session is not in debug mode."
                    ),
                },
                False,
            )
        registry = _load_model_registry(workspace_root)
        slot0_default = _resolve_slot_model("slot_0_mechanical", registry)
        if claude_model:
            if banned_check(claude_model, registry):
                return (
                    {
                        "decision": "deny",
                        "reason": (
                            f"Subagent Model Tiering Gate: Legacy model {claude_model!r} is banned; "
                            "route workers to slot_0_mechanical ('haiku') and panels to slot_1_workhorse ('sonnet')."
                        ),
                    },
                    False,
                )
            claude_norm = claude_model[len("models/") :] if claude_model.startswith("models/") else claude_model
            allowed_set = _all_allowed_models(registry)
            if claude_norm not in allowed_set:
                return (
                    {
                        "decision": "deny",
                        "reason": (
                            f"Subagent Model Tiering Gate: Model {claude_model!r} is banned or not registered "
                            "in state/model_registry.json."
                        ),
                    },
                    False,
                )
            if sub_type in ("sms-triage-worker", "comms-triage-worker") or re.search(
                r"(?:^|[-_])(?:worker|triage|scanner|digest)(?:$|[-_])", sub_type
            ):
                slot0_allowed = {
                    (s[len("models/") :] if s.startswith("models/") else s)
                    for s in (
                        str(m).strip().lower()
                        for m in ((registry.get("slots") or {}).get("slot_0_mechanical") or {}).get("allowed") or ()
                    )
                }
                if slot0_allowed and claude_norm not in slot0_allowed:
                    return (
                        {
                            "decision": "deny",
                            "reason": (
                                f"Subagent Model Tiering Gate: Worker '{sub_type}' must use slot_0_mechanical "
                                f"('{slot0_default}'), not {claude_model!r}."
                            ),
                        },
                        False,
                    )
            return None, True

        browser_flash_rewrite = sub_type == "browser" and sub_model == "flash"
        if not browser_flash_rewrite and (sub_model in banned_legacy or banned_check(sub_model, registry)):
            return (
                {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Legacy model alias {sub_model_raw!r} is banned "
                        f"(use Model='inherit' on active slot parents, or dispatch workers via swarm pinned to '{slot0_default}')."
                    ),
                },
                False,
            )
        parent_model = str(payload.get("modelName") or "").strip()
        if banned_check(parent_model, registry):
            return (
                {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Parent model {parent_model!r} matches a banned legacy pattern. "
                        "Switch to an active slot before dispatching subagents."
                    ),
                },
                False,
            )
        if sub_type == "browser" and sub_model in ("", "inherit", "flash"):
            return {"decision": "allow", "overwrite": {"Model": _format_subagent_model_label(slot0_default)}}, True
        if sub_type in builtin_media_types and sub_model in ("", "inherit"):
            return {"decision": "allow"}, True
        if sub_model not in valid_sub_models:
            return (
                {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: 'invoke_subagent' requires Model='inherit' "
                        f"(received {sub_model_raw!r}); dispatch explicit cross-tier workers via swarm pinned to '{slot0_default}'."
                    ),
                },
                False,
            )
        return None, True

    return None, False
