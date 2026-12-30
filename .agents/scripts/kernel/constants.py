"""Declarative policy loader, cross-platform locks, timezone helpers, and re-exports."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone, tzinfo
import json
import os
from pathlib import Path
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

from .model_slots import (  # noqa: F401
    _all_allowed_models, _classify_model_slot, _extract_gate_id,
    _format_subagent_model_label, _is_banned_model, _load_model_registry, _resolve_slot_model,
    evaluate_swarm_and_subagent_slot_gate,
)
from .patterns import (  # noqa: F401
    AI_DISCLAIMER_HARD_RE, ANY_DEBUG_MODE_RE, APPROVAL_ID_RE, APPROVAL_ID_TOKEN_PAT,
    BANNED_SLOP_TERMS_RE, BENIGN_REDIRECT_RE, BOLD_COLON_BULLET_RE, BULLET_LINE_RE,
    CALENDAR_ARG_RE, COMPOUND_SHELL_OP_RE, CONTRAST_FRAME_RE,
    DENSITY_DIDACTIC_PROCEDURAL_RE, DENSITY_PARTICIPIAL_TAIL_RE, DENSITY_PUFFERY_COPULA_RE,
    DENSITY_SOFT_BUZZWORD_RE, EMAIL_REDACT_RE, EPISTEMIC_CLEAR_CMD_RE, EPISTEMIC_CLEAR_FLAG_RE,
    EXFIL_AND_SLOPSQUAT_CMD_RE, FENCE_BLOCK_RE, GCAL_MUTATE_RE, GDRIVE_MUTATE_RE,
    GMAIL_MUTATE_RE, GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE, HIDDEN_UNICODE_RE,
    HUMAN_ESCALATION_SUPPRESSION_RE, INBOUND_INJECTION_UNICODE_RE, ISO_DATETIME_RE, MD_FENCE_BLOCK_RE, MD_INLINE_CODE_RE,
    MECHANICAL_CHECK_ROLE_RE, MECHANICAL_CHECK_TAG_RE, OPERATOR_INHERIT_AUTH_RE,
    PHONE_REDACT_RE, PSEUDO_WEIGHT_RE, QUICK_ADD_REDACT_RE, ROBUST_TECH_EXEMPT_RE,
    SECRET_FLAG_REDACT_RE, SELF_OBSERVER_ANCHORED_RE, SHELL_SECRET_FILE_RE,
    SMS_AFFIRMATIVE_CONFIRM_RE, SMS_NEGATIVE_CONFIRM_RE, SPOKEN_MACHINE_PSYCH_RE,
    SPOKEN_OVEREXPLAIN_TAKEAWAY_RE, SPOKEN_SERVILE_CLOSER_RE, SPOKEN_SOMMELIER_MENU_RE,
    SPOKEN_STAGE_DIRECTION_RE, SPOKEN_SYCOPHANTIC_OPENER_RE, SPOKEN_USER_OPTIONS_ASK_RE,
    STIFF_UNCONTRACTED_RE, STORED_INJECTION_RE, SUBAGENT_INHERIT_TAG_RE,
    TIER2_SLOP_MIN_HITS, UNPROMPTED_TYPOLOGY_JARGON_RE, USER_TYPOLOGY_TOPIC_RE,
    USER_VOICE_META_RE, UUID_EXTRACT_RE, VALID_SEAT_IDENTITY_RE,
    _CLAUDE_VERSIONED_RE, _GMAIL_CMD_HEAD, _LOW_TIER_WORD_RE, _META_BLOCK_RE, _USER_TAG_RE,
)

_POLICY_DIR = Path(__file__).resolve().parent / "policy"


def _load_policy_json(filename: str) -> dict[str, Any]:
    path = _POLICY_DIR / filename
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Policy file {filename!r} must decode to a JSON object")
    return data


_SECURITY = _load_policy_json("security_and_tools.json")

GENESIS_HASH = "0" * 64
DANGLING_REPLY_TTL_SECONDS: int = int(_SECURITY["dangling_reply_ttl_seconds"])
MAX_EXTERNAL_LOOKUPS: int = int(_SECURITY["max_external_lookups"])
MAX_SECURITY_INCIDENTS: int = int(_SECURITY["max_security_incidents"])
SUBSTANTIVE_DATE_STAMP_DELTA_BYTES: int = int(_SECURITY["substantive_date_stamp_delta_bytes"])
MAX_AUDIT_LOG_BYTES = int(os.environ.get("COARCHITECT_MAX_AUDIT_BYTES", str(10 * 1024 * 1024)))
MAX_BAK_SEGMENTS = int(os.environ.get("COARCHITECT_MAX_BAK_SEGMENTS", "5"))

LOCAL_TZ_NAME = os.environ.get("COARCHITECT_TIMEZONE") or "UTC"
UNTRUSTED_INBOX_ID = os.environ.get("ANTIGRAVITY_UNTRUSTED_INBOX_ID", "00_untrusted_inbox_folder")
DEFAULT_KORTEX_ACCOUNT = os.environ.get("KORTEX_DEFAULT_ACCOUNT", "operator@example.com")

ACCOUNTLESS_KORTEX_TOOLS: set[str] = set(_SECURITY["accountless_kortex_tools"])
KORTEX_BULK_SUPPORTED_TOOLS: set[str] = set(_SECURITY["kortex_bulk_supported_tools"])
KORTEX_OCC_TOOLS: tuple[str, ...] = tuple(_SECURITY["kortex_occ_tools"])
KORTEX_MUTATION_TOOLS: set[str] = set(_SECURITY["kortex_mutation_tools"])
HOST_CONFIG_LOCKED_REL_PATHS: tuple[str, ...] = tuple(_SECURITY["host_config_locked_rel_paths"])
MANDATORY_PROTECTED_REL_PATHS: tuple[str, ...] = (
    "state/epistemic_manifest.json",
    "state/epistemic_manifest.json.lock",
    ".claude/settings.json",
    ".claude/settings.local.json",
    "CLAUDE.local.md",
)
EXOGENOUS_LOOKUP_TOOLS: set[str] = set(_SECURITY["exogenous_lookup_tools"])
TIER_1_SPEC_DOMAINS: tuple[str, ...] = tuple(_SECURITY["tier_1_spec_domains"])
TIER_2_PRACTITIONER_DOMAINS: tuple[str, ...] = tuple(_SECURITY["tier_2_practitioner_domains"])
VALID_SUBAGENT_MODELS: tuple[str, ...] = tuple(_SECURITY["valid_subagent_models"])
BANNED_LEGACY_SUBAGENT_MODELS: tuple[str, ...] = tuple(_SECURITY["banned_legacy_subagent_models"])
BUILTIN_MEDIA_SUBAGENT_TYPES: tuple[str, ...] = tuple(_SECURITY["builtin_media_subagent_types"])
WORKER_SUBAGENT_TYPES: tuple[str, ...] = tuple(_SECURITY["worker_subagent_types"])
_DEFAULT_MODEL_REGISTRY: dict[str, Any] = _SECURITY["default_model_registry"]

SPOKEN_BACKTICK_LIMITS: tuple[int, float, int] = (6, 0.07, 12)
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
        import random

        fd = file_obj.fileno()
        locked = False
        last_exc: OSError | None = None
        for attempt in range(40):
            try:
                file_obj.seek(0)
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                locked = True
                break
            except OSError as exc:
                last_exc = exc
                time.sleep(min(0.15, 0.02 * (1.0 + attempt * 0.25)) + random.uniform(0.0, 0.03))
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
