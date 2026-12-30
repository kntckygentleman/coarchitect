#!/usr/bin/env python3
"""Public cross-platform kernel facade (`core_hooks.py`, <=150L).

Re-exports the modular `.agents/scripts/kernel/` package while keeping `post_tool`,
`session_and_stop`, and `anti_wirehead` lazy so `PreToolUse` subprocess cold-start stays fast.
"""

from __future__ import annotations

import importlib
import os
import sys
from typing import Any, Callable

_CORE_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _CORE_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _CORE_SCRIPTS_DIR)

from kernel.audit_chain import (  # noqa: E402, F401
    ManifestIntegrityError, _atomic_stamp_state_cache_date, _load_epistemic_manifest, _pop_pre_hash,
    _quarantine_corrupt_tail, _read_and_heal_tail_hash, _read_tail_hash_from_file,
    _record_pre_hash, _update_epistemic_manifest, append_locked_audit_entry, compute_entry_hash,
    prune_inactive_conv_reads, prune_staged_replies, resolve_manifest_path, update_epistemic_manifest_atomic,
)
from kernel.cli import (  # noqa: E402, F401
    dispatch_hook_cli,
    handle_user_prompt_submit,
    resolve_effective_user_input,
)
from kernel.constants import (  # noqa: E402, F401
    ACCOUNTLESS_KORTEX_TOOLS, AI_DISCLAIMER_HARD_RE, ALL_WORKSPACE_NAMES, ANY_DEBUG_MODE_RE,
    APPROVAL_ID_RE, AUDIT_LOG_PATH, BANNED_LEGACY_SUBAGENT_MODELS, BANNED_SLOP_TERMS_RE,
    BENIGN_REDIRECT_RE, BOLD_COLON_BULLET_RE, BUILTIN_MEDIA_SUBAGENT_TYPES, BULLET_LINE_RE,
    CALENDAR_ARG_RE, COMPOUND_SHELL_OP_RE, CONTRAST_FRAME_RE, DANGLING_REPLY_TTL_SECONDS,
    DEFAULT_KORTEX_ACCOUNT, DENSITY_DIDACTIC_PROCEDURAL_RE, DENSITY_PARTICIPIAL_TAIL_RE,
    DENSITY_PUFFERY_COPULA_RE, DENSITY_SOFT_BUZZWORD_RE, ECOSYSTEM_REGISTRY_UUIDS, ECOSYSTEM_ROOT,
    EMAIL_REDACT_RE, EPISTEMIC_CLEAR_CMD_RE, EPISTEMIC_CLEAR_FLAG_RE, EXFIL_AND_SLOPSQUAT_CMD_RE, EXOGENOUS_LOOKUP_TOOLS,
    FENCE_BLOCK_RE, GCAL_MUTATE_RE, GDRIVE_MUTATE_RE, GENESIS_HASH, GMAIL_MUTATE_RE,
    GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE, HIDDEN_UNICODE_RE, HOST_CONFIG_LOCKED_REL_PATHS,
    HUMAN_ESCALATION_SUPPRESSION_RE, INBOUND_INJECTION_UNICODE_RE, ISO_DATETIME_RE, KORTEX_BULK_SUPPORTED_TOOLS, KORTEX_MUTATION_TOOLS, KORTEX_OCC_TOOLS,
    KORTEX_UUID_LABELS, LOCAL_TZ_NAME, MANDATORY_PROTECTED_REL_PATHS, MAX_AUDIT_LOG_BYTES, MAX_BAK_SEGMENTS, MAX_EXTERNAL_LOOKUPS,
    MAX_SECURITY_INCIDENTS, MD_FENCE_BLOCK_RE, MD_INLINE_CODE_RE, MECHANICAL_CHECK_ROLE_RE,
    MECHANICAL_CHECK_TAG_RE, OPERATOR_INHERIT_AUTH_RE, PHONE_REDACT_RE, PSEUDO_WEIGHT_RE,
    QUICK_ADD_REDACT_RE, REQUIRED_PERSONA_MARKERS, ROBUST_TECH_EXEMPT_RE, SECRET_FLAG_REDACT_RE,
    SELF_OBSERVER_ANCHORED_RE, SHELL_SECRET_FILE_RE, SMS_AFFIRMATIVE_CONFIRM_RE,
    SMS_NEGATIVE_CONFIRM_RE, SPOKEN_BACKTICK_LIMITS, SPOKEN_MACHINE_PSYCH_RE, SPOKEN_OVEREXPLAIN_TAKEAWAY_RE,
    SPOKEN_SERVILE_CLOSER_RE, SPOKEN_SOMMELIER_MENU_RE, SPOKEN_STAGE_DIRECTION_RE,
    SPOKEN_SYCOPHANTIC_OPENER_RE, SPOKEN_USER_OPTIONS_ASK_RE, STANDALONE_WORKSPACE_NAMES,
    STIFF_UNCONTRACTED_RE, STORED_INJECTION_RE, SUBAGENT_INHERIT_TAG_RE,
    SUBSTANTIVE_DATE_STAMP_DELTA_BYTES, TIER2_SLOP_MIN_HITS, TIER_1_SPEC_DOMAINS,
    TIER_2_PRACTITIONER_DOMAINS, UNPROMPTED_TYPOLOGY_JARGON_RE, UNTRUSTED_INBOX_ID,
    USER_TYPOLOGY_TOPIC_RE, USER_VOICE_META_RE, UUID_EXTRACT_RE, VALID_SEAT_IDENTITY_RE,
    VALID_SUBAGENT_MODELS, VAULT_SOURCE_SPECS, WORKER_SUBAGENT_TYPES, WORKSPACE_ROOT,
    _DEFAULT_MODEL_REGISTRY, _GMAIL_CMD_HEAD, _META_BLOCK_RE, _USER_TAG_RE, _all_allowed_models,
    _classify_model_slot, _extract_gate_id, _format_subagent_model_label, _is_banned_model, _load_model_registry,
    _load_policy_json, _path_is_within, _resolve_ecosystem_root, _resolve_slot_model, exclusive_file_lock,
    now_local, resolve_local_tz, resolve_workspace_root,
)
from kernel.pre_tool import evaluate_base_pre_tool_use  # noqa: E402, F401
from kernel.voice_policy import (  # noqa: E402, F401
    VALID_VOICE_PROFILES,
    effective_voice_flags,
    is_path_voice_exempt,
    load_voice_policy,
)
from kernel.security_and_locks import (  # noqa: E402, F401
    _check_secret_path, _classify_command, _classify_exogenous_lookup, _classify_file_target,
    _count_markdown_slop_hits, _extract_file_mutation_text, _gcal_reads_partner_or_shared,
    _gcal_targets_shared_calendar, _host_matches_domain_list, _is_pure_self_observer_command,
    _is_staged_reply_active, _load_registered_state_caps, _record_manifest_user_input_sha,
    _redact_command, _resolve_rel_for_anti_wirehead, _shell_targets_locked_path,
    _strip_markdown_code, _user_input_authorizes_command, _user_input_confirms_single_staged_sms,
    apply_kortex_defaults, bold_colon_bullet_violation, file_sha256_and_size, git_head_short,
    lint_inbound_response_payload, lint_markdown_slop, lint_security_payload, normalize_hook_payload, normalize_kortex_bulk_ops,
    should_check_stored_injection, simulate_edit_file,
)


def _lazy_fn(mod_name: str, fn_name: str) -> Callable[..., Any]:
    target_fn: Callable[..., Any] | None = None

    def _proxy(*args: Any, **kwargs: Any) -> Any:
        nonlocal target_fn
        if target_fn is None:
            mod = importlib.import_module(mod_name)
            target_fn = getattr(mod, fn_name)
            if globals().get(fn_name) is _proxy:
                globals()[fn_name] = target_fn
        return target_fn(*args, **kwargs)

    _proxy.__name__ = fn_name
    return _proxy


_inspect_response_for_injection = _lazy_fn("kernel.post_tool", "_inspect_response_for_injection")
handle_post_tool_use = _lazy_fn("kernel.post_tool", "handle_post_tool_use")
check_session_start_anomalies = _lazy_fn("kernel.session_and_stop", "check_session_start_anomalies")
audit_state_files = _lazy_fn("kernel.session_and_stop", "audit_state_files")
_normalize_stop_user_text = _lazy_fn("kernel.session_and_stop", "_normalize_stop_user_text")
_extract_claude_step_text = _lazy_fn("kernel.session_and_stop", "_extract_claude_step_text")
_read_stop_transcript_steps = _lazy_fn("kernel.session_and_stop", "_read_stop_transcript_steps")
check_spoken_backtick_density = _lazy_fn("kernel.session_and_stop", "check_spoken_backtick_density")
check_voice_anchor_parrot = _lazy_fn("kernel.session_and_stop", "check_voice_anchor_parrot")
record_passive_voice_audit = _lazy_fn("kernel.session_and_stop", "record_passive_voice_audit")
evaluate_operational_stop = _lazy_fn("kernel.session_and_stop", "evaluate_operational_stop")
evaluate_unverified_code_edit_stop_backstop = _lazy_fn("kernel.session_and_stop", "evaluate_unverified_code_edit_stop_backstop")
evaluate_pre_invocation_jit = _lazy_fn("kernel.pre_invocation", "evaluate_pre_invocation_jit")

check_test_edit_ratchet = _lazy_fn("anti_wirehead", "check_test_edit_ratchet")
is_production_code_path = _lazy_fn("anti_wirehead", "is_production_code_path")
is_test_file_path = _lazy_fn("anti_wirehead", "is_test_file_path")
lint_production_backdoors = _lazy_fn("anti_wirehead", "lint_production_backdoors")
lint_test_source = _lazy_fn("anti_wirehead", "lint_test_source")
shell_mutates_or_deletes_test_files = _lazy_fn("anti_wirehead", "shell_mutates_or_deletes_test_files")

_LAZY_SUBMODULES = ("kernel.post_tool", "kernel.session_and_stop", "kernel.pre_invocation", "anti_wirehead")


def __getattr__(name: str) -> Any:
    if name.startswith("__") and name.endswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    for mod_name in _LAZY_SUBMODULES:
        mod = importlib.import_module(mod_name)
        if hasattr(mod, name):
            val = getattr(mod, name)
            globals()[name] = val
            return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
