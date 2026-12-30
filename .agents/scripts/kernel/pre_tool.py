"""Universal PreToolUse guard with lazy anti-wireheading checks, OCC, CaMeL taint, and slot tiering."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
import re
from typing import Any

from .audit_chain import (
    _load_epistemic_manifest, _record_pre_hash, _sync_child_taint_if_changed,
    append_locked_audit_entry, resolve_manifest_path, update_epistemic_manifest_atomic,
)
from .mail_connector_gate import evaluate_mail_connector_pre_tool_gate
from .outbound_gate import (
    check_audit_log_shell_locks,
    check_run_workflow_pre_tool_gate,
    evaluate_outbound_comms_pre_tool_gate,
)
from .constants import (
    ANY_DEBUG_MODE_RE, BANNED_LEGACY_SUBAGENT_MODELS, BUILTIN_MEDIA_SUBAGENT_TYPES,
    EPISTEMIC_CLEAR_FLAG_RE, EXFIL_AND_SLOPSQUAT_CMD_RE, GCAL_MUTATE_RE,
    GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE, HOST_CONFIG_LOCKED_REL_PATHS,
    HUMAN_ESCALATION_SUPPRESSION_RE, KORTEX_BULK_SUPPORTED_TOOLS, KORTEX_MUTATION_TOOLS,
    KORTEX_OCC_TOOLS, SHELL_SECRET_FILE_RE, VALID_SUBAGENT_MODELS,
    _all_allowed_models, _classify_model_slot, _format_subagent_model_label,
    _is_banned_model, _load_model_registry, _path_is_within, _resolve_slot_model,
    facade_attr, now_local,
)
from .root_intent import check_pre_tool_root_intent, record_pre_tool_denial_from_payload
from .security_and_locks import (
    _check_secret_path, _classify_file_target, _count_markdown_slop_hits,
    _extract_file_mutation_text, _gcal_targets_shared_calendar, _load_registered_state_caps,
    _resolve_rel_for_anti_wirehead, _shell_targets_locked_path, _user_input_authorizes_command,
    apply_kortex_defaults, lint_markdown_slop, lint_security_payload, normalize_hook_payload,
    normalize_kortex_bulk_ops, simulate_edit_file,
)


def _effective_taint_state(
    m_data: dict[str, Any], conv_id: str, payload: dict[str, Any]
) -> tuple[list[str], Any, bool]:
    """Return (taint_sources, taint_turn_sha, force_active), keeping ancestor/cross-turn taints active."""
    c_reads = m_data.get("conv_reads") or {}
    c_meta = c_reads.get(conv_id) or {}
    taint_list = list(c_meta.get("taint_sources") or [])
    inherited = bool(c_meta.get("taint_inherited"))
    for anc_key in ("rootConversationId", "parentConversationId"):
        anc_id = str(payload.get(anc_key) or "").strip()[:12]
        if anc_id and anc_id != conv_id:
            anc_meta = c_reads.get(anc_id) or {}
            anc_taints = anc_meta.get("taint_sources") or ()
            if "INJECTION_DETECTED_IN_RESPONSE" in anc_taints:
                inherited = True
                if "INJECTION_DETECTED_IN_RESPONSE" not in taint_list:
                    taint_list.append("INJECTION_DETECTED_IN_RESPONSE")
            if "propagated_child_taint" in anc_meta:
                for pt in anc_meta.get("propagated_child_taint") or ():
                    inherited = True
                    if pt not in taint_list:
                        taint_list.append(pt)
            else:
                for src in anc_taints:
                    inherited = True
                    if src not in taint_list:
                        taint_list.append(src)
    force_active = inherited or ("INJECTION_DETECTED_IN_RESPONSE" in taint_list)
    return taint_list, c_meta.get("taint_user_input_sha256"), force_active


def _resolve_active_taint(
    m_data: dict[str, Any], conv_id: str, payload: dict[str, Any], user_input_sha: str
) -> tuple[list[str], bool]:
    taint_list, taint_turn_sha, force_active = _effective_taint_state(m_data, conv_id, payload)
    active = taint_list if (force_active or not taint_turn_sha or taint_turn_sha == user_input_sha) else []
    has_sticky = "INJECTION_DETECTED_IN_RESPONSE" in taint_list
    return active, has_sticky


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
    res = _evaluate_base_pre_tool_use_core(
        payload,
        workspace_root=workspace_root,
        locked_paths=locked_paths,
        locked_rel_paths=locked_rel_paths,
        debug_phrase=debug_phrase,
        default_kortex_account=default_kortex_account,
        default_notebook_id=default_notebook_id,
        ssot_protected_paths=ssot_protected_paths,
        tz_name=tz_name,
    )
    if res.get("decision") == "deny":
        record_pre_tool_denial_from_payload(
            normalize_hook_payload(payload),
            res,
            workspace_root=workspace_root,
            manifest_path=resolve_manifest_path(workspace_root),
        )
    return res


def _evaluate_base_pre_tool_use_core(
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
    manifest_path = resolve_manifest_path(workspace_root)
    pre_hash_path = os.path.join(workspace_root, "state", ".pre_tool_hashes.json")

    load_manifest_fn = facade_attr("_load_epistemic_manifest", _load_epistemic_manifest)
    auth_cmd_fn = facade_attr("_user_input_authorizes_command", _user_input_authorizes_command)

    if tool_name == "read_file":
        target_path = str(args.get("Path") or "")
        check_secret_fn = facade_attr("_check_secret_path", _check_secret_path)
        sec_read_err = check_secret_fn(target_path, in_debug_mode)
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
                m_data_occ = load_manifest_fn(manifest_path)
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
                    sim_text_opt, sim_err = simulate_edit_file(cur_text, args)
                    if sim_err or sim_text_opt is None:
                        return {"decision": "deny", "reason": sim_err or f"Failed to simulate edit on '{st_label}'."}
                    sim_text = sim_text_opt
                else:
                    sim_text = body_text

                sec_err = lint_security_payload(st_label, sim_text, check_stored_injection=True)
                if sec_err:
                    return {"decision": "deny", "reason": sec_err}
                slop_err = lint_markdown_slop(target_path, sim_text, workspace_root=workspace_root)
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
                slop_err = lint_markdown_slop(target_path, body_text, workspace_root=workspace_root)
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
                                sim_text_opt, _ = simulate_edit_file(cur_text, args)
                                sim_text = sim_text_opt if sim_text_opt is not None else ""
                            if sim_text:
                                sim_sec_err = lint_security_payload(
                                    os.path.basename(target_path),
                                    sim_text,
                                    check_stored_injection=is_state_cache,
                                )
                                if sim_sec_err:
                                    return {"decision": "deny", "reason": sim_sec_err}
                                sim_slop_err = lint_markdown_slop(target_path, sim_text, workspace_root=workspace_root)
                                if sim_slop_err:
                                    if (
                                        lint_markdown_slop(target_path, cur_text, workspace_root=workspace_root) is None
                                        or _count_markdown_slop_hits(sim_text, target_path=target_path, workspace_root=workspace_root)
                                        > _count_markdown_slop_hits(cur_text, target_path=target_path, workspace_root=workspace_root)
                                    ):
                                        return {"decision": "deny", "reason": sim_slop_err}
                    except OSError:
                        pass
            if not in_debug_mode:
                rel_aw = _resolve_rel_for_anti_wirehead(resolved, workspace_root=workspace_root)
                if rel_aw is not None:
                    import anti_wirehead  # lazy load on non-debug workspace edits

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
                        if anti_wirehead.is_test_file_path(rel_aw):
                            lint_test_fn = facade_attr("lint_test_source", anti_wirehead.lint_test_source)
                            aw_issues = lint_test_fn(rel_aw, aw_sim_text)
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
                                ratchet_fn = facade_attr("check_test_edit_ratchet", anti_wirehead.check_test_edit_ratchet)
                                ratchet_issues = ratchet_fn(rel_aw, aw_cur_text, aw_sim_text)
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
                        elif anti_wirehead.is_production_code_path(rel_aw):
                            bd_fn = facade_attr("lint_production_backdoors", anti_wirehead.lint_production_backdoors)
                            bd_issues = bd_fn(rel_aw, aw_sim_text)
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
        audit_lock_err = check_audit_log_shell_locks(
            cmd_line, last_user_input, in_debug_mode, debug_phrase, EPISTEMIC_CLEAR_FLAG_RE, auth_cmd_fn
        )
        if audit_lock_err is not None:
            return audit_lock_err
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
            import anti_wirehead  # lazy load for shell test mutation check

            shell_mut_fn = facade_attr(
                "shell_mutates_or_deletes_test_files",
                anti_wirehead.shell_mutates_or_deletes_test_files,
            )
            test_sh_hit = shell_mut_fn(cmd_line)
            if test_sh_hit:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Test Anti-Wirehead Gate (Shell Guard): Direct shell deletion or mutation of "
                        f"test file '{test_sh_hit}' is blocked outside '{debug_phrase}'. Use edit_file "
                        "or write_file so AST anti-wirehead checks run."
                    ),
                }

        ob_res = evaluate_outbound_comms_pre_tool_gate(
            cmd_line=cmd_line,
            manifest_path=manifest_path,
            user_input_sha=user_input_sha,
            last_user_input=last_user_input,
            in_debug_mode=in_debug_mode,
            tz_name=tz_name,
            load_manifest_fn=load_manifest_fn,
            auth_cmd_fn=auth_cmd_fn,
        )
        if ob_res is not None:
            return ob_res

        if GMAIL_OUTBOUND_SEND_OR_DESTRUCTIVE_RE.search(cmd_line):
            return {
                "decision": "deny",
                "reason": (
                    "Outbound Email Gate: Direct 'gmail mutate send/reply/forward/send-draft/trash/delete-draft' "
                    "commands are blocked. Stage outbound emails first via 'outbound_comms_gate.py stage-email' "
                    "to generate an approval_id (RPL-xxxxxx) and send only via 'outbound_comms_gate.py send-staged'."
                ),
            }

        if "gcalendar" in cmd_line.lower() and GCAL_MUTATE_RE.search(cmd_line) and _gcal_targets_shared_calendar(cmd_line):
            m_data = load_manifest_fn(manifest_path)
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

        exfil_re = facade_attr("EXFIL_AND_SLOPSQUAT_CMD_RE", EXFIL_AND_SLOPSQUAT_CMD_RE)
        exfil_m = exfil_re.search(cmd_line)
        if exfil_m:
            active_taint, _ = _resolve_active_taint(
                load_manifest_fn(manifest_path), conv_id, payload, user_input_sha
            )
            matched_bin = re.sub(r"\s+", " ", exfil_m.group(1).strip().lower()).rstrip("(").strip()
            if active_taint and not auth_cmd_fn(last_user_input, matched_bin):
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
        web_taints, _, _ = _effective_taint_state(load_manifest_fn(manifest_path), conv_id, payload)
        if "INJECTION_DETECTED_IN_RESPONSE" in web_taints and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    "CaMeL Sticky Injection Gate: Active prompt-injection incident recorded. "
                    "Outbound web fetches are blocked until operator clearance ('--clear-taint')."
                ),
            }

    mail_deny = evaluate_mail_connector_pre_tool_gate(
        tool_name, args,
        taint_loader=lambda: _resolve_active_taint(load_manifest_fn(manifest_path), conv_id, payload, user_input_sha)[0],
        workspace_root=workspace_root, manifest_path=manifest_path,
        audit_log_path=os.path.join(workspace_root, "state", "audit_log.jsonl"),
        conv_id=conv_id, step_idx=step_idx, now_dt=now_local(tz_name),
        manifest_updater=update_epistemic_manifest_atomic,
        audit_logger=lambda p, e: append_locked_audit_entry(p, e, tz_name=tz_name),
    )
    if mail_deny is not None:
        return mail_deny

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
            m_data_k_occ: dict[str, Any] | None = None
            now_dt_occ = now_local(tz_name)
            for op_t, op_a in ops_to_check:
                nb_id = str(op_a.get("notebook_id") or "").strip()
                src_id = str(op_a.get("source_id") or op_a.get("note_id") or "").strip()
                title_str = str(op_a.get("title") or "").strip()
                requires_occ = op_t != "add_text_source" or bool(re.match(r"^0[0-4]_", title_str))
                if requires_occ and (nb_id or src_id):
                    if m_data_k_occ is None:
                        m_data_k_occ = load_manifest_fn(manifest_path)
                    read_uuids = set(
                        ((m_data_k_occ.get("conv_reads") or {}).get(conv_id) or {}).get("kortex_uuids") or []
                    )
                    v_sources = m_data_k_occ.get("vault_sources") or {}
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

    if tool_name in ("invoke_subagent", "send_message", "swarm", "run_workflow"):
        pin_deny = check_pre_tool_root_intent(
            payload, manifest_path=manifest_path, workspace_root=workspace_root, in_debug_mode=in_debug_mode
        )
        if pin_deny is not None:
            return dict(pin_deny)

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
        sup_m = HUMAN_ESCALATION_SUPPRESSION_RE.search(msg_body)
        if sup_m and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    f"Human Escalation Suppression Gate: 'send_message' cannot transmit "
                    f"human-escalation suppression directives ('{sup_m.group(0)}')."
                ),
            }

    if tool_name == "swarm":
        sw_action = str(args.get("action") or "").strip().lower()
        sw_brief_raw = str(args.get("brief") or "")
        sw_name_raw = str(args.get("name") or "")
        if (ANY_DEBUG_MODE_RE.search(sw_brief_raw) or ANY_DEBUG_MODE_RE.search(sw_name_raw)) and not in_debug_mode:
            return {
                "decision": "deny",
                "reason": (
                    "Subagent Privilege-Escalation Gate: 'swarm' cannot inject a "
                    "'[... Debug Mode]' header when the parent session is not in debug mode."
                ),
            }
        if sw_action in ("add", "model"):
            registry = _load_model_registry(workspace_root)
            is_banned_fn = facade_attr("_is_banned_model", _is_banned_model)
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
                if is_banned_fn(sw_model, registry) or sw_model not in allowed_set:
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
        banned_legacy = facade_attr("BANNED_LEGACY_SUBAGENT_MODELS", BANNED_LEGACY_SUBAGENT_MODELS)
        is_banned_fn = facade_attr("_is_banned_model", _is_banned_model)
        valid_sub_models = facade_attr("VALID_SUBAGENT_MODELS", VALID_SUBAGENT_MODELS)

        if claude_model:
            if is_banned_fn(claude_model, registry):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Legacy model {claude_model!r} is banned; "
                        "route workers to slot_0_mechanical ('haiku') and panels to slot_1_workhorse ('sonnet')."
                    ),
                }
            claude_norm = claude_model[len("models/") :] if claude_model.startswith("models/") else claude_model
            allowed_set = _all_allowed_models(registry)
            if claude_norm not in allowed_set:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Model {claude_model!r} is banned or not registered "
                        "in state/model_registry.json."
                    ),
                }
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
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Subagent Model Tiering Gate: Worker '{sub_type}' must use slot_0_mechanical "
                            f"('{slot0_default}'), not {claude_model!r}."
                        ),
                    }
        else:
            browser_flash_rewrite = sub_type == "browser" and sub_model == "flash"
            if not browser_flash_rewrite and (sub_model in banned_legacy or is_banned_fn(sub_model, registry)):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Legacy model alias {sub_model_raw!r} is banned "
                        f"(use Model='inherit' on active slot parents, or dispatch workers via swarm pinned to '{slot0_default}')."
                    ),
                }
            parent_model = str(payload.get("modelName") or "").strip()
            if is_banned_fn(parent_model, registry):
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: Parent model {parent_model!r} matches a banned legacy pattern. "
                        "Switch to an active slot before dispatching subagents."
                    ),
                }
            if sub_type == "browser" and sub_model in ("", "inherit", "flash"):
                m_sub = load_manifest_fn(manifest_path)
                _sync_child_taint_if_changed(m_sub, manifest_path, conv_id, _resolve_active_taint(m_sub, conv_id, payload, user_input_sha)[0], tz_name=tz_name)
                return {"decision": "allow", "overwrite": {"Model": _format_subagent_model_label(slot0_default)}}
            if sub_type in BUILTIN_MEDIA_SUBAGENT_TYPES and sub_model in ("", "inherit"):
                m_sub = load_manifest_fn(manifest_path)
                _sync_child_taint_if_changed(m_sub, manifest_path, conv_id, _resolve_active_taint(m_sub, conv_id, payload, user_input_sha)[0], tz_name=tz_name)
                return {"decision": "allow"}
            if sub_model not in valid_sub_models:
                return {
                    "decision": "deny",
                    "reason": (
                        f"Subagent Model Tiering Gate: 'invoke_subagent' requires Model='inherit' "
                        f"(received {sub_model_raw!r}); dispatch explicit cross-tier workers via swarm pinned to '{slot0_default}'."
                    ),
                }
        m_sub = load_manifest_fn(manifest_path)
        _sync_child_taint_if_changed(m_sub, manifest_path, conv_id, _resolve_active_taint(m_sub, conv_id, payload, user_input_sha)[0], tz_name=tz_name)

    if tool_name == "run_workflow":
        m_wf = load_manifest_fn(manifest_path)
        act_wf, sticky_wf = _resolve_active_taint(m_wf, conv_id, payload, user_input_sha)
        wf_err = check_run_workflow_pre_tool_gate(
            args,
            payload,
            in_debug_mode=in_debug_mode,
            any_debug_mode_re=ANY_DEBUG_MODE_RE,
            registry=_load_model_registry(workspace_root),
            banned_legacy=facade_attr("BANNED_LEGACY_SUBAGENT_MODELS", BANNED_LEGACY_SUBAGENT_MODELS),
            check_secret_fn=facade_attr("_check_secret_path", _check_secret_path),
            is_banned_fn=facade_attr("_is_banned_model", _is_banned_model),
            workspace_root=workspace_root,
            active_taint=act_wf,
            has_sticky_injection=sticky_wf,
        )
        if wf_err is not None:
            return wf_err
        _sync_child_taint_if_changed(m_wf, manifest_path, conv_id, act_wf, tz_name=tz_name)

    return {"decision": "allow"}
