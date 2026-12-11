"""PostToolUse provenance logging, epistemic manifest updates, and inbound injection defense."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from .audit_chain import (
    _atomic_stamp_state_cache_date,
    _pop_pre_hash,
    append_locked_audit_entry,
)
from .constants import (
    APPROVAL_ID_RE,
    EXOGENOUS_LOOKUP_TOOLS,
    KORTEX_MUTATION_TOOLS,
    MAX_EXTERNAL_LOOKUPS,
    MAX_SECURITY_INCIDENTS,
    SUBSTANTIVE_DATE_STAMP_DELTA_BYTES,
    UNTRUSTED_INBOX_ID,
    _GMAIL_CMD_HEAD,
    exclusive_file_lock,
    now_local,
)
from .security_and_locks import (
    _classify_command,
    _classify_exogenous_lookup,
    _classify_file_target,
    _gcal_reads_partner_or_shared,
    _is_pure_self_observer_command,
    _redact_command,
    file_sha256_and_size,
    git_head_short,
    lint_security_payload,
    normalize_hook_payload,
)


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
            if category == "READ_QUERY" and "outbound_comms_gate.py" in low_cmd:
                taint_src = "INBOUND_COMMS_TRIAGE"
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
        elif not error_str and srv_low in ("gmail", "slack", "outlook", "messaging", "email") and any(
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
