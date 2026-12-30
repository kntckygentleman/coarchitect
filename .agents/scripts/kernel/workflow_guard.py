"""Fail-closed PreToolUse isolation, model-tiering, and AST guard for run_workflow."""

from __future__ import annotations

import ast
import json
import os
import re
from typing import Any, Callable

from .constants import EXFIL_AND_SLOPSQUAT_CMD_RE, SHELL_SECRET_FILE_RE, _path_is_within

MAX_WORKFLOW_SCRIPT_BYTES = 262_144

BLOCKED_WORKFLOW_IMPORTS = frozenset({
    "urllib", "http", "socket", "ssl", "ftplib", "smtplib", "xmlrpc",
    "requests", "httpx", "aiohttp", "subprocess", "pty", "ctypes", "cffi",
    "webbrowser", "importlib", "runpy", "code", "multiprocessing",
    "posix", "nt", "_posixsubprocess", "inspect",
})
BLOCKED_WORKFLOW_BUILTINS = frozenset({"eval", "exec", "compile", "__import__", "vars"})
BLOCKED_REFLECTION_ATTRS = frozenset({
    "__dict__", "__builtins__", "__globals__", "__subclasses__",
    "__code__", "__getattribute__", "__bases__",
})
BLOCKED_OS_EXEC_ATTRS = frozenset({
    "system", "popen", "fork", "forkpty", "execl", "execle", "execlp",
    "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle",
    "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp",
})
BLOCKED_INSPECT_ATTRS = frozenset({"inspect", "getmembers", "getmembers_static"})

_DEBUG_HEADER_RE = re.compile(
    r"(?:^|[\r\n>'\"`])\s*\[\s*[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?\s+debug\s+mode\s*\]",
    re.IGNORECASE,
)


def _is_falsy_test(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value) is False


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    return node.func.attr if isinstance(node.func, ast.Attribute) else ""


def _record_binding(
    node: ast.Assign,
    str_bindings: dict[str, set[str]],
    dict_model_bindings: dict[str, set[str]],
    unresolved_vars: set[str],
) -> None:
    for tgt in node.targets:
        if not isinstance(tgt, ast.Name):
            continue
        var_name = tgt.id
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            str_bindings.setdefault(var_name, set()).add(node.value.value)
        elif isinstance(node.value, ast.Dict):
            for k_node, v_node in zip(node.value.keys, node.value.values):
                if isinstance(k_node, ast.Constant) and k_node.value == "model":
                    if isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                        dict_model_bindings.setdefault(var_name, set()).add(v_node.value)
                    else:
                        unresolved_vars.add(var_name)
        else:
            unresolved_vars.add(var_name)


def inspect_workflow_ast(
    source: str,
    *,
    filename: str = "<workflow>",
    is_banned_model_fn: Callable[[str], bool],
) -> dict[str, Any]:
    """Inspect a run_workflow script for banned/dynamic models, agent types, and with_budget scope."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return {
            "syntax_ok": False,
            "syntax_error": f"{filename}:{exc.lineno or 1}: {exc.msg}",
            "banned_models": [],
            "dynamic_unresolved_models": False,
            "has_parallel": False,
            "unbudgeted_parallel": False,
            "agent_type_names": [],
            "blocked_imports": [],
            "blocked_calls": [],
        }

    str_bindings: dict[str, set[str]] = {}
    dict_model_bindings: dict[str, set[str]] = {}
    unresolved_vars: set[str] = set()
    os_aliases: set[str] = {"os", "posix", "nt"}
    func_defs: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_defs[node.name] = node
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("os", "posix", "nt") and alias.asname:
                    os_aliases.add(alias.asname)
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Name) and node.value.id in os_aliases:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        os_aliases.add(tgt.id)
            _record_binding(node, str_bindings, dict_model_bindings, unresolved_vars)

    budgeted_node_ids: set[int] = set()

    def _walk_reachable(curr: ast.AST) -> None:
        if isinstance(curr, ast.If) and _is_falsy_test(curr.test):
            for orelse_stmt in curr.orelse:
                _walk_reachable(orelse_stmt)
            return
        if isinstance(curr, ast.Call) and _call_name(curr) == "with_budget" and curr.args:
            for sub in ast.walk(curr):
                budgeted_node_ids.add(id(sub))
            first_arg = curr.args[0]
            if isinstance(first_arg, ast.Name) and first_arg.id in func_defs:
                for sub in ast.walk(func_defs[first_arg.id]):
                    budgeted_node_ids.add(id(sub))
        for child in ast.iter_child_nodes(curr):
            _walk_reachable(child)

    _walk_reachable(tree)

    banned_hits: list[str] = []
    dynamic_unresolved = False
    has_parallel = False
    unbudgeted_parallel = False
    type_names: list[str] = []
    blocked_imports: list[str] = []
    blocked_calls: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_mod = alias.name.split(".", 1)[0]
                if top_mod in BLOCKED_WORKFLOW_IMPORTS:
                    blocked_imports.append(top_mod)
            continue
        if isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            mod_parts = [p for p in mod_name.split(".") if p]
            mod_top = mod_parts[0] if mod_parts else ""
            hit_imp = next((p for p in mod_parts if p in BLOCKED_WORKFLOW_IMPORTS), "")
            if hit_imp:
                blocked_imports.append(hit_imp)
            else:
                for alias in node.names:
                    if alias.name in BLOCKED_INSPECT_ATTRS:
                        blocked_calls.append(f"{mod_top or 'from'}.{alias.name}")
                    elif mod_name == "os" and alias.name in BLOCKED_OS_EXEC_ATTRS:
                        blocked_calls.append(f"os.{alias.name}")
            continue
        if isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_REFLECTION_ATTRS:
                blocked_calls.append(f"dunder:{node.attr}")
            elif node.attr in BLOCKED_OS_EXEC_ATTRS:
                blocked_calls.append(f"os.{node.attr}")
            elif node.attr in BLOCKED_INSPECT_ATTRS:
                blocked_calls.append(f"inspect.{node.attr}")
            continue
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Call) and _call_name(node.value) in ("globals", "locals", "vars"):
                blocked_calls.append(f"{_call_name(node.value)}()[...]")
            continue
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in BLOCKED_WORKFLOW_BUILTINS:
            blocked_calls.append(node.func.id)
        elif _call_name(node) == "attrgetter":
            blocked_calls.append("attrgetter")
        elif _call_name(node) in BLOCKED_INSPECT_ATTRS:
            blocked_calls.append(f"inspect.{_call_name(node)}")
        elif _call_name(node) == "getattr":
            if len(node.args) < 2:
                blocked_calls.append("getattr:<dynamic>")
            else:
                obj_node, attr_node = node.args[0], node.args[1]
                is_os_obj = (
                    (isinstance(obj_node, ast.Name) and obj_node.id in (os_aliases | {"builtins", "__builtins__"}))
                    or (isinstance(obj_node, ast.Subscript) and isinstance(obj_node.value, ast.Attribute) and obj_node.value.attr == "modules")
                    or (isinstance(obj_node, ast.Call) and isinstance(obj_node.func, ast.Attribute) and obj_node.func.attr == "get" and isinstance(obj_node.func.value, ast.Attribute) and obj_node.func.value.attr == "modules")
                )
                if is_os_obj:
                    blocked_calls.append("getattr:os")
                elif not (isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str)):
                    blocked_calls.append("getattr:<dynamic>")
                elif (
                    attr_node.value.startswith("__")
                    or attr_node.value in BLOCKED_OS_EXEC_ATTRS
                    or attr_node.value in BLOCKED_WORKFLOW_BUILTINS
                    or attr_node.value in BLOCKED_INSPECT_ATTRS
                ):
                    blocked_calls.append(f"getattr:{attr_node.value}")
        fn_name = _call_name(node)
        if fn_name == "parallel":
            has_parallel = True
            if id(node) not in budgeted_node_ids:
                unbudgeted_parallel = True
        elif fn_name == "agent":
            resolved_type = "self"
            for kw in node.keywords:
                if kw.arg == "type_name":
                    if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        resolved_type = kw.value.value
                    elif isinstance(kw.value, ast.Name) and kw.value.id in str_bindings and kw.value.id not in unresolved_vars:
                        resolved_type = sorted(str_bindings[kw.value.id])[0]
                    else:
                        resolved_type = "<dynamic>"
                elif kw.arg == "model":
                    if isinstance(kw.value, ast.Constant):
                        if isinstance(kw.value.value, str) and is_banned_model_fn(kw.value.value):
                            banned_hits.append(kw.value.value)
                    elif isinstance(kw.value, ast.Name) and kw.value.id in str_bindings:
                        for cand in str_bindings[kw.value.id]:
                            if is_banned_model_fn(cand):
                                banned_hits.append(cand)
                        if kw.value.id in unresolved_vars:
                            dynamic_unresolved = True
                    else:
                        dynamic_unresolved = True
                elif kw.arg is None:
                    if isinstance(kw.value, ast.Dict):
                        for k_node, v_node in zip(kw.value.keys, kw.value.values):
                            if isinstance(k_node, ast.Constant) and k_node.value == "model":
                                if isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                                    if is_banned_model_fn(v_node.value):
                                        banned_hits.append(v_node.value)
                                else:
                                    dynamic_unresolved = True
                            elif not isinstance(k_node, ast.Constant):
                                dynamic_unresolved = True
                    elif isinstance(kw.value, ast.Name) and kw.value.id in dict_model_bindings:
                        for cand_d in dict_model_bindings[kw.value.id]:
                            if is_banned_model_fn(cand_d):
                                banned_hits.append(cand_d)
                        if kw.value.id in unresolved_vars:
                            dynamic_unresolved = True
                    else:
                        dynamic_unresolved = True
            type_names.append(resolved_type)

    return {
        "syntax_ok": True,
        "syntax_error": None,
        "banned_models": sorted(set(banned_hits)),
        "dynamic_unresolved_models": dynamic_unresolved,
        "has_parallel": has_parallel,
        "unbudgeted_parallel": unbudgeted_parallel,
        "agent_type_names": type_names,
        "blocked_imports": sorted(set(blocked_imports)),
        "blocked_calls": sorted(set(blocked_calls)),
    }


def _scan_args_for_banned_models(obj: Any, is_banned_model_fn: Callable[[str], bool]) -> str | None:
    if isinstance(obj, dict):
        for k_a, v_a in obj.items():
            k_low = str(k_a).lower()
            if ("model" in k_low or k_low in ("tier", "slot_model")) and isinstance(v_a, str):
                if is_banned_model_fn(v_a):
                    return v_a.strip()
            hit = _scan_args_for_banned_models(v_a, is_banned_model_fn)
            if hit:
                return hit
    elif isinstance(obj, list):
        for it_a in obj:
            hit = _scan_args_for_banned_models(it_a, is_banned_model_fn)
            if hit:
                return hit
    return None


def check_run_workflow_pre_tool_gate(
    args: dict[str, Any],
    payload: dict[str, Any],
    *,
    in_debug_mode: bool,
    any_debug_mode_re: re.Pattern[str],
    registry: dict[str, Any],
    banned_legacy: frozenset[str] | set[str],
    check_secret_fn: Callable[[str, bool], str | None],
    is_banned_fn: Callable[[str, dict[str, Any]], bool],
    workspace_root: str | None = None,
    require_budget_on_parallel: bool = False,
    require_readonly_agents: bool = False,
    max_script_bytes: int = MAX_WORKFLOW_SCRIPT_BYTES,
    active_taint: list[str] | None = None,
    has_sticky_injection: bool = False,
) -> dict[str, Any] | None:
    """Validate run_workflow Cwd, ScriptPath secret/size bounds, debug headers, and AST model tiering."""
    wf_script = str(args.get("Script") or "")
    wf_path = str(args.get("ScriptPath") or "").strip()
    wf_cwd_raw = str(args.get("Cwd") or "").strip()
    wf_desc = str(args.get("Description") or "")
    raw_wf_args = args.get("Args") or {}

    if bool(wf_script.strip()) == bool(wf_path):
        return {
            "decision": "deny",
            "reason": "Workflow Contract Gate: Set exactly one of 'Script' or 'ScriptPath' on 'run_workflow'.",
        }

    ws_abs = os.path.abspath(os.path.expanduser(workspace_root)) if workspace_root else ""
    ws_real = os.path.realpath(ws_abs) if ws_abs else ""
    eff_base_dir = ws_real

    if wf_cwd_raw:
        cwd_exp = os.path.expanduser(wf_cwd_raw)
        cwd_abs = os.path.abspath(cwd_exp if (os.path.isabs(cwd_exp) or not ws_abs) else os.path.join(ws_abs, cwd_exp))
        cwd_real = os.path.realpath(cwd_abs)
        if ws_real and not in_debug_mode and not _path_is_within(cwd_real, ws_real):
            return {
                "decision": "deny",
                "reason": "Cross-Workspace Privacy Wall (Workflow Guard): 'Cwd' must stay inside the active workspace.",
            }
        eff_base_dir = cwd_real

    loaded_text = ""
    if wf_path:
        path_exp = os.path.expanduser(wf_path)
        abs_wf = os.path.abspath(path_exp if (os.path.isabs(path_exp) or not eff_base_dir) else os.path.join(eff_base_dir, path_exp))
        resolved_wf = os.path.realpath(abs_wf)
        wf_sec_err = check_secret_fn(abs_wf, in_debug_mode)
        if wf_sec_err:
            return {"decision": "deny", "reason": wf_sec_err}
        if not os.path.isfile(resolved_wf):
            return {
                "decision": "deny",
                "reason": f"Workflow Security Gate: 'ScriptPath' does not exist or is not a regular file ('{os.path.basename(wf_path)}').",
            }
        try:
            fsize = os.path.getsize(resolved_wf)
        except OSError:
            return {
                "decision": "deny",
                "reason": "Workflow Security Gate: Could not inspect 'run_workflow' ScriptPath size.",
            }
        if fsize > max_script_bytes:
            return {
                "decision": "deny",
                "reason": "Workflow Security Gate: 'run_workflow' ScriptPath exceeds 256 KB scan ceiling; split the script before executing.",
            }
        try:
            with open(resolved_wf, "r", encoding="utf-8") as wff:
                loaded_text = wff.read()
        except (OSError, UnicodeDecodeError):
            return {
                "decision": "deny",
                "reason": "Workflow Security Gate: Could not read 'run_workflow' ScriptPath for pre-flight scanning.",
            }

    combined_source = wf_script if wf_script.strip() else loaded_text
    wf_args_txt = json.dumps(raw_wf_args, ensure_ascii=False)
    if not in_debug_mode and any(
        any_debug_mode_re.search(s) or _DEBUG_HEADER_RE.search(s)
        for s in (combined_source, wf_desc, wf_args_txt)
    ):
        return {
            "decision": "deny",
            "reason": (
                "Subagent Privilege-Escalation Gate: 'run_workflow' cannot inject a "
                "'[... Debug Mode]' header when the parent session is not in debug mode."
            ),
        }
    if has_sticky_injection and not in_debug_mode:
        return {
            "decision": "deny",
            "reason": (
                "CaMeL Sticky Injection Gate (Workflow Guard): Conversation recorded an active "
                "prompt-injection incident ('INJECTION_DETECTED_IN_RESPONSE'). 'run_workflow' is "
                "blocked until human operator clearance ('--clear-taint')."
            ),
        }
    if not in_debug_mode:
        sec_hit = SHELL_SECRET_FILE_RE.search(combined_source) or SHELL_SECRET_FILE_RE.search(wf_args_txt)
        if sec_hit:
            return {
                "decision": "deny",
                "reason": (
                    f"Secret Isolation Gate (Workflow Guard): 'run_workflow' references protected "
                    f"credential file '{sec_hit.group(0).strip()}'."
                ),
            }

    def _is_banned(val: str) -> bool:
        low = (val or "").strip().lower()
        return bool(low) and (low in banned_legacy or is_banned_fn(low, registry))

    parent_model = str(payload.get("modelName") or "").strip()
    if is_banned_fn(parent_model, registry):
        return {
            "decision": "deny",
            "reason": (
                f"Workflow Model Tiering Gate: Parent model {parent_model!r} matches a banned legacy pattern. "
                "Switch to an active slot before dispatching 'run_workflow'."
            ),
        }
    bad_arg_model = _scan_args_for_banned_models(raw_wf_args, _is_banned)
    if bad_arg_model:
        return {
            "decision": "deny",
            "reason": f"Workflow Model Tiering Gate: Legacy model alias {bad_arg_model!r} is banned in 'run_workflow' Args.",
        }

    ast_info = inspect_workflow_ast(combined_source, filename=wf_path or "<inline_workflow>", is_banned_model_fn=_is_banned)
    if not ast_info["syntax_ok"]:
        return {"decision": "deny", "reason": f"Workflow Syntax Gate: {ast_info['syntax_error']}"}
    if ast_info["blocked_imports"]:
        imp_name = ast_info["blocked_imports"][0]
        return {
            "decision": "deny",
            "reason": (
                f"Workflow Host-Execution Gate: Direct import of '{imp_name}' is blocked inside "
                "'run_workflow'; route shell/network calls through agent() or call_tool()."
            ),
        }
    if ast_info["blocked_calls"]:
        call_name = ast_info["blocked_calls"][0]
        return {
            "decision": "deny",
            "reason": (
                f"Workflow Host-Execution Gate: Direct host execution call '{call_name}' is "
                "blocked inside 'run_workflow'."
            ),
        }
    if active_taint:
        exfil_hit = EXFIL_AND_SLOPSQUAT_CMD_RE.search(combined_source) or EXFIL_AND_SLOPSQUAT_CMD_RE.search(wf_args_txt)
        if exfil_hit:
            tok = re.sub(r"\s+", " ", exfil_hit.group(1).strip().lower()).rstrip("(").strip()
            return {
                "decision": "deny",
                "reason": (
                    f"CaMeL Taint & Lethal-Trifecta Gate (Workflow Guard): Active taint "
                    f"({', '.join(active_taint)}) blocks outbound/exfil token '{tok}' inside 'run_workflow'."
                ),
            }
    if ast_info["banned_models"]:
        m_raw = ast_info["banned_models"][0]
        return {
            "decision": "deny",
            "reason": (
                f"Workflow Model Tiering Gate: Legacy model alias {m_raw!r} is banned in 'run_workflow' "
                "(omit model or use model='inherit' on active slot parents)."
            ),
        }
    if ast_info["dynamic_unresolved_models"]:
        return {
            "decision": "deny",
            "reason": (
                "Workflow Model Tiering Gate: Dynamic or indirect 'model=' expressions in "
                "'agent(...)' are blocked; omit 'model' or pass a literal 'inherit'."
            ),
        }
    if require_readonly_agents and any(t != "research" for t in ast_info["agent_type_names"]):
        return {"decision": "deny", "reason": "Workflow Read-Only Critic Gate: Critic workflows must set type_name='research'."}
    if require_budget_on_parallel and ast_info["has_parallel"] and ast_info["unbudgeted_parallel"]:
        return {
            "decision": "deny",
            "reason": "Workflow Budget Gate: Parallel 'run_workflow' fan-outs must execute inside a live 'with_budget(...)' scope.",
        }
    return None
