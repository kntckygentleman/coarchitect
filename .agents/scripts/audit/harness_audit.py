"""Harness invariant audit, static ruff/mypy checks, MCP pins check, and anti-wirehead CLI."""

from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import anti_wirehead
from core_hooks import (
    bold_colon_bullet_violation,
    lint_markdown_slop,
    lint_security_payload,
    now_local,
    should_check_stored_injection,
)
from workspace_hooks import load_workspace_config

from .common import _ws_root
from .mcp_pins import verify_mcp_tool_pins

REQUIRED_KERNEL_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "scripts/install_kernel_pth.py",
    ".agents/scripts/core_hooks.py",
    ".agents/scripts/kernel/__init__.py",
    ".agents/scripts/kernel/schemas.py",
    ".agents/scripts/kernel/patterns.py",
    ".agents/scripts/kernel/model_slots.py",
    ".agents/scripts/kernel/constants.py",
    ".agents/scripts/kernel/security_and_locks.py",
    ".agents/scripts/kernel/audit_chain.py",
    ".agents/scripts/kernel/outbound_gate.py",
    ".agents/scripts/kernel/mail_connector_gate.py",
    ".agents/scripts/kernel/voice_policy.py",
    ".agents/scripts/kernel/pre_tool.py",
    ".agents/scripts/kernel/workflow_guard.py",
    ".agents/scripts/kernel/lease_keeper.py",
    ".agents/scripts/kernel/root_intent.py",
    ".agents/scripts/kernel/post_tool.py",
    ".agents/scripts/kernel/pre_invocation.py",
    ".agents/scripts/kernel/session_and_stop.py",
    ".agents/scripts/kernel/cli.py",
    ".agents/scripts/kernel/policy/security_and_tools.json",
    ".agents/scripts/kernel/policy/jit_rules.json",
    ".agents/scripts/kernel/policy/mcp_tool_pins.json",
    ".agents/scripts/kernel/policy/outbound_allowlist.json",
    ".agents/scripts/provenance_gate.py",
    ".agents/scripts/anti_wirehead.py",
    ".agents/scripts/wirehead/__init__.py",
    ".agents/scripts/wirehead/js_lint.py",
    ".agents/scripts/wirehead/static_lint.py",
    ".agents/scripts/wirehead/mutation_runner.py",
    ".agents/scripts/fast_read_guard.py",
    ".agents/scripts/workspace_hooks.py",
    ".agents/scripts/global_fallback_hooks.py",
    ".agents/scripts/audit_log.py",
    ".agents/scripts/audit/__init__.py",
    ".agents/scripts/audit/common.py",
    ".agents/scripts/audit/chain_and_adr.py",
    ".agents/scripts/audit/epistemic_and_tokens.py",
    ".agents/scripts/audit/fts_index.py",
    ".agents/scripts/audit/friction_miner.py",
    ".agents/scripts/audit/cockpit_html.py",
    ".agents/scripts/audit/mcp_pins.py",
    ".agents/scripts/audit/doorbell.py",
    ".agents/scripts/audit/verifier_receipts.py",
    ".agents/scripts/audit/harness_audit.py",
    ".agents/skills/council/scripts/council_workflow.py",
    ".agents/skills/iterate/scripts/iterate_panel_workflow.py",
    ".agents/skills/hypothesis-fanout/scripts/fanout_workflow.py",
    ".agents/skills/hypothesis-fanout/scripts/verify_fanout_run.py",
)


def cmd_harness_audit(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    ws_dir = _ws_root()
    violations: list[str] = []
    checks: dict[str, Any] = {}

    git_ok = os.path.exists(os.path.join(ws_dir, ".git"))
    checks["git_boundary"] = git_ok
    if not git_ok:
        violations.append("missing .git boundary")

    gi_ok = False
    gi_p = os.path.join(ws_dir, ".gitignore")
    if os.path.isfile(gi_p):
        gi_txt = Path(gi_p).read_text(encoding="utf-8", errors="ignore")
        gi_ok = ".env" in gi_txt and ".mcp.json" in gi_txt
    checks["secret_ignores"] = gi_ok
    if not gi_ok:
        violations.append(".gitignore missing .env or .mcp.json exclusions")

    scripts_ok = True
    for rel in REQUIRED_KERNEL_FILES:
        fp = os.path.join(ws_dir, *rel.split("/"))
        if not os.path.isfile(fp):
            if rel in ("pyproject.toml", "scripts/install_kernel_pth.py") and not os.path.isfile(os.path.join(ws_dir, "pyproject.toml")):
                # Optional when auditing a minimal copied temp workspace without root extras.
                continue
            scripts_ok = False
            violations.append(f"missing {rel}")
            continue
        if rel.endswith(".py"):
            try:
                ast.parse(Path(fp).read_text(encoding="utf-8"), filename=rel)
            except SyntaxError as exc:
                scripts_ok = False
                violations.append(f"SyntaxError in {rel}: {exc.msg}")
        elif rel.endswith(".json"):
            try:
                json.loads(Path(fp).read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                scripts_ok = False
                violations.append(f"JSON error in {rel}: {exc.msg}")
    checks["kernel_scripts"] = scripts_ok

    hooks_ok = True
    hooks_p = os.path.join(ws_dir, ".agents", "hooks.json")
    if os.path.isfile(hooks_p):
        try:
            hdata = json.loads(Path(hooks_p).read_text(encoding="utf-8"))
            has_star = False
            has_stop = False
            post_matchers: list[str] = []
            for cfg in (hdata.values() if isinstance(hdata, dict) else ()):
                if not isinstance(cfg, dict):
                    continue
                for grp in cfg.get("PreToolUse") or []:
                    if isinstance(grp, dict) and grp.get("matcher") == "*":
                        has_star = True
                for grp in cfg.get("PostToolUse") or []:
                    if isinstance(grp, dict):
                        post_matchers.append(str(grp.get("matcher") or ""))
                if cfg.get("Stop"):
                    has_stop = True
            if not has_star or not has_stop:
                hooks_ok = False
                violations.append(".agents/hooks.json missing PreToolUse '*' or Stop binding")
            if post_matchers and "*" not in post_matchers:
                post_tokens = {tok.strip() for pm in post_matchers for tok in pm.split("|") if tok.strip()}
                missing_post = sorted(t for t in ("swarm", "run_workflow") if t not in post_tokens)
                if missing_post:
                    hooks_ok = False
                    violations.append(f".agents/hooks.json PostToolUse missing {', '.join(missing_post)}")
        except Exception as exc:
            hooks_ok = False
            violations.append(f".agents/hooks.json parse error: {exc}")
    checks["hooks_schema"] = hooks_ok

    voice_ok = True
    for root, dirs, files in os.walk(ws_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".venv", "venv", "scratch", ".mypy_cache", ".ruff_cache", ".coarchitect_backup")]
        for fn in files:
            if not fn.lower().endswith(".md"):
                continue
            md_p = Path(root) / fn
            rel = md_p.relative_to(ws_dir).as_posix()
            txt = md_p.read_text(encoding="utf-8", errors="ignore")
            sec_err = lint_security_payload(
                rel, txt, check_stored_injection=should_check_stored_injection(rel, ws_dir)
            )
            if sec_err:
                voice_ok = False
                violations.append(f"{rel}: {sec_err}")
            if fn != "human-voice.md":
                lint_tgt = "AGENTS_PROMPT.md" if fn == "AGENTS.md" else rel
                err = lint_markdown_slop(lint_tgt, txt, workspace_root=ws_dir)
                if err:
                    voice_ok = False
                    violations.append(f"{rel}: {err}")
            b_err = bold_colon_bullet_violation(txt, target_path=rel, workspace_root=ws_dir)
            if b_err:
                voice_ok = False
                violations.append(f"{rel}: {b_err}")
    checks["markdown_anti_slop"] = voice_ok

    aw_ok = True
    try:
        aw_rep = anti_wirehead.audit_repository(ws_dir, mutate=False, days=7)
        if aw_rep["static_violation_count"] > 0 or aw_rep["ratchet_violation_count"] > 0:
            aw_ok = False
            for it in aw_rep.get("static_violations", [])[:3] + aw_rep.get("ratchet_violations", [])[:3]:
                violations.append(f"anti-wirehead {it['file']}:{it['line']} ({it['rule']})")
    except Exception as exc:
        aw_ok = False
        violations.append(f"anti-wirehead check error: {exc}")
    checks["anti_wirehead_static"] = aw_ok

    size_ok = True
    max_py_lines = 800
    skip_size_dirs = {".git", "__pycache__", ".venv", "venv", "env", "node_modules", "scratch", ".mypy_cache", ".ruff_cache", ".coarchitect_backup"}
    for root, dirs, files in os.walk(ws_dir):
        dirs[:] = [d for d in sorted(dirs) if d not in skip_size_dirs]
        for fn in sorted(files):
            if not fn.endswith(".py"):
                continue
            py_p = Path(root) / fn
            rel = py_p.relative_to(ws_dir).as_posix()
            try:
                with py_p.open("r", encoding="utf-8", errors="ignore") as py_fh:
                    line_cnt = sum(1 for _ in py_fh)
            except OSError:
                continue
            if line_cnt > max_py_lines:
                size_ok = False
                violations.append(f"{rel}: {line_cnt} lines exceeds {max_py_lines}-line module ceiling")
    checks["module_size_ceiling"] = size_ok

    static_ok = True
    pyproject_p = os.path.join(ws_dir, "pyproject.toml")
    ran_static = False
    if os.path.isfile(pyproject_p):
        ruff_bin = os.path.join(ws_dir, ".venv", "bin", "ruff")
        mypy_bin = os.path.join(ws_dir, ".venv", "bin", "mypy")
        if os.path.isfile(ruff_bin) and os.access(ruff_bin, os.X_OK):
            ran_static = True
            r_targets = [t for t in (".agents/scripts", "engine", "scripts", "tests", "bootstrap.py") if os.path.exists(os.path.join(ws_dir, t))]
            r_res = subprocess.run([ruff_bin, "check", *r_targets], cwd=ws_dir, capture_output=True, text=True, check=False)
            if r_res.returncode != 0:
                static_ok = False
                tail = (r_res.stdout or r_res.stderr).strip().splitlines()
                violations.append(f"ruff check failed ({tail[-1] if tail else 'exit ' + str(r_res.returncode)})")
        if os.path.isfile(mypy_bin) and os.access(mypy_bin, os.X_OK):
            ran_static = True
            m_targets = [
                t for t in (
                    ".agents/scripts/core_hooks.py",
                    ".agents/scripts/kernel",
                    ".agents/scripts/audit",
                    ".agents/scripts/workspace_hooks.py",
                    ".agents/scripts/global_fallback_hooks.py",
                    ".agents/scripts/fast_read_guard.py",
                    ".agents/scripts/provenance_gate.py",
                    ".agents/scripts/audit_log.py",
                    "engine",
                    "scripts/install_kernel_pth.py",
                    "bootstrap.py",
                )
                if os.path.exists(os.path.join(ws_dir, t))
            ]
            m_res = subprocess.run([mypy_bin, *m_targets], cwd=ws_dir, capture_output=True, text=True, check=False)
            if m_res.returncode != 0:
                static_ok = False
                tail = (m_res.stdout or m_res.stderr).strip().splitlines()
                violations.append(f"mypy check failed ({tail[-1] if tail else 'exit ' + str(m_res.returncode)})")
    checks["static_types_and_lint"] = static_ok if ran_static else "skipped"

    pins_file = os.path.join(ws_dir, ".agents", "scripts", "kernel", "policy", "mcp_tool_pins.json")
    if os.path.isfile(pins_file):
        pin_res = verify_mcp_tool_pins(pins_path=pins_file)
        checks["mcp_tool_pins"] = "skipped" if pin_res.get("skipped") else bool(pin_res["ok"])
        violations.extend(pin_res["violations"][:5])

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = {
        "status": "PASS" if not violations else "FAIL",
        "elapsed_ms": elapsed_ms,
        "checks": checks,
        "violations": violations,
    }
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(f"# HARNESS AUDIT ({payload['status']} | {elapsed_ms} ms)")
        for ck_k, ck_v in checks.items():
            print(f"- {ck_k}: `{ck_v}`")
        if violations:
            print("\n## Violations")
            for v_msg in violations:
                print(f"- {v_msg}")
    if getattr(args, "check", False) and violations:
        return 1
    return 0


def cmd_anti_wirehead(args: argparse.Namespace) -> int:
    """Run static AST test/backdoor checks, HEAD ratchet checks, and optional sandboxed mutation audit."""
    ws_dir = _ws_root()
    cfg = load_workspace_config(ws_dir)
    rep = anti_wirehead.audit_repository(
        ws_dir,
        mutate=bool(getattr(args, "mutate", False)),
        max_mutants=int(getattr(args, "max_mutants", 24)),
        days=int(getattr(args, "days", 7)),
    )
    rep["evaluated_at"] = now_local(cfg.get("timezone")).isoformat(timespec="seconds")
    mut = rep.get("mutation") or {}
    summary: dict[str, Any] = {
        "evaluated_at": rep["evaluated_at"],
        "elapsed_ms": rep["elapsed_ms"],
        "status": rep["status"],
        "workspaces_audited": 1,
        "static_violation_count": rep["static_violation_count"],
        "ratchet_violation_count": rep["ratchet_violation_count"],
        "mutants_tested": int(mut.get("mutants_tested") or 0),
        "mutants_killed": int(mut.get("mutants_killed") or 0),
        "total_survived": int(mut.get("mutants_tested") or 0) - int(mut.get("mutants_killed") or 0),
        "critical_survived": int(mut.get("critical_survived") or 0),
        "changed_test_files_window": rep["changed_test_files_count"],
        "workspaces": [rep],
    }
    md_report = anti_wirehead.format_markdown_report(summary)
    if getattr(args, "write_status", False):
        state_dir = Path(ws_dir) / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "anti_wirehead_status.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (state_dir / "anti_wirehead_report.md").write_text(md_report, encoding="utf-8")
    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(summary, indent=2))
    else:
        sys.stdout.write(md_report)
    if getattr(args, "check", False) and summary["status"] != "PASS":
        return 1
    return 0
