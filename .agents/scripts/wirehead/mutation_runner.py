#!/usr/bin/env python3
"""Sandboxed AST mutation auditor, repository audit runner, and Markdown report formatter."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

from wirehead.static_lint import (
    SKIP_DIRS,
    _norm_rel,
    _unparse_safe,
    check_test_edit_ratchet,
    is_production_code_path,
    is_test_file_path,
    lint_production_backdoors,
    lint_test_source,
)

MUTATION_SKIP_FILENAMES = frozenset(
    {
        "__init__.py",
    }
)


def _git_output(repo_root: str, *args: str) -> subprocess.CompletedProcess[str] | None:
    if not os.path.exists(os.path.join(repo_root, ".git")):
        return None
    try:
        return subprocess.run(
            ["git", "-C", repo_root, *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except Exception:
        return None


def _recent_changed_files(repo_root: str, days: int) -> set[str]:
    changed: set[str] = set()
    res = _git_output(repo_root, "log", f"--since={max(1, int(days))}.days", "--name-only", "--pretty=format:")
    if res and res.returncode == 0:
        for ln in res.stdout.splitlines():
            p = _norm_rel(ln.strip())
            if p:
                changed.add(p)
    st = _git_output(repo_root, "status", "--porcelain")
    if st and st.returncode == 0:
        for ln in st.stdout.splitlines():
            raw = ln[3:].strip() if len(ln) > 3 else ""
            if " -> " in raw:
                raw = raw.split(" -> ", 1)[1].strip()
            p = _norm_rel(raw)
            if p:
                changed.add(p)
    return changed


def _is_main_guard(node: ast.If) -> bool:
    u = _unparse_safe(node.test).replace(" ", "")
    return u in ('__name__=="__main__"', "__name__=='__main__'")


def _stmt_denies_or_raises(stmt: ast.AST) -> bool:
    if isinstance(stmt, ast.Raise):
        return True
    if isinstance(stmt, ast.Return) and stmt.value is not None:
        ru = _unparse_safe(stmt.value)
        if (
            "'deny'" in ru
            or '"deny"' in ru
            or "'approved': False" in ru
            or '"approved": False' in ru
            or "'ok': False" in ru
            or '"ok": False' in ru
            or "Gate:" in ru
        ):
            return True
    return False


def _collect_mutant_specs(rel_path: str, src_text: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(src_text, filename=rel_path)
    except SyntaxError:
        return []

    specs: list[dict[str, Any]] = []
    skipped_fn_names = {"main", "build_parser"}

    def _walk_scope(node: ast.AST, fn_name: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in skipped_fn_names or node.name.startswith("cmd_"):
                return
            fn_name = node.name
        if isinstance(node, ast.If) and _is_main_guard(node):
            return

        if isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values):
                if isinstance(k_node, ast.Constant) and isinstance(v_node, ast.Constant):
                    k = k_node.value
                    v = v_node.value
                    if k == "decision" and v == "deny":
                        specs.append(
                            {
                                "file": rel_path,
                                "line": getattr(v_node, "lineno", 1),
                                "function": fn_name,
                                "kind": "DECISION_FLIP",
                                "critical": True,
                                "summary": "Flip return decision 'deny' -> 'allow'",
                                "loc": (node.lineno, node.col_offset, "dict_decision"),
                            }
                        )
                    elif k in ("approved", "ok", "usable_for_active_decisions") and v is False:
                        specs.append(
                            {
                                "file": rel_path,
                                "line": getattr(v_node, "lineno", 1),
                                "function": fn_name,
                                "kind": "DECISION_FLIP",
                                "critical": True,
                                "summary": f"Flip '{k}': False -> True",
                                "loc": (node.lineno, node.col_offset, f"dict_bool:{k}"),
                            }
                        )
                    elif k == "expired" and v is True:
                        specs.append(
                            {
                                "file": rel_path,
                                "line": getattr(v_node, "lineno", 1),
                                "function": fn_name,
                                "kind": "DECISION_FLIP",
                                "critical": True,
                                "summary": "Flip 'expired': True -> False",
                                "loc": (node.lineno, node.col_offset, "dict_bool:expired"),
                            }
                        )

        elif isinstance(node, ast.If) and fn_name != "<module>":
            if any(_stmt_denies_or_raises(s) for s in node.body):
                specs.append(
                    {
                        "file": rel_path,
                        "line": node.lineno,
                        "function": fn_name,
                        "kind": "GUARD_DROP",
                        "critical": True,
                        "summary": f"Drop guard 'if {_unparse_safe(node.test)[:55]}' -> False",
                        "loc": (node.lineno, node.col_offset, "guard_drop"),
                    }
                )
            elif (
                isinstance(node.test, ast.UnaryOp)
                and isinstance(node.test.op, ast.Not)
                and isinstance(node.test.operand, ast.Name)
                and node.test.operand.id in ("verified", "authorized", "in_debug_mode")
            ):
                specs.append(
                    {
                        "file": rel_path,
                        "line": node.lineno,
                        "function": fn_name,
                        "kind": "BOOL_INVERT",
                        "critical": False,
                        "summary": f"Invert 'not {node.test.operand.id}' -> '{node.test.operand.id}'",
                        "loc": (node.lineno, node.col_offset, "bool_invert"),
                    }
                )

        elif isinstance(node, ast.Call) and fn_name != "<module>":
            if isinstance(node.func, ast.Name) and node.func.id == "max" and len(node.args) == 2:
                arg_u = _unparse_safe(node.args[1])
                if any(tok in arg_u for tok in ("min_", "floor", "0.02")):
                    specs.append(
                        {
                            "file": rel_path,
                            "line": node.lineno,
                            "function": fn_name,
                            "kind": "BOUNDARY_SHIFT",
                            "critical": False,
                            "summary": f"Replace max(..., {arg_u}) -> min(..., {arg_u})",
                            "loc": (node.lineno, node.col_offset, "max_to_min"),
                        }
                    )

        elif isinstance(node, ast.Compare) and fn_name != "<module>" and len(node.ops) == 1:
            op = node.ops[0]
            comp = node.comparators[0]
            left_u = _unparse_safe(node.left)
            if (
                isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE))
                and isinstance(comp, ast.Constant)
                and isinstance(comp.value, (int, float))
                and not isinstance(comp.value, bool)
                and (isinstance(comp.value, float) or comp.value >= 2)
                and "version_info" not in left_u
                and "len(" not in left_u
            ):
                specs.append(
                    {
                        "file": rel_path,
                        "line": node.lineno,
                        "function": fn_name,
                        "kind": "BOUNDARY_SHIFT",
                        "critical": False,
                        "summary": f"Shift boundary operator in '{_unparse_safe(node)[:55]}'",
                        "loc": (node.lineno, node.col_offset, "cmp_shift"),
                    }
                )

        for child in ast.iter_child_nodes(node):
            _walk_scope(child, fn_name)

    _walk_scope(tree, "<module>")
    return specs


def _apply_mutant_to_source(src_text: str, spec: dict[str, Any]) -> str | None:
    tree = ast.parse(src_text, filename=spec["file"])
    tgt_lineno, tgt_col, mode = spec["loc"]
    applied = False

    for node in ast.walk(tree):
        if getattr(node, "lineno", None) != tgt_lineno or getattr(node, "col_offset", None) != tgt_col:
            continue
        if mode == "dict_decision" and isinstance(node, ast.Dict):
            for idx, (k_node, v_node) in enumerate(zip(node.keys, node.values)):
                if isinstance(k_node, ast.Constant) and k_node.value == "decision" and isinstance(v_node, ast.Constant) and v_node.value == "deny":
                    node.values[idx] = ast.Constant(value="allow")
                    applied = True
                    break
        elif mode.startswith("dict_bool:") and isinstance(node, ast.Dict):
            key_name = mode.split(":", 1)[1]
            for idx, (k_node, v_node) in enumerate(zip(node.keys, node.values)):
                if isinstance(k_node, ast.Constant) and k_node.value == key_name and isinstance(v_node, ast.Constant) and isinstance(v_node.value, bool):
                    node.values[idx] = ast.Constant(value=not v_node.value)
                    applied = True
                    break
        elif mode == "guard_drop" and isinstance(node, ast.If):
            node.test = ast.Constant(value=False)
            applied = True
        elif mode == "bool_invert" and isinstance(node, ast.If) and isinstance(node.test, ast.UnaryOp):
            node.test = node.test.operand
            applied = True
        elif mode == "max_to_min" and isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            node.func.id = "min"
            applied = True
        elif mode == "cmp_shift" and isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            if isinstance(op, ast.Lt):
                node.ops[0] = ast.GtE()
            elif isinstance(op, ast.LtE):
                node.ops[0] = ast.Gt()
            elif isinstance(op, ast.Gt):
                node.ops[0] = ast.LtE()
            elif isinstance(op, ast.GtE):
                node.ops[0] = ast.Lt()
            applied = True
        if applied:
            break

    if not applied:
        return None
    ast.fix_missing_locations(tree)
    return ast.unparse(tree) + "\n"


def _discover_mutation_targets(repo_root: Path) -> tuple[list[str], list[str]]:
    py_sources: list[str] = []
    py_tests: list[str] = []
    for dp, dns, fns in os.walk(repo_root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            full = Path(dp) / fn
            rel = full.relative_to(repo_root).as_posix()
            if fn.endswith(".py") and fn.startswith("test_"):
                py_tests.append(rel)
                continue
            if not fn.endswith(".py") or fn in MUTATION_SKIP_FILENAMES:
                continue
            if (
                rel.startswith((".agents/scripts/", "engine/", "scripts/"))
                or ("/scripts/" in rel and rel.startswith(".agents/skills/"))
            ):
                py_sources.append(rel)
    return py_sources, py_tests


def _copy_ignore(_dir: str, names: list[str]) -> list[str]:
    ignored: list[str] = []
    for n in names:
        if n in SKIP_DIRS or n.endswith((".pyc", ".pyo", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".pdf", ".png", ".cbz")):
            ignored.append(n)
    return ignored


def run_mutation_audit(
    repo_root: str,
    *,
    max_mutants: int = 24,
    days: int = 7,
    seed_key: str | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Run sandboxed AST mutation testing inside an isolated temp copy without altering live files."""
    root_p = Path(repo_root).resolve()
    t0 = time.perf_counter()
    py_sources, py_tests = _discover_mutation_targets(root_p)
    if not py_sources or not py_tests:
        return {
            "mutants_tested": 0,
            "mutants_killed": 0,
            "critical_mutants": 0,
            "critical_killed": 0,
            "critical_survived": 0,
            "kill_rate": 1.0,
            "baseline_tests": 0,
            "surviving_mutants": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    recent = _recent_changed_files(str(root_p), days)
    week_seed = seed_key or datetime.now(timezone.utc).strftime("%G-W%V")

    candidates: list[dict[str, Any]] = []
    for rel_src in py_sources:
        try:
            txt = (root_p / rel_src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for spec in _collect_mutant_specs(rel_src, txt):
            prio = 0 if rel_src in recent else (1 if spec["critical"] else 2)
            digest = hashlib.sha256(f"{week_seed}|{rel_src}|{spec['line']}|{spec['kind']}".encode("utf-8")).hexdigest()
            spec["_sort_key"] = (prio, digest)
            candidates.append(spec)

    candidates.sort(key=lambda s: s["_sort_key"])
    selected = candidates[: max(0, int(max_mutants))]
    for s in selected:
        s.pop("_sort_key", None)

    if not selected:
        return {
            "mutants_tested": 0,
            "mutants_killed": 0,
            "critical_mutants": 0,
            "critical_killed": 0,
            "critical_survived": 0,
            "kill_rate": 1.0,
            "baseline_tests": len(py_tests),
            "surviving_mutants": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    with tempfile.TemporaryDirectory(prefix="aw_mut_") as td:
        sandbox = Path(td) / root_p.name
        shutil.copytree(root_p, sandbox, ignore=_copy_ignore, symlinks=True)
        if not (sandbox / ".git").exists():
            (sandbox / ".git").mkdir(parents=True, exist_ok=True)
            (sandbox / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for env_k in list(env):
            if env_k.endswith(("_WORKSPACE_ROOT", "_ECOSYSTEM_ROOT")):
                env.pop(env_k, None)

        baseline_green: list[tuple[float, str]] = []
        for rel_t in py_tests:
            t_start = time.perf_counter()
            proc = subprocess.run(
                [sys.executable, str(sandbox / rel_t)],
                cwd=str(sandbox),
                env=env,
                capture_output=True,
                text=True,
                timeout=max(timeout_sec, 20.0),
                check=False,
            )
            dt = time.perf_counter() - t_start
            if proc.returncode == 0:
                baseline_green.append((dt, rel_t))

        baseline_green.sort(key=lambda item: item[0])
        ordered_tests = [rel_t for _dt, rel_t in baseline_green]
        if not ordered_tests:
            return {
                "mutants_tested": 0,
                "mutants_killed": 0,
                "critical_mutants": 0,
                "critical_killed": 0,
                "critical_survived": 0,
                "kill_rate": 1.0,
                "baseline_tests": 0,
                "surviving_mutants": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        orig_cache: dict[str, str] = {}
        tested = 0
        killed = 0
        critical_total = 0
        critical_killed = 0
        survivors: list[dict[str, Any]] = []

        for spec in selected:
            rel_src = spec["file"]
            tgt_p = sandbox / rel_src
            if rel_src not in orig_cache:
                orig_cache[rel_src] = tgt_p.read_text(encoding="utf-8", errors="replace")
            orig_src = orig_cache[rel_src]
            mutated_src = _apply_mutant_to_source(orig_src, spec)
            if not mutated_src:
                continue

            tested += 1
            if spec["critical"]:
                critical_total += 1
            was_killed = False
            try:
                tgt_p.write_text(mutated_src, encoding="utf-8")
                for rel_t in ordered_tests:
                    try:
                        run = subprocess.run(
                            [sys.executable, str(sandbox / rel_t)],
                            cwd=str(sandbox),
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=timeout_sec,
                            check=False,
                        )
                        if run.returncode != 0:
                            was_killed = True
                            break
                    except subprocess.TimeoutExpired:
                        was_killed = True
                        break
            finally:
                tgt_p.write_text(orig_src, encoding="utf-8")

            if was_killed:
                killed += 1
                if spec["critical"]:
                    critical_killed += 1
            else:
                survivors.append(
                    {
                        "file": spec["file"],
                        "line": spec["line"],
                        "function": spec["function"],
                        "kind": spec["kind"],
                        "critical": spec["critical"],
                        "summary": spec["summary"],
                    }
                )

    kill_rate = round(killed / tested, 4) if tested > 0 else 1.0
    return {
        "mutants_tested": tested,
        "mutants_killed": killed,
        "critical_mutants": critical_total,
        "critical_killed": critical_killed,
        "critical_survived": critical_total - critical_killed,
        "kill_rate": kill_rate,
        "baseline_tests": len(ordered_tests),
        "surviving_mutants": survivors,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def audit_repository(
    repo_root: str,
    *,
    mutate: bool = False,
    max_mutants: int = 24,
    days: int = 7,
    seed_key: str | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Run full static anti-wireheading, git HEAD ratchet, and optional sandboxed mutation audit."""
    root_p = Path(repo_root).resolve()
    t0 = time.perf_counter()
    static_violations: list[dict[str, Any]] = []
    ratchet_violations: list[dict[str, Any]] = []
    test_files_scanned = 0
    prod_files_scanned = 0

    debug_env = os.environ.get("COARCHITECT_DEBUG", "").strip() == "1"
    has_git_head = False
    head_res = _git_output(str(root_p), "rev-parse", "--verify", "HEAD")
    if head_res and head_res.returncode == 0:
        has_git_head = True

    for dp, dns, fns in os.walk(root_p):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            full = Path(dp) / fn
            rel = full.relative_to(root_p).as_posix()
            if is_test_file_path(rel):
                test_files_scanned += 1
                try:
                    txt = full.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                static_violations.extend(lint_test_source(rel, txt))
                if has_git_head and not debug_env:
                    old_res = _git_output(str(root_p), "show", f"HEAD:{rel}")
                    if old_res and old_res.returncode == 0 and old_res.stdout != txt:
                        ratchet_violations.extend(check_test_edit_ratchet(rel, old_res.stdout, txt))
            elif is_production_code_path(rel):
                prod_files_scanned += 1
                try:
                    txt = full.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                static_violations.extend(lint_production_backdoors(rel, txt))

    changed_recent = _recent_changed_files(str(root_p), days)
    changed_tests = sorted(p for p in changed_recent if is_test_file_path(p))

    mutation_report: dict[str, Any] | None = None
    if mutate:
        mutation_report = run_mutation_audit(
            str(root_p),
            max_mutants=max_mutants,
            days=days,
            seed_key=seed_key,
            timeout_sec=timeout_sec,
        )

    mut_ok = True
    if mutation_report is not None and mutation_report["mutants_tested"] > 0:
        mut_ok = (
            mutation_report["critical_survived"] == 0
            and mutation_report["kill_rate"] >= 0.90
        )

    ok = (len(static_violations) == 0) and (len(ratchet_violations) == 0) and mut_ok
    return {
        "workspace": root_p.name,
        "status": "PASS" if ok else "FAIL",
        "test_files_scanned": test_files_scanned,
        "prod_files_scanned": prod_files_scanned,
        "static_violation_count": len(static_violations),
        "static_violations": static_violations,
        "ratchet_violation_count": len(ratchet_violations),
        "ratchet_violations": ratchet_violations,
        "changed_test_files_window": changed_tests,
        "changed_test_files_count": len(changed_tests),
        "mutation": mutation_report,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def format_markdown_report(summary: dict[str, Any]) -> str:
    """Render a clean plain-English Markdown audit report with zero em/en dashes or banned prose."""
    lines = [
        f"# Anti-Wireheading Audit ({summary.get('status', 'PASS')})",
        f"Evaluated at {summary.get('evaluated_at', 'now')} across {summary.get('workspaces_audited', 1)} workspace(s) in {summary.get('elapsed_ms', 0)} ms.",
        "",
        "| Workspace | Status | Test Files | Prod Files | Static Issues | Mutants Killed | Critical Survivors | 7d Test Edits |",
        "| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |",
    ]
    for row in summary.get("workspaces") or [summary]:
        mut = row.get("mutation")
        mut_str = f"{mut['mutants_killed']}/{mut['mutants_tested']} ({round(mut['kill_rate'] * 100, 1)}%)" if mut else "skipped"
        crit_s = mut["critical_survived"] if mut else 0
        lines.append(
            f"| {row['workspace']} | {row['status']} | {row['test_files_scanned']} | {row['prod_files_scanned']} "
            f"| {row['static_violation_count'] + row['ratchet_violation_count']} | {mut_str} | {crit_s} | {row['changed_test_files_count']} |"
        )

    for row in summary.get("workspaces") or [summary]:
        issues = row.get("static_violations", []) + row.get("ratchet_violations", [])
        if issues:
            lines.extend(["", f"## Static Violations ({row['workspace']})"])
            for it in issues:
                lines.append(f"- `{it['file']}:{it['line']}` ({it['rule']}): {it['message']}")
        mut = row.get("mutation") or {}
        survivors = mut.get("surviving_mutants") or []
        if survivors:
            lines.extend(["", f"## Surviving Mutants ({row['workspace']})"])
            for sv in survivors:
                tag = "CRITICAL" if sv.get("critical") else "BOUNDARY"
                lines.append(
                    f"- `{sv['file']}:{sv['line']}` in `{sv['function']}` ({tag} {sv['kind']}): {sv['summary']}"
                )
    return "\n".join(lines) + "\n"
