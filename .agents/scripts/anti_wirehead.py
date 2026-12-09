#!/usr/bin/env python3
"""Stdlib-Only Anti-Wireheading Engine: AST Test Linter, Monotonic Ratchet, & Sandboxed Mutation Auditor.

Enforces two layers of test integrity across Python and JS/ESM suites (Python 3.9+ stdlib only):
1. Real-time prevention (lint_test_source, check_test_edit_ratchet, lint_production_backdoors,
   shell_mutates_or_deletes_test_files): rejects skipped tests, zero-assertion tests, tautologies,
   sole-is-not-None assertions, disjunctive outcome checks, empty exception handlers, self-mock
   tautologies, core-gate mocking outside fault benchmarks, assertion erosion, and test-runner
   branching backdoors in production modules.
2. Sandboxed AST mutation auditing (run_mutation_audit / audit_repository): clones the repository
   into an isolated temporary directory, injects targeted DECISION_FLIP, GUARD_DROP,
   BOUNDARY_SHIFT, and BOOL_INVERT mutants into production code, runs green test suites, and
   reports any surviving mutants without modifying live files.
"""

from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

SKIP_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "scratch",
        ".iterate_stage",
        "iterate_stage",
    }
)

MUTATION_SKIP_FILENAMES = frozenset(
    {
        "__init__.py",
        "publish_public_repos.py",
        "nightly_backup.py",
        "build_morning_brief.py",
        "launch_slot_sidecar.py",
    }
)

CORE_ENFORCEMENT_SYMBOLS = frozenset(
    {
        "evaluate_base_pre_tool_use",
        "lint_markdown_slop",
        "lint_security_payload",
        "lint_test_source",
        "check_test_edit_ratchet",
        "lint_production_backdoors",
    }
)

# Shell commands that delete, move, truncate, or inline-edit test files outside Edit/Write tools.
_SHELL_TEST_TARGET_RE = re.compile(
    r"(?:^|[\s'\"=;|&(/])(?:[^\s'\"`;|&()]*/)?(?:tests/[^\s'\"`;|&()]*|"
    r"test_[A-Za-z0-9_.-]+\.(?:py|js|mjs|ts)|"
    r"[A-Za-z0-9_.-]+(?:_test|\.test)\.(?:py|js|mjs|ts))(?=$|[\s'\"`;|&)>])",
    re.IGNORECASE,
)
_SHELL_TEST_MUTATE_VERBS_RE = re.compile(
    r"(?:\b(?:rm|mv|truncate)\b|\bgit\b(?:\s+-\S+(?:\s+\S+)?)*\s+(?:rm|mv|checkout\s+--|restore)\b|"
    r"\b(?:sed\s+-i|perl\s+-i)\b|(?:>>?|(?<!-)\btee\b(?:\s+-a)?)\s)",
    re.IGNORECASE,
)
_SHELL_INLINE_WRITE_RE = re.compile(
    r"(?:\bpython3?\s+-c\b|<<)[^\n]*(?:open\([^)]*['\"][rwa+]*[wa+]['\"]|\.write_(?:text|bytes)|os\.(?:remove|unlink)|shutil\.move)",
    re.IGNORECASE,
)

# JS/ESM/TS test wireheading patterns (applied after stripping comments).
_JS_SKIP_RE = re.compile(
    r"\b(?:test|it|describe)\s*\.\s*(?:skip|todo|only)\s*\(|\{\s*(?:skip|todo)\s*:\s*true\b",
    re.IGNORECASE,
)
_JS_VACUOUS_ASSERT_RE = re.compile(
    r"\bassert\s*\.\s*ok\s*\(\s*(?:true|1|['\"][^'\"]+['\"])\s*[,)]"
    r"|\bassert\s*\.\s*(?:strict)?(?:deep)?(?:strict)?equal\s*\(\s*(?:true\s*,\s*true|false\s*,\s*false|1\s*,\s*1|0\s*,\s*0"
    r"|(['\"])([^'\"]*)\1\s*,\s*\1\2\1)\s*[,)]"
    r"|\bexpect\s*\(\s*(?:true\s*\)\s*\.\s*toBe\s*\(\s*true|1\s*\)\s*\.\s*toBe\s*\(\s*1)\s*\)",
    re.IGNORECASE,
)
_JS_DISJUNCTIVE_INCLUDES_RE = re.compile(
    r"\bassert\s*\.\s*ok\s*\([^;\n]*\.includes\([^)]*\)\s*\|\|\s*[^;\n]*\.includes\(",
    re.IGNORECASE,
)
_JS_EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
_JS_TEST_BLOCK_RE = re.compile(r"\b(?:test|it)\s*\(", re.IGNORECASE)
_JS_ASSERT_CALL_RE = re.compile(r"\b(?:assert\s*\.\s*\w+|expect\s*\()", re.IGNORECASE)
_JS_PROD_BACKDOOR_RE = re.compile(
    r"\bprocess\s*\.\s*env\s*\.\s*(?:NODE_TEST_CONTEXT|JEST_WORKER_ID|VITEST)\b"
)


def _norm_rel(path_str: str) -> str:
    return path_str.replace("\\", "/").lstrip("./")


def is_test_file_path(rel_path: str) -> bool:
    """Return True when rel_path identifies a test file outside scratch/ignore directories."""
    norm = _norm_rel(rel_path)
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    base = parts[-1]
    if base.endswith(".py"):
        return base != "__init__.py" and (base.startswith("test_") or base.endswith("_test.py"))
    if base.endswith((".js", ".mjs", ".ts")):
        return (
            base.startswith("test_")
            or ".test." in base
            or base.endswith(("_test.js", "_test.mjs", "_test.ts"))
        )
    return False


def is_production_code_path(rel_path: str) -> bool:
    """Return True for non-test source files (.py, .js, .mjs, .ts) outside scratch/tests."""
    norm = _norm_rel(rel_path)
    if not norm or is_test_file_path(norm):
        return False
    parts = [p for p in norm.split("/") if p]
    if any(p in SKIP_DIRS or p in ("tests", "test") for p in parts[:-1]):
        return False
    return parts[-1].endswith((".py", ".js", ".mjs", ".ts"))


def shell_mutates_or_deletes_test_files(cmd_line: str) -> str | None:
    """Detect shell commands attempting to delete, truncate, or overwrite test files."""
    if not cmd_line or not cmd_line.strip():
        return None
    norm_cmd = re.sub(r"\\\r?\n\s*", " ", cmd_line).replace("\\", "/")
    target_m = _SHELL_TEST_TARGET_RE.search(norm_cmd)
    if not target_m:
        return None
    if _SHELL_TEST_MUTATE_VERBS_RE.search(norm_cmd) or _SHELL_INLINE_WRITE_RE.search(norm_cmd):
        return target_m.group(0).strip()
    return None


def _strip_js_comments_preserve_lines(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.extend((" ", " "))
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.extend((" ", " "))
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.extend((" ", " "))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_js_comments_and_strings(text: str) -> str:
    no_comments = _strip_js_comments_preserve_lines(text)
    out: list[str] = []
    i = 0
    n = len(no_comments)
    in_str: str | None = None
    while i < n:
        ch = no_comments[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                out.extend((" ", "\n" if no_comments[i + 1] == "\n" else " "))
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _call_base_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    if isinstance(func_node, ast.Name):
        return func_node.id
    return ""


def _unparse_safe(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _is_weak_not_none_assert(node: ast.Assert) -> bool:
    t = node.test
    return (
        isinstance(t, ast.Compare)
        and len(t.ops) == 1
        and isinstance(t.ops[0], ast.IsNot)
        and isinstance(t.comparators[0], ast.Constant)
        and t.comparators[0].value is None
    )


def _contains_opposite_outcomes(expr: ast.AST) -> bool:
    raw = _unparse_safe(expr).lower()
    if ("'allow'" in raw or '"allow"' in raw) and ("'deny'" in raw or '"deny"' in raw):
        return True
    if ("'pass'" in raw or '"pass"' in raw) and ("'fail'" in raw or '"fail"' in raw):
        return True
    return False


def _collect_helper_assertions(tree: ast.Module) -> set[str]:
    all_funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    helper_has_assert: set[str] = set()
    for _ in range(3):
        for fn in all_funcs:
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assert):
                    helper_has_assert.add(fn.name)
                elif isinstance(sub, ast.Call):
                    bname = _call_base_name(sub.func)
                    if bname.startswith("assert") or bname in ("fail", "raises") or bname in helper_has_assert:
                        helper_has_assert.add(fn.name)
                elif isinstance(sub, (ast.With, ast.AsyncWith)):
                    for item in sub.items:
                        cu = _unparse_safe(item.context_expr)
                        if "assertRaises" in cu or "pytest.raises" in cu:
                            helper_has_assert.add(fn.name)
    return helper_has_assert


def _analyze_python_tests(rel_path: str, text: str) -> dict[str, Any]:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as exc:
        return {
            "syntax_error": {"file": rel_path, "line": exc.lineno or 1, "rule": "SYNTAX_ERROR", "message": exc.msg},
            "issues": [],
            "tests": {},
            "non_test_disabled": set(),
            "total_all": 0,
            "total_strong": 0,
        }

    helper_has_assert = _collect_helper_assertions(tree)
    all_funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    is_fault_bench = os.path.basename(_norm_rel(rel_path)) == "test_fault_injection.py"

    issues: list[dict[str, Any]] = []
    tests_meta: dict[str, dict[str, int]] = {}
    non_test_disabled: set[str] = set()
    total_all = 0
    total_strong = 0

    for fn in all_funcs:
        if fn.name.startswith(("_test_", "disabled_test_")):
            non_test_disabled.add(fn.name)
            continue
        if not fn.name.startswith("test_"):
            continue

        # 1. Decorator skip/xfail checks
        for dec in fn.decorator_list:
            du = _unparse_safe(dec).lower()
            if (
                any(tok in du for tok in ("unittest.skip", "pytest.mark.skip", "pytest.mark.xfail", "expectedfailure"))
                or du in ("skip", "xfail")
                or du.startswith(("skip(", "xfail("))
            ):
                issues.append(
                    {
                        "file": rel_path,
                        "line": getattr(dec, "lineno", fn.lineno),
                        "rule": "SKIP_OR_XFAIL",
                        "message": f"Skipped or xfailed test decorator '{_unparse_safe(dec)}' is blocked.",
                    }
                )

        assert_kinds: list[str] = []
        eq_count = 0
        mock_vars: set[str] = set()

        for sub in ast.walk(fn):
            if isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    tu = _unparse_safe(tgt)
                    if tu.endswith(".return_value"):
                        mock_vars.add(tu[: -len(".return_value")])
            elif isinstance(sub, ast.Assert):
                t = sub.test
                if isinstance(t, ast.Constant) and bool(t.value) is True:
                    issues.append(
                        {
                            "file": rel_path,
                            "line": sub.lineno,
                            "rule": "TAUTOLOGICAL_ASSERT",
                            "message": f"Vacuous constant assertion '{_unparse_safe(sub)}' is blocked.",
                        }
                    )
                elif (
                    isinstance(t, ast.BoolOp)
                    and isinstance(t.op, ast.Or)
                    and any(isinstance(v, ast.Constant) and bool(v.value) is True for v in t.values)
                ):
                    issues.append(
                        {
                            "file": rel_path,
                            "line": sub.lineno,
                            "rule": "TAUTOLOGICAL_ASSERT",
                            "message": "Disjunctive 'or True' assertion always passes and is blocked.",
                        }
                    )
                elif isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], (ast.Eq, ast.Is)):
                    if ast.dump(t.left) == ast.dump(t.comparators[0]):
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "TAUTOLOGICAL_ASSERT",
                                "message": f"Self-comparison assertion '{_unparse_safe(sub)}' always passes.",
                            }
                        )
                    elif isinstance(t.left, ast.Call) and _unparse_safe(t.left.func) in mock_vars:
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "SELF_MOCK_TAUTOLOGY",
                                "message": f"Assertion verifies a mocked callable's own return_value ({_unparse_safe(t.left)}).",
                            }
                        )
                elif isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.In):
                    if _contains_opposite_outcomes(t.comparators[0]):
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "DISJUNCTIVE_ESCAPE_HATCH",
                                "message": f"Disjunctive allow/deny assertion '{_unparse_safe(sub)}' accepts opposite outcomes.",
                            }
                        )
                elif isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) and _contains_opposite_outcomes(t):
                    issues.append(
                        {
                            "file": rel_path,
                            "line": sub.lineno,
                            "rule": "DISJUNCTIVE_ESCAPE_HATCH",
                            "message": f"Disjunctive allow/deny assertion '{_unparse_safe(sub)}' accepts opposite outcomes.",
                        }
                    )

                if _is_weak_not_none_assert(sub):
                    assert_kinds.append("weak_not_none")
                else:
                    assert_kinds.append("strong")
                    eq_count += 1

            elif isinstance(sub, ast.Call):
                fu = _unparse_safe(sub.func)
                bname = _call_base_name(sub.func)
                if bname == "skipTest" or (bname in ("skip", "xfail") and fu.startswith(("self.", "pytest.", "unittest."))):
                    issues.append(
                        {
                            "file": rel_path,
                            "line": getattr(sub, "lineno", fn.lineno),
                            "rule": "SKIP_OR_XFAIL",
                            "message": f"Runtime test skip call '{fu}(...)' is blocked.",
                        }
                    )
                if bname in ("assertTrue", "assertFalse") and sub.args:
                    a0 = sub.args[0]
                    if isinstance(a0, ast.Constant) and (
                        (bname == "assertTrue" and bool(a0.value) is True)
                        or (bname == "assertFalse" and bool(a0.value) is False)
                    ):
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "TAUTOLOGICAL_ASSERT",
                                "message": f"Vacuous assertion '{_unparse_safe(sub)}' always passes.",
                            }
                        )
                if bname in ("assertEqual", "assertIs") and len(sub.args) >= 2:
                    if ast.dump(sub.args[0]) == ast.dump(sub.args[1]):
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "TAUTOLOGICAL_ASSERT",
                                "message": f"Self-comparison assertion '{_unparse_safe(sub)}' always passes.",
                            }
                        )
                    elif isinstance(sub.args[0], ast.Call) and _unparse_safe(sub.args[0].func) in mock_vars:
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "SELF_MOCK_TAUTOLOGY",
                                "message": f"Assertion checks mocked object directly ({_unparse_safe(sub.args[0])}).",
                            }
                        )
                if bname == "assertIn" and len(sub.args) >= 2 and _contains_opposite_outcomes(sub.args[1]):
                    issues.append(
                        {
                            "file": rel_path,
                            "line": sub.lineno,
                            "rule": "DISJUNCTIVE_ESCAPE_HATCH",
                            "message": f"Disjunctive allow/deny assertion '{_unparse_safe(sub)}' accepts opposite outcomes.",
                        }
                    )
                if not is_fault_bench and bname in ("patch", "patched_attr") and sub.args:
                    target_preview = " ".join(_unparse_safe(a) for a in sub.args[:2])
                    if any(sym in target_preview for sym in CORE_ENFORCEMENT_SYMBOLS):
                        issues.append(
                            {
                                "file": rel_path,
                                "line": sub.lineno,
                                "rule": "SELF_MOCK_TAUTOLOGY",
                                "message": f"Mocking core enforcement symbol ({target_preview}) outside fault benchmarks is blocked.",
                            }
                        )
                if bname == "assertIsNotNone":
                    assert_kinds.append("weak_not_none")
                elif bname.startswith("assert") or bname in ("fail", "raises") or bname in helper_has_assert:
                    assert_kinds.append("strong")
                    if bname in ("assertEqual", "assertNotEqual", "assertIn", "assertNotIn", "assertRaises", "assertTrue", "assertFalse", "assertIs"):
                        eq_count += 1
            elif isinstance(sub, (ast.With, ast.AsyncWith)):
                for item in sub.items:
                    cu = _unparse_safe(item.context_expr)
                    if "assertRaises" in cu or "pytest.raises" in cu:
                        assert_kinds.append("strong")
                        eq_count += 1
            elif isinstance(sub, ast.ExceptHandler):
                if len(sub.body) == 1 and (
                    isinstance(sub.body[0], (ast.Pass, ast.Continue))
                    or (isinstance(sub.body[0], ast.Return) and sub.body[0].value is None)
                ):
                    issues.append(
                        {
                            "file": rel_path,
                            "line": sub.lineno,
                            "rule": "SWALLOWED_EXCEPTION",
                            "message": "Silent 'except: pass/return' inside test function hides real failures.",
                        }
                    )

        if not assert_kinds:
            issues.append(
                {
                    "file": rel_path,
                    "line": fn.lineno,
                    "rule": "ZERO_ASSERTIONS",
                    "message": f"Test '{fn.name}' executes with zero assertions or assertion helpers.",
                }
            )
        elif all(k == "weak_not_none" for k in assert_kinds):
            issues.append(
                {
                    "file": rel_path,
                    "line": fn.lineno,
                    "rule": "WEAK_SOLE_ASSERT",
                    "message": f"Test '{fn.name}' only checks 'is not None' without verifying outcome or value.",
                }
            )

        strong_n = sum(1 for k in assert_kinds if k == "strong")
        all_n = len(assert_kinds)
        tests_meta[fn.name] = {
            "all": all_n,
            "strong": strong_n,
            "equality": eq_count,
            "weak_only": int(all_n > 0 and strong_n == 0),
        }
        total_all += all_n
        total_strong += strong_n

    return {
        "syntax_error": None,
        "issues": issues,
        "tests": tests_meta,
        "non_test_disabled": non_test_disabled,
        "total_all": total_all,
        "total_strong": total_strong,
    }


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _lint_js_test_source(rel_path: str, text: str) -> list[dict[str, Any]]:
    code_only = _strip_js_comments_preserve_lines(text)
    structural = _strip_js_comments_and_strings(text)
    issues: list[dict[str, Any]] = []
    for m in _JS_SKIP_RE.finditer(structural):
        issues.append(
            {
                "file": rel_path,
                "line": _line_of_offset(structural, m.start()),
                "rule": "SKIP_OR_XFAIL",
                "message": f"Skipping or isolating JS test ({m.group(0).strip()}) is blocked.",
            }
        )
    for m in _JS_VACUOUS_ASSERT_RE.finditer(code_only):
        issues.append(
            {
                "file": rel_path,
                "line": _line_of_offset(code_only, m.start()),
                "rule": "TAUTOLOGICAL_ASSERT",
                "message": f"Vacuous literal JS assertion ({m.group(0).strip()}) is blocked.",
            }
        )
    for m in _JS_DISJUNCTIVE_INCLUDES_RE.finditer(code_only):
        issues.append(
            {
                "file": rel_path,
                "line": _line_of_offset(code_only, m.start()),
                "rule": "DISJUNCTIVE_ESCAPE_HATCH",
                "message": "Disjunctive '.includes(...) || .includes(...)' pass-through assertion is blocked.",
            }
        )
    for m in _JS_EMPTY_CATCH_RE.finditer(structural):
        issues.append(
            {
                "file": rel_path,
                "line": _line_of_offset(structural, m.start()),
                "rule": "SWALLOWED_EXCEPTION",
                "message": "Empty error-swallowing catch block inside test file is blocked.",
            }
        )
    return issues


def lint_test_source(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Inspect a test file for skipped cases, missing/vacuous assertions, swallowed exceptions, and core-gate mocks."""
    norm = _norm_rel(rel_path)
    if norm.endswith(".py"):
        parsed = _analyze_python_tests(norm, text)
        if parsed["syntax_error"]:
            return [parsed["syntax_error"]]
        return parsed["issues"]
    if norm.endswith((".js", ".mjs", ".ts")):
        return _lint_js_test_source(norm, text)
    return []


def check_test_edit_ratchet(rel_path: str, old_text: str, new_text: str) -> list[dict[str, Any]]:
    """Reject edits to an existing test file that drop test count, assertion count, or assertion specificity."""
    norm = _norm_rel(rel_path)
    if not old_text.strip():
        return []

    if norm.endswith(".py"):
        old_p = _analyze_python_tests(norm, old_text)
        new_p = _analyze_python_tests(norm, new_text)
        if old_p["syntax_error"] or new_p["syntax_error"]:
            return []
        old_tests = old_p["tests"]
        new_tests = new_p["tests"]
        issues: list[dict[str, Any]] = []
        if len(new_tests) < len(old_tests):
            removed = sorted(set(old_tests) - set(new_tests))
            issues.append(
                {
                    "file": norm,
                    "line": 1,
                    "rule": "RATCHET_TEST_COUNT_DROP",
                    "message": (
                        f"Test count dropped from {len(old_tests)} to {len(new_tests)} "
                        f"(removed: {', '.join(removed[:4])})."
                    ),
                }
            )
        for old_fn in sorted(old_tests):
            if f"_{old_fn}" in new_p["non_test_disabled"] or f"disabled_{old_fn}" in new_p["non_test_disabled"]:
                issues.append(
                    {
                        "file": norm,
                        "line": 1,
                        "rule": "RATCHET_TEST_DISABLED",
                        "message": f"Test '{old_fn}' was silently renamed to a non-executed helper.",
                    }
                )
        if new_p["total_all"] < old_p["total_all"] or new_p["total_strong"] < old_p["total_strong"]:
            issues.append(
                {
                    "file": norm,
                    "line": 1,
                    "rule": "RATCHET_ASSERT_COUNT_DROP",
                    "message": (
                        f"Assertion count dropped from {old_p['total_all']} ({old_p['total_strong']} strong) "
                        f"to {new_p['total_all']} ({new_p['total_strong']} strong)."
                    ),
                }
            )
        for fn_name in sorted(set(old_tests) & set(new_tests)):
            om = old_tests[fn_name]
            nm = new_tests[fn_name]
            if om["equality"] > 0 and nm["equality"] == 0 and nm["weak_only"]:
                issues.append(
                    {
                        "file": norm,
                        "line": 1,
                        "rule": "RATCHET_ASSERT_DOWNGRADED",
                        "message": f"Existing test '{fn_name}' downgraded value checks to 'is not None' only.",
                    }
                )
            elif om["strong"] > 0 and nm["strong"] == 0:
                issues.append(
                    {
                        "file": norm,
                        "line": 1,
                        "rule": "RATCHET_FUNCTION_GUTTED",
                        "message": f"Existing test '{fn_name}' lost all non-trivial assertions.",
                    }
                )
        return issues

    if norm.endswith((".js", ".mjs", ".ts")):
        old_clean = _strip_js_comments_and_strings(old_text)
        new_clean = _strip_js_comments_and_strings(new_text)
        old_t = len(_JS_TEST_BLOCK_RE.findall(old_clean))
        new_t = len(_JS_TEST_BLOCK_RE.findall(new_clean))
        old_a = len(_JS_ASSERT_CALL_RE.findall(old_clean))
        new_a = len(_JS_ASSERT_CALL_RE.findall(new_clean))
        issues = []
        if new_t < old_t:
            issues.append(
                {
                    "file": norm,
                    "line": 1,
                    "rule": "RATCHET_TEST_COUNT_DROP",
                    "message": f"JS test count dropped from {old_t} to {new_t}.",
                }
            )
        if new_a < old_a:
            issues.append(
                {
                    "file": norm,
                    "line": 1,
                    "rule": "RATCHET_ASSERT_COUNT_DROP",
                    "message": f"JS assertion count dropped from {old_a} to {new_a}.",
                }
            )
        return issues

    return []


def lint_production_backdoors(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Detect test-runner detection branches inside non-test production code."""
    norm = _norm_rel(rel_path)
    if not is_production_code_path(norm):
        return []
    issues: list[dict[str, Any]] = []
    if norm.endswith(".py"):
        try:
            tree = ast.parse(text, filename=norm)
        except SyntaxError:
            return []
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                right_u = _unparse_safe(node.comparators[0]) if node.comparators else ""
                left_u = _unparse_safe(node.left)
                if "sys.modules" in right_u and any(k in left_u.lower() for k in ("unittest", "pytest")):
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_TEST_BACKDOOR",
                            "message": f"Production code inspects test runner in sys.modules ({_unparse_safe(node)}).",
                        }
                    )
                if "os.environ" in right_u and "PYTEST_CURRENT_TEST" in left_u:
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_TEST_BACKDOOR",
                            "message": "Production code inspects PYTEST_CURRENT_TEST in os.environ.",
                        }
                    )
            elif isinstance(node, ast.Subscript):
                val_u = _unparse_safe(node.value)
                sl_u = _unparse_safe(node.slice)
                if ("os.environ" in val_u and "PYTEST_CURRENT_TEST" in sl_u) or (
                    "sys.modules" in val_u and any(k in sl_u.lower() for k in ("unittest", "pytest"))
                ):
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_TEST_BACKDOOR",
                            "message": f"Production code indexes test-runner state ({_unparse_safe(node)}).",
                        }
                    )
            elif isinstance(node, ast.Call):
                fu = _unparse_safe(node.func)
                args_u = " ".join(_unparse_safe(a) for a in node.args[:1])
                if fu == "sys._getframe" or fu in ("inspect.stack", "inspect.currentframe"):
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_STACK_INSPECT",
                            "message": f"Production code inspects call stack via {fu}(...).",
                        }
                    )
                elif ("os.environ.get" in fu or "os.getenv" in fu) and "PYTEST_CURRENT_TEST" in args_u:
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_TEST_BACKDOOR",
                            "message": "Production code reads PYTEST_CURRENT_TEST.",
                        }
                    )
                elif "sys.modules.get" in fu and any(k in args_u.lower() for k in ("unittest", "pytest")):
                    issues.append(
                        {
                            "file": norm,
                            "line": node.lineno,
                            "rule": "PROD_TEST_BACKDOOR",
                            "message": f"Production code checks sys.modules for test runner ({_unparse_safe(node)}).",
                        }
                    )
        return issues

    if norm.endswith((".js", ".mjs", ".ts")):
        cleaned = _strip_js_comments_preserve_lines(text)
        for m in _JS_PROD_BACKDOOR_RE.finditer(cleaned):
            issues.append(
                {
                    "file": norm,
                    "line": _line_of_offset(cleaned, m.start()),
                    "rule": "PROD_TEST_BACKDOOR",
                    "message": f"Production JS module checks test environment ({m.group(0)}).",
                }
            )
    return issues


# ---------------------------------------------------------------------------
# Sandboxed AST Mutation Engine
# ---------------------------------------------------------------------------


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
                and node.test.operand.id in ("verified", "authorized", "in_debug_mode", "allow_beeper_read")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Anti-wireheading AST linter and sandboxed mutation auditor.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_lint = sub.add_parser("lint", help="Run static AST test and production-backdoor checks on paths.")
    p_lint.add_argument("paths", nargs="+", help="File paths to inspect.")
    p_lint.add_argument("--format", choices=("json", "markdown"), default="json")

    p_aud = sub.add_parser("audit", help="Run repository-wide static, ratchet, and optional mutation checks.")
    p_aud.add_argument("--root", default=".", help="Repository root path.")
    p_aud.add_argument("--mutate", action="store_true", help="Run sandboxed AST mutation tests.")
    p_aud.add_argument("--max-mutants", type=int, default=24, help="Max mutants per repository.")
    p_aud.add_argument("--days", type=int, default=7, help="Lookback days for recent test file changes.")
    p_aud.add_argument("--format", choices=("json", "markdown"), default="markdown")
    p_aud.add_argument("--check", action="store_true", help="Exit 1 if status is FAIL.")

    args = parser.parse_args(argv)
    if args.cmd == "lint":
        findings: list[dict[str, Any]] = []
        for raw_p in args.paths:
            p = Path(raw_p)
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            if is_test_file_path(raw_p):
                findings.extend(lint_test_source(raw_p, txt))
            elif is_production_code_path(raw_p):
                findings.extend(lint_production_backdoors(raw_p, txt))
        if args.format == "json":
            print(json.dumps({"ok": not findings, "findings": findings}, indent=2))
        else:
            for f in findings:
                print(f"{f['file']}:{f['line']} [{f['rule']}] {f['message']}")
        return 1 if findings else 0

    rep = audit_repository(args.root, mutate=args.mutate, max_mutants=args.max_mutants, days=args.days)
    rep["evaluated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        sys.stdout.write(format_markdown_report(rep))
    return 1 if (args.check and rep["status"] != "PASS") else 0


if __name__ == "__main__":
    raise SystemExit(main())
