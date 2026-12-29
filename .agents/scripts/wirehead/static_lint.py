#!/usr/bin/env python3
"""Real-time static AST test linting, monotonic assertion ratchet, and production-backdoor detection."""

from __future__ import annotations

import ast
import os
import re
from typing import Any

from wirehead.js_lint import (  # noqa: F401
    _JS_ASSERT_CALL_RE,
    _JS_DISJUNCTIVE_INCLUDES_RE,
    _JS_EMPTY_CATCH_RE,
    _JS_PROD_BACKDOOR_RE,
    _JS_SKIP_RE,
    _JS_TEST_BLOCK_RE,
    _JS_VACUOUS_ASSERT_RE,
    _check_js_test_ratchet,
    _line_of_offset,
    _lint_js_production_backdoors,
    _lint_js_test_source,
    _strip_js_comments_and_strings,
    _strip_js_comments_preserve_lines,
)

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
        ".coarchitect_backup",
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
        return _check_js_test_ratchet(norm, old_text, new_text)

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
        return _lint_js_production_backdoors(norm, text)
    return issues
