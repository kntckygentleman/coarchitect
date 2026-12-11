#!/usr/bin/env python3
"""Public Anti-Wireheading facade and CLI shim (`anti_wirehead.py`, <=120L).

Re-exports static AST/JS linting eagerly from `.agents/scripts/wirehead/static_lint.py`
while lazy-loading `.agents/scripts/wirehead/mutation_runner.py` so `PreToolUse` and
`precommit_guard.py` never pay mutation-runner import cost.
"""

from __future__ import annotations

import importlib
import os
import sys
from typing import Any, Callable

_WIREHEAD_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _WIREHEAD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _WIREHEAD_SCRIPTS_DIR)

from wirehead.static_lint import (  # noqa: E402, F401
    CORE_ENFORCEMENT_SYMBOLS, SKIP_DIRS, _JS_ASSERT_CALL_RE, _JS_DISJUNCTIVE_INCLUDES_RE,
    _JS_EMPTY_CATCH_RE, _JS_PROD_BACKDOOR_RE, _JS_SKIP_RE, _JS_TEST_BLOCK_RE,
    _JS_VACUOUS_ASSERT_RE, _SHELL_INLINE_WRITE_RE, _SHELL_TEST_MUTATE_VERBS_RE,
    _SHELL_TEST_TARGET_RE, _analyze_python_tests, _call_base_name, _check_js_test_ratchet,
    _collect_helper_assertions, _contains_opposite_outcomes, _is_weak_not_none_assert,
    _line_of_offset, _lint_js_production_backdoors, _lint_js_test_source, _norm_rel,
    _strip_js_comments_and_strings, _strip_js_comments_preserve_lines, _unparse_safe,
    check_test_edit_ratchet, is_production_code_path, is_test_file_path,
    lint_production_backdoors, lint_test_source, shell_mutates_or_deletes_test_files,
)


def _lazy_fn(mod_name: str, fn_name: str) -> Callable[..., Any]:
    target_fn: Callable[..., Any] | None = None

    def _proxy(*args: Any, **kwargs: Any) -> Any:
        nonlocal target_fn
        if target_fn is None:
            mod = importlib.import_module(f"wirehead.{mod_name}")
            target_fn = getattr(mod, fn_name)
            if globals().get(fn_name) is _proxy:
                globals()[fn_name] = target_fn
        return target_fn(*args, **kwargs)

    _proxy.__name__ = fn_name
    return _proxy


run_mutation_audit = _lazy_fn("mutation_runner", "run_mutation_audit")
audit_repository = _lazy_fn("mutation_runner", "audit_repository")
format_markdown_report = _lazy_fn("mutation_runner", "format_markdown_report")


def __getattr__(name: str) -> Any:
    if name.startswith("__") and name.endswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module("wirehead.mutation_runner")
    if hasattr(mod, name):
        val = getattr(mod, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    from datetime import datetime, timezone
    import json
    from pathlib import Path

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
