#!/usr/bin/env python3
"""JS/ESM/TS comment stripping, static test linting, assertion ratchet, and backdoor checks."""

from __future__ import annotations

import re
from typing import Any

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


def _check_js_test_ratchet(norm: str, old_text: str, new_text: str) -> list[dict[str, Any]]:
    old_clean = _strip_js_comments_and_strings(old_text)
    new_clean = _strip_js_comments_and_strings(new_text)
    old_t = len(_JS_TEST_BLOCK_RE.findall(old_clean))
    new_t = len(_JS_TEST_BLOCK_RE.findall(new_clean))
    old_a = len(_JS_ASSERT_CALL_RE.findall(old_clean))
    new_a = len(_JS_ASSERT_CALL_RE.findall(new_clean))
    issues: list[dict[str, Any]] = []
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


def _lint_js_production_backdoors(norm: str, text: str) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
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
