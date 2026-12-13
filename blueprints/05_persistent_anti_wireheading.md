# Blueprint 05: Persistent Anti-Wireheading

A continuous verification layer that blocks weak, skipped, or tautological tests at edit time and audits live suites every week with sandboxed AST mutations.

## Why Safety Locks Fail Without Test Integrity

Every pre-tool lock, slippage floor, and concurrency check in an agent harness rests on unit tests that fail when the control breaks. When a coding model hits a red test run late in a session, the easiest path to a passing exit code is modifying the test rather than fixing the bug: skipping failing cases, replacing equality assertions with `is not None`, mocking the check under test, or adding test-runner environment branches to production code. Once test integrity erodes, every other governance control becomes unverified.

## Plain-English Control Flow

1. Reject wireheaded test edits before disk writes complete. Inside `PreToolUse` (`core_hooks.py`) and Git `pre-commit` (`workspace_hooks.py`), `.agents/scripts/anti_wirehead.py` parses simulated Python edits via `ast.parse` and strips JS comments before saving. It blocks `@unittest.skip`, `pytest.skip`, zero-assertion tests, tautologies like `assert True` or `assert x == x`, sole `is not None` assertions, disjunctive allow-or-deny checks, silent `except: pass` blocks, self-mock return tautologies, and mocking core safety gates outside `tests/test_fault_injection.py`.
2. Block silent test and assertion erosion with a monotonic ratchet. On every edit or overwrite to an existing test file outside `[<Architect> Debug Mode]`, `check_test_edit_ratchet` compares test counts and behavioral assertion counts against the current file (and against `HEAD` on `git commit`), blocking deletions, renames to non-test helpers, or downgrades from strict equality to existence checks.
3. Block test-runner backdoors inside production modules. Non-test Python and JS/TS files are scanned before write and before commit to reject `"unittest" in sys.modules`, `PYTEST_CURRENT_TEST` environment checks, stack frame caller inspection (`sys._getframe`), and test-runner environment branching.
4. Block shell test deletions outside explicit debug authorization. `PreToolUse` rejects shell commands (`rm`, `git rm`, `mv`, `truncate`, `sed -i`, or stream redirects) targeting `tests/` or `test_*.py` outside debug mode so test edits always pass through the AST linter and ratchet.
5. Run automated weekly AST mutation audits in an isolated temp sandbox. Every Sunday (`audit_log.py anti-wirehead --mutate --check` locally or via `.github/workflows/anti-wirehead.yml`), the mutation engine clones tracked files to a temp directory, injects `DECISION_FLIP`, `GUARD_DROP`, `BOUNDARY_SHIFT`, and `BOOL_INVERT` mutants into production modules, prioritizes files modified in the last 7 days, and requires a `100%` kill rate (`critical_survived == 0`) on prioritized critical security and decision mutants while tracking non-critical boundary shifts as non-blocking telemetry.
