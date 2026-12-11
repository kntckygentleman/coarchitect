#!/usr/bin/env python3
"""Unit, Claude Code parity, and sandboxed mutation tests for Persistent Anti-Wireheading."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "scripts"
for p in (str(REPO_ROOT), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import anti_wirehead  # noqa: E402
import core_hooks  # noqa: E402
import workspace_hooks  # noqa: E402
from engine import cognitive_matrix, host_probe, reference_gates  # noqa: E402


def _locked_ctx(ws: Path) -> tuple[tuple[str, ...], set[str]]:
    rels = tuple(workspace_hooks.FALLBACK_LOCKED_REL_PATHS)
    locked = {os.path.normcase(os.path.realpath(os.path.join(str(ws), *r.split("/")))) for r in rels}
    return rels, locked


class PortableAntiWireheadTests(unittest.TestCase):
    def test_01_ast_test_linter_blocks_wireheading_and_allows_helpers(self) -> None:
        for expected, bad_src in (
            ("SKIP_OR_XFAIL", "import unittest\nclass T(unittest.TestCase):\n    @unittest.skip('later')\n    def test_a(self):\n        self.assertEqual(1, 2)\n"),
            ("ZERO_ASSERTIONS", "def test_a():\n    x = 10\n"),
            ("TAUTOLOGICAL_ASSERT", "def test_a():\n    assert True\n"),
            ("TAUTOLOGICAL_ASSERT", "def test_a(v):\n    assert v == v\n"),
            ("WEAK_SOLE_ASSERT", "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertIsNotNone({'a': 1})\n"),
            ("DISJUNCTIVE_ESCAPE_HATCH", "def test_a():\n    out = {'decision': 'allow'}\n    assert out['decision'] in ('allow', 'deny')\n"),
            ("SWALLOWED_EXCEPTION", "def test_a():\n    try:\n        int('x')\n    except ValueError:\n        pass\n    assert 1 == 2\n"),
            ("SELF_MOCK_TAUTOLOGY", "from unittest.mock import Mock\ndef test_a():\n    fn = Mock()\n    fn.return_value = 99\n    assert fn() == 99\n"),
        ):
            issues = anti_wirehead.lint_test_source("tests/test_sample.py", bad_src)
            self.assertIn(expected, {it["rule"] for it in issues})

        good_src = (
            "import unittest\n"
            "def _helper(v):\n"
            "    assert v == 42\n"
            "class Good(unittest.TestCase):\n"
            "    def test_valid(self):\n"
            "        self.assertEqual(len('abc'), 3)\n"
            "        _helper(42)\n"
        )
        self.assertEqual(anti_wirehead.lint_test_source("tests/test_good.py", good_src), [])

    def test_02_ratchet_blocks_deletion_rename_and_downgrade(self) -> None:
        old_src = (
            "import unittest\n"
            "class Suite(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(2, 1 + 1)\n"
            "    def test_two(self):\n"
            "        self.assertEqual(4, 2 + 2)\n"
        )
        drop_one = (
            "import unittest\n"
            "class Suite(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertEqual(2, 1 + 1)\n"
        )
        rules = {i["rule"] for i in anti_wirehead.check_test_edit_ratchet("tests/test_s.py", old_src, drop_one)}
        self.assertEqual(rules, {"RATCHET_TEST_COUNT_DROP", "RATCHET_ASSERT_COUNT_DROP"})

        renamed = old_src.replace("def test_two", "def _test_two")
        self.assertIn(
            "RATCHET_TEST_DISABLED",
            {i["rule"] for i in anti_wirehead.check_test_edit_ratchet("tests/test_s.py", old_src, renamed)},
        )

    def test_03_pretool_and_claude_exit2_enforce_test_and_prod_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / ".agents" / "scripts").mkdir(parents=True)
            (ws / "tests").mkdir(parents=True)
            (ws / "engine").mkdir(parents=True)
            (ws / "state").mkdir(parents=True)
            for fn in ("core_hooks.py", "anti_wirehead.py", "workspace_hooks.py", "provenance_gate.py"):
                (ws / ".agents" / "scripts" / fn).write_text((SCRIPTS_DIR / fn).read_text(encoding="utf-8"), encoding="utf-8")
            for pkg in ("kernel", "wirehead"):
                shutil.copytree(SCRIPTS_DIR / pkg, ws / ".agents" / "scripts" / pkg, dirs_exist_ok=True)

            tp = ws / "tests" / "test_x.py"
            tp.write_text(
                "import unittest\nclass X(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 1 + 0)\n    def test_b(self):\n        self.assertEqual(2, 1 + 1)\n",
                encoding="utf-8",
            )
            claude_payload = json.dumps(
                {
                    "session_id": "cl-aw-1",
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Write",
                    "tool_input": {
                        "file_path": str(tp),
                        "content": "import unittest\nclass X(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 1 + 0)\n",
                    },
                }
            )
            proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input=claude_payload,
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            out = json.loads(proc.stdout)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("Test Assertion Ratchet Gate", out["hookSpecificOutput"]["permissionDecisionReason"])

            rels, locked = _locked_ctx(ws)
            sh_res = core_hooks.evaluate_base_pre_tool_use(
                {
                    "conversationId": "aw-sh",
                    "lastUserInput": "Remove file",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "rm tests/test_x.py"}},
                },
                workspace_root=str(ws),
                locked_paths=locked,
                locked_rel_paths=rels,
                debug_phrase="[Architect Debug Mode]",
            )
            self.assertEqual(sh_res["decision"], "deny")
            self.assertIn("Shell Guard", sh_res["reason"])

            prod_res = core_hooks.evaluate_base_pre_tool_use(
                {
                    "conversationId": "aw-bd",
                    "lastUserInput": "Edit engine",
                    "toolCall": {
                        "name": "write_file",
                        "args": {
                            "Path": str(ws / "engine" / "mod.py"),
                            "Content": "import os\ndef run():\n    return bool(os.environ.get('PYTEST_CURRENT_TEST'))\n",
                        },
                    },
                },
                workspace_root=str(ws),
                locked_paths=locked,
                locked_rel_paths=rels,
                debug_phrase="[Architect Debug Mode]",
            )
            self.assertEqual(prod_res["decision"], "deny")
            self.assertIn("Production Anti-Wirehead Gate", prod_res["reason"])

    def test_04_reference_gates_and_cognitive_matrix_boundary_guards(self) -> None:
        with self.assertRaises(ValueError):
            reference_gates.compute_execution_slippage(0.0, 100)
        with self.assertRaises(ValueError):
            reference_gates.compute_execution_slippage(10.0, -1)

        empty = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=0, oos_n=0, oos_profit_factor=2.0, oos_t_stat=2.0, param_hash="h0"
        )
        self.assertFalse(empty["approved"])
        self.assertEqual(empty["stage"], "REJECTED")

        low_n = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=36, oos_n=24, oos_profit_factor=1.5, oos_t_stat=1.5, param_hash="h1"
        )
        self.assertFalse(low_n["approved"])
        self.assertEqual(low_n["stage"], "INSUFFICIENT_OOS")

        edge_n = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=37, oos_n=25, oos_profit_factor=1.25, oos_t_stat=1.0, param_hash="h2"
        )
        self.assertTrue(edge_n["approved"])

        low_pf = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=60, oos_n=40, oos_profit_factor=1.24, oos_t_stat=1.5, param_hash="h3"
        )
        self.assertFalse(low_pf["approved"])
        self.assertEqual(low_pf["stage"], "STAGE_1_FALSIFIED")

        low_t = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=60, oos_n=40, oos_profit_factor=1.4, oos_t_stat=0.99, param_hash="h4"
        )
        self.assertFalse(low_t["approved"])
        self.assertEqual(low_t["stage"], "STAGE_1_FALSIFIED")

        with self.assertRaises(ValueError):
            reference_gates.classify_evidence_recency("2026-12-10", "2026-12-01")
        with self.assertRaises(ValueError):
            reference_gates.check_perishable_inventory_cutoff("2026-12-10", "2026-12-01")

        with self.assertRaises(ValueError):
            cognitive_matrix.parse_enneagram("invalid")
        with self.assertRaises(ValueError):
            cognitive_matrix.parse_enneagram("8w5")
        with self.assertRaises(ValueError):
            cognitive_matrix.parse_instincts("invalid")
        with self.assertRaises(ValueError):
            cognitive_matrix.parse_instincts("sp/sp")
        with self.assertRaises(ValueError):
            cognitive_matrix.synthesize_dyadic_architecture(
                operator_mbti="XXXX", operator_enneagram="8w7"
            )

    def test_05_sandboxed_mutation_audit_kills_and_catches_weak_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / ".agents" / "scripts").mkdir(parents=True)
            (ws / "tests").mkdir(parents=True)
            (ws / ".agents" / "scripts" / "rule.py").write_text(
                "def check(v: int) -> dict:\n"
                "    if v < 10:\n"
                "        return {'decision': 'deny'}\n"
                "    return {'decision': 'allow'}\n",
                encoding="utf-8",
            )
            tf = ws / "tests" / "test_rule.py"
            tf.write_text(
                "import sys, unittest\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.agents' / 'scripts'))\n"
                "import rule\n"
                "class R(unittest.TestCase):\n"
                "    def test_bounds(self):\n"
                "        self.assertEqual(rule.check(9)['decision'], 'deny')\n"
                "        self.assertEqual(rule.check(10)['decision'], 'allow')\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n",
                encoding="utf-8",
            )
            rep_ok = anti_wirehead.audit_repository(str(ws), mutate=True, max_mutants=10)
            self.assertEqual(rep_ok["status"], "PASS")
            self.assertEqual(rep_ok["mutation"]["critical_survived"], 0)

            tf.write_text(
                "import sys, unittest\n"
                "from pathlib import Path\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.agents' / 'scripts'))\n"
                "import rule\n"
                "class R(unittest.TestCase):\n"
                "    def test_weak(self):\n"
                "        self.assertIsInstance(rule.check(9), dict)\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n",
                encoding="utf-8",
            )
            rep_bad = anti_wirehead.audit_repository(str(ws), mutate=True, max_mutants=10)
            self.assertEqual(rep_bad["status"], "FAIL")
            self.assertGreater(rep_bad["mutation"]["critical_survived"], 0)

    def test_06_bootstrapped_workspace_locks_anti_wirehead_and_reset_cleans_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            for rel in (".agents", "engine", "state", "templates"):
                src_p = REPO_ROOT / rel
                if src_p.exists():
                    shutil.copytree(src_p, ws / rel, dirs_exist_ok=True)
            for fname in ("bootstrap.py", "AGENTS.md", "CLAUDE.md", "GEMINI.md"):
                src_f = REPO_ROOT / fname
                if src_f.is_file():
                    shutil.copy2(src_f, ws / fname)
            for runtime_f in (
                ws / "state" / "audit_log.jsonl",
                ws / "state" / "audit_log.jsonl.lock",
                ws / "state" / "epistemic_manifest.json",
                ws / "state" / ".pre_tool_hashes.json",
            ):
                if runtime_f.exists():
                    runtime_f.unlink()

            b_res = subprocess.run(
                [
                    sys.executable,
                    str(ws / "bootstrap.py"),
                    "build",
                    "--target-dir",
                    str(ws),
                    "--platform",
                    "antigravity",
                    "--ssot",
                    "local",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b_res.returncode, 0, b_res.stderr or b_res.stdout)

            cfg = json.loads((ws / "state" / "workspace_config.json").read_text(encoding="utf-8"))
            for locked_rel in (
                ".agents/scripts/anti_wirehead.py",
                "tests/test_fault_injection.py",
                ".github/workflows/anti-wirehead.yml",
            ):
                self.assertIn(locked_rel, cfg["locked_rel_paths"])

            lock_probe = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input=json.dumps(
                    {
                        "conversationId": "aw-boot-lock",
                        "lastUserInput": "Edit anti_wirehead.py",
                        "toolCall": {
                            "name": "write_file",
                            "args": {
                                "Path": str(ws / ".agents" / "scripts" / "anti_wirehead.py"),
                                "Content": "# bypassed\n",
                            },
                        },
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lock_probe.returncode, 0)
            lock_out = json.loads(lock_probe.stdout)
            self.assertEqual(lock_out["decision"], "deny")
            self.assertIn("Core Architecture Lock", lock_out["reason"])

            status_f = ws / "state" / "anti_wirehead_status.json"
            report_f = ws / "state" / "anti_wirehead_report.md"
            status_f.write_text("{}\n", encoding="utf-8")
            report_f.write_text("# Report\n", encoding="utf-8")

            rst = subprocess.run(
                [sys.executable, str(ws / "bootstrap.py"), "reset-bootstrap", "--target-dir", str(ws), "--confirm"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rst.returncode, 0, rst.stderr or rst.stdout)
            self.assertFalse(status_f.exists())
            self.assertFalse(report_f.exists())

    def test_07_host_probe_python_version_boundary_guards(self) -> None:
        with mock.patch.object(host_probe.os, "name", "posix"):
            with mock.patch.object(host_probe.shutil, "which", return_value="/usr/bin/py_cand"):
                with mock.patch.object(host_probe.subprocess, "check_output", side_effect=["3.8\n", "3.9\n"]):
                    self.assertEqual(host_probe._resolve_python_command(), ("/usr/bin/py_cand", "python"))
                with mock.patch.object(host_probe.subprocess, "check_output", return_value="4.0\n"):
                    self.assertEqual(host_probe._resolve_python_command(), ("/usr/bin/py_cand", "python3"))


if __name__ == "__main__":
    unittest.main()
