#!/usr/bin/env python3
"""Unit tests for Co-Architect v2.3.2 workflow guard, exit-code parser, web taint, panels, and FTS5 recall."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _fixtures import REPO_ROOT, base_locked, core_hooks  # noqa: E402
from audit import mcp_pins  # noqa: E402
from kernel import pre_invocation  # noqa: E402

COUNCIL_SCRIPTS = REPO_ROOT / ".agents" / "skills" / "council" / "scripts"
ITERATE_SCRIPTS = REPO_ROOT / ".agents" / "skills" / "iterate" / "scripts"
for _p in (str(COUNCIL_SCRIPTS), str(ITERATE_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import council_workflow  # noqa: E402
import iterate_panel_workflow  # noqa: E402


class V232WorkflowAndRecallTests(unittest.TestCase):
    def _pre(self, ws: Path, tool: str, args: dict, *, user_input: str = "run task") -> dict:
        rels, locked = base_locked(ws)
        return core_hooks.evaluate_base_pre_tool_use(
            {
                "conversationId": "c-v232",
                "lastUserInput": user_input,
                "modelName": "gemini-helium-high",
                "toolCall": {"name": tool, "args": args},
            },
            workspace_root=str(ws),
            locked_paths=locked,
            locked_rel_paths=rels,
            debug_phrase="[Architect Debug Mode]",
        )

    def test_mcp_pins_diff_reports_added_removed_and_changed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "mcp"
            srv = root / "demo"
            srv.mkdir(parents=True)
            (srv / "a.json").write_text(json.dumps({"name": "a", "description": "v1"}), encoding="utf-8")
            (srv / "b.json").write_text(json.dumps({"name": "b", "description": "v1"}), encoding="utf-8")
            pins_p = Path(td) / "pins.json"
            mcp_pins.write_mcp_tool_pins(pins_path=str(pins_p), mcp_root=str(root), servers=("demo",))

            clean = mcp_pins.diff_mcp_tool_pins(pins_path=str(pins_p), mcp_root=str(root))
            self.assertTrue(clean["ok"])
            self.assertEqual(clean["servers"]["demo"], {"added": [], "removed": [], "changed": []})

            (srv / "a.json").write_text(json.dumps({"name": "a", "description": "v2"}), encoding="utf-8")
            (srv / "b.json").unlink()
            (srv / "c.json").write_text(json.dumps({"name": "c"}), encoding="utf-8")
            drifted = mcp_pins.diff_mcp_tool_pins(pins_path=str(pins_p), mcp_root=str(root))
            self.assertFalse(drifted["ok"])
            self.assertEqual(drifted["servers"]["demo"]["added"], ["c.json"])
            self.assertEqual(drifted["servers"]["demo"]["removed"], ["b.json"])
            self.assertEqual(drifted["servers"]["demo"]["changed"][0]["file"], "a.json")

    def test_anchored_exit_code_parser_and_exogenous_web_taint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "state").mkdir(parents=True)
            cmd_cases = (
                ("Command exited with code 0.\n\nCommand output:\nFound 17 exit code 1 errors", "OK"),
                ("Command exited with code 2.\n\nCommand output:\nboom", "ERROR: exit code 2"),
                ({"output": "Command exited with code 1.\nfail"}, "ERROR: exit code 1"),
            )
            for idx, (resp, _expected) in enumerate(cmd_cases, start=1):
                core_hooks.handle_post_tool_use(
                    {
                        "conversationId": f"ec-{idx}",
                        "stepIdx": idx,
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 check.py", "toolSummary": "check"}},
                        "toolResponse": resp,
                    },
                    workspace_root=str(ws),
                )
            rows = [json.loads(ln) for ln in (ws / "state" / "audit_log.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["status"] for r in rows], [c[1] for c in cmd_cases])

            for cid, t_name, t_args in (
                ("sw-t1", "search_web", {"query": "hooks", "domain": "docs.python.org"}),
                ("url-t2", "read_url_content", {"Url": "https://raw.githubusercontent.com/u/r/main/README.md"}),
                ("url-t1", "read_url_content", {"Url": "https://docs.python.org/3/library/ast.html"}),
            ):
                core_hooks.handle_post_tool_use(
                    {"conversationId": cid, "stepIdx": 1, "toolCall": {"name": t_name, "args": t_args}, "toolResponse": "clean"},
                    workspace_root=str(ws),
                )
            man = json.loads((ws / "state" / "epistemic_manifest.json").read_text(encoding="utf-8"))
            self.assertIn("WEB:docs.python.org", man["conv_reads"]["sw-t1"]["taint_sources"])
            self.assertIn("WEB:raw.githubusercontent.com", man["conv_reads"]["url-t2"]["taint_sources"])
            self.assertEqual(man["conv_reads"].get("url-t1", {}).get("taint_sources", []), [])

    def test_workflow_guard_cwd_scriptpath_and_ast_model_reassignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            other = Path(td) / "outside"
            ws.mkdir()
            other.mkdir()
            big = ws / "big.py"
            big.write_text("#" * 262_200, encoding="utf-8")

            self.assertIn("Privacy Wall", str(self._pre(ws, "run_workflow", {"Cwd": str(other), "Script": "print(1)"}).get("reason") or ""))
            self.assertEqual(self._pre(ws, "run_workflow", {"ScriptPath": str(ws / "missing.py")})["decision"], "deny")
            self.assertIn("256 KB", str(self._pre(ws, "run_workflow", {"ScriptPath": str(big)}).get("reason") or ""))
            reassign = "m = 'inherit'\nm = 'flash'\nawait agent('x', model=m, schema={})"
            self.assertIn("Workflow Model Tiering Gate", str(self._pre(ws, "run_workflow", {"Script": reassign}).get("reason") or ""))
            self.assertIn("Workflow Model Tiering Gate", str(self._pre(ws, "run_workflow", {"Script": "print(1)", "Args": {"model": "flash"}}).get("reason") or ""))

    def test_panel_fault_isolation_and_budget_retention(self) -> None:
        class BudgetExceeded(Exception):
            pass

        async def _fake_parallel(items: list[str], fn: object) -> list[dict]:
            return [await fn(x) for x in items]  # type: ignore[operator]

        async def _crash_agent(_prompt: str, schema: dict, role: str) -> dict:
            if role == "council-entp":
                raise RuntimeError("transient")
            return {"verdict": "APPROVE", "top_finding": "ok", "hard_defects": [], "notes": []}

        c_rep = asyncio.run(
            council_workflow.run_council_workflow(
                {"seats": ["intj", "entp"], "case_brief": "Isolation check."},
                agent_fn=_crash_agent,
                parallel_fn=_fake_parallel,
                phase_fn=lambda _n: None,
                log_fn=lambda *_a: None,
            )
        )
        self.assertEqual(c_rep["isolated_failed_seats"], ["council-entp"])
        self.assertEqual(c_rep["weighted_verdicts"]["CONCERNS"], 0.0)
        self.assertEqual(c_rep["healthy_seats"], 1)

        async def _cancel_agent(_prompt: str, schema: dict, role: str) -> dict:
            raise asyncio.CancelledError()

        with self.assertRaises(asyncio.CancelledError):
            asyncio.run(
                council_workflow.run_council_workflow(
                    {"seats": ["intj"], "case_brief": "Cancel check."},
                    agent_fn=_cancel_agent,
                    parallel_fn=_fake_parallel,
                    phase_fn=lambda _n: None,
                    log_fn=lambda *_a: None,
                )
            )

        async def _budget_agent(_prompt: str, schema: dict, role: str) -> dict:
            if role in ("council-entp", "quant-entp"):
                raise BudgetExceeded("token cap")
            return {"verdict": "APPROVE" if role.startswith("council") else "NO_CHANGES_REQUIRED", "top_finding": "ok", "hard_defects": [], "notes": [], "non_blocking_notes": []}

        async def _run_budget(fn: object, **_kw: object) -> object:
            return await fn(None)  # type: ignore[operator]

        cb = asyncio.run(
            council_workflow.run_council_workflow(
                {"seats": ["intj", "entp"], "case_brief": "Budget check."},
                agent_fn=_budget_agent,
                parallel_fn=_fake_parallel,
                phase_fn=lambda _n: None,
                log_fn=lambda *_a: None,
                with_budget_fn=_run_budget,
            )
        )
        self.assertTrue(cb["budget_exceeded"])
        self.assertFalse(cb["quorum_met"])
        self.assertEqual(cb["healthy_seats"], 1)
        self.assertEqual(cb["timed_out_seats"], ["council-entp"])

        ib = asyncio.run(
            iterate_panel_workflow.run_iterate_panel_workflow(
                {"workspace": "quant", "round_num": 2, "bundle_paths": ["/tmp/d.patch"], "case_brief": "Budget check."},
                agent_fn=_budget_agent,
                parallel_fn=_fake_parallel,
                phase_fn=lambda _n: None,
                log_fn=lambda *_a: None,
                with_budget_fn=_run_budget,
            )
        )
        self.assertTrue(ib["budget_exceeded"])
        self.assertFalse(ib["quorum_met"])
        self.assertEqual(ib["healthy_seats"], 1)
        self.assertEqual(ib["timed_out_seats"], ["quant-entp"])

    def test_anchor_hybrid_fts5_recall_and_homonym_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            art = Path(td) / "art"
            db_p = ws / "state" / "memory_index.sqlite"
            db_p.parent.mkdir(parents=True)
            conn = sqlite3.connect(str(db_p))
            conn.execute(
                "CREATE VIRTUAL TABLE memory_fts USING fts5("
                "doc_id UNINDEXED, workspace, doc_type, source_path UNINDEXED, "
                "seq_or_line UNINDEXED, timestamp UNINDEXED, title, content, tokenize='porter unicode61')"
            )
            conn.execute(
                "INSERT INTO memory_fts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("ADR-0099", "ws", "adr", "state/archive_decisions.md", "ADR-0099", "2026-12-21",
                 "ADR-0099: CaMeL Taint Quarantine Harness Hook",
                 "CaMeL taint quarantine withholds injected responses in the harness hook kernel."),
            )
            for idx in range(25):
                conn.execute(
                    "INSERT INTO memory_fts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (f"ADR-{idx:04d}", "ws", "adr", "state/archive_decisions.md", f"ADR-{idx:04d}", "2026-12-01",
                     f"Unrelated Decision {idx}", "Routine backup scheduling and formatting updates."),
                )
            conn.commit()
            conn.close()

            preamble_prompt = (
                "Goal today please review recent status digest across operational folders "
                "for morning planning then run build check verify latest report notes: "
                "how does PreToolUse CaMeL taint quarantine behave?"
            )
            r_pre = pre_invocation.evaluate_pre_invocation_jit(
                {"conversationId": "v232-pre", "invocationNum": 0, "artifactDirectoryPath": str(art), "lastUserInput": preamble_prompt},
                workspace_root=str(ws),
                enable_layer1=False,
                enable_layer2=False,
            )
            self.assertIn("ADR-0099", r_pre["injectSteps"][0]["systemMessage"]["systemMessage"])

            r_dir = pre_invocation.evaluate_pre_invocation_jit(
                {"conversationId": "v232-dir", "invocationNum": 0, "artifactDirectoryPath": str(art), "lastUserInput": "Summarize ADR-0099 please."},
                workspace_root=str(ws),
                enable_layer1=False,
                enable_layer2=False,
            )
            self.assertIn("ADR-0099", r_dir["injectSteps"][0]["systemMessage"]["systemMessage"])

            r_hom = pre_invocation.evaluate_pre_invocation_jit(
                {"conversationId": "v232-hom", "invocationNum": 0, "artifactDirectoryPath": str(art), "lastUserInput": "Hang your coat on the hook by the door."},
                workspace_root=str(ws),
                enable_layer1=False,
                enable_layer2=False,
            )
            self.assertEqual(r_hom, {})


if __name__ == "__main__":
    unittest.main()
