#!/usr/bin/env python3
"""Audit chain, provenance tree attestation, module-size ceiling, Kortex defaults, and reference gate tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _fixtures import (  # noqa: E402
    base_locked,
    copy_minimal_workspace,
    core_hooks,
    provenance_gate,
    reference_gates,
)


class AuditAndReferenceGateTests(unittest.TestCase):
    def test_01_audit_log_hash_chain_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            log_p = ws / "state" / "audit_log.jsonl"
            e1 = core_hooks.append_locked_audit_entry(str(log_p), {"category": "TEST", "summary": "first"})
            e2 = core_hooks.append_locked_audit_entry(str(log_p), {"category": "TEST", "summary": "second"})
            self.assertEqual(e2["prev_hash"], e1["hash"])

            ver_ok = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "audit_log.py"), "verify"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver_ok.returncode, 0, ver_ok.stdout)

            lines = log_p.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["summary"] = "tampered-value"
            lines[0] = json.dumps(tampered)
            log_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ver_bad = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "audit_log.py"), "verify"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(ver_bad.returncode, 0)

    def test_02_audit_log_corrupt_tail_healing_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            log_p = ws / "state" / "audit_log.jsonl"
            e1 = core_hooks.append_locked_audit_entry(str(log_p), {"category": "TEST", "summary": "valid1"})
            with log_p.open("a", encoding="utf-8") as f:
                f.write('{"broken": \n')
            e2 = core_hooks.append_locked_audit_entry(str(log_p), {"category": "TEST", "summary": "valid2"})
            self.assertEqual(e2["prev_hash"], e1["hash"])

            orig_max = core_hooks.MAX_AUDIT_LOG_BYTES
            core_hooks.MAX_AUDIT_LOG_BYTES = 100
            try:
                core_hooks.append_locked_audit_entry(str(log_p), {"category": "TEST", "summary": "rotate"})
                baks = list((ws / "state").glob("audit_log.jsonl.*.bak"))
                self.assertTrue(baks)
            finally:
                core_hooks.MAX_AUDIT_LOG_BYTES = orig_max

    def test_03_reference_gates_quant_slippage_and_oos_graveyard(self) -> None:
        penny = reference_gates.compute_execution_slippage(2.0, 100)
        self.assertAlmostEqual(penny, 2.0, places=4)
        bps_drag = reference_gates.compute_execution_slippage(200.0, 100)
        self.assertAlmostEqual(bps_drag, 7.0, places=4)

        ok_s1 = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=60, oos_n=40, oos_profit_factor=1.4, oos_t_stat=1.6, param_hash="h-good"
        )
        self.assertTrue(ok_s1["approved"])
        self.assertEqual(ok_s1["stage"], "STAGE_2_QUALIFIED")

        bad_split = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=90, oos_n=30, oos_profit_factor=1.8, oos_t_stat=2.0, param_hash="h-overfit"
        )
        self.assertFalse(bad_split["approved"])
        self.assertEqual(bad_split["stage"], "SPLIT_VIOLATION")

        dead = reference_gates.evaluate_oos_stage_gates(
            in_sample_n=60,
            oos_n=40,
            oos_profit_factor=2.0,
            oos_t_stat=2.5,
            param_hash="h-dead",
            rejected_hashes={"h-dead"},
        )
        self.assertEqual(dead["stage"], "GRAVEYARD_BLOCKED")

    def test_04_reference_gates_brand_firewall_seo_and_recency(self) -> None:
        fmap = {"enterprise_saas": ("keynote", "advisory"), "executive_media": ("audit", "enterprise")}
        clean = reference_gates.audit_brand_compartment_payload(
            compartment="enterprise_saas",
            text="Deterministic pre-tool checks for teams.",
            forbidden_map=fmap,
            active_campaigns_in_compartment=1,
            sample_n=120,
            conversions=12,
        )
        self.assertTrue(clean["ok"])
        leaked = reference_gates.audit_brand_compartment_payload(
            compartment="enterprise_saas",
            text="Book our keynote advisory session today.",
            forbidden_map=fmap,
            active_campaigns_in_compartment=2,
            sample_n=10,
            conversions=15,
        )
        self.assertFalse(leaked["ok"])
        self.assertGreaterEqual(len(leaked["errors"]), 3)

        good_html = (
            "<html><head><title>Page</title>"
            "<meta name='description' content='Desc'>"
            "<link rel='canonical' href='https://example.com/'>"
            "<meta property='og:title' content='T'>"
            "<meta property='og:description' content='D'>"
            "<meta property='og:type' content='website'>"
            "<meta property='og:url' content='https://example.com/'>"
            "<script type='application/ld+json'>{\"@type\": \"Product\"}</script>"
            "</head><body><h1>Headline</h1></body></html>"
        )
        self.assertTrue(reference_gates.audit_html_seo_payload(good_html, ("Product",))["ok"])
        self.assertFalse(reference_gates.audit_html_seo_payload("<html><body></body></html>", ("Product",))["ok"])

        self.assertEqual(reference_gates.classify_evidence_recency("2026-10-01", "2026-12-01")["tier"], "ACTIVE")
        self.assertEqual(reference_gates.classify_evidence_recency("2025-01-01", "2026-12-01")["tier"], "EXPIRED")
        self.assertFalse(reference_gates.classify_evidence_recency("2025-01-01", "2026-12-01")["usable_for_active_decisions"])
        self.assertTrue(reference_gates.check_perishable_inventory_cutoff("2026-10-01", "2026-12-01")["expired"])
        self.assertFalse(reference_gates.check_perishable_inventory_cutoff("2026-11-20", "2026-12-01")["expired"])

    def test_05_kortex_defaults_injection_and_bulk_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            rels, locked = base_locked(ws)
            bad_bulk = core_hooks.evaluate_base_pre_tool_use(
                {
                    "conversationId": "c-ktx",
                    "toolCall": {
                        "name": "call_mcp_tool",
                        "args": {
                            "ServerName": "kortex",
                            "ToolName": "bulk",
                            "Arguments": {"operations": [{"tool": "delete_everything", "args": {}}]},
                        },
                    },
                },
                workspace_root=str(ws),
                locked_paths=locked,
                locked_rel_paths=rels,
                debug_phrase="[Architect Debug Mode]",
            )
            self.assertEqual(bad_bulk["decision"], "deny")

            norm_args, modified = core_hooks.apply_kortex_defaults(
                {"query": "hello"},
                "ask_question",
                default_account="op@example.com",
                default_notebook_id="00000000-0000-4000-8000-000000000001",
            )
            self.assertTrue(modified)
            self.assertEqual(norm_args["citation_format"], "none")
            self.assertEqual(norm_args["account"], "op@example.com")

    def test_06_modular_kernel_wirehead_packages_and_module_size_ceiling(self) -> None:
        import anti_wirehead  # noqa: E402
        from kernel import (  # noqa: E402
            audit_chain, cli, constants, model_slots, outbound_gate, patterns,
            post_tool, pre_invocation, pre_tool, schemas, security_and_locks, session_and_stop,
        )
        from audit import cockpit_html, friction_miner, fts_index, harness_audit, mcp_pins  # noqa: E402
        from wirehead import js_lint, mutation_runner, static_lint  # noqa: E402

        self.assertIs(core_hooks.evaluate_base_pre_tool_use, pre_tool.evaluate_base_pre_tool_use)
        self.assertIs(core_hooks.append_locked_audit_entry, audit_chain.append_locked_audit_entry)
        self.assertIs(core_hooks.dispatch_hook_cli, cli.dispatch_hook_cli)
        self.assertIs(core_hooks.simulate_edit_file, security_and_locks.simulate_edit_file)
        self.assertIs(core_hooks.GENESIS_HASH, constants.GENESIS_HASH)
        self.assertTrue(hasattr(schemas, "PreToolDecision"))
        self.assertTrue(hasattr(patterns, "INBOUND_INJECTION_UNICODE_RE"))
        self.assertTrue(callable(model_slots._format_subagent_model_label))
        self.assertTrue(callable(pre_invocation.evaluate_pre_invocation_jit))
        self.assertTrue(callable(fts_index.build_or_update_fts_index))
        self.assertTrue(callable(friction_miner.collect_friction_report))
        self.assertTrue(callable(cockpit_html.render_cockpit_html))
        self.assertTrue(callable(mcp_pins.verify_mcp_tool_pins))
        self.assertTrue(callable(harness_audit.cmd_harness_audit))
        self.assertTrue(callable(outbound_gate.evaluate_outbound_comms_pre_tool_gate))
        self.assertTrue(callable(post_tool.handle_post_tool_use))
        self.assertTrue(callable(session_and_stop.evaluate_operational_stop))
        self.assertIs(anti_wirehead.lint_test_source, static_lint.lint_test_source)
        self.assertTrue(callable(js_lint._lint_js_test_source))
        self.assertTrue(callable(mutation_runner.run_mutation_audit))

        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            (ws / "oversize_mod.py").write_text("x = 1\n" * 805, encoding="utf-8")
            ha = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "audit_log.py"), "harness-audit", "--check", "--format", "json"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ha.returncode, 1)
            payload = json.loads(ha.stdout)
            self.assertFalse(payload["checks"]["module_size_ceiling"])

    def test_07_provenance_gate_tree_attestation_and_cas_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "src"
            dst_dir = root / "dst"
            src_dir.mkdir()
            dst_dir.mkdir()
            (src_dir / "a.py").write_text("VAL = 2\n", encoding="utf-8")
            (dst_dir / "a.py").write_text("VAL = 1\n", encoding="utf-8")
            base_sha = provenance_gate.sha256_file(dst_dir / "a.py")

            attest = provenance_gate.compute_tree_attestation(src_dir)
            self.assertEqual(attest["file_count"], 1)
            self.assertEqual(len(attest["tree_sha256"]), 64)

            with self.assertRaises(provenance_gate.BaselineCASConflictError):
                provenance_gate.transactional_promote_tree(
                    [{"src": src_dir / "a.py", "dst": dst_dir / "a.py"}],
                    [],
                    expected_baseline_hashes={os.path.abspath(str(dst_dir / "a.py")): "0" * 64},
                    lock_path=root / ".lock",
                    snapshot_root=root / ".snap",
                )
            self.assertEqual((dst_dir / "a.py").read_text(encoding="utf-8"), "VAL = 1\n")

            res = provenance_gate.transactional_promote_tree(
                [{"src": src_dir / "a.py", "dst": dst_dir / "a.py"}],
                [],
                expected_baseline_hashes={os.path.abspath(str(dst_dir / "a.py")): base_sha},
                lock_path=root / ".lock",
                snapshot_root=root / ".snap",
            )
            self.assertEqual(len(res["written"]), 1)
            self.assertEqual((dst_dir / "a.py").read_text(encoding="utf-8"), "VAL = 2\n")


if __name__ == "__main__":
    unittest.main()
