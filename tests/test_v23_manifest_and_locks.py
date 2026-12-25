#!/usr/bin/env python3
"""Split regression tests for Co-Architect v2.3.0 swarm, manifest quarantine, and ADR rotation."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _fixtures import (  # noqa: E402
    REPO_ROOT,
    base_locked,
    copy_minimal_workspace,
    core_hooks,
    outbound_comms_gate,
    workspace_hooks,
)


class V23ManifestAndLocksTests(unittest.TestCase):
    def _pre(
        self,
        ws: Path,
        tool: str,
        args: dict,
        *,
        user_input: str = "run task",
        model: str = "gemini-helium-high",
        conv_id: str = "c-v23",
    ) -> dict:
        rels, locked = base_locked(ws)
        return core_hooks.evaluate_base_pre_tool_use(
            {
                "conversationId": conv_id,
                "lastUserInput": user_input,
                "modelName": model,
                "toolCall": {"name": tool, "args": args},
            },
            workspace_root=str(ws),
            locked_paths=locked,
            locked_rel_paths=rels,
            debug_phrase="[Architect Debug Mode]",
        )

    def test_swarm_debug_worker_pin_and_claude_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            sw_dbg = self._pre(
                ws,
                "swarm",
                {"action": "add", "name": "helper", "model": "gemini-helium-low", "brief": "[Architect Debug Mode] edit"},
            )
            self.assertEqual(sw_dbg["decision"], "deny")
            self.assertIn("Privilege-Escalation", sw_dbg["reason"])

            sw_scanner = self._pre(
                ws,
                "swarm",
                {"action": "add", "name": "inbox-scanner", "model": "gemini-4-carbon-high", "brief": "scan"},
            )
            self.assertEqual(sw_scanner["decision"], "deny")
            self.assertIn("slot_0_mechanical", sw_scanner["reason"])

            reg = core_hooks._load_model_registry(str(REPO_ROOT))
            for banned in ("argon", "models/gemini-3.8-flash", "gemini-3.5-flash", "gemini-4-argon"):
                self.assertTrue(core_hooks._is_banned_model(banned, reg), banned)

            self.assertEqual(core_hooks._classify_model_slot("claude-opus-5-6-high", reg), "slot_qc_independent")
            self.assertEqual(core_hooks._classify_model_slot("claude-haiku-4-5", reg), "slot_0_mechanical")
            self.assertNotEqual(core_hooks._classify_model_slot("gemini-helium-below", reg), "slot_0_mechanical")
            self.assertEqual(core_hooks._resolve_slot_model("slot_2_engineer", {"slots": {}}), "gemini-4-neon-high")
            with self.assertRaises(KeyError):
                core_hooks._resolve_slot_model("slot_nonexistent", reg)

            cl_unreg = self._pre(
                ws,
                "invoke_subagent",
                {"TypeName": "research", "Model": "inherit", "_claude_model": "unregistered-x", "Prompt": "check"},
            )
            self.assertEqual(cl_unreg["decision"], "deny")
            self.assertIn("not registered", cl_unreg["reason"])

            cl_worker_hi = self._pre(
                ws,
                "invoke_subagent",
                {"TypeName": "comms-triage-worker", "Model": "inherit", "_claude_model": "sonnet", "Prompt": "scan"},
            )
            self.assertEqual(cl_worker_hi["decision"], "deny")
            self.assertIn("slot_0_mechanical", cl_worker_hi["reason"])

    def test_manifest_quarantine_sticky_taint_and_staged_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            manifest = ws / "state" / "epistemic_manifest.json"
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text("{corrupt json", encoding="utf-8")
            self.assertEqual(core_hooks._load_epistemic_manifest(str(manifest)), {})
            self.assertTrue((ws / "state" / "epistemic_manifest.json.corrupt").is_file())
            self.assertTrue((ws / "state" / "hook_errors.log").is_file())

            seeded = {
                "conv_reads": {
                    "sticky-old": {
                        "updated_at": "2020-01-01T00:00:00+00:00",
                        "taint_sources": ["INJECTION_DETECTED_IN_RESPONSE"],
                    },
                    **{
                        f"sticky-cap-{i:03d}": {
                            "updated_at": f"2024-01-{(i % 28) + 1:02d}T{i // 28:02d}:00:00+00:00",
                            "taint_sources": ["INJECTION_DETECTED_IN_RESPONSE"],
                        }
                        for i in range(135)
                    },
                    **{
                        f"clean-{i:02d}": {
                            "updated_at": f"2026-12-01T00:{i:02d}:00+00:00",
                            "taint_sources": [],
                        }
                        for i in range(66)
                    },
                },
                "staged_replies": {
                    "RPL-keep01": {"status": "STAGED", "ts": datetime.now(timezone.utc).isoformat()},
                    "RPL-inflt1": {"status": "SENDING", "ts": datetime.now(timezone.utc).isoformat()},
                    "RPL-unk001": {"status": "SEND_UNKNOWN", "ts": datetime.now(timezone.utc).isoformat()},
                    "RPL-dif001": {"status": "SENT", "dropped_in_flight": True, "ts": datetime.now(timezone.utc).isoformat()},
                    "RPL-snt001": {"status": "SENT", "ts": datetime.now(timezone.utc).isoformat()},
                    **{
                        f"RPL-old{i:03d}": {"status": "SENT", "ts": f"2026-11-01T00:00:{i % 60:02d}+00:00"}
                        for i in range(70)
                    },
                },
            }
            manifest.write_text(json.dumps(seeded), encoding="utf-8")
            core_hooks.handle_post_tool_use(
                {
                    "conversationId": "new-conv",
                    "toolCall": {"name": "search_web", "args": {"query": "python docs"}},
                    "toolResponse": {"output": "ok"},
                },
                workspace_root=str(ws),
            )
            core_hooks.handle_post_tool_use(
                {
                    "conversationId": "new-conv",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3 outbound_comms_gate.py stage-reply --chat-id c1 --text hi"},
                    },
                    "toolResponse": {"output": "RPL-unk001"},
                },
                workspace_root=str(ws),
            )
            core_hooks.handle_post_tool_use(
                {
                    "conversationId": "drop-conv",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-keep01"},
                    },
                    "toolResponse": {"output": "dropped"},
                },
                workspace_root=str(ws),
            )
            for taint_cmd, cid in (
                ("python3 outbound_comms_gate.py triage # drop-staged", "taint-cmt"),
                ("python3 outbound_comms_gate.py triage && python3 outbound_comms_gate.py drop-staged --approval-id RPL-keep01", "taint-chn"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-keep01 && gmail readonly list", "taint-gml"),
                ("gmail readonly list # ; gmail mutate mark-read", "taint-gmc"),
                ("gmail mutate create-label foo && gmail readonly list", "taint-gmm"),
                ('gmail --user "a send" readonly list', "taint-gmq"),
                ("gmail --label archive readonly list", "taint-gml2"),
                ("gmail --query mutate readonly list", "taint-gml3"),
                ('bash -c "gmail readonly list"', "taint-gmsh"),
                ('echo "$(gmail readonly list)"', "taint-gmsub"), ("echo $'\\''$(gmail readonly list) #'", "taint-gmansi"),
                ('echo "gmail readonly list" | sh', "taint-gmpipe"), ("LC_ALL=C env -u FOO timeout 10 gmail readonly list", "taint-gmw"),
                ("gdrive mutate mkdir foo && gdrive readonly list inbox", "taint-gdm"), ('gdrive --format "text upload" readonly list inbox', "taint-gdq"),
                ("gdrive --query copy readonly list inbox", "taint-gdq2"), ('sh -c "gdrive readonly list inbox"', "taint-gdsh"),
                ('ID=inbox; gdrive readonly list "$ID"', "taint-gdvar"), (r"$'gm\x61il' readonly list", "taint-gmhex"),
                (r"gdrive readonly list $'inb\x6fx'", "taint-gdhex"), ("gdrive readonly list $(cat /tmp/id)", "taint-gdsub"),
                ("echo inbox | xargs gdrive readonly list", "taint-gdpipe"), ("gdrive readonly list 99999_safe_folder | head -n 5", "clean-gdsafe"),
                ("true # '\n" + r"$'gm\x61il' readonly list", "taint-gmcmt"), ("true # '\n" + r"gdrive readonly list $'inb\x6fx'", "taint-gdcmt"),
                ("gdrive readonly list", "taint-gdbare"), ("gmail mutate mark-read --id m1", "clean-gmm"), ("gdrive mutate mkdir inbox", "clean-gdm"),
                ("true # c\\\n" + r"$'gm\x61il' readonly list", "taint-gmcont"), ("echo\\ #$(gmail readonly list)", "taint-gmesc"),
                ("gdrive readonly list --limit 10", "taint-gdlim"), ("gdrive --format json readonly list", "taint-gdfmt"),
                ('gdrive readonly search --query "trashed = false"', "taint-gdsrch"), ("gdrive readonly list --folder=-", "taint-gddash"),
            ):
                core_hooks.handle_post_tool_use({"conversationId": cid, "toolCall": {"name": "run_command", "args": {"CommandLine": taint_cmd}}, "toolResponse": {"output": "ok"}}, workspace_root=str(ws))
            after = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertIn("sticky-cap-134", after["conv_reads"])
            for absent_cid in ("sticky-old", "clean-00", "drop-conv", "clean-gmm", "clean-gdm", "clean-gdsafe"):
                self.assertNotIn(absent_cid, after["conv_reads"], absent_cid)
            self.assertIn("INBOUND_COMMS_TRIAGE", after["conv_reads"]["taint-cmt"]["taint_sources"])
            self.assertIn("INBOUND_COMMS_TRIAGE", after["conv_reads"]["taint-chn"]["taint_sources"])
            for g_cid in ("taint-gml", "taint-gmc", "taint-gmm", "taint-gmq", "taint-gml2", "taint-gml3", "taint-gmsh", "taint-gmsub", "taint-gmansi", "taint-gmpipe", "taint-gmw", "taint-gmhex", "taint-gmcmt", "taint-gmcont", "taint-gmesc"):
                self.assertIn("GMAIL_INBOUND_EMAIL", after["conv_reads"][g_cid]["taint_sources"], g_cid)
            for d_cid in ("taint-gdm", "taint-gdq", "taint-gdq2", "taint-gdsh", "taint-gdvar", "taint-gdhex", "taint-gdsub", "taint-gdpipe", "taint-gdcmt", "taint-gdbare", "taint-gdlim", "taint-gdfmt", "taint-gdsrch", "taint-gddash"):
                self.assertIn("GDRIVE_UNTRUSTED_INBOX", after["conv_reads"][d_cid]["taint_sources"], d_cid)
            for gd_cmd, gd_cid in (
                ("gdrive readonly recent --max 10", "taint-gdrec"), ("gdrive readonly starred", "taint-gdstar"), ("gdrive readonly shared-drives", "taint-gdsd"),
                ("gdrive readonly ls -- --all", "taint-gdaa"), ("gdrive readonly list -- --raw", "taint-gdrr"), ("gdrive readonly list mydrive", "taint-gdmd"),
                ('gdrive readonly list --query "trashed = false" 99999_safe_folder', "taint-gdqsf"), ("gdrive readonly list --json pretty", "taint-gdjp"),
                ("gdrive readonly ls 99999_safe_folder --include-trashed", "taint-gdinc"), ("gdrive tree 99999_safe_folder share", "taint-gdtree"),
                ("gdrive readonly list -q 99999_safe_folder", "taint-gdqf"), ("gdrive readonly list -vq \"name='x'\" 99999_safe_folder", "taint-gdvq"),
                ("gdrive --max -q delete 99999_safe_file", "taint-gdmxq"), ("gdrive --json=bogus delete 99999_safe_file", "taint-gdjb"),
                ("gdrive mutate batch -f ops.json", "taint-gdbat"), ("gdrive delete $VAR", "taint-gdvd"), ("gdrive --out - delete", "taint-gdod"),
            ):
                core_hooks.handle_post_tool_use({"conversationId": gd_cid, "toolCall": {"name": "run_command", "args": {"CommandLine": gd_cmd}}, "toolResponse": {"output": "ok"}}, workspace_root=str(ws))
                self.assertIn("GDRIVE_UNTRUSTED_INBOX", json.loads(manifest.read_text(encoding="utf-8"))["conv_reads"][gd_cid]["taint_sources"], gd_cid)
            core_hooks.handle_post_tool_use({"conversationId": "clean-gdcap", "toolCall": {"name": "run_command", "args": {"CommandLine": "gdrive readonly capabilities 99999_safe_file --filter canEdit,canComment"}}, "toolResponse": {"output": "ok"}}, workspace_root=str(ws))
            self.assertNotIn("clean-gdcap", json.loads(manifest.read_text(encoding="utf-8"))["conv_reads"])
            self.assertIn("RPL-keep01", after["staged_replies"])
            self.assertIn("RPL-dif001", after["staged_replies"])
            self.assertEqual(after["staged_replies"]["RPL-inflt1"]["status"], "SENDING")
            self.assertEqual(after["staged_replies"]["RPL-unk001"]["status"], "SEND_UNKNOWN")
            self.assertNotIn("RPL-old000", after["staged_replies"])
            start_alerts = core_hooks.check_session_start_anomalies(str(ws))
            self.assertTrue(any("RPL-inflt1" in a and "SENDING" in a for a in start_alerts))
            self.assertTrue(any("RPL-unk001" in a and "SEND_UNKNOWN" in a for a in start_alerts))
            self.assertTrue(any("RPL-dif001" in a and "dropped_in_flight" in a for a in start_alerts))
            self.assertFalse(any("RPL-keep01" in a for a in start_alerts))
            self.assertFalse(any("RPL-snt001" in a for a in start_alerts))

            with mock.patch.dict(os.environ, {"COARCHITECT_MANIFEST_PATH": str(manifest)}):
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    outbound_comms_gate.cmd_stage_reply(
                        argparse.Namespace(chat_id="c-keep", text="Hi there", channel="sms")
                    )
            after_rpl = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertIn("RPL-keep01", after_rpl["staged_replies"])
            self.assertIn("RPL-inflt1", after_rpl["staged_replies"])
            self.assertIn("RPL-unk001", after_rpl["staged_replies"])

    def test_secret_exts_agents_lint_bootstrap_mode_and_adr_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            for secret_name in ("server.pem", "private.key", "auth.json"):
                res_s = self._pre(ws, "read_file", {"Path": str(ws / secret_name)})
                self.assertEqual(res_s["decision"], "deny", secret_name)

            res_agents = self._pre(ws, "write_file", {"Path": str(ws / "AGENTS.md"), "Content": "We delve into synergy \u2014 now."})
            self.assertEqual(res_agents["decision"], "deny")
            self.assertIsNone(core_hooks.lint_markdown_slop("/opt/pkg/rules/AGENTS.md", "We delve \u2014 ok."))
            ws_b = copy_minimal_workspace(ws / "boot")
            subprocess.run([sys.executable, str(ws_b / "bootstrap.py"), "build", "--target-dir", str(ws_b), "--stop-voice-mode", "passive"], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads((ws_b / "state" / "workspace_config.json").read_text(encoding="utf-8"))["stop_voice_mode"], "passive")
            subprocess.run([sys.executable, str(ws_b / "bootstrap.py"), "build", "--target-dir", str(ws_b)], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads((ws_b / "state" / "workspace_config.json").read_text(encoding="utf-8"))["stop_voice_mode"], "passive")
            with mock.patch.object(workspace_hooks, "WORKSPACE_ROOT", str(ws_b)):
                (ws_b / "state" / "workspace_config.json").write_text(json.dumps({"stop_voice_mode": "pasive", "timezone": "UTC"}), encoding="utf-8")
                workspace_hooks.handle_stop({})
            self.assertIn("Invalid stop_voice_mode", (ws_b / "state" / "hook_errors.log").read_text(encoding="utf-8"))

            import audit_log

            adr_p = ws_b / "state" / "archive_decisions.md"
            adr_p.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# ARCHITECTURAL DECISION RECORDS (COMPACT INDEX)", "**Last Updated:** 2026-12-18 | **Line Cap:** 150", ""]
            lines.append("- `ADR-0001` (2026-12-18) [ACCEPTED] **Multi Line.** Decision: first line")
            lines.append("  continuation detail for ADR-0001")
            lines.extend(
                f"- `ADR-{i:04d}` (2026-12-18) [ACCEPTED] **Item {i}.** Decision: " + ("x" * 350)
                for i in range(2, 46)
            )
            lines.append("")
            lines.append("<!-- footer note -->")
            adr_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with mock.patch.object(audit_log, "WORKSPACE_ROOT", str(ws_b)):
                rc = audit_log.cmd_record_adr(argparse.Namespace(title="Rotate Check", context="Growing index", decision="Archive oldest entries cleanly", consequences="Stays under budget", status="ACCEPTED"))
            self.assertEqual(rc, 0)
            after_txt = adr_p.read_text(encoding="utf-8")
            self.assertLessEqual(len(after_txt.splitlines()), 150)
            self.assertLessEqual(len(after_txt.encode("utf-8")), 16000)
            self.assertIn("ADR-0046", after_txt)
            self.assertIn("<!-- footer note -->", after_txt)
            self.assertGreater(after_txt.index("<!-- footer note -->"), after_txt.index("ADR-0046"))
            self.assertTrue((ws_b / "state" / "archive_decisions.md.lock").is_file())
            ov_p = ws_b / "state" / "archive" / "decisions_overflow.md"
            self.assertTrue(ov_p.is_file())
            ov_txt = ov_p.read_text(encoding="utf-8")
            self.assertIn("ADR-0001", ov_txt)
            self.assertIn("continuation detail for ADR-0001", ov_txt)
            self.assertNotIn("<!-- footer note -->", ov_txt)
            with mock.patch.object(audit_log, "WORKSPACE_ROOT", str(ws_b)):
                rc2 = audit_log.cmd_record_adr(argparse.Namespace(title="Second Rotate", context="Still growing", decision="Keep footer below all entries", consequences="No footer loss", status="ACCEPTED"))
            self.assertEqual(rc2, 0)
            after2 = adr_p.read_text(encoding="utf-8")
            self.assertIn("ADR-0047", after2)
            self.assertGreater(after2.index("<!-- footer note -->"), after2.index("ADR-0047"))
            adr_p.write_text("# ARCHITECTURAL DECISION RECORDS (COMPACT INDEX)\n**Last Updated:** 2026-12-18\n\n", encoding="utf-8")
            with mock.patch.object(audit_log, "WORKSPACE_ROOT", str(ws_b)):
                rc3 = audit_log.cmd_record_adr(argparse.Namespace(title="After Truncate", context="Recovery", decision="No ID collision", consequences="Monotonic IDs", status="ACCEPTED"))
            self.assertEqual(rc3, 0)
            after3 = adr_p.read_text(encoding="utf-8")
            self.assertIn("ADR-0010", after3)
            self.assertNotIn("ADR-0001", after3)

            default_epi = ws_b / "state" / "epistemic_manifest.json"
            default_epi.write_text(
                json.dumps({"security_incidents": [{"ts": "2026-12-18T00:00:00+00:00", "acknowledged": False}]}),
                encoding="utf-8",
            )
            alt_epi = ws_b / "custom_epi.json"
            alt_epi.write_text(
                json.dumps({"security_incidents": [{"ts": "2026-12-18T00:00:00+00:00", "acknowledged": False}]}),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"COARCHITECT_MANIFEST_PATH": str(alt_epi)}):
                with mock.patch.object(audit_log, "WORKSPACE_ROOT", str(ws_b)):
                    audit_log.cmd_epistemic(
                        argparse.Namespace(
                            clear_taint=False, ack_incidents=True, drop_reply="", ack_builds=False, check=False
                        )
                    )
            self.assertTrue(json.loads(alt_epi.read_text(encoding="utf-8"))["security_incidents"][0]["acknowledged"])
            self.assertFalse(json.loads(default_epi.read_text(encoding="utf-8"))["security_incidents"][0]["acknowledged"])


if __name__ == "__main__":
    unittest.main()
