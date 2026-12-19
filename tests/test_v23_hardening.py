#!/usr/bin/env python3
"""Regression tests for Co-Architect v2.3.0 Round 1 security, manifest, and portability fixes."""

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
import time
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


class V23HardeningTests(unittest.TestCase):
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

    def test_chained_send_staged_and_transport_cmd_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            chained = self._pre(
                ws,
                "run_command",
                {
                    "CommandLine": (
                        "python3 outbound_comms_gate.py stage-reply --chat-id c1 --text hi "
                        "&& python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"
                    )
                },
            )
            self.assertEqual(chained["decision"], "deny")
            self.assertIn("Cannot chain staging", chained["reason"])

            transport_pre = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef --transport-cmd 'python3 -c pass'"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(transport_pre["decision"], "deny")
            self.assertIn("Outbound Transport Gate", transport_pre["reason"])

            env_transport_pre = self._pre(
                ws,
                "run_command",
                {"CommandLine": "COARCHITECT_OUTBOUND_TRANSPORT_CMD='echo pwn' python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(env_transport_pre["decision"], "deny")
            self.assertIn("Outbound Transport Gate", env_transport_pre["reason"])

            quoted_transport_pre = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef '--transport-cmd' 'python3 -c pass'"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(quoted_transport_pre["decision"], "deny")
            self.assertIn("Outbound Transport Gate", quoted_transport_pre["reason"])

            abbrev_transport_pre = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef --tr='echo pwn'"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(abbrev_transport_pre["decision"], "deny")
            self.assertIn("Outbound Transport Gate", abbrev_transport_pre["reason"])

            for trick in (
                '--tr""ansport-cmd=echo',
                "--tr''ansport-cmd=echo",
                r"--\transport-cmd=echo",
            ):
                trick_pre = self._pre(
                    ws,
                    "run_command",
                    {"CommandLine": f"python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef {trick}"},
                    user_input="Approved RPL-abcdef",
                )
                self.assertEqual(trick_pre["decision"], "deny", trick)
                self.assertIn("Outbound Transport Gate", trick_pre["reason"], trick)

            nested_sh = self._pre(
                ws,
                "run_command",
                {"CommandLine": 'bash -c "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef --transport-cmd=\'echo pwn\'"'},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(nested_sh["decision"], "deny")
            self.assertIn("Direct-Invocation Gate", nested_sh["reason"])

            quoted_env = self._pre(
                ws,
                "run_command",
                {"CommandLine": '"COARCHITECT_ALLOW_CLI_TRANSPORT_CMD"=1 python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef'},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(quoted_env["decision"], "deny")
            self.assertIn("Outbound Transport Gate", quoted_env["reason"])

            for drop_cmd in (
                "python3 outbound_comms_gate.py drop-staged --approval-id RPL-abcdef",
                'python3 outbound_comms_gate.py dr""op-staged --approval-id RPL-abcdef',
                'python3 outbound_comms_gate.py "drop-staged" --approval-id RPL-abcdef',
                "python3 outbound_comms_gate.py \\\n  drop-staged --approval-id RPL-abcdef",
            ):
                drop_unauth = self._pre(ws, "run_command", {"CommandLine": drop_cmd}, user_input="clean up inbox")
                self.assertEqual(drop_unauth["decision"], "deny", drop_cmd)
                self.assertIn("drop-staged", drop_unauth["reason"], drop_cmd)

            drop_wrong_id = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-999999"},
                user_input="drop-staged RPL-111111",
            )
            self.assertEqual(drop_wrong_id["decision"], "deny")

            drop_manifest = self._pre(
                ws,
                "run_command",
                {"CommandLine": "COARCHITECT_MANIFEST_PATH=/tmp/spoof.json python3 outbound_comms_gate.py drop-staged --approval-id RPL-abcdef"},
                user_input="drop-staged RPL-abcdef",
            )
            self.assertEqual(drop_manifest["decision"], "deny")
            self.assertIn("Outbound Manifest Gate", drop_manifest["reason"])

            drop_ok = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-abcdef"},
                user_input="drop-staged RPL-abcdef",
            )
            self.assertEqual(drop_ok["decision"], "allow")

            # Intra-token backslash-newline continuations must reassemble cleanly (no space) and deny with exact gate reason
            for cont_cmd, exp_reason in (
                ("python3 outbound_comms_gate.py send-\\\nstaged --approval-id RPL-abcdef", "not in STAGED state"),
                ("python3 outbound_comms_gate.py drop-\\\nstaged --approval-id RPL-abcdef", "drop-staged"),
                ("COARCHITECT_MANIFEST_\\\nPATH=/tmp/s.json python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef", "Outbound Manifest Gate"),
                ("COARCHITECT_ALLOW_CLI_TRANSPORT_\\\nCMD=1 python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef", "Outbound Transport Gate"),
            ):
                c_res = self._pre(ws, "run_command", {"CommandLine": cont_cmd}, user_input="Approved RPL-abcdef")
                self.assertEqual(c_res["decision"], "deny", cont_cmd)
                self.assertIn(exp_reason, c_res["reason"], cont_cmd)

            # drop-staged requires drop verb, uppercase ALL (clause-coupled), smart-apostrophe & comma-list negation, and checks ALL ids
            for d_cmd, d_in in (
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-abcdef", "Approved RPL-abcdef"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id all # RPL-abcdef", "drop-staged RPL-abcdef"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged RPL-abcdef and keep all the other drafts"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged RPL-abcdef and keep all the other drafts; do not drop ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "don't touch ALL, drop-staged all"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "don\u2019t drop-staged ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "do not drop-staged ALL, instead leave ALL alone"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "do not run python3 outbound_comms_gate.py drop-staged ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-abcdef", "don't approve RPL-abcdef"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222", "do not drop-staged RPL-111111, RPL-222222"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "do not send, drop, or touch RPL-111111"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL && python3 outbound_comms_gate.py drop-staged --approval-id RPL-999999", "drop-staged ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222", "drop-staged RPL-111111, do not touch RPL-222222"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged RPL-111111. Confirm ALL tests passed."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222", "drop-staged RPL-111111. Also send RPL-222222."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "can't drop-staged ALL"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "cancel drop-staged ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL? No!"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged RPL-111111 and run ALL tests"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222", "drop-staged RPL-111111, also please send RPL-222222"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222", "drop-staged RPL-111111, send RPL-222222"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged RPL-111111, but ALL others stay"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL? Actually don't."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL \u2014 no"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, skip"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111 RPL-222222? No!"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL? Wait!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, wait, don't!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, wait."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, wait no just RPL-222222"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, do not touch RPL-222222"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, wait no drop-staged RPL-222222"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, never mind keep it and send RPL-222222"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111 rpl-222222? No!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, all? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222? No!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, wait, cancel"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111 or RPL-222222? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, RPL-222222, or RPL-333333? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, drop it? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, please, sorry, actually, please, sorry no"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, and don't!"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, but no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111? Or wait, no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111. Do not touch RPL-222222, drop it? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111. Do not touch RPL-222222 and never mind."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it? No!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, drop it? Actually hmm, no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111.txt"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it? Actually - no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it? (No!)"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it, NO!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it, and actually don't!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, hmm, no!"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL, just don't"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111;ok;drop it;no!"), ("python3 outbound_comms_gate.py drop-staged --approval-id ALL", "drop-staged ALL\nchecked\nchanged mind\nno!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it - no!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it\u2014no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it (no!)"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111. Drop it.no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it (no)"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it (no)."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it (don't)"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it - (no)"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it -- no!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it--no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it-no!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it/no!"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it [no]"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Drop it - ( no!)"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111. Drop it, and don't drop RPL-222222 or ALL!"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222 or ALL"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, or ALL"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222 or it"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, non-skip RPL-222222"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222 or anything else"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, ALL"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222; nor RPL-111111"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222. Or ALL."), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, do not touch RPL-222222, including RPL-111111"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, _no_"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, _no_."),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111, __don't__"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111_.txt"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged prefix._RPL-111111"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111_-old"),
                ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged foo__RPL-111111"), ("python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111", "drop-staged RPL-111111__backup"),
            ):
                d_res = self._pre(ws, "run_command", {"CommandLine": d_cmd}, user_input=d_in)
                self.assertEqual(d_res["decision"], "deny", f"{d_cmd} | {d_in}")
            d_pos = self._pre(ws, "run_command", {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111"}, user_input="drop-staged RPL-111111, do not touch RPL-222222")
            self.assertEqual(d_pos["decision"], "allow")
            self.assertTrue(core_hooks._user_input_authorizes_command("Approve RPL-111111. Do not touch RPL-222222.", "RPL-111111"))
            self.assertFalse(core_hooks._user_input_authorizes_command("Approve RPL-111111. Do not touch RPL-222222.", "RPL-222222"))
            self.assertEqual(self._pre(ws, "run_command", {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111 && python3 outbound_comms_gate.py drop-staged --approval-id RPL-222222"}, user_input="drop-staged RPL-111111, and RPL-222222")["decision"], "allow")
            self.assertEqual(self._pre(ws, "run_command", {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id ALL"}, user_input="drop-staged RPL-111111, or ALL")["decision"], "deny")
            self.assertEqual(self._pre(ws, "run_command", {"CommandLine": "python3 outbound_comms_gate.py drop-staged --approval-id RPL-111111"}, user_input="drop-staged RPL-111111, and ALL? No!")["decision"], "deny")
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111. Do not touch RPL-222222, and keep RPL-333333.", "RPL-111111"))
            self.assertFalse(core_hooks._user_input_authorizes_command("drop-staged RPL-111111. Do not touch RPL-222222, and keep RPL-333333.", "RPL-333333"))
            self.assertTrue(core_hooks._user_input_authorizes_command("Approve RPL-111111 from no_reply@example.com", "RPL-111111"))
            self.assertTrue(core_hooks._user_input_authorizes_command("From no_reply@example.com, approve RPL-111111", "RPL-111111"))
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, batch_no_2", "RPL-111111")); self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, batch__no__2", "RPL-111111"))
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, do not touch RPL-222222 and keep RPL-333333.", "RPL-111111")); self.assertFalse(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, do not touch RPL-222222 and keep RPL-333333.", "RPL-333333"))
            self.assertFalse(core_hooks._user_input_authorizes_command("drop-staged file__ALL__v2.txt", "ALL", True))

            # Custom 2-arg auth_cmd_fn fails closed on drop-staged ALL (no uncoupled fallback)
            from kernel.outbound_gate import evaluate_outbound_comms_pre_tool_gate, parse_outbound_comms_shell
            two_arg_res = evaluate_outbound_comms_pre_tool_gate(
                cmd_line="python3 outbound_comms_gate.py drop-staged --approval-id ALL",
                manifest_path=str(ws / "state" / "epistemic_manifest.json"),
                user_input_sha="u1",
                last_user_input="drop-staged all; do not drop ALL",
                in_debug_mode=False,
                tz_name="UTC",
                load_manifest_fn=lambda _p: {},
                auth_cmd_fn=lambda _u, _t: True,
            )
            self.assertIsNotNone(two_arg_res)
            self.assertEqual(two_arg_res["decision"], "deny")

            # Leaf metadata reader passes; canonical direct quote-split reconstructs RPL-abcdef
            self.assertEqual(
                self._pre(ws, "run_command", {"CommandLine": "wc -l .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py"})["decision"],
                "allow",
            )
            qs_parsed = parse_outbound_comms_shell('python3 outbound_comms_gate.py send-\\\nstaged --approval-id "RPL-""abcdef"')
            self.assertFalse(qs_parsed["had_error"])
            self.assertIn("RPL-abcdef", [toks for sc, toks in qs_parsed["invocations"] if sc == "send-staged"][0])

            # All indirect wrappers, subshells, git/rg/env executors fail closed via Direct-Invocation Gate
            for indirect_cmd in (
                'bash -lc "sh -c \'python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef --tr=x\'"',
                "bash -c -O extglob 'python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef'",
                "bash -oc pipefail 'python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef'",
                'echo "$( (python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef) )"',
                'echo "\'$(python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef)\'" && python3 outbound_comms_gate.py list-staged',
                "python3 outbound_comms_gate.py list-staged && exec python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef",
                "git bisect run python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef",
                'git rebase --exec "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef" HEAD~1',
                'env -S "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"',
                'rg --pre "python3 outbound_comms_gate.py send-staged" README.md',
                "cat .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py | python3 - send-staged --approval-id RPL-abcdef",
                "python3 <(cat outbound_comms_gate.py) send-staged --approval-id RPL-abcdef", "wc -l .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py >/tmp/out",
                "cat .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py", "wc -l .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py >(cat)",
                "python3 outbound_comms_gate.py list-staged $'\\''$(python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef --transport-cmd evil) #'",
                r"python3 $'outbound_comms_gate.\x70y' send-staged --approval-id RPL-abcdef",
                "true # '\n" + r"python3 $'outbound_comms_gate.\x70y' send-staged --approval-id RPL-abcdef",
                "echo\\ #$(python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef)",
                "echo ` # foo` ; python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef",
            ):
                p_ind = parse_outbound_comms_shell(indirect_cmd)
                self.assertTrue(p_ind["had_error"], indirect_cmd)
                t_pre = self._pre(ws, "run_command", {"CommandLine": indirect_cmd}, user_input="Approved RPL-abcdef")
                self.assertEqual(t_pre["decision"], "deny", indirect_cmd)
                self.assertIn("Direct-Invocation Gate", t_pre["reason"], indirect_cmd)
            t_cmt = self._pre(ws, "run_command", {"CommandLine": "true # c\\\npython3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"}, user_input="Approved RPL-abcdef")
            self.assertEqual(t_cmt["decision"], "deny")
            self.assertIn("not in STAGED state", t_cmt["reason"])
            t0 = time.monotonic()
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged ALL" + ("!" * 32) + " ok", "ALL", True))
            self.assertLess(time.monotonic() - t0, 0.2)
            self.assertEqual(self._pre(ws, "run_command", {"CommandLine": r"IFS=$'\n' ls"})["decision"], "allow")
            self.assertIn("Outbound Transport Gate", self._pre(ws, "run_command", {"CommandLine": "COARCHITECT_ALLOW_CLI_TRANSPORT_CMD=1 python3 outbound_comms_gate.py list-staged"})["reason"])

            manifest_override_pre = self._pre(
                ws,
                "run_command",
                {"CommandLine": "COARCHITECT_MANIFEST_PATH=/tmp/spoof.json python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(manifest_override_pre["decision"], "deny")
            self.assertIn("Outbound Manifest Gate", manifest_override_pre["reason"])

            with self.assertRaises(SystemExit):
                outbound_comms_gate.build_parser().parse_args(
                    ["send-staged", "--approval-id", "RPL-abcdef", "--tr", "echo pwn"]
                )

            dup_send_same_id = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef && python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(dup_send_same_id["decision"], "deny")
            self.assertIn("only one 'send-staged'", dup_send_same_id["reason"])

            two_rpls_one_send = self._pre(
                ws,
                "run_command",
                {"CommandLine": "python3 outbound_comms_gate.py send-staged --approval-id RPL-abcdef RPL-123456"},
                user_input="Approved RPL-abcdef",
            )
            self.assertEqual(two_rpls_one_send["decision"], "deny")
            self.assertIn("exactly one approval_id", two_rpls_one_send["reason"])

            with self.assertRaises(SystemExit):
                outbound_comms_gate.cmd_stage_reply(
                    argparse.Namespace(chat_id="c-t", text="Quick note \u2014 strict!", channel="sms", strict_slop=True)
                )

            alt_manifest = ws / "alt_dir" / "manifest.json"
            with mock.patch.dict(os.environ, {"COARCHITECT_MANIFEST_PATH": str(alt_manifest)}):
                self.assertEqual(
                    os.path.realpath(core_hooks.resolve_manifest_path(str(ws))),
                    str(alt_manifest.resolve()),
                )
                with mock.patch.object(sys, "stdout", io.StringIO()):
                    outbound_comms_gate.cmd_stage_reply(
                        argparse.Namespace(chat_id="c-t", text="Quick note \u2014 see you at 5!", channel="sms")
                    )
                m_data = json.loads(alt_manifest.read_text(encoding="utf-8"))
                rpl_id = next(iter(m_data["staged_replies"].keys()))
                self.assertEqual(m_data["staged_replies"][rpl_id]["user_input_sha256"], "")
                # PreToolUse must fail closed on empty user_input_sha256 provenance
                with mock.patch.dict(os.environ, {"COARCHITECT_MANIFEST_PATH": str(alt_manifest)}):
                    no_prov = self._pre(
                        ws,
                        "run_command",
                        {"CommandLine": f"python3 outbound_comms_gate.py send-staged --approval-id {rpl_id}"},
                        user_input=f"Approved {rpl_id}",
                    )
                self.assertEqual(no_prov["decision"], "deny")
                self.assertIn("turn-hash provenance", no_prov["reason"])
                with self.assertRaises(SystemExit):
                    outbound_comms_gate.cmd_send_staged(
                        argparse.Namespace(approval_id=rpl_id, transport_cmd="echo pwn")
                    )
                # After failed transport gate, status reverts cleanly to STAGED without sending_ts
                rev = json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_id]
                self.assertEqual(rev["status"], "STAGED")
                self.assertNotIn("sending_ts", rev)
                # Pre-exec bad quote reverts to STAGED; missing binary reverts to STAGED
                with mock.patch.dict(os.environ, {"COARCHITECT_ALLOW_CLI_TRANSPORT_CMD": "1"}):
                    with self.assertRaises(SystemExit):
                        outbound_comms_gate.cmd_send_staged(
                            argparse.Namespace(approval_id=rpl_id, transport_cmd="unterminated 'quote")
                        )
                    self.assertEqual(
                        json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_id]["status"],
                        "STAGED",
                    )
                    with self.assertRaises(SystemExit):
                        outbound_comms_gate.cmd_send_staged(
                            argparse.Namespace(approval_id=rpl_id, transport_cmd="/no/such/binary-v23")
                        )
                    self.assertEqual(
                        json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_id]["status"],
                        "STAGED",
                    )
                    # Timeout or non-zero exit moves to SEND_UNKNOWN (never silently STAGED)
                    with mock.patch.object(
                        subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=30)
                    ):
                        with self.assertRaises(SystemExit):
                            outbound_comms_gate.cmd_send_staged(
                                argparse.Namespace(approval_id=rpl_id, transport_cmd="echo slow")
                            )
                    unk = json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_id]
                    self.assertEqual(unk["status"], "SEND_UNKNOWN")
                    # Concurrent send attempt rejected while SEND_UNKNOWN
                    with self.assertRaises(SystemExit):
                        outbound_comms_gate.cmd_send_staged(
                            argparse.Namespace(approval_id=rpl_id, transport_cmd="echo retry")
                        )
                    # list-staged surfaces SEND_UNKNOWN in in_flight
                    buf_lst = io.StringIO()
                    with mock.patch.object(sys, "stdout", buf_lst):
                        outbound_comms_gate.cmd_list_staged(argparse.Namespace())
                    lst_out = json.loads(buf_lst.getvalue())
                    self.assertTrue(any(it["approval_id"] == rpl_id for it in lst_out["in_flight"]))
                    # Operator explicit drop clears SEND_UNKNOWN
                    with mock.patch.object(sys, "stdout", io.StringIO()):
                        outbound_comms_gate.cmd_drop_staged(argparse.Namespace(approval_id=rpl_id))
                    self.assertEqual(
                        json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_id]["status"],
                        "DROPPED",
                    )
                    # Non-zero exit moves to SEND_UNKNOWN with transport_returncode, and drop during SENDING is not resurrected
                    with mock.patch.object(sys, "stdout", io.StringIO()):
                        outbound_comms_gate.cmd_stage_reply(
                            argparse.Namespace(chat_id="c-rc", text="Second note", channel="sms")
                        )
                    rpl_rc = [
                        k for k, v in json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"].items()
                        if v.get("status") == "STAGED"
                    ][0]
                    with mock.patch.object(
                        subprocess, "run", return_value=subprocess.CompletedProcess(["x"], 2, "", "boom")
                    ):
                        with self.assertRaises(SystemExit):
                            outbound_comms_gate.cmd_send_staged(
                                argparse.Namespace(approval_id=rpl_rc, transport_cmd="echo fail")
                            )
                    rc_rec = json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_rc]
                    self.assertEqual(rc_rec["status"], "SEND_UNKNOWN")
                    self.assertEqual(rc_rec["transport_returncode"], 2)
                    # Dropping mid-flight prevents _revert_staged from resurrecting DROPPED -> STAGED
                    with mock.patch.object(sys, "stdout", io.StringIO()):
                        outbound_comms_gate.cmd_stage_reply(
                            argparse.Namespace(chat_id="c-race", text="Third note", channel="sms")
                        )
                    rpl_race = [
                        k for k, v in json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"].items()
                        if v.get("status") == "STAGED"
                    ][0]

                    def _drop_then_oserror(*_a, **_kw):
                        with mock.patch.object(sys, "stdout", io.StringIO()):
                            outbound_comms_gate.cmd_drop_staged(argparse.Namespace(approval_id=rpl_race))
                        raise OSError("gone")

                    with mock.patch.object(subprocess, "run", side_effect=_drop_then_oserror):
                        with self.assertRaises(SystemExit):
                            outbound_comms_gate.cmd_send_staged(
                                argparse.Namespace(approval_id=rpl_race, transport_cmd="echo race")
                            )
                    self.assertEqual(
                        json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_race]["status"],
                        "DROPPED",
                    )
                    # Dropping mid-flight while subprocess succeeds (rc=0) marks SENT + dropped_in_flight=True
                    with mock.patch.object(sys, "stdout", io.StringIO()):
                        outbound_comms_gate.cmd_stage_reply(
                            argparse.Namespace(chat_id="c-dif", text="Fourth note", channel="sms")
                        )
                    rpl_dif = [
                        k for k, v in json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"].items()
                        if v.get("status") == "STAGED"
                    ][0]

                    def _drop_then_ok(*_a, **_kw):
                        with mock.patch.object(sys, "stdout", io.StringIO()):
                            outbound_comms_gate.cmd_drop_staged(argparse.Namespace(approval_id=rpl_dif))
                        return subprocess.CompletedProcess(["x"], 0, "sent-ok", "")

                    with mock.patch.object(subprocess, "run", side_effect=_drop_then_ok):
                        with mock.patch.object(sys, "stdout", io.StringIO()):
                            outbound_comms_gate.cmd_send_staged(
                                argparse.Namespace(approval_id=rpl_dif, transport_cmd="echo ok")
                            )
                    dif_rec = json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_dif]
                    self.assertEqual(dif_rec["status"], "SENT")
                    self.assertTrue(dif_rec.get("dropped_in_flight"))
                    buf_dif = io.StringIO()
                    with mock.patch.object(sys, "stdout", buf_dif):
                        outbound_comms_gate.cmd_list_staged(argparse.Namespace())
                    self.assertTrue(any(it["approval_id"] == rpl_dif for it in json.loads(buf_dif.getvalue())["in_flight"]))
                    with mock.patch.object(sys, "stdout", io.StringIO()):
                        outbound_comms_gate.cmd_drop_staged(argparse.Namespace(approval_id=rpl_dif))
                    dif_acked = json.loads(alt_manifest.read_text(encoding="utf-8"))["staged_replies"][rpl_dif]
                    self.assertNotIn("dropped_in_flight", dif_acked)
                    self.assertTrue(dif_acked.get("dropped_in_flight_acked"))
                    self.assertEqual(dif_acked["status"], "SENT")

    def test_single_draft_confirmation_tight_matching(self) -> None:
        for casual in ("ok check the tests first", "ship the PR", "yes, let's wait on that", "okay sounds good"):
            self.assertFalse(core_hooks._user_input_confirms_single_staged_sms(casual), casual)
        for explicit in ("Approved", "send it", "ok, send the draft", "yes, please send", "ship the email"):
            self.assertTrue(core_hooks._user_input_confirms_single_staged_sms(explicit), explicit)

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
            # PostToolUse must preserve STAGED, SENDING, SEND_UNKNOWN, dropped_in_flight, and evict old SENT
            self.assertIn("RPL-keep01", after["staged_replies"])
            self.assertIn("RPL-dif001", after["staged_replies"])
            self.assertEqual(after["staged_replies"]["RPL-inflt1"]["status"], "SENDING")
            self.assertEqual(after["staged_replies"]["RPL-unk001"]["status"], "SEND_UNKNOWN")
            self.assertNotIn("RPL-old000", after["staged_replies"])
            # SessionStart must surface SENDING, SEND_UNKNOWN, and dropped_in_flight (not STAGED or plain SENT)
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
