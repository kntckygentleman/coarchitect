#!/usr/bin/env python3
"""Regression tests for Co-Architect v2.3.0 Round 1 security, manifest, and portability fixes."""

from __future__ import annotations

import argparse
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
    base_locked,
    core_hooks,
    outbound_comms_gate,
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
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, batch_no_2", "RPL-111111"))
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, batch__no__2", "RPL-111111"))
            self.assertTrue(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, do not touch RPL-222222 and keep RPL-333333.", "RPL-111111"))
            self.assertFalse(core_hooks._user_input_authorizes_command("drop-staged RPL-111111, do not touch RPL-222222 and keep RPL-333333.", "RPL-333333"))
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


if __name__ == "__main__":
    unittest.main()
