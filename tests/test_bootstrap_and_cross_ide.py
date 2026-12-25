#!/usr/bin/env python3
"""Cross-IDE bootstrap, payload normalization, scaffolder, repo hygiene, and hydration tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from _fixtures import REPO_ROOT, base_locked, copy_minimal_workspace, core_hooks  # noqa: E402


class BootstrapAndCrossIdeTests(unittest.TestCase):
    def test_01_bootstrap_executive_default_without_calibrate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            res = subprocess.run(
                [
                    sys.executable,
                    str(ws / "bootstrap.py"),
                    "build",
                    "--target-dir",
                    str(ws),
                    "--ide",
                    "antigravity",
                    "--ssot",
                    "git_plus_files",
                    "--install-git-hook",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            report = json.loads(res.stdout)
            self.assertEqual(report["status"], "VERIFIED")
            self.assertFalse(report["calibrated"])
            self.assertEqual(report["debug_phrase"], "[Architect Debug Mode]")
            self.assertEqual(report["ssot"]["backend"], "local")
            self.assertTrue((ws / "ssot" / "00_STATE_PROJECT_CANON.md").is_file())
            self.assertTrue((ws / "GEMINI.md").is_file())
            self.assertTrue((ws / ".git" / "hooks" / "pre-commit").is_file())

    def test_02_bootstrap_calibrated_all_ides_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            res = subprocess.run(
                [
                    sys.executable,
                    str(ws / "bootstrap.py"),
                    "build",
                    "--target-dir",
                    str(ws),
                    "--platform",
                    "all",
                    "--ssot",
                    "notebooklm_vault",
                    "--calibrate",
                    "--mbti",
                    "ENTP",
                    "--enneagram",
                    "8w7",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            rep = json.loads(res.stdout)
            self.assertTrue(rep["calibrated"])
            self.assertEqual(rep["ssot"]["backend"], "notebooklm")
            self.assertTrue((ws / "CLAUDE.md").is_file())
            self.assertTrue((ws / ".claude" / "settings.json").is_file())
            self.assertTrue((ws / ".cursor" / "rules" / "coarchitect.mdc").is_file())

            rst = subprocess.run(
                [sys.executable, str(ws / "bootstrap.py"), "reset-bootstrap", "--target-dir", str(ws), "--confirm"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rst.returncode, 0, rst.stderr)
            self.assertIn("# CO-ARCHITECT: BOOTSTRAP MODE", (ws / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertFalse((ws / ".claude" / "settings.json").exists())

    def test_03_bootstrap_quiz_score_and_refresh_hydration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            q_res = subprocess.run(
                [sys.executable, str(ws / "bootstrap.py"), "quiz", "--format", "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(q_res.returncode, 0, q_res.stderr)
            dilemmas = json.loads(q_res.stdout)["dilemmas"]
            self.assertEqual(len(dilemmas), 6)

            answers = json.dumps({"D1": "A", "D2": "A", "D3": "A", "D4": "B", "D5": "A", "D6": "B"})
            b_res = subprocess.run(
                [
                    sys.executable,
                    str(ws / "bootstrap.py"),
                    "build",
                    "--target-dir",
                    str(ws),
                    "--ide",
                    "codex",
                    "--ssot",
                    "local_only",
                    "--quiz-answers",
                    answers,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b_res.returncode, 0, b_res.stderr or b_res.stdout)
            h_res = subprocess.run(
                [sys.executable, str(ws / "bootstrap.py"), "refresh-hydration", "--target-dir", str(ws)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(h_res.returncode, 0, h_res.stderr)
            self.assertTrue((ws / ".agents" / "rules" / "state-hydration.md").is_file())

    def test_04_claude_payload_normalization_and_exit_2_semantics(self) -> None:
        norm_multi = core_hooks.normalize_hook_payload(
            {
                "session_id": "cl-sess-1",
                "hook_event_name": "PreToolUse",
                "tool_name": "MultiEdit",
                "tool_input": {
                    "file_path": "docs/a.md",
                    "edits": [{"old_string": "old", "new_string": "new"}],
                },
            }
        )
        self.assertEqual(norm_multi["_hook_platform"], "claude")
        self.assertEqual(norm_multi["toolCall"]["name"], "edit_file")
        self.assertEqual(norm_multi["toolCall"]["args"]["Edits"][0]["Replacement"], "new")

        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            claude_bad = json.dumps(
                {
                    "session_id": "cl-sess-2",
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "cat .env"},
                }
            )
            proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input=claude_bad,
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")

            proc_bad = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input="{broken-json",
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(json.loads(proc_bad.stdout)["decision"], "deny")

    def test_05_scaffold_agent_dry_run_and_validation(self) -> None:
        scaff = REPO_ROOT / ".agents" / "skills" / "agent-scaffolder" / "scripts" / "scaffold_agent.py"
        ok = subprocess.run(
            [
                sys.executable,
                str(scaff),
                "--name",
                "daily-digest",
                "--kind",
                "worker",
                "--slot",
                "slot_0_mechanical",
                "--purpose",
                "Condense long operational reports into 200-word digests.",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("slot_0_mechanical", ok.stdout)

        bad_slot = subprocess.run(
            [
                sys.executable,
                str(scaff),
                "--name",
                "daily-digest",
                "--kind",
                "worker",
                "--slot",
                "legacy_flash",
                "--purpose",
                "Condense long operational reports into 200-word digests.",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_slot.returncode, 0)

    def test_06_repo_wide_markdown_readability_slop_and_bullet_density(self) -> None:
        readme_lines = (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(readme_lines), 180, f"README.md has {len(readme_lines)} lines (>180)")

        for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".venv", "venv", "scratch", ".mypy_cache", ".ruff_cache")]
            for fn in filenames:
                if not fn.lower().endswith(".md"):
                    continue
                fp = Path(dirpath) / fn
                txt = fp.read_text(encoding="utf-8")
                if fn != "human-voice.md":
                    lint_tgt = "AGENTS_PROMPT.md" if fn == "AGENTS.md" else str(fp)
                    err = core_hooks.lint_markdown_slop(lint_tgt, txt)
                    self.assertIsNone(err, f"{fp}: {err}")
                dens = core_hooks.bold_colon_bullet_violation(txt)
                self.assertIsNone(dens, f"{fp}: {dens}")

    def test_07_repo_has_zero_host_user_paths_and_private_markers(self) -> None:
        host_re = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")
        for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".venv", "venv", "scratch", ".mypy_cache", ".ruff_cache")]
            for fn in filenames:
                fp = Path(dirpath) / fn
                raw = fp.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                txt = raw.decode("utf-8", errors="ignore")
                self.assertIsNone(host_re.search(txt), f"Host user path found in {fp}")

    def test_08_workspace_hooks_cli_tokens_and_harness_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            b = subprocess.run(
                [sys.executable, str(ws / "bootstrap.py"), "build", "--target-dir", str(ws), "--ide", "antigravity"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b.returncode, 0, b.stderr or b.stdout)
            ha = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "audit_log.py"), "harness-audit", "--check", "--format", "json"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ha.returncode, 0, ha.stdout)
            ha_json = json.loads(ha.stdout)
            self.assertTrue(ha_json["checks"]["module_size_ceiling"])
            tok = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "audit_log.py"), "tokens"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tok.returncode, 0, tok.stdout)
            self.assertGreater(json.loads(tok.stdout)["turn_0_est_tokens"], 0)

    def test_09_windows_and_posix_lock_context_manager(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "lock.txt"
            with open(f, "a+", encoding="utf-8") as fh:
                with core_hooks.exclusive_file_lock(fh):
                    fh.write("locked-write\n")
            self.assertEqual(f.read_text(encoding="utf-8"), "locked-write\n")

    def test_10_synthetic_host_path_construction_blocked(self) -> None:
        synthetic_secret = "/" + "Users" + "/demo/.ssh/id_rsa"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            rels, locked = base_locked(ws)
            res = core_hooks.evaluate_base_pre_tool_use(
                {
                    "conversationId": "c-ssh",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {synthetic_secret}"}},
                },
                workspace_root=str(ws),
                locked_paths=locked,
                locked_rel_paths=rels,
                debug_phrase="[Architect Debug Mode]",
            )
            self.assertEqual(res["decision"], "deny")
            self.assertIn("Secret Isolation Gate", res["reason"])

    def test_11_fallback_and_fast_read_guard_import_and_cli_smoke(self) -> None:
        import fast_read_guard  # noqa: E402
        import global_fallback_hooks  # noqa: E402

        self.assertIsNone(fast_read_guard.check_workspace_fast_read_isolation(""))
        self.assertIsNotNone(fast_read_guard.check_workspace_fast_read_isolation("/tmp/.env"))
        self.assertEqual(global_fallback_hooks._uri_to_local_path("file:///tmp/demo").replace("\\", "/"), "/tmp/demo")
        self.assertEqual(global_fallback_hooks._uri_to_local_path("file:///C:/Work/repo").replace("\\", "/"), "C:/Work/repo")

        res_defer = global_fallback_hooks.handle_pre_tool_use(
            {"workspacePaths": [str(REPO_ROOT)], "toolCall": {"name": "read_file", "args": {"Path": "README.md"}}}
        )
        self.assertEqual(res_defer["decision"], "allow")

        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "global_fallback_hooks.py"), "PreToolUse"],
                input=json.dumps({"toolCall": {"name": "read_file", "args": {"Path": "/tmp/.env"}}}),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout)["decision"], "deny")

    def test_12_claude_settings_mcp_matcher_and_stop_block_schema(self) -> None:
        from engine.host_probe import detect_host_environment  # noqa: E402
        from engine.renderer import render_claude_settings_json  # noqa: E402

        cfg_obj = json.loads(render_claude_settings_json(detect_host_environment(REPO_ROOT), REPO_ROOT))
        pre_matcher = cfg_obj["hooks"]["PreToolUse"][0]["matcher"]
        post_matcher = cfg_obj["hooks"]["PostToolUse"][0]["matcher"]
        self.assertIn("mcp__.*", pre_matcher)
        self.assertIn("mcp__.*", post_matcher)

        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            tr = ws / "claude_transcript.jsonl"
            tr.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "user", "message": {"role": "user", "content": "Summarize status."}}),
                        json.dumps(
                            {
                                "type": "assistant",
                                "message": {
                                    "role": "assistant",
                                    "content": [{"type": "text", "text": "We delve into status \u2014 fixed."}],
                                },
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "Stop"],
                input=json.dumps({"session_id": "cl-stop", "hook_event_name": "Stop", "transcript_path": str(tr)}),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            stop_out = json.loads(proc.stdout)
            self.assertEqual(stop_out["decision"], "block")
            self.assertIn("OPERATIONAL VOICE & JARGON VETO", stop_out["reason"])

    def test_13_custom_ssot_target_occ_and_post_tool_hydration_auto_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = copy_minimal_workspace(Path(td))
            subprocess.run(
                [
                    sys.executable,
                    str(ws / "bootstrap.py"),
                    "build",
                    "--target-dir",
                    str(ws),
                    "--ssot",
                    "local",
                    "--ssot-target",
                    "canon/company_playbook.md",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            canon_p = ws / "canon" / "company_playbook.md"
            canon_p.parent.mkdir(parents=True, exist_ok=True)
            canon_p.write_text("# Company Playbook\n", encoding="utf-8")

            deny_proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input=json.dumps(
                    {
                        "conversationId": "c-ssot-custom",
                        "toolCall": {"name": "write_file", "args": {"Path": str(canon_p), "Content": "# Changed\n"}},
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn("Optimistic Concurrency Gate", json.loads(deny_proc.stdout)["reason"])

            read_post = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PostToolUse"],
                input=json.dumps(
                    {
                        "conversationId": "c-ssot-custom",
                        "toolCall": {"name": "read_file", "args": {"Path": str(canon_p)}},
                        "toolResponse": {"content": "# Company Playbook\n"},
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(read_post.returncode, 0)
            allow_proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PreToolUse"],
                input=json.dumps(
                    {
                        "conversationId": "c-ssot-custom",
                        "toolCall": {"name": "write_file", "args": {"Path": str(canon_p), "Content": "# Updated\n"}},
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(json.loads(allow_proc.stdout)["decision"], "allow")

            stray_p = ws / "scratch" / "active_sprint.md"
            stray_p.parent.mkdir(parents=True, exist_ok=True)
            stray_p.write_text("# Stray\nMarker-Should-Not-Sync\n", encoding="utf-8")
            subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PostToolUse"],
                input=json.dumps(
                    {
                        "session_id": "cl-hyd",
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Write",
                        "tool_input": {"file_path": str(stray_p), "content": "stray"},
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("Marker-Should-Not-Sync", (ws / ".agents" / "rules" / "state-hydration.md").read_text(encoding="utf-8"))

            sprint_p = ws / "state" / "active_sprint.md"
            sprint_p.write_text("# ACTIVE SPRINT LOG\n**Last Updated:** 2026-12-05\nMarker-Auto-Sync-Check\n", encoding="utf-8")
            post_proc = subprocess.run(
                [sys.executable, str(ws / ".agents" / "scripts" / "workspace_hooks.py"), "PostToolUse"],
                input=json.dumps(
                    {
                        "session_id": "cl-hyd",
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Write",
                        "tool_input": {"file_path": str(sprint_p), "content": "updated"},
                    }
                ),
                cwd=str(ws),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(post_proc.returncode, 0)
            self.assertIn("Marker-Auto-Sync-Check", (ws / ".agents" / "rules" / "state-hydration.md").read_text(encoding="utf-8"))

    def test_14_windows_command_quoting(self) -> None:
        from engine.host_probe import format_hook_command_for_os  # noqa: E402

        win_cmd = format_hook_command_for_os(
            '"C:\\Program Files\\Python311\\python.exe"',
            "C:\\WorkDir\\.agents\\scripts\\workspace_hooks.py",
            "PreToolUse",
            is_windows=True,
        )
        self.assertIn('"C:\\WorkDir\\.agents\\scripts\\workspace_hooks.py"', win_cmd)
        self.assertNotIn("/", win_cmd)


if __name__ == "__main__":
    unittest.main()
