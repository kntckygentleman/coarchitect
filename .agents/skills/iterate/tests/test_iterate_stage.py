#!/usr/bin/env python3
"""Unit tests for iterate_stage.py staging, fanout, deletion symmetry, sharding, and convergence."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

_STAGE_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "iterate_stage.py"
_SPEC = importlib.util.spec_from_file_location("iterate_stage_under_test", _STAGE_SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
iterate_stage = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(iterate_stage)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    parser = iterate_stage.build_parser()
    args = parser.parse_args(argv)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    code = 0
    with mock.patch.object(sys, "stdout", out_buf), mock.patch.object(sys, "stderr", err_buf):
        try:
            args.func(args)
        except SystemExit as exc:
            code = int(exc.code) if isinstance(exc.code, int) else 1
    return code, out_buf.getvalue(), err_buf.getvalue()


def _converge_stage(stage_dir: Path, summary: str = "Verified clean") -> None:
    rc1, _, err1 = _run_cli(["snapshot-round", "--stage-dir", str(stage_dir), "--summary", "Stage edits"])
    assert rc1 == 0, err1
    rc2, out2, err2 = _run_cli([
        "snapshot-round",
        "--stage-dir",
        str(stage_dir),
        "--consensus-reached",
        "--summary",
        summary,
    ])
    assert rc2 == 0, err2
    assert json.loads(out2)["converged"] is True


class IterateStageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.eco_root = self.root / "eco"
        self.workspaces = tuple(iterate_stage.ALL_WORKSPACE_NAMES)
        for ws in self.workspaces:
            skill_dir = self.eco_root / ws / ".agents" / "skills" / "iterate"
            (skill_dir / "scripts").mkdir(parents=True, exist_ok=True)
            (skill_dir / "references").mkdir(parents=True, exist_ok=True)
            (skill_dir / "SKILL.md").write_text("# Skill Baseline\nClean prose.\n", encoding="utf-8")
            (skill_dir / "references" / "critic_panels.md").write_text(
                "# Panels\nClean prose.\n", encoding="utf-8"
            )
            (skill_dir / "scripts" / "iterate_stage.py").write_text(
                "x = 1\n", encoding="utf-8"
            )

        self.eco_patch = mock.patch.multiple(
            iterate_stage,
            ECOSYSTEM_ROOT=str(self.eco_root),
            ALL_WORKSPACE_NAMES=self.workspaces,
        )
        self.eco_patch.start()

    def tearDown(self) -> None:
        self.eco_patch.stop()
        self._tmp.cleanup()

    def test_scoped_subfolder_preserves_workspace_anchor_and_fans_out(self) -> None:
        stage_dir = self.root / "stage_scoped"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"

        rc, out, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)
        init_payload = json.loads(out)
        self.assertEqual(init_payload["sources"][0]["staged_rel"], ".agents/skills/iterate")

        staged_skill_md = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        self.assertTrue(staged_skill_md.is_file())
        staged_skill_md.write_text("# Skill Updated\nVerified prose.\n", encoding="utf-8")
        _converge_stage(stage_dir)

        # Apply to external showcase repository root: must preserve .agents/skills/iterate/ subpath
        showcase_root = self.root / "showcase_repo"
        showcase_root.mkdir()
        rc, out, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", str(showcase_root)])
        self.assertEqual(rc, 0, err)
        self.assertTrue((showcase_root / ".agents" / "skills" / "iterate" / "SKILL.md").is_file())
        self.assertFalse((showcase_root / "SKILL.md").exists())

        # Apply to origin: must fan out across all 8 ecosystem workspaces
        rc, out, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc, 0, err)
        apply_payload = json.loads(out)
        self.assertEqual(apply_payload["files_count"], len(self.workspaces))
        self.assertEqual(len(self.workspaces), len(iterate_stage.ALL_WORKSPACE_NAMES))
        self.assertGreaterEqual(len(self.workspaces), 6)
        for ws in self.workspaces:
            content = (self.eco_root / ws / ".agents" / "skills" / "iterate" / "SKILL.md").read_text(encoding="utf-8")
            self.assertEqual(content, "# Skill Updated\nVerified prose.\n", ws)

    def test_legacy_flattened_manifest_still_fans_out_and_preserves_external_subpath(self) -> None:
        stage_dir = self.root / "stage_legacy"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        (stage_dir / "current").mkdir(parents=True)
        (stage_dir / "rounds" / "round_0_baseline").mkdir(parents=True)
        iterate_stage.copy_filtered_tree(src_skill, stage_dir / "current")
        iterate_stage.copy_filtered_tree(src_skill, stage_dir / "rounds" / "round_0_baseline")

        base_stats = iterate_stage.collect_tree_stats(stage_dir / "current")
        manifest = {
            "current_round": 0,
            "converged": False,
            "sources": [{"source_path": str(src_skill), "staged_rel": "."}],
            "rounds": [{"round": 0, "label": "round_0_baseline", "timestamp": "2026-11-10T00:00:00Z", "summary": "base", "files": base_stats}],
        }
        (stage_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (stage_dir / "current" / "SKILL.md").write_text("# Legacy Scoped Update\n", encoding="utf-8")
        _converge_stage(stage_dir)

        ext_repo = self.root / "ext_repo"
        ext_repo.mkdir()
        rc, _, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", str(ext_repo)])
        self.assertEqual(rc, 0, err)
        self.assertTrue((ext_repo / ".agents" / "skills" / "iterate" / "SKILL.md").is_file())
        self.assertFalse((ext_repo / "SKILL.md").exists())

        rc, out, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["files_count"], len(self.workspaces))
        for ws in self.workspaces:
            self.assertEqual(
                (self.eco_root / ws / ".agents" / "skills" / "iterate" / "SKILL.md").read_text(encoding="utf-8"),
                "# Legacy Scoped Update\n",
                ws,
            )

    def test_deletion_visibility_in_status_diff_bundles_and_fanout_apply(self) -> None:
        stage_dir = self.root / "stage_del"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        # Add an empty file and a non-empty file to test both deletion paths
        for ws in self.workspaces:
            p_empty = self.eco_root / ws / ".agents" / "skills" / "iterate" / "empty_marker.py"
            p_empty.write_text("", encoding="utf-8")

        rc, _, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)

        staged_panels = stage_dir / "current" / ".agents" / "skills" / "iterate" / "references" / "critic_panels.md"
        staged_empty = stage_dir / "current" / ".agents" / "skills" / "iterate" / "empty_marker.py"
        staged_panels.unlink()
        staged_empty.unlink()

        rc, snap_out, err = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--converged-seats", "1",
            "--panel-size", "7",
            "--hard-defects", "1",
            "--summary", "Deleted redundant files",
        ])
        self.assertEqual(rc, 0, err)
        snap = json.loads(snap_out)
        self.assertIn("DELETED:.agents/skills/iterate/references/critic_panels.md", snap["files_changed_vs_baseline"])
        self.assertIn("DELETED:.agents/skills/iterate/empty_marker.py", snap["files_changed_vs_baseline"])

        patch_text = Path(snap["diff_bundle_path"]).read_text(encoding="utf-8")
        self.assertIn("critic_panels.md", patch_text)
        self.assertIn("# DELETED EMPTY FILE: .agents/skills/iterate/empty_marker.py", patch_text)
        self.assertIn("# Identical to Incremental Delta on Round 1", patch_text)

        rc, stat_out, err = _run_cli(["status", "--stage-dir", str(stage_dir)])
        self.assertEqual(rc, 0, err)
        mod_files = {m["file"]: m["status"] for m in json.loads(stat_out)["modified_files_vs_baseline"]}
        self.assertEqual(mod_files["DELETED:.agents/skills/iterate/references/critic_panels.md"], "DELETED")

        rc, diff_out, err = _run_cli(["diff", "--stage-dir", str(stage_dir)])
        self.assertEqual(rc, 0, err)
        self.assertIn("--- baseline/.agents/skills/iterate/references/critic_panels.md", diff_out)
        self.assertIn("+++ /dev/null", diff_out)

        # Converge clean before apply
        rc_c, out_c, err_c = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--consensus-reached",
            "--summary", "Converged deletion",
        ])
        self.assertEqual(rc_c, 0, err_c)
        self.assertTrue(json.loads(out_c)["converged"])

        # Apply to origin should remove shared critic_panels.md across all 6 workspaces + empty_marker.py in core-hub
        rc, apply_out, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc, 0, err)
        apply_data = json.loads(apply_out)
        self.assertGreaterEqual(apply_data["removed_count"], len(self.workspaces) + 1)
        for ws in self.workspaces:
            self.assertFalse(
                (self.eco_root / ws / ".agents" / "skills" / "iterate" / "references" / "critic_panels.md").exists(),
                ws,
            )

    def test_zero_delta_guard_prevents_unreviewed_mutation_convergence(self) -> None:
        stage_dir = self.root / "stage_conv"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])

        # Mutate a file in Round 1, even if caller passes 6/7 converged seats and 0 hard defects
        staged_skill = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_skill.write_text("# Mutated in Round 1\n", encoding="utf-8")
        rc, out, err = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--converged-seats", "6",
            "--panel-size", "7",
            "--hard-defects", "0",
            "--summary", "Round 1 mutation must not auto-converge",
        ])
        self.assertEqual(rc, 0, err)
        r1 = json.loads(out)
        self.assertFalse(r1["converged"])
        self.assertEqual(r1["status"], "SNAPSHOT_RECORDED")

        # Bundle subcommand switches from ROUND_1_CONTEXT to ROUND_2_DIFF after Round 1
        rc, b_out, err = _run_cli(["bundle", "--stage-dir", str(stage_dir)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(b_out)["active_mode"], "ROUND_2_DIFF")

        # Round 2 makes zero edits and lead converges -> CONVERGED_HALT
        rc, out2, err = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--converged-seats", "1",
            "--panel-size", "2",
            "--primary-lead-converged",
            "--hard-defects", "0",
            "--summary", "Round 2 verified clean",
        ])
        self.assertEqual(rc, 0, err)
        r2 = json.loads(out2)
        self.assertTrue(r2["converged"])
        self.assertEqual(r2["status"], "CONVERGED_HALT")

        # Circuit breaker blocks subsequent round with exit code 2
        rc, _, err = _run_cli(["status", "--stage-dir", str(stage_dir), "--require-unconverged"])
        self.assertEqual(rc, 2)
        self.assertIn("CONVERGENCE CIRCUIT BREAKER ACTIVE", err)

    def test_context_bundle_sharding_and_syntax_gates(self) -> None:
        stage_dir = self.root / "stage_shards"
        big_dir = self.root / "big_src"
        big_dir.mkdir()
        (big_dir / "large.py").write_text("\n".join(f"val_{i} = {i}" for i in range(1100)) + "\n", encoding="utf-8")

        rc, out, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(big_dir), "--reset"])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["bundle_shard_count"], 2)
        for sp in data["round_1_context_bundle_paths"]:
            lines = Path(sp).read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 800)
        combined = "\n".join(Path(sp).read_text(encoding="utf-8") for sp in data["round_1_context_bundle_paths"])
        self.assertIn("val_0 = 0", combined)
        self.assertIn("val_1099 = 1099", combined)

        # Syntax error is still caught even when --skip-slop-lint is passed
        (stage_dir / "current" / "bad.py").write_text("def broken(:\n", encoding="utf-8")
        rc, _, err = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--skip-slop-lint",
            "--summary", "Should fail AST parse",
        ])
        self.assertEqual(rc, 1)
        self.assertIn("SyntaxError", err)

    def test_showcase_repo_co_staging_never_contaminates_live_workspaces(self) -> None:
        showcase_dir = self.eco_root / "coarchitect"
        for ws in self.workspaces:
            scripts_dir = self.eco_root / ws / ".agents" / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            (scripts_dir / "core_hooks.py").write_text("MODE = 'LIVE_CANONICAL'\n", encoding="utf-8")
        cfba_scripts = showcase_dir / ".agents" / "scripts"
        cfba_scripts.mkdir(parents=True, exist_ok=True)
        (cfba_scripts / "core_hooks.py").write_text("MODE = 'SCRUBBED_SHOWCASE'\n", encoding="utf-8")

        stage_dir = self.root / "stage_co"
        rc, _, err = _run_cli([
            "init",
            "--stage-dir", str(stage_dir),
            "--source", str(self.eco_root / self.workspaces[0] / ".agents" / "scripts" / "core_hooks.py"),
            "--source", str(showcase_dir / ".agents" / "scripts" / "core_hooks.py"),
            "--reset",
        ])
        self.assertEqual(rc, 0, err)

        (stage_dir / "current" / self.workspaces[0] / ".agents" / "scripts" / "core_hooks.py").write_text(
            "MODE = 'LIVE_UPDATED'\n", encoding="utf-8"
        )
        (
            stage_dir / "current" / "coarchitect" / ".agents" / "scripts" / "core_hooks.py"
        ).write_text("MODE = 'SHOWCASE_UPDATED'\n", encoding="utf-8")
        _converge_stage(stage_dir)

        rc, out, err = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", str(self.eco_root)])
        self.assertEqual(rc, 0, err)
        for ws in self.workspaces:
            self.assertEqual(
                (self.eco_root / ws / ".agents" / "scripts" / "core_hooks.py").read_text(encoding="utf-8"),
                "MODE = 'LIVE_UPDATED'\n",
                ws,
            )
        self.assertEqual(
            (showcase_dir / ".agents" / "scripts" / "core_hooks.py").read_text(encoding="utf-8"),
            "MODE = 'SHOWCASE_UPDATED'\n",
        )

    def test_snapshot_round_rejects_markdown_slop_by_default(self) -> None:
        stage_dir = self.root / "stage_slop"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        rc, _, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)

        staged_md = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_md.write_text(
            "# Slop Test\nWe must delve into this holistic synergy\u2014it is crucial.\n",
            encoding="utf-8",
        )

        rc_bad, _, err_bad = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--summary", "Should fail markdown slop lint without skip flag",
        ])
        self.assertEqual(rc_bad, 1)
        self.assertIn("Anti-Slop Gate", err_bad)

        rc_skip, snap_out, err_skip = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--skip-slop-lint",
            "--summary", "Explicitly bypassed slop lint",
        ])
        self.assertEqual(rc_skip, 0, err_skip)
        self.assertEqual(json.loads(snap_out)["status"], "SNAPSHOT_RECORDED")

    def test_own_workspace_scripts_precede_cwd_in_sys_path(self) -> None:
        own_scripts = str(Path(iterate_stage.__file__).resolve().parents[3] / "scripts")
        self.assertIn(own_scripts, sys.path)
        self.assertEqual(sys.path[0], own_scripts)

    def test_apply_requires_converged_vsa_receipt_and_supports_force_unreviewed(self) -> None:
        stage_dir = self.root / "stage_vsa"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        rc, _, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)

        staged_skill = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_skill.write_text("# Unconverged Edit\n", encoding="utf-8")

        rc_blk, _, err_blk = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc_blk, 2)
        self.assertIn("CONVERGENCE GATE FAILED", err_blk)

        _converge_stage(stage_dir)
        # Post-convergence 1-byte tamper must fail with exit 2
        staged_skill.write_text("# Unconverged Edit!\n", encoding="utf-8")
        rc_tamper, _, err_tamper = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc_tamper, 2)
        self.assertIn("ATTESTATION RECEIPT MISMATCH", err_tamper)

        # --force-unreviewed applies and logs UNREVIEWED_APPLY_OVERRIDE to audit_log.jsonl
        rc_ovr, out_ovr, err_ovr = _run_cli([
            "apply",
            "--stage-dir", str(stage_dir),
            "--target", "origin",
            "--force-unreviewed",
        ])
        self.assertEqual(rc_ovr, 0, err_ovr)
        self.assertTrue(json.loads(out_ovr)["unreviewed_override"])
        audit_p = self.eco_root / "core-hub" / "state" / "audit_log.jsonl"
        self.assertTrue(audit_p.is_file())
        self.assertIn("UNREVIEWED_APPLY_OVERRIDE", audit_p.read_text(encoding="utf-8"))

    def test_apply_touched_file_cas_and_force_cas(self) -> None:
        stage_dir = self.root / "stage_cas"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        rc, _, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)

        staged_skill = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_skill.write_text("# Staged Update\n", encoding="utf-8")
        _converge_stage(stage_dir)

        # Untouched live file edit must NOT cause a false conflict
        untouched_live = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate" / "references" / "critic_panels.md"
        untouched_live.write_text("# Concurrent Untouched Edit\n", encoding="utf-8")

        # Touched live file edit MUST block apply until --force-cas
        touched_live = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate" / "SKILL.md"
        touched_live.write_text("# Concurrent Touched Edit\n", encoding="utf-8")

        rc_cas, _, err_cas = _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])
        self.assertEqual(rc_cas, 2)
        self.assertIn("DESTINATION CAS CONFLICT", err_cas)

        rc_fcas, out_fcas, err_fcas = _run_cli([
            "apply",
            "--stage-dir", str(stage_dir),
            "--target", "origin",
            "--force-cas",
        ])
        self.assertEqual(rc_fcas, 0, err_fcas)
        self.assertEqual(json.loads(out_fcas)["status"], "APPLIED")
        self.assertEqual(touched_live.read_text(encoding="utf-8"), "# Staged Update\n")
        self.assertEqual(untouched_live.read_text(encoding="utf-8"), "# Concurrent Untouched Edit\n")
        audit_txt = (self.eco_root / "core-hub" / "state" / "audit_log.jsonl").read_text(encoding="utf-8")
        self.assertIn("CAS_OVERRIDE", audit_txt)

    def test_apply_pending_bundle_recovery_on_interrupt(self) -> None:
        stage_dir = self.root / "stage_rec"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        rc, _, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)

        staged_skill = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_skill.write_text("# Interrupted Update\n", encoding="utf-8")
        _converge_stage(stage_dir)

        live_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate" / "SKILL.md"
        orig_bytes = live_skill.read_bytes()

        state_dir = self.eco_root / "core-hub" / "state"
        real_promote = iterate_stage.provenance_gate.transactional_promote_tree

        def _fail_mid_apply(*args, **kwargs):
            def _boom(idx: int, dst: Path) -> None:
                if idx == 0:
                    raise OSError("Simulated mid-apply write failure")
            kwargs["on_file_applied"] = _boom
            return real_promote(*args, **kwargs)

        with mock.patch.object(iterate_stage.provenance_gate, "transactional_promote_tree", side_effect=_fail_mid_apply):
            with self.assertRaises(OSError):
                _run_cli(["apply", "--stage-dir", str(stage_dir), "--target", "origin"])

        # Immediate rollback restored original bytes across touched files
        self.assertEqual(live_skill.read_bytes(), orig_bytes)
        audit_lines = (state_dir / "audit_log.jsonl").read_text(encoding="utf-8")
        self.assertIn("PROMOTE_ROLLBACK", audit_lines)

    def test_snapshot_round_verify_receipts_and_cross_family_qc(self) -> None:
        stage_dir = self.root / "stage_rcpt"
        src_skill = self.eco_root / self.workspaces[0] / ".agents" / "skills" / "iterate"
        rc, init_out, err = _run_cli(["init", "--stage-dir", str(stage_dir), "--source", str(src_skill), "--reset"])
        self.assertEqual(rc, 0, err)
        bundle_shards = json.loads(init_out)["round_1_context_bundle_paths"]
        self.assertTrue(bundle_shards)

        # Mutate staged file so Round 2+ tests diff bundle receipt too
        staged_md = stage_dir / "current" / ".agents" / "skills" / "iterate" / "SKILL.md"
        staged_md.write_text("# Skill Updated\nVerified receipt prose.\n", encoding="utf-8")

        brain_dir = self.root / "brain"
        bad_conv = brain_dir / "critic-bad-1111" / ".system_generated" / "logs"
        good_conv = brain_dir / "critic-good-2222" / ".system_generated" / "logs"
        bad_conv.mkdir(parents=True)
        good_conv.mkdir(parents=True)

        # Bad critic returns NO_CHANGES_REQUIRED without reading active Round 1 shard
        (bad_conv / "transcript.jsonl").write_text(
            json.dumps({"type": "PLANNER_RESPONSE", "tool_calls": []}) + "\n",
            encoding="utf-8",
        )
        panel_bad = self.root / "panel_bad.json"
        panel_bad.write_text(
            json.dumps({
                "seats": [{
                    "seat": "council-intj",
                    "verdict": "NO_CHANGES_REQUIRED",
                    "conversation_id": "critic-bad-1111",
                    "hard_defects": [],
                }]
            }),
            encoding="utf-8",
        )
        rc_bad, out_bad, _ = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--converged-seats", "1",
            "--panel-size", "1",
            "--verify-receipts", str(panel_bad),
            "--brain-dir", str(brain_dir),
            "--summary", "Unverified critic claim",
        ])
        self.assertEqual(rc_bad, 1)
        data_bad = json.loads(out_bad)
        self.assertEqual(data_bad["status"], "UNVERIFIED_CLAIM")
        self.assertFalse(data_bad["converged"])
        self.assertEqual(data_bad["unverified_seats"], ["council-intj"])

        # Round 2 active shard is now latest_diff_bundle_path (round_1_diff_bundle.patch)
        diff_bundle = data_bad["diff_bundle_path"]
        (good_conv / "transcript_full.jsonl").write_text(
            "\n".join([
                json.dumps({
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "read_file", "args": {"Path": json.dumps(diff_bundle)}}],
                }),
                json.dumps({
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Created At: 2026-12-29T14:00:00-07:00\nCompleted At: 2026-12-29T14:00:01-07:00\nShowing lines 1-40 of 40\n",
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        rc_ok, out_ok, err_ok = _run_cli([
            "snapshot-round",
            "--stage-dir", str(stage_dir),
            "--converged-seats", "2",
            "--panel-size", "2",
            "--verify-receipts",
            "--critic-conv-id", "council-intj=critic-good-2222",
            "--brain-dir", str(brain_dir),
            "--cross-family-qc",
            "--test-receipt", "unittest: 12/12 passed",
            "--summary", "Verified Round 2 clean",
        ])
        self.assertEqual(rc_ok, 0, err_ok)
        data_ok = json.loads(out_ok)
        self.assertEqual(data_ok["status"], "CONVERGED_HALT")
        self.assertTrue(data_ok["converged"])
        self.assertTrue(data_ok["receipt_verification"]["all_verified"])
        qc = data_ok["cross_family_qc"]
        self.assertEqual(qc["slot"], "slot_qc_independent")
        self.assertEqual(qc["pinned_family"], "claude")
        qc_text = Path(qc["qc_bundle_path"]).read_text(encoding="utf-8")
        self.assertIn("Unified Diff vs Baseline", qc_text)
        self.assertIn("unittest: 12/12 passed", qc_text)


if __name__ == "__main__":
    unittest.main()
