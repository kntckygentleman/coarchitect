#!/usr/bin/env python3
"""Collocation framing, Tier-2 soft-buzzword density, quote stripping, and user-echo immunity tests."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import _fixtures  # noqa: E402, F401
import core_hooks  # noqa: E402


class SlopCollocationsAndDensityTests(unittest.TestCase):
    def _write_transcript(self, directory: Path, steps: list[dict]) -> str:
        t_full = directory / "transcript_full.jsonl"
        t_full.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
        t_short = directory / "transcript.jsonl"
        t_short.write_text("", encoding="utf-8")
        return str(t_short)

    def _eval_stop(self, ws: Path, td: Path, user_text: str, reply_text: str) -> dict:
        t_path = self._write_transcript(
            td,
            [
                {"type": "USER_INPUT", "content": user_text},
                {"type": "PLANNER_RESPONSE", "content": reply_text},
            ],
        )
        return core_hooks.evaluate_operational_stop(
            {
                "transcriptPath": t_path,
                "lastUserInput": user_text,
                "terminationReason": "NO_TOOL_CALL",
                "executionNum": 0,
                "continuationActive": False,
            },
            workspace_root=str(ws),
        )

    def test_tier1_collocation_frames_vs_literal_and_proper_nouns(self) -> None:
        literal_ok = (
            "We read passages from the Old Testament and New Testament last week.",
            "The probate lawyer filed the last will and testament before noon.",
            "The Bayeux Tapestry depicts events from 1066 across linen panels.",
            "The hall holds a wool tapestry on the castle wall.",
            "Track sleep hygiene, dental hygiene, and hand hygiene before clinic.",
            "Unpack a suitcase when you land, then unpack the archive into scratch.",
            "Unpack a tuple or unpack this dict before indexing the fields.",
            "Double-click the icon or double-click a row to open the inspector.",
        )
        for text in literal_ok:
            self.assertIsNone(core_hooks.lint_markdown_slop("notes.md", text), text)

        tier1_bad = (
            "The clean diff stands as a testament to careful engineering.",
            "This test suite is a true testament to patience.",
            "It weaves a rich tapestry of local hooks and policies.",
            "New modules fit neatly into the tapestry of the runtime.",
            "Maintain strict code hygiene, repo hygiene, and prompt hygiene.",
            "Let us unpack this idea before writing code.",
            "Stop unpacking your argument during code review.",
            "Double-click on that metric during the meeting.",
            "That small tweak will move the needle quickly.",
            "Hooks act as connective tissue between sessions.",
            "Keep latency as our north star metric.",
            "Do not delve into legacy logs.",
            "Team synergy fixed the bug.",
            "It has a multifaceted design.",
            "One overarching rule controls the router.",
            "We are leveraging our cache incorrectly.",
        )
        for text in tier1_bad:
            err = core_hooks.lint_markdown_slop("notes.md", text)
            self.assertIsNotNone(err, text)
            self.assertIn("Banned AI filler/metaphor term", err or "", text)

    def test_tier2_soft_buzzword_density_and_robust_domain_exemptions(self) -> None:
        single_soft_ok = (
            "This check is crucial for the migration.",
            "Build a robust parser for malformed dates.",
            "We can streamline the queue later.",
            "Add guardrails around outbound writes.",
            "A heavy flywheel keeps the crank spinning.",
            "Strain the broth through a fine sieve.",
            "The runner showcases three hook examples.",
            "Leave the display in the showcase room.",
        )
        for text in single_soft_ok:
            self.assertIsNone(core_hooks.lint_markdown_slop("notes.md", text), text)
            self.assertEqual(core_hooks._count_markdown_slop_hits(text), 0, text)

        two_soft = core_hooks.lint_markdown_slop(
            "notes.md",
            "This crucial refactor creates a seamless rollout across scripts.",
        )
        self.assertIsNotNone(two_soft)
        self.assertIn("High density of Wikipedia AI-style phrases", two_soft or "")
        self.assertIn("crucial", two_soft or "")
        self.assertIn("seamless", two_soft or "")

        mixed_t2 = core_hooks.lint_markdown_slop(
            "notes.md",
            "Updated the adapter, reflecting the new schema cleanly. That pivot is pivotal.",
        )
        self.assertIsNotNone(mixed_t2)
        self.assertIn("pivotal", mixed_t2 or "")
        self.assertIn("reflecting the", mixed_t2 or "")

        self.assertIsNone(
            core_hooks.lint_markdown_slop("notes.md", "The showcase room needs a crucial lock.")
        )
        self.assertIsNotNone(
            core_hooks.lint_markdown_slop("notes.md", "We built this to showcase a crucial lock.")
        )

        robust_tech = (
            "robust regression",
            "robust estimator",
            "robust estimators",
            "robust standard errors",
            "robust statistics",
            "robust statistical",
            "robust optimization",
            "robust covariance",
            "robust control",
            "robust scaler",
            "robust loss",
            "robust pca",
            "robust inference",
        )
        for phrase in robust_tech:
            combined = f"Use {phrase} here because this step is crucial."
            self.assertIsNone(core_hooks.lint_markdown_slop("notes.md", combined), phrase)

    def test_stop_quote_blockquote_and_table_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ws = td / "coarchitect"
            (ws / "state").mkdir(parents=True)

            quoted_ok = (
                'The banner reads "Old Testament \u2014 Revised" and "Live \u2014 Delve".\n\n'
                "> This serves as a testament to synergy.\n\n"
                "| Source | Excerpt |\n| :--- | :--- |\n| Plaque | A rich tapestry \u2014 fixed |\n\n"
                "That matches the scanned image."
            )
            res_ok = self._eval_stop(ws, td, "Read the plaque text.", quoted_ok)
            self.assertEqual(res_ok.get("decision"), "stop", res_ok)

            unquoted_bad = (
                'The banner says "Old Testament".\n\n'
                "Here is my answer \u2014 it stands as a testament to synergy."
            )
            res_bad = self._eval_stop(ws, td, "Read the plaque text.", unquoted_bad)
            self.assertEqual(res_bad.get("decision"), "continue")

    def test_user_prompt_echo_immunity_and_traps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ws = td / "coarchitect"
            (ws / "state").mkdir(parents=True)

            self.assertEqual(
                self._eval_stop(
                    ws,
                    td,
                    "Make the parser robust.",
                    "A robust parser handles edge cases robustly for better robustness.",
                ).get("decision"),
                "stop",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Should we delve into logs?", "Delving into logs showed we delved deep enough."
                ).get("decision"),
                "stop",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Check repo hygiene first.", "I ran a repo hygiene check on the branches."
                ).get("decision"),
                "stop",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Unpack this cleanly.", "Unpacking this idea takes two lines."
                ).get("decision"),
                "stop",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Why double-click fails?", "Double-clicking on that row triggers a blur event."
                ).get("decision"),
                "stop",
            )

            self.assertEqual(
                self._eval_stop(
                    ws, td, "Check the repo first.", "I ran a repo hygiene sweep."
                ).get("decision"),
                "continue",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Why does double fail?", "Double-clicking on that row hangs."
                ).get("decision"),
                "continue",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "Fix this bug.", "We are leveraging this cache."
                ).get("decision"),
                "continue",
            )
            self.assertEqual(
                self._eval_stop(
                    ws, td, "What stands out?", "It stands as a testament to clarity."
                ).get("decision"),
                "continue",
            )

            res_multi = self._eval_stop(
                ws, td, "Let's delve into it.", "Delving in showed real synergy."
            )
            self.assertEqual(res_multi.get("decision"), "continue")
            self.assertIn("synergy", res_multi.get("reason", "").lower())

            for user_p, bad_reply in (
                ("Fix it \u2014 please.", "Fixed the bug \u2014 done."),
                ("It's not speed, it's clarity.", "It's not speed, it's clarity."),
                ("Check [WEIGHT: 1] rules.", "Enforced [WEIGHT: 1] on the hook."),
            ):
                self.assertEqual(
                    self._eval_stop(ws, td, user_p, bad_reply).get("decision"),
                    "continue",
                    bad_reply,
                )

    def test_user_voice_meta_typo_tolerance_and_latency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ws = td / "coarchitect"
            (ws / "state").mkdir(parents=True)

            for meta_prompt in (
                "Refactor our ant-slop voice gate.",
                "Inspect the anti slop rule.",
                "Test anti-slop patterns.",
                "Check human-voice.md edits.",
                "Review lint_markdown_slop speed.",
            ):
                res = self._eval_stop(
                    ws,
                    td,
                    meta_prompt,
                    "Let's delve into the synergy \u2014 seamless paradigm.",
                )
                self.assertEqual(res.get("decision"), "stop", meta_prompt)

            sample_prose = " ".join(
                [
                    "The parser checks local cache files and reads the SQLite index cleanly.",
                    "Use robust regression on the baseline split without adding extra wrappers.",
                ]
                * 20
            )
            tokens = frozenset({"parser", "cache", "baseline", "wrappers", "index"})
            t0 = time.perf_counter()
            for _ in range(50):
                self.assertIsNone(
                    core_hooks.lint_markdown_slop(
                        "SPOKEN_REPLY.md", sample_prose, exempt_tokens=tokens
                    )
                )
            avg_ms = ((time.perf_counter() - t0) * 1000.0) / 50.0
            self.assertLess(avg_ms, 5.0)


if __name__ == "__main__":
    unittest.main()
