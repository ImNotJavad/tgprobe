"""Tests for tgprobe.diff dossier comparison and CLI `diff` + `--redact`."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tgprobe.diff import diff_dossiers
from tgprobe.models import BotCommandInfo, BotDossier, BotProfile, StateNode, Transition, to_dict
from tgprobe.reporter import render_diff_markdown

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestDiff(unittest.TestCase):
    def _build_pair(self) -> tuple[BotDossier, BotDossier]:
        d1 = BotDossier(
            target="@demo",
            operator_user_id=123456789,
            profile=BotProfile(
                handle="@demo",
                commands=[BotCommandInfo("/start", "Start")],
            ),
            states=[
                StateNode(
                    state_id="S0",
                    fingerprint="fp_start",
                    title="Start",
                    trigger="/start",
                    depth=0,
                    sample_text="Hello 123456789",
                    keyboard_type="inline",
                    buttons=[{"text": "Old", "kind": "callback", "callback_data": "old:1", "callback_bytes": 5}],
                    explored=True,
                )
            ],
            transitions=[
                Transition("START", "S0", "command", "/start", effect="replied", latency_ms=900),
                Transition("S0", None, "inline_click", "Old", "old:1", "no_response", 5000, callback_timed_out=True),
            ],
        )
        d2 = BotDossier(
            target="@demo",
            operator_user_id=123456789,
            profile=BotProfile(
                handle="@demo",
                about="Demo bot",
                description="Fast bot",
                commands=[BotCommandInfo("/start", "Start"), BotCommandInfo("/help", "Help")],
            ),
            states=[
                StateNode(
                    state_id="S0",
                    fingerprint="fp_start",
                    title="Start",
                    trigger="/start",
                    depth=0,
                    sample_text="Hello 123456789",
                    keyboard_type="inline",
                    buttons=[{"text": "New", "kind": "callback", "callback_data": "new:1", "callback_bytes": 5}],
                    explored=True,
                ),
                StateNode(
                    state_id="S1",
                    fingerprint="fp_help",
                    title="Help",
                    trigger="/help",
                    depth=0,
                    sample_text="Help text",
                    explored=True,
                ),
            ],
            transitions=[
                Transition("START", "S0", "command", "/start", effect="replied", latency_ms=250),
                Transition("START", "S1", "command", "/help", effect="replied", latency_ms=210),
            ],
        )
        return d1, d2

    def test_diff_dossiers_and_markdown(self) -> None:
        d1, d2 = self._build_pair()
        df = diff_dossiers(d1, d2)

        self.assertGreater(df.score_delta, 0)
        self.assertEqual(df.commands_added, ["/help"])
        self.assertEqual(df.callbacks_added, ["new:1"])
        self.assertEqual(df.callbacks_removed, ["old:1"])
        self.assertEqual(len(df.states_added), 1)
        self.assertLess(df.latency_median_delta_ms, 0)
        self.assertTrue(any("REL-01" in f or "REL-05" in f for f in df.findings_resolved))

        md_fa = render_diff_markdown(df, lang="fa")
        self.assertIn("مقایسه دو نسخه ربات", md_fa)
        self.assertIn("/help", md_fa)

    def test_cli_diff_and_analyze_redact(self) -> None:
        d1, d2 = self._build_pair()
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "v1.json"
            p2 = Path(td) / "v2.json"
            out_dir = Path(td) / "redacted_out"
            p1.write_text(json.dumps(to_dict(d1)), encoding="utf-8")
            p2.write_text(json.dumps(to_dict(d2)), encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, "-m", "tgprobe", "diff", str(p1), str(p2)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["diff"]["commands_added"], ["/help"])

            proc_red = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tgprobe",
                    "analyze",
                    str(p1),
                    "--lang",
                    "fa",
                    "--redact",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_red.returncode, 0, proc_red.stderr)
            self.assertNotIn("123456789", proc_red.stdout)
            self.assertNotIn("123456789", (out_dir / "report.fa.md").read_text(encoding="utf-8"))
            self.assertIn("<USER_ID>", (out_dir / "report.fa.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
