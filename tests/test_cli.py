"""End-to-end offline CLI tests for `tgprobe` and backwards-compatible `tgtest`."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tgprobe.models import BotDossier, BotProfile, StateNode, Transition, to_dict

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(module: str, *args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=str(REPO_ROOT),
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestCLI(unittest.TestCase):
    def test_version_and_doctor_and_legacy_shim(self) -> None:
        ver = _run_cli("tgprobe", "--version")
        self.assertEqual(ver.returncode, 0)
        self.assertIn("tgprobe", ver.stdout)

        doc = _run_cli("tgprobe", "doctor")
        self.assertEqual(doc.returncode, 0, doc.stderr)
        payload = json.loads(doc.stdout)
        self.assertTrue(payload["ok"])
        self.assertIn("telethon", payload)
        self.assertIn("safety", payload)

        # Backwards-compatible legacy `tgtest.cli` shim
        legacy = _run_cli("tgtest.cli", "doctor")
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        self.assertTrue(json.loads(legacy.stdout)["ok"])

    def test_offline_analyze_generates_persian_and_english_artifacts(self) -> None:
        dossier = BotDossier(
            generated_at="2026-12-25T12:00:00+00:00",
            target="@sample_bot",
            profile=BotProfile(handle="@sample_bot", username="sample_bot", display_name="Sample Bot"),
            states=[
                StateNode(
                    state_id="S0",
                    fingerprint="abc",
                    title="Welcome",
                    trigger="/start",
                    depth=0,
                    sample_text="Hello world!",
                    keyboard_type="inline",
                    buttons=[{"text": "Info", "kind": "callback", "callback_data": "nav:info", "callback_bytes": 8}],
                    latency_ms=300,
                )
            ],
            transitions=[
                Transition(from_state="START", to_state="S0", action_type="command", label="/start", effect="replied", latency_ms=300)
            ],
            stats={"states_discovered": 1, "transitions_recorded": 1, "actions_taken": 1, "duration_seconds": 1.1},
        )

        with tempfile.TemporaryDirectory() as td:
            dossier_path = Path(td) / "dossier.json"
            out_fa = Path(td) / "out_fa"
            dossier_path.write_text(json.dumps(to_dict(dossier)), encoding="utf-8")

            proc = _run_cli("tgprobe", "analyze", str(dossier_path), "--lang", "fa", "--out-dir", str(out_fa))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["lang"], "fa")
            self.assertTrue((out_fa / "report.fa.md").is_file())
            self.assertTrue((out_fa / "flow.mmd").is_file())
            self.assertTrue((out_fa / "ai_prompt.md").is_file())
            self.assertTrue((out_fa / "audit.json").is_file())

            # Test `summary` piping JSON through stdin
            summ = _run_cli("tgprobe", "summary", stdin_text=proc.stdout)
            self.assertEqual(summ.returncode, 0, summ.stderr)
            self.assertIn("@sample_bot", summ.stdout)
            self.assertIn("Score:", summ.stdout)


if __name__ == "__main__":
    unittest.main()
