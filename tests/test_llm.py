"""Tests for optional zero-dependency LLM advisor (Gemini & OpenAI-compatible)."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from tgprobe.analyzer import analyze_dossier
from tgprobe.config import LLMConfig
from tgprobe.llm import LLMError, run_llm_analysis
from tgprobe.models import BotDossier, BotProfile


class _FakeHTTPResponse:
    def __init__(self, body: dict):
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestLLM(unittest.TestCase):
    def setUp(self) -> None:
        self.dossier = BotDossier(target="@demo", profile=BotProfile(handle="@demo"))
        self.report = analyze_dossier(self.dossier)

    def test_unconfigured_raises_clear_error(self) -> None:
        with self.assertRaises(LLMError):
            run_llm_analysis(LLMConfig(), self.dossier, self.report)

    @patch("urllib.request.urlopen")
    def test_gemini_request_and_response(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _FakeHTTPResponse(
            {"candidates": [{"content": {"parts": [{"text": "## Gemini Deep Analysis\nLooks solid."}]}}]}
        )
        cfg = LLMConfig(provider="gemini", api_key="AIzaTest", model="gemini-2.5-flash")
        out = run_llm_analysis(cfg, self.dossier, self.report, lang="fa")
        self.assertIn("Gemini Deep Analysis", out)

        req = mock_urlopen.call_args.args[0]
        self.assertIn("gemini-2.5-flash:generateContent", req.full_url)
        self.assertEqual(req.headers.get("X-goog-api-key"), "AIzaTest")

    @patch("urllib.request.urlopen")
    def test_openai_compatible_request_and_response(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _FakeHTTPResponse(
            {"choices": [{"message": {"content": "## OpenAI Analysis\nOptimize caching."}}]}
        )
        cfg = LLMConfig(
            provider="openai",
            api_key="sk-test",
            model="gpt-4o-mini",
            base_url="https://openrouter.ai/api/v1",
        )
        out = run_llm_analysis(cfg, self.dossier, self.report, lang="en")
        self.assertIn("Optimize caching", out)

        req = mock_urlopen.call_args.args[0]
        self.assertEqual(req.full_url, "https://openrouter.ai/api/v1/chat/completions")
        self.assertEqual(req.headers.get("Authorization"), "Bearer sk-test")

    def test_prompt_includes_callback_alerts_and_findings(self) -> None:
        from tgprobe.llm import build_llm_prompt
        from tgprobe.models import Transition

        self.dossier.transitions.append(
            Transition(
                from_state="S0",
                to_state=None,
                action_type="inline_click",
                label="5d",
                effect="callback_alert",
                latency_ms=200,
                callback_answer={"message": "Min 30 days", "alert": True},
                callback_timed_out=True,
            )
        )
        rep = analyze_dossier(self.dossier)
        prompt = build_llm_prompt(self.dossier, rep, lang="en")
        self.assertIn("Min 30 days", prompt)
        self.assertIn("cb_timed_out", prompt)
        self.assertIn("offline_findings", prompt)


if __name__ == "__main__":
    unittest.main()
