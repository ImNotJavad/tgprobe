"""Tests for tgprobe.config."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tgprobe.config import Config, parse_dotenv


class TestConfig(unittest.TestCase):
    def test_parse_dotenv_handles_comments_quotes_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / ".env"
            env_file.write_text(
                '# comment\nAPI_ID="12345"\nexport API_HASH=\'abcdef\'\nSESSION_NAME=mybot\n',
                encoding="utf-8",
            )
            parsed = parse_dotenv(env_file)
            self.assertEqual(parsed["API_ID"], "12345")
            self.assertEqual(parsed["API_HASH"], "abcdef")
            self.assertEqual(parsed["SESSION_NAME"], "mybot")

    def test_invalid_api_id_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Config.load(
                dotenv_path=Path(td) / "missing.env",
                environ={"API_ID": "not_a_number", "API_HASH": "abc"},
            )
            self.assertFalse(cfg.ready)
            self.assertTrue(any("API_ID" in m for m in cfg.missing))

    def test_session_name_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Config.load(
                dotenv_path=Path(td) / "missing.env",
                environ={"API_ID": "100", "API_HASH": "abc", "SESSION_NAME": "../escape"},
            )
            self.assertFalse(cfg.ready)
            self.assertTrue(any("SESSION_NAME" in m for m in cfg.missing))

    def test_session_path_has_no_mkdir_side_effect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            custom_dir = Path(td) / "nonexistent_sessions"
            cfg = Config.load(
                dotenv_path=Path(td) / "missing.env",
                environ={
                    "API_ID": "100",
                    "API_HASH": "abc",
                    "SESSION_DIR": str(custom_dir),
                },
            )
            _ = cfg.session_path
            _ = cfg.session_file
            self.assertFalse(custom_dir.exists())
            cfg.ensure_session_dir()
            self.assertTrue(custom_dir.exists())

    def test_proxy_and_llm_autodetection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Config.load(
                dotenv_path=Path(td) / "missing.env",
                environ={
                    "API_ID": "100",
                    "API_HASH": "abc",
                    "PROXY": "socks5h://127.0.0.1:2080",
                    "GEMINI_API_KEY": "AIzaFakeKey123",
                },
            )
            self.assertTrue(cfg.ready)
            self.assertIsNotNone(cfg.proxy)
            assert cfg.proxy is not None
            self.assertTrue(cfg.proxy["rdns"])
            self.assertEqual(cfg.proxy_label, "socks5h://127.0.0.1:2080")
            self.assertTrue(cfg.llm.configured)
            self.assertEqual(cfg.llm.provider, "gemini")
            self.assertEqual(cfg.llm.effective_model, "gemini-2.5-flash")


if __name__ == "__main__":
    unittest.main()
