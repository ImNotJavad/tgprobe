"""Tests for token-efficient LLM compact projections (`tgprobe.compact`)."""

from __future__ import annotations

import json
import unittest

from tgprobe.compact import compact_audit, compact_click, compact_message, compact_profile


class TestCompact(unittest.TestCase):
    def test_compact_message_strips_verbose_fields_and_keeps_actionable_keys(self) -> None:
        full_msg = {
            "id": 42,
            "date": "2026-12-25T12:00:00+00:00",
            "edit_date": None,
            "out": False,
            "text": "Choose an option",
            "media": {"kind": "photo", "bytes": None},
            "buttons": {
                "type": "inline",
                "rows": [["Settings", "Docs"]],
                "buttons": [
                    {
                        "text": "Settings",
                        "row": 0,
                        "col": 0,
                        "index": 0,
                        "kind": "callback",
                        "callback_data": "menu:settings",
                        "callback_data_hex": "6d656e753a73657474696e6773",
                        "callback_bytes": 13,
                    },
                    {
                        "text": "Docs",
                        "row": 0,
                        "col": 1,
                        "index": 1,
                        "kind": "url",
                        "url": "https://example.com",
                    },
                ],
            },
            "entities": [{"type": "bold", "offset": 0, "length": 16, "text": "Choose an option"}],
            "grouped_id": None,
        }
        comp = compact_message(full_msg)
        self.assertEqual(comp["id"], 42)
        self.assertEqual(comp["kb"], "inline")
        self.assertNotIn("entities", comp)
        self.assertEqual(comp["buttons"][0], {"i": 0, "text": "Settings", "kind": "callback", "cb": "menu:settings"})
        self.assertEqual(comp["buttons"][1], {"i": 1, "text": "Docs", "kind": "url", "url": "https://example.com"})
        self.assertLess(len(json.dumps(comp)), len(json.dumps(full_msg)) * 0.65)

    def test_compact_click_profile_and_audit(self) -> None:
        obs = {
            "message_id": 10,
            "button_text": "5d",
            "effect": "callback_alert",
            "latency_ms": 180,
            "callback_answer": {"message": "Min 30 days", "alert": True, "url": None},
            "callback_timed_out": True,
            "edited_message": None,
            "replies": [],
            "error": None,
        }
        cc = compact_click(obs)
        self.assertEqual(cc["cb_alert"], "Min 30 days")
        self.assertTrue(cc["cb_timed_out"])
        self.assertNotIn("replies", cc)

        cp = compact_profile(
            {
                "handle": "@demo",
                "id": 1,
                "username": "demo",
                "display_name": "Demo",
                "is_bot": True,
                "has_main_app": True,
                "business": True,
                "commands": [{"command": "/start", "description": "Begin"}],
            }
        )
        self.assertIn("has_main_app", cp["flags"])
        self.assertEqual(cp["commands"], ["/start - Begin"])

        ca = compact_audit(
            {
                "target": "@demo",
                "overall_score": 82,
                "pillar_scores": {"ux": 80},
                "feature_inventory": {"ui_paradigm": "Inline SPA", "registered_command_count": 3},
                "callback_schema": {"unique_count": 5, "detected_format": "delimited(:)", "max_bytes": 12, "namespaces": {"menu": 5}},
                "performance": {"min_ms": 90, "median_ms": 150, "p95_ms": 300, "max_ms": 400},
                "findings": [{"id": "REL-05", "severity": "medium", "title_en": "Timeout", "evidence": ["a"]}],
                "recommendations": [{"id": "REC-1", "priority": "high", "title_en": "Fix", "action_en": "Do X"}],
            }
        )
        self.assertEqual(ca["score"], 82)
        self.assertEqual(ca["findings"][0]["id"], "REL-05")


if __name__ == "__main__":
    unittest.main()
