"""Tests for offline analyzer, Mermaid graph exporter, and EN/FA reporters."""

from __future__ import annotations

import unittest

from tgprobe.analyzer import analyze_dossier
from tgprobe.graph import generate_mermaid
from tgprobe.models import BotDossier, BotProfile, StateNode, Transition, to_dict
from tgprobe.reporter import render_ai_prompt, render_markdown, render_terminal_summary


def _sample_dossier() -> BotDossier:
    profile = BotProfile(
        handle="@shop_bot",
        id=12345,
        username="shop_bot",
        display_name="Shop Bot",
        is_bot=True,
        about="",
        description="",
        commands=[],
        inline_mode=False,
        reads_all_group_messages=True,
        can_join_groups=True,
    )
    states = [
        StateNode(
            state_id="S0",
            fingerprint="aaa",
            title='Welcome [Main] "Menu"',
            trigger="/start",
            depth=0,
            sample_text="خوش آمدید! برای ادامه در کانال عضو شوید",
            keyboard_type="inline",
            buttons=[
                {
                    "text": "محصولات",
                    "kind": "callback",
                    "callback_data": "cat:items:12",
                    "callback_bytes": 12,
                },
                {
                    "text": "خرید با تخفیف",
                    "kind": "callback",
                    "callback_data": "order:buy:price=50000:role=user:token=abcdef0123456789012345",
                    "callback_bytes": 58,
                },
                {"text": "سایت ما", "kind": "url", "url": "http://insecure.example.com"},
            ],
            urls=["http://insecure.example.com", "speedtest.net", "t.me/m/demo123"],
            forced_join_detected=True,
            latency_ms=420,
        ),
        StateNode(
            state_id="S1",
            fingerprint="bbb",
            title="Products Error",
            trigger="S0 -> محصولات",
            depth=1,
            sample_text="Traceback (most recent call last): KeyError: 'item_id'",
            keyboard_type="inline",
            buttons=[],
            has_back_button=False,
            latency_ms=5600,
        ),
    ]
    transitions = [
        Transition(from_state="START", to_state="S0", action_type="command", label="/start", effect="replied", latency_ms=420),
        Transition(from_state="START", to_state=None, action_type="command", label="/help", effect="no_response", latency_ms=900),
        Transition(from_state="S0", to_state="S1", action_type="inline_click", label="محصولات", callback_data="cat:items:12", effect="replied", latency_ms=5600),
        Transition(from_state="S0", to_state=None, action_type="inline_click", label="خرید با تخفیف", effect="skipped", skipped_reason="matched_payment_keyword"),
        Transition(from_state="S0", to_state=None, action_type="inline_click", label="پشتیبانی", effect="no_response", latency_ms=2000, callback_timed_out=True),
    ]
    return BotDossier(
        generated_at="2026-12-25T12:00:00+00:00",
        target="@shop_bot",
        profile=profile,
        states=states,
        transitions=transitions,
        unknown_command_probe={"command": "/tgprobe_noop", "responded": False, "latency_ms": 300},
        stats={"states_discovered": 2, "transitions_recorded": 5, "actions_taken": 5, "duration_seconds": 8.4, "skipped_unsafe_count": 1},
    )


class TestAnalyzerAndReporter(unittest.TestCase):
    def test_analyzer_detects_findings_schema_and_scores(self) -> None:
        dossier = _sample_dossier()
        report = analyze_dossier(dossier)

        self.assertGreaterEqual(report.overall_score, 0)
        self.assertLessEqual(report.overall_score, 100)
        self.assertEqual(set(report.pillar_scores.keys()), {"discoverability", "ux", "performance", "reliability", "security"})

        finding_ids = {f.id for f in report.findings}
        self.assertIn("DISC-01", finding_ids)  # No BotFather commands
        self.assertIn("UX-01", finding_ids)    # Forced join
        self.assertIn("UX-02", finding_ids)    # Dead-end S1
        self.assertIn("PERF-01", finding_ids)  # 5600ms p95 latency
        self.assertIn("REL-01", finding_ids)   # Silent broken button
        self.assertIn("REL-03", finding_ids)   # Leaked Traceback
        self.assertIn("REL-05", finding_ids)   # Callback query timeout (missing answerCallbackQuery)
        self.assertIn("ARCH-01", finding_ids)  # Near 64-byte callback_data
        self.assertIn("SEC-01", finding_ids)   # Sensitive price/role in callback
        self.assertIn("SEC-02", finding_ids)   # Insecure HTTP URL

        self.assertEqual(report.callback_schema["detected_format"], "delimited(:)")
        self.assertIn("cat", report.callback_schema["namespaces"])
        self.assertEqual(report.performance["max_ms"], 5600)
        # Schemeless URLs (speedtest.net, t.me/m/demo123) must be categorized accurately
        self.assertIn("speedtest.net", report.feature_inventory["external_domains"])
        self.assertIn("t.me/m/demo123", report.feature_inventory["telegram_links"])
        # Timed-out / no_response actions must not be counted in latency stats
        self.assertEqual(report.performance["measured_actions"], 2)
        self.assertTrue(len(report.recommendations) >= 4)

    def test_mermaid_escapes_special_characters(self) -> None:
        mmd = generate_mermaid(_sample_dossier())
        self.assertTrue(mmd.startswith("flowchart TD"))
        self.assertIn('S0["S0:', mmd)
        self.assertNotIn('""Menu""', mmd)
        self.assertIn("classDef gate", mmd)
        self.assertIn("classDef deadend", mmd)

    def test_bilingual_markdown_and_ai_prompt_and_summary(self) -> None:
        dossier = _sample_dossier()
        report = analyze_dossier(dossier)

        md_en = render_markdown(dossier, report, lang="en")
        self.assertIn("# Telegram Bot Reverse-Engineering & Audit Report", md_en)
        self.assertIn("```mermaid", md_en)
        self.assertIn("## 7. Actionable Optimization", md_en)

        md_fa = render_markdown(dossier, report, lang="fa")
        self.assertIn("# گزارش مهندسی معکوس و ممیزی ربات تلگرام", md_fa)
        self.assertIn("## ۷. پیشنهادهای بهینه‌سازی", md_fa)
        self.assertIn("```mermaid", md_fa)

        prompt_fa = render_ai_prompt(dossier, report, lang="fa")
        self.assertIn("معمار ارشد ربات‌های تلگرام", prompt_fa)
        self.assertIn("```json", prompt_fa)

        summary = render_terminal_summary({"report": to_dict(report)})
        self.assertIn("@shop_bot", summary)
        self.assertIn("Score:", summary)

    def test_v2_dead_end_accuracy_alert_storm_idor_main_app_and_redaction(self) -> None:
        from tgprobe.reporter import redact_payload

        dossier = BotDossier(
            generated_at="2026-12-25T12:00:00+00:00",
            target="@vpn_demo",
            operator_user_id=1002003004,
            profile=BotProfile(
                handle="@vpn_demo",
                username="vpn_demo",
                display_name="VPN Demo",
                has_main_app=True,
                commands=[],
            ),
            states=[
                StateNode(
                    state_id="S0",
                    fingerprint="f0",
                    title="Start",
                    trigger="/start",
                    depth=0,
                    sample_text="خوش آمدید 1002003004",
                    keyboard_type="reply",
                    buttons=[{"text": "Create", "kind": "reply"}],
                    explored=True,
                ),
                StateNode(
                    state_id="S1",
                    fingerprint="f1",
                    title="Create Duration",
                    trigger="/create",
                    depth=0,
                    sample_text="انتخاب زمان",
                    keyboard_type="inline",
                    buttons=[
                        {"text": "5d", "kind": "callback", "callback_data": "exp:1002003004:1", "callback_bytes": 16},
                        {"text": "10d", "kind": "callback", "callback_data": "create:time:custom:-12960000", "callback_bytes": 28},
                        {"text": "15d", "kind": "callback", "callback_data": "create:15", "callback_bytes": 9},
                    ],
                    explored=True,
                ),
                # Reply-keyboard screen at depth 1 -> MUST NOT be flagged as dead-end!
                StateNode(
                    state_id="S2",
                    fingerprint="f2",
                    title="Language Updated",
                    trigger="S1 -> Lang",
                    depth=1,
                    sample_text="Your language was changed successfully!",
                    keyboard_type="reply",
                    buttons=[{"text": "Create", "kind": "reply"}],
                    explored=False,
                ),
                # Cancel confirmation at depth 1 -> MUST NOT be flagged as dead-end!
                StateNode(
                    state_id="S3",
                    fingerprint="f3",
                    title="Cancelled",
                    trigger="S1 -> Cancel",
                    depth=1,
                    sample_text="عملیات شما با موفقیت لغو شد! ✅",
                    keyboard_type=None,
                    explored=True,
                ),
            ],
            transitions=[
                Transition("START", "S0", "command", "/start", effect="replied", latency_ms=200),
                Transition("S1", None, "inline_click", "5d", "exp:1002003004:1", "callback_alert", 200, {"message": "کمتر از 30 روز مجاز نیست", "alert": True}),
                Transition("S1", None, "inline_click", "10d", "create:10", "callback_alert", 200, {"message": "کمتر از 30 روز مجاز نیست", "alert": True}),
                Transition("S1", None, "inline_click", "15d", "create:15", "callback_alert", 200, {"message": "کمتر از 30 روز مجاز نیست", "alert": True}),
            ],
        )

        report = analyze_dossier(dossier)
        f_ids = {f.id for f in report.findings}
        rec_ids = {r.id for r in report.recommendations}

        # No false-positive dead-ends on S2 (reply kb) or S3 (cancel confirmation)!
        self.assertEqual(report.architecture_profile["dead_end_states"], [])
        self.assertNotIn("UX-02", f_ids)
        # Alert storm detected!
        self.assertIn("UX-06", f_ids)
        # Embedded operator user_id IDOR surface detected, while negative duration delta is NOT!
        self.assertIn("SEC-05", f_ids)
        self.assertEqual(report.callback_schema["user_id_embedded"], ["exp:1002003004:1"])
        # Must NOT recommend creating a Mini App when has_main_app=True!
        self.assertNotIn("REC-MINI-APP", rec_ids)

        # Redaction scrubs operator user_id from Markdown and dicts!
        md_redacted = render_markdown(dossier, report, lang="fa", redact=True)
        self.assertNotIn("1002003004", md_redacted)
        self.assertIn("<USER_ID>", md_redacted)
        red_dict = redact_payload(to_dict(dossier), operator_user_id=1002003004)
        self.assertIsNone(red_dict["operator_user_id"])
        self.assertTrue(red_dict["redacted"])


if __name__ == "__main__":
    unittest.main()
