"""Tests for EN/FA safety guardrails and button/message classifiers."""

from __future__ import annotations

import unittest

from tgprobe.safety import (
    detect_forced_join,
    evaluate_button,
    evaluate_command,
    is_back_button,
    is_pagination_button,
)


class TestSafety(unittest.TestCase):
    def test_passive_buttons_are_not_clicked(self) -> None:
        for kind in ("url", "web_app", "copy", "switch_inline", "disabled"):
            v = evaluate_button({"text": "Open", "kind": kind})
            self.assertFalse(v.allowed)
            self.assertEqual(v.category, "passive")

    def test_payment_and_destructive_blocked_in_english_and_persian(self) -> None:
        dangerous = [
            {"text": "Buy Premium", "kind": "callback", "callback_data": "shop:buy"},
            {"text": "Pay 10$", "kind": "buy"},
            {"text": "Delete Account", "kind": "callback", "callback_data": "acc:delete"},
            {"text": "پرداخت آنلاین", "kind": "callback", "callback_data": "pay:1"},
            {"text": "خرید اشتراک ویژه", "kind": "callback", "callback_data": "sub:vip"},
            {"text": "حذف تاریخچه", "kind": "callback", "callback_data": "hist:clear"},
            {"text": "Share Phone", "kind": "request_phone"},
            {"text": "2FA Action", "kind": "callback", "requires_password": True},
        ]
        for btn in dangerous:
            verdict = evaluate_button(btn)
            self.assertFalse(verdict.allowed, f"Expected blocked: {btn}")

        # Safe navigation button is allowed
        safe = evaluate_button({"text": "تنظیمات", "kind": "callback", "callback_data": "menu:settings"})
        self.assertTrue(safe.allowed)
        self.assertEqual(safe.category, "clickable")

        # allow_unsafe unlocks keyword/payment buttons
        override = evaluate_button({"text": "Buy Premium", "kind": "callback"}, allow_unsafe=True)
        self.assertTrue(override.allowed)

    def test_explore_profile_allows_catalog_but_blocks_actual_payments_and_deletes(self) -> None:
        catalog = {"text": "خرید اشتراک", "kind": "callback", "callback_data": "shop:plans"}
        self.assertFalse(evaluate_button(catalog, safety_profile="strict").allowed)
        self.assertTrue(evaluate_button(catalog, safety_profile="explore").allowed)

        # Actual checkout/payment/delete/phone MUST stay blocked even in explore!
        must_block = [
            {"text": "پرداخت آنلاین", "kind": "callback", "callback_data": "pay:gateway"},
            {"text": "تایید خرید", "kind": "callback", "callback_data": "confirm:1"},
            {"text": "Pay Now", "kind": "buy"},
            {"text": "حذف سرویس", "kind": "callback", "callback_data": "svc:delete"},
            {"text": "ارسال شماره", "kind": "request_phone"},
        ]
        for btn in must_block:
            self.assertFalse(
                evaluate_button(btn, safety_profile="explore").allowed,
                f"Must stay blocked in explore: {btn}",
            )

    def test_v2_persian_financial_noop_state_mutating_and_cancel_vs_back(self) -> None:
        from tgprobe.safety import is_cancel_button, is_noop_button

        # Persian wallet topup / balance transfer blocked even without English callback_data
        for btn in [
            {"text": "💎 افزایش موجودی", "kind": "callback", "callback_data": "w:1"},
            {"text": "انتقال موجودی 🚀", "kind": "callback", "callback_data": "w:2"},
            {"text": "🔋 شارژ و بازگردانی", "kind": "callback", "callback_data": "relive:1"},
        ]:
            v = evaluate_button(btn, safety_profile="explore")
            self.assertFalse(v.allowed, f"Must block Persian financial action: {btn}")

        # No-op decorative labels
        noop_btn = {"text": "ماه", "kind": "callback", "callback_data": "nothing"}
        self.assertTrue(is_noop_button(noop_btn))
        v_noop = evaluate_button(noop_btn)
        self.assertFalse(v_noop.allowed)
        self.assertEqual(v_noop.category, "noop")

        # State-mutating language switchers blocked by default, menu opener allowed
        lang_menu = {"text": "تغییر زبان 🌐", "kind": "reply"}
        self.assertTrue(evaluate_button(lang_menu).allowed)

        lang_en = {"text": "English 🇬🇧", "kind": "callback", "callback_data": "language:en"}
        v_lang = evaluate_button(lang_en)
        self.assertFalse(v_lang.allowed)
        self.assertEqual(v_lang.category, "state_mutating")
        self.assertTrue(evaluate_button(lang_en, allow_state_changes=True).allowed)

        # Cancel is NOT mistaken for Back!
        cancel_btn = {"text": "❌ انصراف ❌", "kind": "callback", "callback_data": "negate"}
        back_btn = {"text": "بازگشت 🔙", "kind": "callback", "callback_data": "create"}
        self.assertTrue(is_cancel_button(cancel_btn))
        self.assertFalse(is_back_button(cancel_btn))
        self.assertTrue(is_back_button(back_btn))
        self.assertFalse(is_cancel_button(back_btn))

    def test_command_safety(self) -> None:
        self.assertTrue(evaluate_command("/start").allowed)
        self.assertTrue(evaluate_command("/help").allowed)
        self.assertFalse(evaluate_command("/delete").allowed)
        self.assertFalse(evaluate_command("/pay").allowed)
        self.assertTrue(evaluate_command("/delete", allow_unsafe=True).allowed)

    def test_back_pagination_and_forced_join_detection(self) -> None:
        self.assertTrue(is_back_button({"text": "⬅️ بازگشت", "callback_data": "nav:back"}))
        self.assertTrue(is_back_button({"text": "Main Menu", "callback_data": "home"}))
        self.assertFalse(is_back_button({"text": "Profile", "callback_data": "user:profile"}))

        self.assertTrue(is_pagination_button({"text": "صفحه ۲/۱۰", "callback_data": "page:2"}))
        self.assertTrue(is_pagination_button({"text": "Next »", "callback_data": "p:2"}))

        self.assertTrue(
            detect_forced_join("برای استفاده از ربات ابتدا در کانال زیر عضو شوید", [])
        )
        self.assertTrue(
            detect_forced_join(
                "Please continue:",
                [
                    {"text": "Sponsor", "kind": "url", "url": "https://t.me/demo_channel"},
                    {"text": "تایید عضویت", "kind": "callback", "callback_data": "check_sub"},
                ],
            )
        )
        self.assertFalse(detect_forced_join("Welcome to DemoBot!", []))


if __name__ == "__main__":
    unittest.main()
