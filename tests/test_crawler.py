"""Tests for BotCrawler with a realistic mocked SessionBot."""

from __future__ import annotations

import datetime
import unittest
from types import SimpleNamespace

from telethon.tl import types as tl

from tgprobe.crawler import BotCrawler, fingerprint_messages
from tgprobe.models import (
    BotCommandInfo,
    BotProfile,
    CallbackAnswerInfo,
    ClickObservation,
    CrawlConfig,
    InlineProbeResult,
)
from tgprobe.serializer import serialize_message


def _make_msg(msg_id: int, text: str, markup=None):
    return SimpleNamespace(
        id=msg_id,
        date=datetime.datetime(2026, 1, 1, 12, 0, tzinfo=datetime.timezone.utc),
        edit_date=None,
        out=False,
        message=text,
        photo=None,
        gif=None,
        video=None,
        voice=None,
        audio=None,
        sticker=None,
        document=None,
        poll=None,
        invoice=None,
        contact=None,
        venue=None,
        geo=None,
        dice=None,
        web_page=None,
        reply_markup=markup,
        entities=[],
        grouped_id=None,
    )


def _inline_kb(rows_spec):
    rows = []
    for row in rows_spec:
        btns = []
        for label, kind, value in row:
            if kind == "callback":
                btype = tl.InlineButtonTypeCallback(data=value.encode("utf-8"))
            elif kind == "url":
                btype = tl.InlineButtonTypeUrl(url=value)
            elif kind == "web_app":
                btype = tl.InlineButtonTypeWebView(url=value)
            else:
                btype = tl.InlineButtonTypeBuy()
            btns.append(tl.KeyboardButton(text=label, type=btype))
        rows.append(tl.KeyboardButtonRow(buttons=btns))
    return tl.ReplyInlineMarkup(rows=rows)


class FakeSessionBot:
    """In-memory Telegram bot simulator supporting commands, in-place edits, toasts, and inline queries."""

    def __init__(self) -> None:
        self.flood_waits_encountered = 0
        self._next_id = 100
        self._screens: dict[int, SimpleNamespace] = {}

        self.start_kb = _inline_kb(
            [
                [("⚙️ Settings", "callback", "menu:settings"), ("ℹ️ About", "callback", "menu:about")],
                [("💳 خرید اشتراک", "callback", "pay:vip:price=500"), ("🌐 Open App", "web_app", "https://app.demo.io")],
                [("🔕 Broken", "callback", "menu:broken"), ("🔔 Ping", "callback", "util:ping")],
            ]
        )
        self.settings_kb = _inline_kb(
            [
                [("🌐 Language", "callback", "settings:lang"), ("⬅️ Back", "callback", "nav:back")],
            ]
        )
        self.lang_kb = _inline_kb(
            [
                [("⬅️ Back", "callback", "menu:settings")],
            ]
        )

    async def get_bot_profile(self, handle: str) -> BotProfile:
        return BotProfile(
            handle=handle,
            id=9001,
            username="demo_bot",
            display_name="Demo Bot",
            is_bot=True,
            active_users=4200,
            about="A fast test bot",
            description="Demo bot for testing",
            commands=[
                BotCommandInfo(command="/start", description="Start bot"),
                BotCommandInfo(command="/help", description="Help info"),
                BotCommandInfo(command="/delete", description="Delete account"),
            ],
            inline_mode=True,
            inline_placeholder="Search...",
        )

    async def send_and_collect(self, handle: str, text: str, **kwargs):
        self._next_id += 1
        sent = SimpleNamespace(id=self._next_id)
        self._next_id += 1
        if text == "/start":
            reply = _make_msg(self._next_id, "Welcome to DemoBot! Time 12:34", self.start_kb)
            self._screens[reply.id] = reply
            return sent, [reply], 280
        if text == "/help":
            reply = _make_msg(self._next_id, "Help: use buttons below.")
            return sent, [reply], 190
        if text == "/settings":
            reply = _make_msg(self._next_id, "Settings screen", self.settings_kb)
            self._screens[reply.id] = reply
            return sent, [reply], 220
        # Unknown command ignored
        return sent, [], 150

    async def click_and_observe(self, handle: str, message_id: int, *, index=None, data=None, **kwargs):
        screen = self._screens[message_id]
        serialized = serialize_message(screen)
        btns = serialized["buttons"]["buttons"]
        btn = None
        if data is not None:
            target_hex = data.hex()
            for candidate in btns:
                if candidate.get("callback_data_hex") == target_hex:
                    btn = candidate
                    break
        if btn is None:
            btn = btns[index]
        cb = btn.get("callback_data")

        if cb == "menu:settings":
            edited = _make_msg(message_id, "Settings screen", self.settings_kb)
            self._screens[message_id] = edited
            return ClickObservation(
                message_id=message_id,
                button_index=btn["index"],
                button_text=btn["text"],
                effect="edited",
                latency_ms=210,
                edited_message=serialize_message(edited),
            )
        if cb == "settings:lang":
            edited = _make_msg(message_id, "Choose Language: EN / FA", self.lang_kb)
            self._screens[message_id] = edited
            return ClickObservation(
                message_id=message_id,
                button_index=btn["index"],
                button_text=btn["text"],
                effect="edited",
                latency_ms=180,
                edited_message=serialize_message(edited),
            )
        if cb == "nav:back":
            edited = _make_msg(message_id, "Welcome to DemoBot! Time 12:35", self.start_kb)
            self._screens[message_id] = edited
            return ClickObservation(
                message_id=message_id,
                button_index=btn["index"],
                button_text=btn["text"],
                effect="edited",
                latency_ms=170,
                edited_message=serialize_message(edited),
            )
        if cb == "menu:about":
            self._next_id += 1
            rep = _make_msg(self._next_id, "About DemoBot v2.0 — visit https://demo.io")
            return ClickObservation(
                message_id=message_id,
                button_index=index,
                button_text=btn["text"],
                effect="replied",
                latency_ms=340,
                replies=[serialize_message(rep)],
            )
        if cb == "util:ping":
            return ClickObservation(
                message_id=message_id,
                button_index=index,
                button_text=btn["text"],
                effect="callback_toast",
                latency_ms=120,
                callback_answer=CallbackAnswerInfo(message="Pong!", alert=False),
            )
        # Broken silent button
        return ClickObservation(
            message_id=message_id,
            button_index=index,
            button_text=btn["text"],
            effect="no_response",
            latency_ms=1500,
        )

    async def probe_inline(self, handle: str, query: str = "") -> InlineProbeResult:
        return InlineProbeResult(
            supported=True,
            query=query,
            result_count=3,
            result_types=["article"],
            sample_titles=["Result A", "Result B"],
            latency_ms=250,
        )


class TestCrawler(unittest.IsolatedAsyncioTestCase):
    def test_fingerprint_normalizes_timestamps_and_numbers(self) -> None:
        m1 = [serialize_message(_make_msg(1, "Balance: 14500 at 12:34"))]
        m2 = [serialize_message(_make_msg(2, "Balance: 98210 at 18:05"))]
        self.assertEqual(fingerprint_messages(m1), fingerprint_messages(m2))

    async def test_crawler_handles_in_place_edits_recovery_and_safety(self) -> None:
        bot = FakeSessionBot()
        crawler = BotCrawler(bot, CrawlConfig(max_depth=2, max_actions=30))
        dossier = await crawler.crawl("@demo_bot")

        self.assertEqual(dossier.profile.username, "demo_bot")
        # Discovered Start, Help, Settings, About (Settings reached both via /settings & edit)
        self.assertGreaterEqual(len(dossier.states), 4)

        effects = [t.effect for t in dossier.transitions]
        self.assertIn("edited", effects)
        self.assertIn("replied", effects)
        self.assertIn("callback_toast", effects)
        self.assertIn("no_response", effects)
        self.assertIn("skipped", effects)

        # Verify payment button and /delete command were skipped safely!
        skipped_labels = {t.label for t in dossier.transitions if t.effect == "skipped"}
        self.assertIn("/delete", skipped_labels)
        self.assertIn("💳 خرید اشتراک", skipped_labels)

        # Verify About button WAS reached even after Settings edited the Start message in-place!
        clicked_labels = {t.label for t in dossier.transitions if t.action_type == "inline_click"}
        self.assertIn("ℹ️ About", clicked_labels)
        self.assertIn("🔔 Ping", clicked_labels)
        # Verify nested depth-2 SPA screen (Language inside Settings) WAS reached via state re-entry!
        self.assertIn("🌐 Language", clicked_labels)
        self.assertTrue(any("Choose Language" in s.sample_text for s in dossier.states))

        # Verify Mini App and inline probe were captured
        self.assertEqual(dossier.stats["unique_webapps"], 1)
        self.assertIsNotNone(dossier.inline_probe)
        assert dossier.inline_probe is not None
        self.assertEqual(dossier.inline_probe.result_count, 3)

        # Unknown command probe captured silence
        self.assertIsNotNone(dossier.unknown_command_probe)
        assert dossier.unknown_command_probe is not None
        self.assertFalse(dossier.unknown_command_probe["responded"])

    async def test_crawler_dedups_reply_kb_skips_lang_and_replays_depth2_spa(self) -> None:
        reply_kb = tl.ReplyKeyboardMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(text="Menu A", type=tl.ButtonTypeDefault()),
                        tl.KeyboardButton(text="Menu B", type=tl.ButtonTypeDefault()),
                    ]
                )
            ]
        )
        root_inline = _inline_kb(
            [
                [("Open Sub", "callback", "sub:open"), ("Label", "callback", "nothing")],
                [("English 🇬🇧", "callback", "language:en"), ("❌ Cancel", "callback", "negate")],
            ]
        )
        sub_inline = _inline_kb(
            [
                [("Deep Leaf", "callback", "sub:leaf")],
                [("⬅️ Back", "callback", "sub:root")],
            ]
        )

        class Depth2Bot:
            def __init__(self):
                self.flood_waits_encountered = 0
                self.mid = 500
                self.screens = {}
                self.sent_log: list[str] = []
                self.clicked_cbs: list[str] = []

            async def get_self_id(self):
                return 99887766

            async def get_bot_profile(self, handle):
                return BotProfile(
                    handle=handle,
                    id=1,
                    username="d2bot",
                    display_name="Depth2 Bot",
                    is_bot=True,
                    commands=[
                        BotCommandInfo("/start", "Start"),
                        BotCommandInfo("/cancel", "Cancel"),
                        BotCommandInfo("/flow", "Flow"),
                    ],
                )

            async def send_and_collect(self, handle, text, **kwargs):
                self.sent_log.append(text)
                self.mid += 1
                sent = SimpleNamespace(id=self.mid)
                self.mid += 1
                if text == "/start":
                    return sent, [_make_msg(self.mid, "Welcome", reply_kb)], 120
                if text == "/cancel":
                    # Exact same Reply keyboard as /start!
                    return sent, [_make_msg(self.mid, "Nothing to cancel", reply_kb)], 110
                if text == "/flow":
                    m = _make_msg(self.mid, "Flow Root", root_inline)
                    self.screens[m.id] = m
                    return sent, [m], 130
                if text == "Menu A":
                    return sent, [_make_msg(self.mid, "Screen A")], 100
                if text == "Menu B":
                    return sent, [_make_msg(self.mid, "Screen B")], 100
                return sent, [], 100

            async def click_and_observe(self, handle, message_id, *, index=None, data=None, **kwargs):
                cb = data.decode("utf-8") if data else ""
                self.clicked_cbs.append(cb)
                if cb == "sub:open":
                    ed = _make_msg(message_id, "Sub Menu", sub_inline)
                    self.screens[message_id] = ed
                    return ClickObservation(message_id, 0, "Open Sub", "edited", 150, edited_message=serialize_message(ed))
                if cb == "sub:root":
                    ed = _make_msg(message_id, "Flow Root", root_inline)
                    self.screens[message_id] = ed
                    return ClickObservation(message_id, 1, "⬅️ Back", "edited", 140, edited_message=serialize_message(ed))
                if cb == "sub:leaf":
                    ed = _make_msg(message_id, "Depth-2 Leaf Reached!")
                    self.screens[message_id] = ed
                    return ClickObservation(message_id, 0, "Deep Leaf", "edited", 160, edited_message=serialize_message(ed))
                if cb == "negate":
                    ed = _make_msg(message_id, "Cancelled!")
                    self.screens[message_id] = ed
                    return ClickObservation(message_id, 3, "❌ Cancel", "edited", 130, edited_message=serialize_message(ed))
                return ClickObservation(message_id, 0, "", "no_response", 500)

        bot = Depth2Bot()
        crawler = BotCrawler(bot, CrawlConfig(max_depth=3, max_actions=30))
        dossier = await crawler.crawl("@d2bot")

        # 1. Operator ID captured
        self.assertEqual(dossier.operator_user_id, 99887766)
        # 2. Language switcher & noop 'nothing' were NOT clicked!
        self.assertNotIn("language:en", bot.clicked_cbs)
        self.assertNotIn("nothing", bot.clicked_cbs)
        # 3. Depth-2 leaf WAS reached even after Cancel destroyed the original Flow message!
        self.assertIn("sub:leaf", bot.clicked_cbs)
        self.assertTrue(any("Depth-2 Leaf Reached!" in s.sample_text for s in dossier.states))
        # 4. Duplicate Reply keyboard on /cancel did NOT re-send "Menu A" or "Menu B"!
        self.assertEqual(bot.sent_log.count("Menu A"), 1)
        self.assertEqual(bot.sent_log.count("Menu B"), 1)
        # 5. Unregistered /settings was NOT probed since BotInfo already declared commands
        self.assertNotIn("/settings", bot.sent_log)


if __name__ == "__main__":
    unittest.main()
