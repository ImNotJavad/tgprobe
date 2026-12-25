"""Tests for SessionBot edit-aware clicking, FloodWait guard, and input validation."""

from __future__ import annotations

import datetime
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from telethon import errors
from telethon.tl import types as tl

from tgprobe.client import FloodLimitExceeded, SessionBot
from tgprobe.config import Config, SafetyConfig


def _msg(msg_id: int, text: str, *, edit_date=None, out: bool = False, markup=None, click_return=None):
    obj = SimpleNamespace(
        id=msg_id,
        date=datetime.datetime(2026, 1, 1, 12, 0, tzinfo=datetime.timezone.utc),
        edit_date=edit_date,
        out=out,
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
    obj.click = AsyncMock(return_value=click_return)
    return obj


class TestSessionBot(unittest.IsolatedAsyncioTestCase):
    def _make_bot(self, max_flood_wait: int = 5) -> SessionBot:
        cfg = Config(
            api_id=12345,
            api_hash="hash",
            session_name="unit_test",
            safety=SafetyConfig(min_action_delay=0.0, max_flood_wait=max_flood_wait),
        )
        # Construct without touching disk by bypassing __init__'s TelegramClient creation via subclass/patch
        bot = SessionBot.__new__(SessionBot)
        bot.cfg = cfg
        bot.min_delay = 0.0
        bot.max_flood_wait = max_flood_wait
        bot._last_action_at = 0.0
        bot._peer_cache = {"@demo": SimpleNamespace(id=1)}
        bot.flood_waits_encountered = 0
        bot.client = SimpleNamespace()
        return bot

    async def test_send_rejects_empty_text_and_file(self) -> None:
        bot = self._make_bot()
        with self.assertRaises(ValueError):
            await bot.send("@demo", text=None, file=None)

    async def test_flood_guard_raises_when_exceeding_cap(self) -> None:
        bot = self._make_bot(max_flood_wait=10)
        exc = errors.FloodWaitError(request=None, capture=120)

        async def boom():
            raise exc

        with self.assertRaises(FloodLimitExceeded):
            await bot._with_flood_guard(boom)
        self.assertEqual(bot.flood_waits_encountered, 1)

    async def test_click_and_observe_detects_in_place_edit_and_toast(self) -> None:
        bot = self._make_bot()
        cb_answer = tl.messages.BotCallbackAnswer(
            cache_time=0, alert=False, message="Updated!"
        )
        before_msg = _msg(50, "Main Menu", click_return=cb_answer)
        after_msg = _msg(
            50,
            "Settings Menu",
            edit_date=datetime.datetime(2026, 1, 1, 12, 0, 5, tzinfo=datetime.timezone.utc),
        )

        get_calls = {"by_id": 0}

        async def fake_get_messages(peer, *, ids=None, limit=None, min_id=None):
            if ids == 50:
                get_calls["by_id"] += 1
                return before_msg if get_calls["by_id"] == 1 else after_msg
            if limit == 1:
                return [before_msg]
            return []

        bot.client.get_messages = fake_get_messages

        obs = await bot.click_and_observe("@demo", 50, index=0, timeout=1.5, quiet=0.1)
        self.assertEqual(obs.effect, "edited")
        self.assertIsNotNone(obs.callback_answer)
        assert obs.callback_answer is not None
        self.assertEqual(obs.callback_answer.message, "Updated!")
        self.assertIsNotNone(obs.edited_message)
        assert obs.edited_message is not None
        self.assertEqual(obs.edited_message["text"], "Settings Menu")

    async def test_click_and_observe_captures_alert_only(self) -> None:
        bot = self._make_bot()
        cb_answer = tl.messages.BotCallbackAnswer(
            cache_time=0, alert=True, message="Access denied"
        )
        before_msg = _msg(60, "Menu", click_return=cb_answer)

        async def fake_get_messages(peer, *, ids=None, limit=None, min_id=None):
            if ids == 60:
                return before_msg
            if limit == 1:
                return [before_msg]
            return []

        bot.client.get_messages = fake_get_messages

        obs = await bot.click_and_observe("@demo", 60, index=0, timeout=0.6, quiet=0.1)
        self.assertEqual(obs.effect, "callback_alert")
        self.assertIsNotNone(obs.callback_answer)
        assert obs.callback_answer is not None
        self.assertTrue(obs.callback_answer.alert)
        self.assertEqual(obs.callback_answer.message, "Access denied")

    async def test_collect_with_latency_excludes_quiet_and_captures_loading_edit(self) -> None:
        bot = self._make_bot()
        calls = {"n": 0}
        loading = _msg(71, "⏳ در حال بارگذاری...")
        final = _msg(
            71,
            "✅ لیست سرویس‌های شما آماده است",
            edit_date=datetime.datetime(2026, 1, 1, 12, 0, 2, tzinfo=datetime.timezone.utc),
        )

        async def fake_get_messages(peer, *, min_id=None, limit=None):
            calls["n"] += 1
            return [loading] if calls["n"] == 1 else [final]

        bot.client.get_messages = fake_get_messages
        msgs, latency_ms = await bot.collect_with_latency("@demo", after_id=70, timeout=3.0, quiet=0.5)
        self.assertEqual(len(msgs), 1)
        self.assertIn("آماده است", msgs[0].message)
        # TTFB latency must exclude the 500ms quiet window!
        self.assertLess(latency_ms, 450)

    async def test_click_and_observe_detects_bot_response_timeout_error(self) -> None:
        bot = self._make_bot()
        markup = tl.ReplyInlineMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(
                            text="Slow",
                            type=tl.InlineButtonTypeCallback(data=b"slow:1"),
                        )
                    ]
                )
            ]
        )
        before_msg = _msg(80, "Menu", markup=markup)
        after_msg = _msg(
            80,
            "Loaded without answerCallbackQuery",
            edit_date=datetime.datetime(2026, 1, 1, 12, 0, 3, tzinfo=datetime.timezone.utc),
        )

        class CallableClient:
            def __init__(self):
                self.by_id = 0

            async def __call__(self, request):
                raise errors.BotResponseTimeoutError(request=request)

            async def get_messages(self, peer, *, ids=None, limit=None, min_id=None):
                if ids == 80:
                    self.by_id += 1
                    return before_msg if self.by_id == 1 else after_msg
                if limit == 1:
                    return [before_msg]
                return []

        bot.client = CallableClient()
        obs = await bot.click_and_observe("@demo", 80, index=0, timeout=3.0, quiet=0.1)
        self.assertTrue(obs.callback_timed_out)
        self.assertEqual(obs.effect, "edited")
        self.assertIsNotNone(obs.edited_message)
        assert obs.edited_message is not None
        self.assertIn("Loaded without answerCallbackQuery", obs.edited_message["text"])

    async def test_click_and_observe_concurrent_fast_edit_with_hanging_callback(self) -> None:
        import asyncio

        bot = self._make_bot()
        markup = tl.ReplyInlineMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(
                            text="FastEditNoAck",
                            type=tl.InlineButtonTypeCallback(data=b"fast:1"),
                        )
                    ]
                )
            ]
        )
        before_msg = _msg(90, "Before", markup=markup)
        after_msg = _msg(
            90,
            "Edited fast!",
            edit_date=datetime.datetime(2026, 1, 1, 12, 0, 1, tzinfo=datetime.timezone.utc),
        )

        class HangingCallbackClient:
            def __init__(self):
                self.by_id = 0

            async def __call__(self, request):
                await asyncio.sleep(15)
                raise errors.BotResponseTimeoutError(request=request)

            async def get_messages(self, peer, *, ids=None, limit=None, min_id=None):
                if ids == 90:
                    self.by_id += 1
                    return before_msg if self.by_id == 1 else after_msg
                if limit == 1:
                    return [before_msg]
                return []

        bot.client = HangingCallbackClient()
        obs = await bot.click_and_observe("@demo", 90, index=0, timeout=5.0, quiet=0.2)
        self.assertEqual(obs.effect, "edited")
        self.assertTrue(obs.callback_timed_out)
        # Must capture true edit speed, NOT block for the 15s callback timeout!
        self.assertLess(obs.latency_ms, 1000)

    async def test_collect_with_latency_enforces_hard_timeout_on_stalled_rpc(self) -> None:
        import asyncio
        import time

        bot = self._make_bot()

        async def stalled_get_messages(peer, **kwargs):
            await asyncio.sleep(10)
            return []

        bot.client.get_messages = stalled_get_messages
        t0 = time.monotonic()
        msgs, _lat = await bot.collect_with_latency("@demo", after_id=100, timeout=0.35, quiet=0.1)
        elapsed = time.monotonic() - t0
        self.assertEqual(msgs, [])
        # Must respect hard timeout bound instead of waiting 10s!
        self.assertLess(elapsed, 1.2)

    async def test_event_driven_send_and_collect_fast_path(self) -> None:
        import asyncio

        bot = self._make_bot()
        handlers = []

        class EventClient:
            def add_event_handler(self, cb, ev):
                handlers.append((cb, ev))

            def remove_event_handler(self, cb, ev):
                handlers[:] = [(c, e) for c, e in handlers if c is not cb or e is not ev]

            async def send_message(self, peer, text):
                sent = _msg(200, text, out=True)
                # Simulate Telegram pushing the bot's reply 50ms later with ZERO get_messages polling!
                async def push_reply():
                    await asyncio.sleep(0.05)
                    reply = _msg(201, "Fast push reply!")
                    for cb, ev in list(handlers):
                        if type(ev).__name__ == "NewMessage":
                            await cb(SimpleNamespace(message=reply))

                asyncio.create_task(push_reply())
                return sent

            async def get_messages(self, peer, **kwargs):
                raise AssertionError("Polling should not be needed when push event arrives!")

        bot.client = EventClient()
        sent, replies, latency_ms = await bot.send_and_collect("@demo", "/start", timeout=2.0, quiet=0.15)
        self.assertEqual(sent.id, 200)
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0].message, "Fast push reply!")
        self.assertLess(latency_ms, 400)
        self.assertEqual(handlers, [])  # Handlers cleanly detached!


if __name__ == "__main__":
    unittest.main()
