"""Tests for declarative black-box scenario runner (`tgprobe.scenario`)."""

from __future__ import annotations

import datetime
import unittest
from types import SimpleNamespace

from telethon.tl import types as tl

from tgprobe.models import BotCommandInfo, BotProfile, CallbackAnswerInfo, ClickObservation, InlineProbeResult
from tgprobe.scenario import run_scenario
from tgprobe.serializer import serialize_message


def _msg(mid: int, text: str, markup=None):
    return SimpleNamespace(
        id=mid,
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


class _ScenarioFakeBot:
    def __init__(self) -> None:
        self.kb = tl.ReplyInlineMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(text="Settings", type=tl.InlineButtonTypeCallback(data=b"menu:settings")),
                        tl.KeyboardButton(text="Pay Now", type=tl.InlineButtonTypeCallback(data=b"pay:100")),
                    ]
                )
            ]
        )

    async def get_bot_profile(self, handle: str) -> BotProfile:
        return BotProfile(
            handle=handle,
            id=10,
            username="scen_bot",
            display_name="Scen Bot",
            is_bot=True,
            inline_mode=True,
            commands=[BotCommandInfo("/start", "Start")],
        )

    async def send_and_collect(self, handle: str, text: str = None, **kwargs):
        if text == "/start":
            return SimpleNamespace(id=100), [_msg(101, "Welcome to ScenBot!", self.kb)], 180
        if text == "/crash":
            return SimpleNamespace(id=102), [_msg(103, "Traceback (most recent call last): KeyError: 'x'")], 200
        return SimpleNamespace(id=104), [_msg(105, "Unknown command")], 120

    async def click_and_observe(self, handle: str, msg_id: int, *, data=None, **kwargs):
        if data == b"menu:settings":
            edited = serialize_message(_msg(msg_id, "Settings Panel"))
            return ClickObservation(
                message_id=msg_id,
                button_index=0,
                button_text="Settings",
                effect="edited",
                latency_ms=140,
                callback_answer=CallbackAnswerInfo(message="Opened", alert=False),
                callback_timed_out=False,
                edited_message=edited,
            )
        return ClickObservation(msg_id, 0, "", "no_response", 500, callback_timed_out=True)

    async def probe_inline(self, handle: str, query: str = "") -> InlineProbeResult:
        return InlineProbeResult(supported=True, query=query, result_count=2, latency_ms=110)


class TestScenario(unittest.IsolatedAsyncioTestCase):
    async def test_passing_multistep_scenario(self) -> None:
        bot = _ScenarioFakeBot()
        spec = {
            "name": "smoke",
            "bot": "@scen_bot",
            "steps": [
                {
                    "id": "recon",
                    "action": "recon",
                    "assert": {"is_bot": True, "has_command": "/start", "inline_mode": True},
                },
                {
                    "id": "start",
                    "action": "send",
                    "text": "/start",
                    "assert": {
                        "replied": True,
                        "contains": "Welcome",
                        "has_button": "Settings",
                        "has_callback": "menu:settings",
                        "keyboard_type": "inline",
                        "no_traceback": True,
                        "latency_under_ms": 500,
                    },
                },
                {
                    "id": "open_settings",
                    "action": "click",
                    "from_step": "start",
                    "data": "menu:settings",
                    "assert": {
                        "effect": "edited",
                        "contains": "Settings Panel",
                        "callback_alert_contains": "Opened",
                        "no_callback_timeout": True,
                        "no_traceback": True,
                    },
                },
                {
                    "id": "inline_check",
                    "action": "inline",
                    "query": "test",
                    "assert": {"inline_supported": True, "inline_count_min": 1},
                },
            ],
        }
        res = await run_scenario(bot, spec)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["summary"]["passed"], 4)
        self.assertEqual(res["summary"]["failed"], 0)

    async def test_failing_traceback_assertion_and_safety_block(self) -> None:
        bot = _ScenarioFakeBot()
        spec = {
            "name": "negative-checks",
            "bot": "@scen_bot",
            "steps": [
                {
                    "id": "start",
                    "action": "send",
                    "text": "/start",
                },
                {
                    "id": "blocked_pay",
                    "action": "click",
                    "from_step": "start",
                    "data": "pay:100",
                },
                {
                    "id": "crash_check",
                    "action": "send",
                    "text": "/crash",
                    "assert": {"no_traceback": True},
                },
            ],
        }
        res = await run_scenario(bot, spec)
        self.assertFalse(res["ok"])
        self.assertEqual(res["summary"]["blocked"], 1)
        self.assertEqual(res["summary"]["failed"], 1)
        self.assertTrue(res["steps"][1]["blocked"])
        self.assertFalse(res["steps"][2]["assertions"][0]["passed"])


if __name__ == "__main__":
    unittest.main()
