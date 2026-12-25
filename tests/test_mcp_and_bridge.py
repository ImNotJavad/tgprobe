"""Tests for stdio MCP server (`tgprobe.mcp_server`) and JSONL bridge (`tgprobe.bridge`)."""

from __future__ import annotations

import datetime
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

from telethon.tl import types as tl

from tgprobe.bridge import AgentRuntime, run_jsonl_bridge
from tgprobe.config import Config
from tgprobe.mcp_server import MCPServer
from tgprobe.models import BotCommandInfo, BotProfile, CallbackAnswerInfo, ClickObservation
from tgprobe.serializer import serialize_message

REPO_ROOT = Path(__file__).resolve().parents[1]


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


class _MockLiveBot:
    def __init__(self) -> None:
        self.connected = False
        self.disconnected = False
        self.kb = tl.ReplyInlineMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(text="Info", type=tl.InlineButtonTypeCallback(data=b"nav:info")),
                        tl.KeyboardButton(text="پرداخت آنلاین", type=tl.InlineButtonTypeCallback(data=b"pay:go")),
                        tl.KeyboardButton(text="English 🇬🇧", type=tl.InlineButtonTypeCallback(data=b"language:en")),
                    ]
                )
            ]
        )
        self.menu_msg = _msg(501, "Hello user 1002003004!", self.kb)
        self.client = SimpleNamespace(
            disconnect=self._disconnect,
            get_messages=self._get_messages,
        )

    async def connect(self) -> None:
        self.connected = True

    async def _disconnect(self) -> None:
        self.disconnected = True

    async def get_self_id(self) -> int:
        return 1002003004

    async def peer(self, handle: str):
        return SimpleNamespace(id=999)

    async def _get_messages(self, peer, *, ids=None, limit=None):
        if ids == 501:
            return self.menu_msg
        return [self.menu_msg]

    async def get_bot_profile(self, handle: str) -> BotProfile:
        return BotProfile(
            handle=handle,
            id=999,
            username="ai_test_bot",
            display_name="AI Test Bot",
            is_bot=True,
            commands=[BotCommandInfo("/start", "Start")],
        )

    async def send_and_collect(self, handle: str, text: str = None, **kwargs):
        return SimpleNamespace(id=500), [self.menu_msg], 95

    async def click_and_observe(self, handle: str, msg_id: int, *, data=None, **kwargs):
        edited = serialize_message(_msg(msg_id, "Info for 1002003004"))
        return ClickObservation(
            message_id=msg_id,
            button_index=0,
            button_text="Info",
            effect="edited",
            latency_ms=110,
            callback_answer=CallbackAnswerInfo(message="OK", alert=False),
            edited_message=edited,
        )

    async def peek(self, handle: str, limit: int = 5):
        return [self.menu_msg]


class TestMCPAndBridge(unittest.IsolatedAsyncioTestCase):
    def _make_runtime(self) -> tuple[AgentRuntime, _MockLiveBot]:
        mock_bot = _MockLiveBot()
        cfg = Config(api_id=123, api_hash="abc", session_name="mock")
        rt = AgentRuntime(
            cfg,
            safety_profile="strict",
            redact=True,
            compact=True,
            bot_factory=lambda _c: mock_bot,
        )
        return rt, mock_bot

    async def test_mcp_full_stdio_lifecycle_safety_and_redaction(self) -> None:
        rt, mock_bot = self._make_runtime()
        server = MCPServer(rt)

        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "tgprobe://guide"}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "tg_send", "arguments": {"bot": "@ai_test_bot", "text": "/start"}}},
            # Safe click -> succeeds AND redacts operator user ID!
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "tg_click", "arguments": {"bot": "@ai_test_bot", "msg_id": 501, "data": "nav:info"}}},
            # Payment click -> BLOCKED by AI safety sandbox!
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "tg_click", "arguments": {"bot": "@ai_test_bot", "msg_id": 501, "index": 1}}},
            # Language switch click -> BLOCKED by state_mutating guardrail!
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "tg_click", "arguments": {"bot": "@ai_test_bot", "msg_id": 501, "index": 2}}},
        ]
        inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        out = io.StringIO()

        await server.serve_stdio(input_stream=inp, output_stream=out)

        self.assertTrue(mock_bot.connected)
        self.assertTrue(mock_bot.disconnected)

        responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        # 7 responses (notification #2 emits nothing)
        self.assertEqual(len(responses), 7)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "tgprobe")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("tg_send", tool_names)
        self.assertIn("tg_test", tool_names)
        self.assertIn("tg_audit", tool_names)
        self.assertIn("tgprobe AI Testing Guide", responses[2]["result"]["contents"][0]["text"])

        # tg_send response redacted & compact
        send_text = responses[3]["result"]["content"][0]["text"]
        self.assertNotIn("1002003004", send_text)
        self.assertIn("<USER_ID>", send_text)
        send_obj = json.loads(send_text)
        self.assertTrue(send_obj["ok"])
        self.assertEqual(send_obj["replies"][0]["buttons"][0]["cb"], "nav:info")

        # tg_click safe -> succeeded & redacted
        click_ok = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertTrue(click_ok["ok"])
        self.assertEqual(click_ok["effect"], "edited")
        self.assertIn("<USER_ID>", click_ok["edited"]["text"])

        # tg_click payment -> blocked
        click_pay = json.loads(responses[5]["result"]["content"][0]["text"])
        self.assertFalse(click_pay["ok"])
        self.assertTrue(click_pay["blocked"])
        self.assertEqual(click_pay["category"], "payment")
        self.assertTrue(responses[5]["result"]["isError"])

        # tg_click language -> blocked
        click_lang = json.loads(responses[6]["result"]["content"][0]["text"])
        self.assertFalse(click_lang["ok"])
        self.assertTrue(click_lang["blocked"])
        self.assertEqual(click_lang["category"], "state_mutating")

    async def test_jsonl_bridge_multi_turn_session(self) -> None:
        rt, mock_bot = self._make_runtime()
        lines = [
            json.dumps({"id": "a", "op": "ping"}),
            json.dumps({"id": "b", "op": "recon", "bot": "@ai_test_bot"}),
            json.dumps({"id": "c", "op": "send", "bot": "@ai_test_bot", "text": "/start"}),
            json.dumps({"id": "d", "op": "quit"}),
        ]
        inp = io.StringIO("\n".join(lines) + "\n")
        out = io.StringIO()
        await run_jsonl_bridge(rt, input_stream=inp, output_stream=out)

        self.assertTrue(mock_bot.connected)
        self.assertTrue(mock_bot.disconnected)
        res = [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]
        self.assertEqual([r["id"] for r in res], ["a", "b", "c", "d"])
        self.assertTrue(res[0]["pong"])
        self.assertEqual(res[1]["profile"]["username"], "ai_test_bot")
        self.assertIn("<USER_ID>", res[2]["replies"][0]["text"])
        self.assertEqual(res[3]["status"], "bye")

    def test_cli_help_for_mcp_bridge_and_test(self) -> None:
        for subcmd in ("mcp", "bridge", "test", "diff"):
            proc = subprocess.run(
                [sys.executable, "-m", "tgprobe", subcmd, "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{subcmd} --help failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
