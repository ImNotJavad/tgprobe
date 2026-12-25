"""CI-friendly black-box end-to-end smoke test for any live Telegram bot.

Prerequisites:
    1. Fill `.env` with API_ID / API_HASH and run `tgprobe login` once.
    2. Start your target bot and set environment variables:
         TEST_BOT=@YourBotUsername
         EXPECT_SUBSTRING=Welcome   (optional)

Run:
    python examples/e2e_smoke_test.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tgprobe.client import SessionBot
from tgprobe.config import Config
from tgprobe.serializer import serialize_message

BOT = os.environ.get("TEST_BOT", "")
EXPECT_SUBSTRING = os.environ.get("EXPECT_SUBSTRING", "")


async def main() -> int:
    if not BOT:
        print(
            json.dumps(
                {"ok": False, "error": "Set TEST_BOT=@YourBotUsername before running."},
                indent=2,
            )
        )
        return 2

    async with SessionBot(Config.load()) as bot:
        profile = await bot.get_bot_profile(BOT)
        sent, replies, latency_ms = await bot.send_and_collect(BOT, "/start", timeout=20)
        serialized = [serialize_message(m) for m in replies]
        combined_text = "\n".join(m["text"] for m in serialized)

        checks: dict[str, bool] = {
            "is_bot": profile.is_bot,
            "bot_replied": bool(serialized),
            "under_5s_latency": latency_ms < 5000,
        }
        if EXPECT_SUBSTRING:
            checks["contains_expected_text"] = EXPECT_SUBSTRING.lower() in combined_text.lower()

        report = {
            "ok": all(checks.values()),
            "bot": BOT,
            "sent_message_id": sent.id,
            "reply_count": len(serialized),
            "latency_ms": latency_ms,
            "checks": checks,
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
