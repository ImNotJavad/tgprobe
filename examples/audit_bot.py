"""Programmatic black-box audit example using the tgprobe Python SDK.

Prerequisites:
    1. Fill `.env` with API_ID / API_HASH and run `tgprobe login` once.
    2. Set TARGET_BOT=@YourBotUsername (or pass as first CLI argument).

Run:
    python examples/audit_bot.py @YourBotUsername
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tgprobe.analyzer import analyze_dossier
from tgprobe.client import SessionBot
from tgprobe.config import Config
from tgprobe.crawler import BotCrawler
from tgprobe.models import CrawlConfig
from tgprobe.reporter import render_markdown


async def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TARGET_BOT", "")
    if not target:
        print("Usage: python examples/audit_bot.py @YourBotUsername", file=sys.stderr)
        return 2

    lang = os.environ.get("REPORT_LANG", "en")
    cfg = Config.load()
    crawl_cfg = CrawlConfig(max_depth=2, max_actions=20, max_buttons_per_state=8)

    async with SessionBot(cfg, min_delay=crawl_cfg.action_delay) as bot:
        dossier = await BotCrawler(bot, crawl_cfg).crawl(target)

    report = analyze_dossier(dossier)
    print(render_markdown(dossier, report, lang=lang))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
