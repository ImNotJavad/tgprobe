# AGENTS.md — Working with `tgprobe` as an AI Coding Agent

`tgprobe` is an AI-native black-box Telegram bot inspector, interactive menu
crawler, declarative test runner, and MCP server built on Telethon 1.46+.

## Key Commands

```bash
# Offline unit tests (zero Telegram credentials needed)
python -m unittest discover -s tests -v

# Check local config & session
tgprobe doctor
tgprobe status

# AI-agent transports (persistent warm session + safety sandbox + PII redaction)
tgprobe mcp          # Stdio Model Context Protocol (MCP) JSON-RPC 2.0 server
tgprobe bridge       # Persistent stdin/stdout JSONL bridge

# CLI (always pass --compact when consuming output inside an LLM context)
tgprobe recon @Bot --compact
tgprobe send @Bot -t "/start" --compact
tgprobe click @Bot --msg-id 42 --data "menu:settings" --compact
tgprobe audit @Bot --lang en --redact --compact
tgprobe test examples/scenario_demo.json --redact
tgprobe diff reports/v1/dossier.json reports/v2/dossier.json
```

> **PowerShell Note:** Always quote `@Bot` handles (`'@TargetBot'`) on Windows PowerShell.

## Architecture Map

- `tgprobe/client.py` — Event-driven (`NewMessage` + `MessageEdited`) Telethon client with `FloodWaitError` guard, hard `asyncio.wait_for` bounds, and concurrent `click_and_observe()`.
- `tgprobe/serializer.py` — Telethon 1.46+ unified `KeyboardButton`, `callback_data`, UTF-16 entities, media, albums, and `BotInfo` serializer.
- `tgprobe/safety.py` — Bilingual (EN/FA) guardrails: `strict`/`explore` payment blocking, destructive actions, `request_phone/geo`, `noop` buttons, `state_mutating` language protection, Back vs Cancel separation.
- `tgprobe/crawler.py` — Dual-queue inline-first BFS crawler with global reply-KB deduplication and depth-2+ ancestor path replay.
- `tgprobe/analyzer.py` — Modular 5-pillar offline analyzer (`UX-06` alert storms, `REL-05` callback timeouts, `SEC-05` IDOR user-ID detection).
- `tgprobe/scenario.py` — Declarative JSON test scenario runner (`tgprobe test`).
- `tgprobe/compact.py` — Token-efficient LLM payload compactor (`--compact`).
- `tgprobe/bridge.py` — Persistent `AgentRuntime` safety sandbox + `tgprobe bridge` JSONL server.
- `tgprobe/mcp_server.py` — Zero-dependency stdio MCP server (`tgprobe mcp` / `tgprobe-mcp`).
- `tgprobe/diff.py` — Offline snapshot diff engine (`tgprobe diff`).
- `tgprobe/reporter.py` — Bilingual (`en`/`fa`) Markdown renderer + PII `--redact` scrubber.

## Coding Standards

1. Keep core runtime dependencies minimal (`telethon` + `python-socks` only — MCP, LLM HTTP, `.env`, and JSONL bridge use Python stdlib).
2. Add offline unit tests in `tests/` for every bug fix or new feature.
3. Keep safety guardrails fail-closed by default.
4. Never commit `.env`, `sessions/`, `*.session`, or `reports/`.
