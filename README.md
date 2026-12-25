# tgprobe — AI-Native Telegram Bot Black-Box Inspector, MCP Server & Auditor

[![Version: v1.0.0-beta.1](https://img.shields.io/badge/version-v1.0.0--beta.1%20(First%20Beta)-orange.svg)](https://github.com/ImNotJavad/tgprobe/releases)
[![CI](https://github.com/ImNotJavad/tgprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ImNotJavad/tgprobe/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Telethon 1.46+](https://img.shields.io/badge/telethon-1.46%2B-26A5E4.svg)](https://docs.telethon.dev/)
[![MCP Ready](https://img.shields.io/badge/MCP-stdio%20server-8A2BE2.svg)](#connect-ai-agents-mcp--jsonl-bridge--skill)
[![Built with AI](https://img.shields.io/badge/built%20with-AI%20(Google%20Antigravity)-4285F4.svg)](#ai-co-creation--beta-status)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Language:** **English** · **[فارسی (README.fa.md)](README.fa.md)**
> **Sample Output:** See a real redacted audit report in [docs/sample-report.md](docs/sample-report.md).

**tgprobe** acts like a real Telegram user (via an Event-Driven Telethon user session) to **inspect, crawl, reverse-engineer, and QA-test Telegram bots** — for both **human developers** and **autonomous AI agents** (Claude Code, Cursor, Antigravity, Windsurf, Codex, or custom LLM agents).

Because Telegram bots cannot message each other, `tgprobe` bridges that gap safely: connect your AI agent over **MCP (`tgprobe mcp`)** or run a single CLI command (`tgprobe audit @Bot`) to extract official `BotInfo`, map multi-depth inline/reply menus, detect missing `answerCallbackQuery()` calls, catch IDOR & UX bugs, execute declarative assertion scenarios, and generate **Mermaid flowcharts + bilingual (`en`/`fa`) optimization blueprints**.

---

> [!IMPORTANT]
> **First Release (Beta `v1.0.0-beta.1`) & AI Transparency**
> - This is the **first public beta release (`v1.0.0-beta.1`)** of `tgprobe`. APIs, CLI flags, and heuristics are actively evolving and may still contain edge-case bugs.
> - **Built with AI:** This project was architected, directed, and live-tested by [@ImNotJavad](https://github.com/ImNotJavad) and **written collaboratively with AI (Google Antigravity)**. Please review code, commands, and generated test scenarios before running them against live targets.

> [!CAUTION]
> **Be Careful — There Is Always Inherent Risk!**
> Automating a real Telegram user account (MTProto) **always carries real risks**:
> - **Account Limitation / Ban Risk:** Aggressive crawling, low delays, or abusive usage can trigger Telegram `FloodWaitError`, temporary restrictions, or permanent account bans. **Always use a dedicated secondary test Telegram account** — never your primary personal account.
> - **Full-Account Session Exposure:** A `.session` file grants complete control of the logged-in account. **Never** commit or share `.env`, `sessions/`, `*.session`, or unredacted `reports/`.
> - **Unintended Bot Actions:** Keyword guardrails cannot guarantee 100% protection against every unconventional button label in every bot. Never test with an account holding real money/wallet balances or sensitive data.
> - **Legal & Ethical Responsibility:** Only test bots you own or have explicit permission to audit, respect Telegram's Terms of Service, and use this beta software strictly **at your own risk** under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) before running live tests.

---

## Highlights

- **Native MCP Server (`tgprobe mcp` / `tgprobe-mcp`)** — Zero-dependency stdio Model Context Protocol server with a **persistent warm Telegram session**, **built-in AI safety sandbox**, automatic **PII redaction**, and 10 ready-to-use tools (`tg_status`, `tg_recon`, `tg_send`, `tg_click`, `tg_peek`, `tg_inline`, `tg_dialogs`, `tg_audit`, `tg_test`, `tg_diff`).
- **Autonomous Pure Test Runner (`tgprobe test scenario.json`)** — Let AI agents or CI author declarative JSON test flows with rich assertions (`contains`, `regex`, `has_button`, `has_callback`, `effect`, `no_callback_timeout`, `no_traceback`, `latency_under_ms`).
- **Persistent JSONL Bridge (`tgprobe bridge`) + `--compact` Mode** — Keep one Telethon connection warm over `stdin`/`stdout` for custom Python/Node/LangGraph/ADK agents, reducing LLM context tokens by ~65%.
- **Event-Driven Telethon Engine (`NewMessage` + `MessageEdited`)** — True network TTFB latency (`±5ms` accuracy, ~85% fewer RPCs than polling), hard `asyncio.wait_for` timeout caps, automatic `FloodWaitError` recovery, and concurrent `answerCallbackQuery()` timeout detection.
- **Smart Depth-2/3 Bot Crawler (`tgprobe audit @Bot`)** — Dual-queue inline-first BFS with global reply-keyboard deduplication, multi-hop ancestor path replay for SPA in-place edits, `noop` filtering, and `state_mutating` protection (never flips your bot language mid-crawl).
- **Offline Reverse-Engineering Analyzer + Diff (`tgprobe analyze` / `tgprobe diff`)** — 5-pillar scorecard, `callback_data` schema & IDOR review (`SEC-05`), alert-storm detection (`UX-06`), Mermaid flowchart, `--redact` privacy scrubber, bilingual (`en`/`fa`) Markdown reports, and optional zero-dependency `--llm` deep dive (Gemini / OpenAI-compatible with `LLM_PROXY`).
- **Ready-Made Agent Skill Included** — Ships with [skills/tgprobe/SKILL.md](skills/tgprobe/SKILL.md) and [AGENTS.md](AGENTS.md).

---

## Architecture

```mermaid
flowchart LR
    subgraph Callers["Operators & AI Agents"]
        H["Developer / CI CLI"]
        AI["Claude Code / Cursor / Antigravity"]
        CA["Custom LLM Agent"]
    end

    H --> CLI["tgprobe CLI (--compact / --redact)"]
    AI --> MCP["tgprobe mcp (Stdio MCP Server)"]
    CA --> BR["tgprobe bridge (Persistent JSONL)"]

    CLI & MCP & BR --> RT["AgentRuntime + Safety Sandbox"]
    RT --> SB["SessionBot (Event-Driven Telethon + FloodWait)"]
    SB <--> TG["Telegram MTProto <-> Target @Bot"]

    RT --> CR["Smart BFS Crawler + Scenario Runner"]
    CR --> AN["Offline Analyzer + Mermaid + Diff"]
    AN --> OUT["report.md (EN/FA) + flow.mmd + dossier.json + ai_prompt.md"]
```

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/ImNotJavad/tgprobe.git
cd tgprobe

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -e .
```

### 2. Configure `.env`

```bash
cp .env.example .env
```

Fill in `API_ID` and `API_HASH` from [my.telegram.org](https://my.telegram.org) → **API development tools** (and optional `PROXY`, e.g. `socks5h://127.0.0.1:2080`).

### 3. Verify & Log In Once

```bash
tgprobe doctor          # Offline setup check
tgprobe login           # One-time interactive login (use a dedicated test account!)
tgprobe status          # Read-only online health check (sends nothing)
```

*(On Windows without activating the venv, you can also run `tgprobe.cmd <command>` or legacy `tgs.cmd <command>`.)*

---

## Connect AI Agents (MCP + JSONL Bridge + Skill)

### Option A: Model Context Protocol (`tgprobe mcp`)

Add `tgprobe` to your **Claude Code**, **Cursor**, **Antigravity**, or **VS Code** MCP configuration:

```json
{
  "mcpServers": {
    "tgprobe": {
      "command": "tgprobe-mcp",
      "args": ["--safety-profile", "strict"]
    }
  }
}
```

Or without installing globally (pointing directly to your virtualenv Python):

```json
{
  "mcpServers": {
    "tgprobe": {
      "command": "/path/to/tgprobe/.venv/bin/python",
      "args": ["-m", "tgprobe", "mcp", "--safety-profile", "strict"],
      "cwd": "/path/to/tgprobe"
    }
  }
}
```

Once connected, your AI agent can autonomously inspect and test bots using:
`tg_status`, `tg_recon`, `tg_send`, `tg_click`, `tg_peek`, `tg_inline`, `tg_dialogs`, `tg_audit`, `tg_test`, and `tg_diff` — while `tgprobe`'s built-in safety sandbox automatically blocks payment, destructive, personal-data, and language-switching actions, and scrubs your operator Telegram ID from every response.

### Option B: Persistent JSONL Bridge (`tgprobe bridge`)

For custom Python/Node/LangGraph/ADK agents, spawn `tgprobe bridge` and exchange one JSON object per line over `stdin`/`stdout` (single persistent Telegram connection, zero reconnect overhead):

```json
{"id": 1, "op": "recon", "bot": "@TargetBot"}
{"id": 2, "op": "send", "bot": "@TargetBot", "text": "/start"}
{"id": 3, "op": "click", "bot": "@TargetBot", "msg_id": 42, "data": "menu:settings"}
{"id": 4, "op": "quit"}
```

### Option C: Agent Skill (`SKILL.md`)

Point your AI coding agent at [skills/tgprobe/SKILL.md](skills/tgprobe/SKILL.md) (or keep [AGENTS.md](AGENTS.md) in the repo) so it automatically knows the optimal `--compact` and `tgprobe test` workflow.

---

## Declarative Pure Testing (`tgprobe test`)

Author self-directed black-box test scenarios in JSON (see [examples/scenario_demo.json](examples/scenario_demo.json)):

```bash
tgprobe test examples/scenario_demo.json --redact
# Or pipe dynamically generated JSON from an AI agent via stdin:
cat my_ai_test.json | tgprobe test - --redact
```

Supported assertions per step:
`replied`, `reply_count_min`, `reply_count_max`, `contains`, `not_contains`, `regex`, `has_button`, `has_callback`, `keyboard_type`, `media_kind`, `effect`, `callback_alert_contains`, `no_callback_timeout`, `no_traceback`, `latency_under_ms`, `is_bot`, `has_command`, `inline_supported`.

---

## CLI Reference

### Reverse-Engineer, Audit & Diff

```bash
# Zero-message BotInfo recon
tgprobe recon @TargetBot --compact

# Full audit in English or Persian (saves report, Mermaid flow, dossier, audit, ai_prompt)
tgprobe audit @TargetBot --lang en --redact --verbose
tgprobe audit @TargetBot --lang fa --max-depth 3 --max-actions 45 --redact --verbose

# Allow read-only catalog menus while still blocking payments/deletes/personal-data
tgprobe audit @TargetBot --safety-profile explore --redact

# Re-analyze any saved dossier completely offline (optional --llm with Gemini/OpenAI)
tgprobe analyze reports/bot_v1/dossier.json --lang fa --redact --llm

# Compare two bot snapshots offline (regression / release diff)
tgprobe diff reports/bot_v1/dossier.json reports/bot_v2/dossier.json --format markdown
```

> **Windows PowerShell Tip:** PowerShell treats an unquoted `@BotName` as variable splatting. Always quote handles (`.\tgprobe.cmd audit '@TargetBot'`) or omit `@` (`.\tgprobe.cmd audit TargetBot`).

### Low-Level Interactive Commands

```bash
tgprobe send @TargetBot -t "/start" --compact
tgprobe send @TargetBot -t "caption" -f ./sample.jpg
tgprobe click @TargetBot --msg-id 42 --data "menu:settings" --compact
tgprobe click @TargetBot --msg-id 42 --index 0
tgprobe inline @TargetBot "query"
tgprobe peek @TargetBot -n 5 --compact
tgprobe wait @TargetBot --contains "Done" --timeout 30
tgprobe dialogs --bots-only --limit 50
tgprobe logout --revoke
```

---

## AI Co-Creation & Beta Status

`tgprobe v1.0.0-beta.1` is an open-source experiment exploring how human product direction and AI engineering (**Google Antigravity**) can build a minimal-dependency, safety-first testing tool for Telegram bots. Bug reports, security hardening ideas, and PRs are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Development & Tests

```bash
pip install -e ".[dev]"
python -m unittest discover -s tests -v
```

All 48 unit and protocol tests run 100% offline with mocked Telethon clients — zero Telegram credentials required.

## License

Released publicly under the [MIT License](LICENSE) — provided **"AS IS"**, without warranty of any kind.
