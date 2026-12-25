---
name: tgprobe
description: Autonomous black-box testing, reverse-engineering, and QA auditing of live Telegram bots via a real user session (CLI, MCP server, or JSONL bridge). Use when testing a Telegram bot end-to-end, mapping its menus and callback_data schema, diagnosing bugs/latency/missing answerCallbackQuery, or running declarative assertion scenarios.
---

# tgprobe — AI Agent Skill for Live Telegram Bot Testing

Use `tgprobe` whenever you need to interact with, reverse-engineer, QA-test, or
benchmark a live Telegram bot as a real user.

## Connecting to `tgprobe`

Prefer whichever transport is available in your environment:

1. **MCP Server (Preferred — persistent warm session):**
   Call the `tg_*` tools directly (`tg_status`, `tg_recon`, `tg_send`, `tg_click`,
   `tg_peek`, `tg_inline`, `tg_dialogs`, `tg_audit`, `tg_test`, `tg_diff`).
2. **CLI with `--compact` (Token-efficient JSON):**
   ```bash
   tgprobe recon @TargetBot --compact
   tgprobe send @TargetBot -t "/start" --compact
   tgprobe click @TargetBot --msg-id 42 --data "menu:settings" --compact
   tgprobe audit @TargetBot --lang en --redact --compact
   tgprobe test scenario.json --redact
   ```
   *(On Windows PowerShell, quote `@Bot` handles: `.\tgprobe.cmd recon '@TargetBot' --compact`.)*
3. **Persistent JSONL Bridge (for custom scripted agents):**
   Spawn `tgprobe bridge` and send newline-delimited JSON requests over stdin:
   `{"id": 1, "op": "send", "bot": "@TargetBot", "text": "/start"}`

## Autonomous Testing Workflow

Follow this structured sequence when asked to test or reverse-engineer a bot:

1. **Verify Session (0 messages sent):**
   Run `tg_status` (or `tgprobe status`) to confirm Telegram connectivity and authorization.
2. **Zero-Message Reconnaissance:**
   Run `tg_recon(bot="@TargetBot")` to inspect official `BotInfo`: registered `/`
   commands, description, Main Mini App flags, Telegram Business flag, Inline Mode,
   and privacy settings.
3. **Choose Exploration Mode:**
   - **Broad Map First:** Run `tg_audit(bot="@TargetBot", max_depth=2, max_actions=30)`
     to discover the full menu tree, callback namespaces, latency profile, and
     automated findings (`UX-06` alert storms, `REL-05` unanswered callbacks,
     `SEC-05` embedded user IDs).
   - **Self-Directed Hypothesis Testing:** Drive the bot interactively using
     `tg_send` + `tg_click` (prefer exact `data` callback strings over indices!).
     Test edge cases the static crawler won't guess: invalid text inputs,
     boundary numbers, Cancel mid-wizard, stale button re-clicks, and multi-step flows.
4. **Lock In Repeatable Pure Tests:**
   Write a declarative scenario JSON and execute it with `tg_test` / `tgprobe test`:
   ```json
   {
     "name": "bot-smoke",
     "bot": "@TargetBot",
     "steps": [
       {
         "id": "start",
         "action": "send",
         "text": "/start",
         "assert": {
           "replied": true,
           "no_traceback": true,
           "latency_under_ms": 2000
         }
       },
       {
         "id": "menu_click",
         "action": "click",
         "from_step": "start",
         "index": 0,
         "assert": {
           "effect": ["edited", "replied"],
           "no_callback_timeout": true,
           "no_traceback": true
         }
       }
     ]
   }
   ```
5. **Compare Regressions After Code Fixes:**
   Run `tg_diff(before="reports/v1/dossier.json", after="reports/v2/dossier.json")`
   to verify score gains, resolved findings, and latency improvements.

## Mandatory Safety Rules

- **Never** commit `.env`, `sessions/*.session`, or unredacted `reports/`.
- **Always** keep `--redact` enabled (on by default in `tgprobe mcp` and `tgprobe bridge`)
  when sharing reports or pasting outputs into external LLMs.
- **Never** pass `--allow-unsafe` against third-party bots. Respect the default
  safety sandbox blocking payments, destructive actions, personal-data requests
  (`request_phone` / `request_geo`), 2FA actions, and language switches.
