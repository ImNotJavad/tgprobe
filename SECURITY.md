# Security, Risk Disclosure & Responsible Usage Policy

> **Beta Release Warning (`v1.0.0-beta.1`):** There is **always inherent risk** when automating a real Telegram user session (MTProto). Use this software cautiously, strictly with a **dedicated secondary test account**, and at your own risk.

## 1. Inherent Risks You Must Understand

1. **Telegram Account Risk (`FloodWait`, Restrictions, or Bans):**
   Automating user accounts against Telegram's MTProto servers can trigger `FloodWaitError`, temporary messaging limits, or permanent account restrictions if run aggressively or abusively. Always keep `MIN_ACTION_DELAY >= 1.2s` and `--max-actions` conservative.
2. **Full-Account Session Exposure:**
   A Telethon `.session` file grants **complete access** to the logged-in Telegram account.
   - **Never commit** `.env`, `sessions/`, `*.session`, or unredacted `reports/` to Git.
   - Always pass `--redact` before sharing reports or sending them to third-party LLMs (enabled by default in `tgprobe mcp` and `tgprobe bridge`).
   - If a `.session` file is ever exposed, immediately revoke it in Telegram (`Settings → Devices → Terminate Session`) or run `tgprobe logout --revoke`.
3. **Unintended Actions Inside Target Bots:**
   Automated clicking can mutate state inside a bot (for example, triggering orders, deductions, or preference changes) if a bot uses unconventional labels or icons that bypass keyword heuristics. Never rely blindly on heuristics on an account with real wallet balances or sensitive data.
4. **Beta & AI-Authored Software Caveat:**
   `tgprobe v1.0.0-beta.1` is an early beta release built collaboratively with AI (Google Antigravity). Review commands, guardrails, and generated scenarios carefully before running them live.

## 2. Responsible & Ethical Auditing

`tgprobe` is built for:
- End-to-end black-box testing of your own Telegram bots
- UX benchmarking, latency profiling, and architectural auditing of bots you have permission to test
- Automated QA and regression checks in development/staging environments

Please follow these safeguards:
- **Respect Telegram's Terms of Service** and target bot rate limits.
- **Do not bypass safety guardrails (`--allow-unsafe`)** on bots you do not own — the default guardrails block payment, destructive, personal-data (`request_phone`, `request_geo`, 2FA), and preference-mutating (`language:*`) actions.
- **Do not use `tgprobe` for spam, scraping private user data, credential stuffing, or denial-of-service testing.**
- If you discover a security vulnerability in a third-party bot (for example, trusting client-supplied `callback_data` prices or IDOR user IDs), report it privately and responsibly to the bot owner.

## 3. Reporting Vulnerabilities in `tgprobe`

If you find a security issue in `tgprobe` itself (such as secret leakage or guardrail bypasses), please open a private security advisory on GitHub rather than a public issue.
