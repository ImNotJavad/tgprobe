# Sample `tgprobe` Audit Report (Redacted)

> This sample demonstrates the real output of `tgprobe audit @DemoServiceBot --lang en --redact` (all personal IDs automatically scrubbed to `<USER_ID>`).

## 1. Executive Scorecard

| Pillar | Score (0-100) |
|---|---|
| Discoverability | **70** |
| UX & Navigation | **63** |
| Performance | **100** |
| Reliability | **72** |
| Security & Privacy | **80** |
| **Overall** | **76 (B)** |

## 2. Bot Profile & Feature Inventory

- **Display Name:** DemoService [Bot] (`@DemoServiceBot`)
- **UI Paradigm:** `Hybrid (Reply + Inline Keyboards)`
- **Detected Languages:** fa/ar, en
- **Registered BotFather Commands:** `11`
- **Inline Mode:** `Disabled`
- **Mini Apps / WebApps:** `0` (Main App: `Yes` | Telegram Business: `Yes`)
- **Forced Channel-Join Gate:** `No`
- **Monetization / Payment Signals:** `Yes`
- **Crawl Telemetry:** `20` unique states (depth `2`), `37` transitions, `45` actions in `92.96s` (safety-skipped: `5`)

## 3. Discovered Flow Graph

```mermaid
flowchart TD
    START(["User -> @DemoServiceBot"])
    S0["S0: Welcome [reply]"]
    S1["S1: Active Services"]
    S2["S2: Expired Services [inline]"]
    S4["S4: Choose Duration [inline]"]
    S5["S5: My Account [inline]"]
    S7["S7: Support Topics [inline]"]
    S8["S8: Tutorials [inline]"]
    S9["S9: Language Menu [inline]"]
    S11["S11: Expired Service Details [inline]"]
    S12["S12: Custom Duration Picker [inline]"]
    S13["S13: Connection Limit & Pricing [inline]"]
    S17["S17: Choose OS [inline]"]
    S19["S19: Choose iOS Client App [inline]"]

    START -->|"/start"| S0
    START -->|"/services"| S1
    START -->|"/expired"| S2
    START -->|"/create"| S4
    START -->|"/me"| S5
    START -->|"/support"| S7
    START -->|"/learn"| S8
    START -->|"/language"| S9

    S2 -->|"TEST_SER... (edit)"| S11
    SAFE_5[/"Skipped: matched_payment_keyword"/]
    S11 -.->|"Renew & Restore"| SAFE_5
    S11 -->|"Back (edit)"| S2

    S4 -->|"Custom Duration (edit)"| S12
    S4 -.->|"5d / 10d / 15d / 20d / 25d -> Alert Error"| S4
    S4 -->|"30 Days (edit)"| S13
    S13 -->|"Back (edit)"| S4

    SAFE_1[/"Skipped: matched_payment_keyword"/]
    S5 -.->|"Transfer Balance"| SAFE_1
    SAFE_2[/"Skipped: matched_payment_keyword"/]
    S5 -.->|"Top Up"| SAFE_2

    SAFE_3[/"Skipped: state_mutating_preference"/]
    S9 -.->|"Switch Language"| SAFE_3

    S8 -->|"Connection Guide (edit)"| S17
    S17 -->|"iOS (edit)"| S19
```

## 4. Architecture & Callback Schema Reverse-Engineering

- **Max Menu Depth:** `2`
- **Inline Navigation Pattern:** `9` in-place edits vs `2` new-message replies (`9` callback alerts | `10` unanswered callback timeouts)
- **Unique `callback_data` Payloads:** `57` | Format: `delimited(:)` | Max Size: `28 / 64 bytes`
- **Detected Callback Namespaces:** `create` (38), `learn` (8), `support` (2), `language` (2), `expired` (1), `negate` (1), `transfer` (1), `topup` (1), `relive` (1), `telix` (1), `nothing` (1)

## 5. Performance Telemetry (Event-Driven True TTFB)

| Measured Actions | Min | Avg | Median (p50) | p95 | Max |
|---|---|---|---|---|---|
| 31 | 84 ms | 214 ms | 190 ms | 429 ms | 509 ms |

## 6. Key Audit Findings

- **`[MEDIUM]` UX-06** — Multiple visible menu buttons return identical rejection/error alerts (`S4`: 5 duration options immediately reject with min-30-days alert).
- **`[MEDIUM]` REL-05** — 10 inline buttons timed out without calling `answerCallbackQuery()`, leaving Telegram's spinner stuck on user clicks.
- **`[MEDIUM]` SEC-05** — Numeric Telegram user ID embedded inside `callback_data` (`expired:<USER_ID>:1:1`, `relive:<USER_ID>:1`) — verify server-side ownership against `callback_query.from_user.id`.
- **`[LOW]` UX-04** — Overcrowded custom duration picker (`S12`: 32 inline buttons).
- **`[LOW]` DISC-02 / DISC-03 / REL-04 / SEC-03** — Missing onboarding description, `/help` handler, unknown-command fallback, and BotFather Privacy Policy URL.

## 7. Prioritized Optimization Blueprint

1. **`[HIGH]`** Generate menu keyboards dynamically from active backend validation rules (eliminate dead/failing options).
2. **`[HIGH]`** Call `answerCallbackQuery()` immediately in a global middleware on every callback query.
3. **`[HIGH]`** Enforce resource ownership strictly via `callback_query.from_user.id` instead of client-supplied callback IDs.
4. **`[MEDIUM]`** Move the 32-button custom duration picker into the bot's existing Main Mini App (`web_app` button).
