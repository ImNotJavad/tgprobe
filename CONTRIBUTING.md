# Contributing to tgprobe

Thanks for your interest in improving `tgprobe`!

## Development Setup

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -e ".[dev]"
```

## Running Tests & Linting

All unit and integration tests run completely offline using mocked Telethon clients:

```bash
pytest
# Optional linter:
ruff check tgprobe tgtest tests examples
```

## Project Layout

- `tgprobe/config.py` — `.env`, proxy, safety, and optional LLM configuration
- `tgprobe/models.py` — Typed dataclasses for messages, bot profiles, state graphs, and audit reports
- `tgprobe/serializer.py` — Telethon 1.46+ button, callback_data, media, entity, and BotInfo serialization
- `tgprobe/client.py` — Hardened Telethon client with pacing, FloodWait handling, and edit-aware clicking
- `tgprobe/safety.py` — EN/FA safety guardrails (payments, destructive actions, personal data, forced-join)
- `tgprobe/crawler.py` — Bounded BFS explorer with state fingerprinting and in-place edit recovery
- `tgprobe/analyzer.py` — Offline reverse-engineering heuristics, 5-pillar scoring, and recommendations
- `tgprobe/graph.py` — Mermaid `flowchart TD` exporter
- `tgprobe/llm.py` — Zero-dependency Gemini / OpenAI-compatible deep-analysis adapter
- `tgprobe/reporter.py` — Bilingual (`en` / `fa`) Markdown reports, AI prompt bundles, and CLI summaries
- `tgprobe/cli.py` — JSON-contract command-line interface

## Pull Request Checklist

1. Add or update unit tests in `tests/` covering new behavior (without requiring live Telegram credentials).
2. Keep runtime dependencies minimal (core depends only on `telethon` and `python-socks`).
3. Ensure both English and Persian report outputs stay consistent when adding analyzer findings or recommendations.
4. Verify no `.env`, `*.session`, or personal report files are staged in `git status`.
