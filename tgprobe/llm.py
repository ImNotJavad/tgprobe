"""Optional zero-dependency LLM advisor for deep Telegram bot reverse engineering.

Uses Python's standard library (`urllib.request`) with optional proxy support
(`LLM_PROXY` / `HTTPS_PROXY` / HTTP `PROXY`) so tgprobe stays dependency-free
while supporting:
- Google Gemini API (`LLM_PROVIDER=gemini`)
- OpenAI and any OpenAI-compatible API (`LLM_PROVIDER=openai`, plus `LLM_BASE_URL`
  for OpenRouter, Groq, DeepSeek, Ollama, vLLM, etc.)
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from .config import LLMConfig
from .models import AuditReport, BotDossier, to_dict


class LLMError(RuntimeError):
    """Raised when an optional LLM deep-analysis request fails."""


def build_llm_prompt(
    dossier: BotDossier | dict[str, Any],
    report: AuditReport | dict[str, Any],
    *,
    lang: str = "en",
) -> str:
    """Build a compact, high-signal reverse-engineering prompt for any LLM or AI agent."""
    d = to_dict(dossier)
    r = to_dict(report)
    profile = d.get("profile") or {}
    states = d.get("states") or []
    transitions = d.get("transitions") or []

    compact_states = [
        {
            "id": s["state_id"],
            "trigger": s.get("trigger"),
            "depth": s.get("depth"),
            "kb": s.get("keyboard_type"),
            "media": s.get("media_kinds"),
            "forced_join": s.get("forced_join_detected"),
            "text_preview": (s.get("sample_text") or "")[:320],
            "buttons": [
                {
                    "text": b.get("text"),
                    "kind": b.get("kind"),
                    **({"cb": b["callback_data"]} if b.get("callback_data") else {}),
                    **({"url": b["url"]} if b.get("url") else {}),
                }
                for b in ((s.get("buttons") or []) + (s.get("secondary_buttons") or []))[:20]
            ],
        }
        for s in states[:30]
    ]

    compact_transitions = []
    for t in transitions[:60]:
        entry: dict[str, Any] = {
            "from": t.get("from_state"),
            "to": t.get("to_state"),
            "action": t.get("label"),
            "effect": t.get("effect"),
            "ms": t.get("latency_ms"),
        }
        cb_ans = t.get("callback_answer") or {}
        if cb_ans.get("message"):
            entry["cb_alert" if cb_ans.get("alert") else "cb_toast"] = cb_ans["message"][:140]
        if t.get("callback_timed_out"):
            entry["cb_timed_out"] = True
        if t.get("skipped_reason"):
            entry["skip"] = t["skipped_reason"]
        if t.get("error"):
            entry["err"] = t["error"]
        compact_transitions.append(entry)

    compact_findings = [
        {
            "id": f.get("id"),
            "severity": f.get("severity"),
            "title": f.get("title_fa") if lang == "fa" else f.get("title_en"),
            "evidence": (f.get("evidence") or [])[:4],
        }
        for f in (r.get("findings") or [])
    ]

    context = {
        "target": d.get("target"),
        "profile": {
            "display_name": profile.get("display_name"),
            "username": profile.get("username"),
            "active_users": profile.get("active_users"),
            "about": profile.get("about"),
            "description": profile.get("description"),
            "commands": profile.get("commands"),
            "menu_button": profile.get("menu_button"),
            "inline_mode": profile.get("inline_mode"),
            "has_main_app": profile.get("has_main_app"),
            "business": profile.get("business"),
        },
        "scores": {"overall": r.get("overall_score"), "pillars": r.get("pillar_scores")},
        "feature_inventory": r.get("feature_inventory"),
        "callback_schema": r.get("callback_schema"),
        "performance": r.get("performance"),
        "unknown_command_probe": d.get("unknown_command_probe"),
        "offline_findings": compact_findings,
        "states": compact_states,
        "transitions": compact_transitions,
    }

    if lang == "fa":
        instructions = (
            "تو یک معمار ارشد ربات‌های تلگرام و متخصص مهندسی معکوس هستی.\n"
            "بر اساس داده‌های واقعی استخراج‌شده زیر از تست جعبه‌سیاه این ربات تلگرامی، یک تحلیل عمیق، ساختاریافته و عملی به زبان فارسی ارائه بده:\n"
            "1. **خلاصه دقیق امکانات و مدل محصول**: این ربات دقیقاً چه کارهایی انجام می‌دهد، چه ویژگی‌هایی دارد و مدل درآمدی یا رشد آن چیست؟\n"
            "2. **مهندسی معکوس معماری فنی**: با توجه به الگوی `callback_data`، نوع کیبوردها، ادیت پیام‌ها، پاسخ‌های Alert/Toast، Mini Appها و زمان پاسخ، معماری احتمالی بک‌اند، روتینگ و ساختار دیتابیس آن را تحلیل کن.\n"
            "3. **نقاط ضعف کلیدی (UX، سرعت، پایداری و امنیت)**: مهم‌ترین مشکلاتی که کاربر واقعی با آن مواجه می‌شود (از جمله تایم‌اوت کالبک، ناهماهنگی دکمه‌ها یا ریسک‌های IDOR) چیست؟\n"
            "4. **نقشه راه ساخت نسخه بهینه‌تر و حرفه‌ای‌تر**: اگر بخواهیم یک نسخه بسیار سریع‌تر، مدرن‌تر و تمیزتر از این ربات بسازیم، دقیقاً چه معماری، تغییرات UX و بهینه‌سازی‌هایی باید پیاده کنیم؟\n\n"
            "داده‌های استخراج‌شده (JSON):\n"
        )
    else:
        instructions = (
            "You are a senior Telegram bot architect and black-box reverse-engineering specialist.\n"
            "Based on the extracted black-box test telemetry below, produce a deep, concrete, actionable engineering analysis in English:\n"
            "1. **Feature & Product Breakdown**: Exactly what this bot offers, its user journeys, and any growth/monetization loops.\n"
            "2. **Inferred Technical Architecture**: Deduce the likely state machine, callback router design, storage/caching strategy, and frontend paradigm (Inline SPA vs Reply vs Mini App) from the observed `callback_data`, edit behavior, callback alerts, and latencies.\n"
            "3. **Critical Bottlenecks (UX, Performance, Reliability, Security)**: Highlight concrete flaws and risks backed by the evidence (including unanswered callbacks, alert storms, or potential IDOR vectors).\n"
            "4. **Blueprint to Build a Superior, Optimized Version**: Concrete architectural, UX, performance, and reliability improvements to outperform this bot.\n\n"
            "Extracted Telemetry (JSON):\n"
        )

    return instructions + "```json\n" + json.dumps(context, ensure_ascii=False, indent=2) + "\n```"


def _post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
    *,
    proxy_url: str = "",
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        if proxy_url and proxy_url.lower().startswith(("http://", "https://")):
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            ctx = opener.open(req, timeout=timeout)
        else:
            ctx = urllib.request.urlopen(req, timeout=timeout)
        with ctx as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise LLMError(f"LLM HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise LLMError(f"LLM request failed: {exc}") from exc


def run_llm_analysis(
    llm_cfg: LLMConfig,
    dossier: BotDossier | dict[str, Any],
    report: AuditReport | dict[str, Any],
    *,
    lang: str = "en",
) -> str:
    """Invoke the configured Gemini or OpenAI-compatible model and return Markdown analysis."""
    if not llm_cfg.configured:
        raise LLMError(
            "LLM is not configured; set LLM_PROVIDER + LLM_API_KEY (or GEMINI_API_KEY / OPENAI_API_KEY) in .env"
        )

    prompt = build_llm_prompt(dossier, report, lang=lang)
    model = llm_cfg.effective_model
    proxy_url = getattr(llm_cfg, "proxy_url", "") or ""

    if llm_cfg.provider == "gemini":
        base = (llm_cfg.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        url = f"{base}/models/{model}:generateContent"
        payload = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.3},
        }
        data = _post_json(
            url,
            payload,
            {"x-goog-api-key": llm_cfg.api_key},
            llm_cfg.timeout,
            proxy_url=proxy_url,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            raise LLMError(f"Gemini returned no candidates: {json.dumps(data)[:300]}")
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
        if not text:
            raise LLMError("Gemini returned empty response text")
        return text

    if llm_cfg.provider == "openai":
        base = (llm_cfg.base_url or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"
        payload = {
            "model": model,
            "temperature": 0.3,
            "messages": [
                {
                    "role": "system",
                    "content": "You are an expert Telegram bot reverse-engineering and architecture auditor.",
                },
                {"role": "user", "content": prompt},
            ],
        }
        data = _post_json(
            url,
            payload,
            {"Authorization": f"Bearer {llm_cfg.api_key}"},
            llm_cfg.timeout,
            proxy_url=proxy_url,
        )
        choices = data.get("choices") or []
        if not choices:
            raise LLMError(
                f"OpenAI-compatible endpoint returned no choices: {json.dumps(data)[:300]}"
            )
        text = ((choices[0].get("message") or {}).get("content") or "").strip()
        if not text:
            raise LLMError("OpenAI-compatible endpoint returned empty message content")
        return text

    raise LLMError(f"Unsupported LLM_PROVIDER: {llm_cfg.provider!r} (expected 'gemini' or 'openai')")
