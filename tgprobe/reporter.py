"""Bilingual (English + Persian) Markdown report, privacy redactor, AI-prompt, and CLI summary renderers."""

from __future__ import annotations

import re
from typing import Any

from .llm import build_llm_prompt
from .models import AuditReport, BotDossier, DossierDiff, to_dict

_PHONE_RE = re.compile(r"(?<!\d)\+\d{10,15}(?!\d)")


def redact_text(text: str, *, operator_user_id: int | None = None) -> str:
    """Scrub the operator's Telegram ID and phone numbers from shareable text."""
    out = text
    if operator_user_id:
        out = out.replace(str(operator_user_id), "<USER_ID>")
    out = _PHONE_RE.sub("<PHONE>", out)
    return out


def redact_payload(obj: Any, *, operator_user_id: int | None = None) -> Any:
    """Recursively redact operator PII from dicts/lists before writing public artifacts."""
    if isinstance(obj, str):
        return redact_text(obj, operator_user_id=operator_user_id)
    if isinstance(obj, list):
        return [redact_payload(x, operator_user_id=operator_user_id) for x in obj]
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "operator_user_id":
                result[k] = None
            elif k == "redacted":
                result[k] = True
            else:
                result[k] = redact_payload(v, operator_user_id=operator_user_id)
        return result
    return obj


def _score_badge(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    return "D"


def render_markdown(
    dossier: BotDossier | dict[str, Any],
    report: AuditReport | dict[str, Any],
    *,
    lang: str = "en",
    redact: bool = False,
) -> str:
    """Render a comprehensive, GitHub-friendly Markdown audit report in EN or FA."""
    d = to_dict(dossier)
    r = to_dict(report)
    op_uid = d.get("operator_user_id")
    if redact:
        d = redact_payload(d, operator_user_id=op_uid)
        r = redact_payload(r, operator_user_id=op_uid)

    fa = lang.lower().startswith("fa")

    profile = d.get("profile") or {}
    stats = d.get("stats") or {}
    inv = r.get("feature_inventory") or {}
    cb = r.get("callback_schema") or {}
    perf = r.get("performance") or {}
    arch = r.get("architecture_profile") or {}
    pillars = r.get("pillar_scores") or {}
    findings = r.get("findings") or []
    recs = r.get("recommendations") or []

    bot_name = inv.get("display_name") or d.get("target") or "Bot"
    handle = f"@{profile['username']}" if profile.get("username") else d.get("target", "")
    overall = r.get("overall_score", 0)
    grade = _score_badge(overall)

    lines: list[str] = []

    if fa:
        lines += [
            f"# گزارش مهندسی معکوس و ممیزی ربات تلگرام: {bot_name} (`{handle}`)",
            "",
            f"> تولید شده با **tgprobe** | تاریخ: `{d.get('generated_at', '')}` | امتیاز کل: **{overall}/100 ({grade})**",
            "",
            "## ۱. خلاصه اجرایی و امتیازدهی",
            "",
            "| محور ارزیابی | امتیاز (از ۱۰۰) |",
            "|---|---|",
            f"| کشف‌پذیری و معرفی (Discoverability) | **{pillars.get('discoverability', 0)}** |",
            f"| تجربه کاربری و ناوبری (UX & Navigation) | **{pillars.get('ux', 0)}** |",
            f"| سرعت و کارایی (Performance) | **{pillars.get('performance', 0)}** |",
            f"| پایداری و مدیریت خطا (Reliability) | **{pillars.get('reliability', 0)}** |",
            f"| امنیت و حریم خصوصی (Security) | **{pillars.get('security', 0)}** |",
            f"| **امتیاز نهایی** | **{overall} ({grade})** |",
            "",
            "## ۲. شناسنامه و فهرست امکانات ربات (Feature Inventory)",
            "",
            f"- **نام نمایشی:** {bot_name} (`{handle}`)",
            f"- **الگوی رابط کاربری (UI Paradigm):** `{inv.get('ui_paradigm', '-')}`",
            f"- **کاربران فعال ماهانه (MAU):** `{inv.get('monthly_active_users') or 'نامشخص'}`",
            f"- **زبان‌های شناسایی‌شده:** {', '.join(inv.get('languages_detected') or ['-'])}",
            f"- **دستورات ثبت‌شده در BotFather:** `{inv.get('registered_command_count', 0)}`",
            f"- **حالت Inline Mode:** `{'فعال' if inv.get('inline_mode') else 'غیرفعال'}`",
            f"- **Mini App / WebApp:** `{len(inv.get('mini_apps') or [])}` مورد (Main App: `{'بله' if inv.get('has_main_app') else 'خیر'}` | Telegram Business: `{'بله' if inv.get('business_enabled') else 'خیر'}`)",
            f"- **گیت عضویت اجباری (Forced Join):** `{'بله' if inv.get('forced_join_gate') else 'خیر'}`",
            f"- **نشانه‌های پرداخت / اشتراک:** `{'بله' if inv.get('monetization_signals') else 'خیر'}`",
            f"- **انواع مدیا مشاهده‌شده:** {', '.join(inv.get('media_kinds') or ['فقط متن'])}",
            f"- **آمار خزش:** `{stats.get('states_discovered', 0)}` صفحه/حالت یکتا (عمق `{arch.get('max_menu_depth', 0)}`)، `{stats.get('transitions_recorded', 0)}` انتقال، `{stats.get('actions_taken', 0)}` اکشن در `{stats.get('duration_seconds', 0)}s` (رد شده توسط گارد ایمنی: `{stats.get('skipped_unsafe_count', 0)}`)",
            "",
        ]
    else:
        lines += [
            f"# Telegram Bot Reverse-Engineering & Audit Report: {bot_name} (`{handle}`)",
            "",
            f"> Generated by **tgprobe** | Timestamp: `{d.get('generated_at', '')}` | Overall Score: **{overall}/100 ({grade})**",
            "",
            "## 1. Executive Scorecard",
            "",
            "| Pillar | Score (0-100) |",
            "|---|---|",
            f"| Discoverability | **{pillars.get('discoverability', 0)}** |",
            f"| UX & Navigation | **{pillars.get('ux', 0)}** |",
            f"| Performance | **{pillars.get('performance', 0)}** |",
            f"| Reliability | **{pillars.get('reliability', 0)}** |",
            f"| Security & Privacy | **{pillars.get('security', 0)}** |",
            f"| **Overall** | **{overall} ({grade})** |",
            "",
            "## 2. Bot Profile & Feature Inventory",
            "",
            f"- **Display Name:** {bot_name} (`{handle}`)",
            f"- **UI Paradigm:** `{inv.get('ui_paradigm', '-')}`",
            f"- **Monthly Active Users (MAU):** `{inv.get('monthly_active_users') or 'N/A'}`",
            f"- **Detected Languages:** {', '.join(inv.get('languages_detected') or ['-'])}",
            f"- **Registered BotFather Commands:** `{inv.get('registered_command_count', 0)}`",
            f"- **Inline Mode:** `{'Enabled' if inv.get('inline_mode') else 'Disabled'}`",
            f"- **Mini Apps / WebApps:** `{len(inv.get('mini_apps') or [])}` (Main App: `{'Yes' if inv.get('has_main_app') else 'No'}` | Telegram Business: `{'Yes' if inv.get('business_enabled') else 'No'}`)",
            f"- **Forced Channel-Join Gate:** `{'Yes' if inv.get('forced_join_gate') else 'No'}`",
            f"- **Monetization / Payment Signals:** `{'Yes' if inv.get('monetization_signals') else 'No'}`",
            f"- **Observed Media Types:** {', '.join(inv.get('media_kinds') or ['text-only'])}",
            f"- **Crawl Telemetry:** `{stats.get('states_discovered', 0)}` unique states (depth `{arch.get('max_menu_depth', 0)}`), `{stats.get('transitions_recorded', 0)}` transitions, `{stats.get('actions_taken', 0)}` actions in `{stats.get('duration_seconds', 0)}s` (safety-skipped: `{stats.get('skipped_unsafe_count', 0)}`)",
            "",
        ]

    cmds = inv.get("registered_commands") or []
    if cmds:
        lines.append("### دستورات ثبت‌شده (BotInfo Commands)" if fa else "### Registered Commands (`BotInfo`)")
        lines.append("")
        lines.append("| دستور | توضیح |" if fa else "| Command | Description |")
        lines.append("|---|---|")
        for c in cmds:
            lines.append(f"| `{c.get('command', '')}` | {c.get('description', '') or '-'} |")
        lines.append("")

    if inv.get("mini_apps") or inv.get("external_domains") or inv.get("telegram_links"):
        lines.append("### مینی‌اپ‌ها و دامنه‌های خارجی" if fa else "### Mini Apps & External Footprint")
        lines.append("")
        for wa in inv.get("mini_apps") or []:
            lines.append(f"- **Mini App** (`{wa.get('source')}` — {wa.get('text')}): {wa.get('url')}")
        if inv.get("external_domains"):
            lbl = "دامنه‌های خارجی" if fa else "External domains"
            lines.append(f"- **{lbl}:** " + ", ".join(f"`{dom}`" for dom in inv["external_domains"]))
        if inv.get("telegram_links"):
            lbl = "لینک‌های تلگرامی" if fa else "Telegram links"
            lines.append(f"- **{lbl}:** " + ", ".join(inv["telegram_links"][:10]))
        lines.append("")

    # Section 3: State-Machine Flowchart + Screens Detail
    lines.append("## ۳. نقشه جریان و گراف حالت‌های ربات" if fa else "## 3. Discovered Flow Graph")
    lines.append("")
    lines.append("```mermaid")
    lines.append(r.get("mermaid") or "flowchart TD\n    START([No states])")
    lines.append("```")
    lines.append("")

    states = d.get("states") or []
    if states:
        lines.append(
            "### فهرست صفحات و منوهای کشف‌شده (Discovered Screens)"
            if fa
            else "### Discovered Screens & Menus"
        )
        lines.append("")
        for st in states:
            sid = st.get("state_id", "")
            trig = st.get("trigger", "")
            depth = st.get("depth", 0)
            lat = st.get("latency_ms")
            kb = st.get("keyboard_type") or "none"
            sec_kb = st.get("secondary_keyboard_type")
            kb_desc = f"{kb}+{sec_kb}" if sec_kb else kb
            lat_part = f" | `{lat} ms`" if lat is not None else ""
            lines.append(
                f"#### `{sid}` — {st.get('title', sid)} (trigger: `{trig}`, depth: `{depth}`, kb: `{kb_desc}`{lat_part})"
            )
            excerpt = " ".join((st.get("sample_text") or "").split())
            if excerpt:
                preview = excerpt[:260] + ("…" if len(excerpt) > 260 else "")
                lines.append(f"> {preview}")
            all_st_btns = (st.get("buttons") or []) + (st.get("secondary_buttons") or [])
            if all_st_btns:
                btn_labels = []
                shown_limit = 18
                for b in all_st_btns[:shown_limit]:
                    btext = b.get("text") or ""
                    bkind = b.get("kind") or ""
                    if b.get("callback_data"):
                        btn_labels.append(f"`{btext}` (`cb:{b['callback_data']}`)")
                    elif b.get("url"):
                        btn_labels.append(f"`{btext}` ({bkind}: {b['url']})")
                    else:
                        btn_labels.append(f"`{btext}` ({bkind})")
                remaining_btns = len(all_st_btns) - shown_limit
                if remaining_btns > 0:
                    more_txt = (
                        f"… (+{remaining_btns} دکمه دیگر)"
                        if fa
                        else f"… (+{remaining_btns} more)"
                    )
                    btn_labels.append(more_txt)
                lbl = "دکمه‌ها" if fa else "Buttons"
                lines.append(f"- **{lbl}:** " + " · ".join(btn_labels))
            lines.append("")

    # Section 4: Callback Schema & Architecture Reverse-Engineering
    lines.append(
        "## ۴. مهندسی معکوس معماری و الگوی Callback Data"
        if fa
        else "## 4. Architecture & Callback Schema Reverse-Engineering"
    )
    lines.append("")
    if fa:
        lines += [
            f"- **حداکثر عمق منوها:** `{arch.get('max_menu_depth', 0)}`",
            f"- **الگوی ناوبری اینلاین:** `{arch.get('in_place_edits', 0)}` ادیت درجا در مقابل `{arch.get('new_message_clicks', 0)}` ارسال پیام جدید (`{arch.get('callback_toasts', 0)}` Toast/Alert | `{arch.get('callback_timeouts', 0)}` تایم‌اوت `answerCallbackQuery`)",
            f"- **تعداد callback_data یکتا:** `{cb.get('unique_count', 0)}` | فرمت تشخیص‌داده‌شده: `{cb.get('detected_format', 'none')}` | بیشترین طول: `{cb.get('max_bytes', 0)} / 64 bytes`",
        ]
    else:
        lines += [
            f"- **Max Menu Depth:** `{arch.get('max_menu_depth', 0)}`",
            f"- **Inline Navigation Pattern:** `{arch.get('in_place_edits', 0)}` in-place edits vs `{arch.get('new_message_clicks', 0)}` new-message replies (`{arch.get('callback_toasts', 0)}` callback toasts/alerts | `{arch.get('callback_timeouts', 0)}` unanswered callback timeouts)",
            f"- **Unique `callback_data` Payloads:** `{cb.get('unique_count', 0)}` | Format: `{cb.get('detected_format', 'none')}` | Max Size: `{cb.get('max_bytes', 0)} / 64 bytes`",
        ]

    if cb.get("namespaces"):
        ns_str = ", ".join(f"`{k}` ({v})" for k, v in cb["namespaces"].items())
        lines.append(
            f"- **{'فضاهای نام (Router Prefixes)' if fa else 'Detected Callback Namespaces'}:** {ns_str}"
        )
    if cb.get("samples"):
        sample_str = ", ".join(f"`{s}`" for s in cb["samples"][:8])
        lines.append(f"- **{'نمونه callback_data' if fa else 'Sample `callback_data`'}:** {sample_str}")
    lines.append("")

    # Section 5: Performance Telemetry
    lines.append("## ۵. سنجش سرعت و تاخیر (Performance)" if fa else "## 5. Performance Telemetry")
    lines.append("")
    if perf.get("measured_actions"):
        if fa:
            lines += [
                "| تعداد درخواست | کمترین | میانگین | میانه (p50) | صدک ۹۵ (p95) | بیشترین |",
                "|---|---|---|---|---|---|",
                f"| {perf['measured_actions']} | {perf['min_ms']} ms | {perf['avg_ms']} ms | {perf['median_ms']} ms | {perf['p95_ms']} ms | {perf['max_ms']} ms |",
                "",
            ]
        else:
            lines += [
                "| Measured Actions | Min | Avg | Median (p50) | p95 | Max |",
                "|---|---|---|---|---|---|",
                f"| {perf['measured_actions']} | {perf['min_ms']} ms | {perf['avg_ms']} ms | {perf['median_ms']} ms | {perf['p95_ms']} ms | {perf['max_ms']} ms |",
                "",
            ]
        if perf.get("slowest_actions"):
            lines.append("**کندترین اکشن‌ها:**" if fa else "**Slowest Observed Actions:**")
            for item in perf["slowest_actions"][:5]:
                lines.append(
                    f"- `{item['action']}` — **{item['latency_ms']} ms** ({item.get('effect', '')})"
                )
            lines.append("")
    else:
        lines.append("داده‌ای برای سنجش تاخیر ثبت نشده است." if fa else "No timed actions recorded.")
        lines.append("")

    # Section 6: Findings
    lines.append("## ۶. یافته‌ها و مشکلات شناسایی‌شده (Findings)" if fa else "## 6. Audit Findings")
    lines.append("")
    if not findings:
        lines.append(
            "هیچ مشکل بحرانی یا متوسطی در این اسکن شناسایی نشد."
            if fa
            else "No critical or medium issues were detected during this audit."
        )
        lines.append("")
    else:
        for f in findings:
            sev = str(f.get("severity", "info")).upper()
            title = f.get("title_fa") if fa else f.get("title_en")
            detail = f.get("detail_fa") if fa else f.get("detail_en")
            lines.append(f"### `[{sev}]` {f.get('id', '')} — {title}")
            lines.append(detail or "")
            if f.get("evidence"):
                ev = ", ".join(f"`{e}`" for e in f["evidence"])
                lines.append(f"- **{'شواهد' if fa else 'Evidence'}:** {ev}")
            lines.append("")

    # Section 7: Optimization Recommendations
    lines.append(
        "## ۷. پیشنهادهای بهینه‌سازی و معماری بهتر (Optimization Blueprint)"
        if fa
        else "## 7. Actionable Optimization & Re-Architecture Recommendations"
    )
    lines.append("")
    if not recs:
        lines.append(
            "ساختار کلی ربات در معیارهای بررسی‌شده استاندارد است."
            if fa
            else "The bot meets all baseline heuristic checks."
        )
        lines.append("")
    else:
        for idx, rec in enumerate(recs, start=1):
            prio = str(rec.get("priority", "medium")).upper()
            title = rec.get("title_fa") if fa else rec.get("title_en")
            why = rec.get("rationale_fa") if fa else rec.get("rationale_en")
            action = rec.get("action_fa") if fa else rec.get("action_en")
            lines.append(f"### {idx}. `[{prio}]` {title}")
            lines.append(f"- **{'چرا مهم است؟' if fa else 'Why it matters'}:** {why}")
            lines.append(f"- **{'اقدام پیشنهادی' if fa else 'Recommended action'}:** {action}")
            lines.append("")

    if r.get("llm_analysis"):
        provider = r.get("llm_provider") or "LLM"
        lines.append(
            f"## ۸. تحلیل عمیق هوش مصنوعی ({provider})"
            if fa
            else f"## 8. Deep AI Architectural Analysis ({provider})"
        )
        lines.append("")
        lines.append(str(r["llm_analysis"]).strip())
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_ai_prompt(
    dossier: BotDossier | dict[str, Any],
    report: AuditReport | dict[str, Any],
    *,
    lang: str = "en",
    redact: bool = False,
) -> str:
    """Export a standalone prompt file ready for ChatGPT/Claude/Gemini/AI agents."""
    d = to_dict(dossier)
    r = to_dict(report)
    if redact:
        op_uid = d.get("operator_user_id")
        d = redact_payload(d, operator_user_id=op_uid)
        r = redact_payload(r, operator_user_id=op_uid)
    return build_llm_prompt(d, r, lang=lang) + "\n"


def render_diff_markdown(diff: DossierDiff | dict[str, Any], *, lang: str = "en") -> str:
    """Render a `DossierDiff` comparison between two bot snapshots in EN or FA."""
    df = to_dict(diff)
    fa = lang.lower().startswith("fa")
    sign = lambda n: f"+{n}" if n > 0 else str(n)

    lines: list[str] = []
    if fa:
        lines += [
            f"# مقایسه دو نسخه ربات: `{df['target_before']}` → `{df['target_after']}`",
            "",
            f"- **امتیاز کل:** `{df['score_before']}` → `{df['score_after']}` (**{sign(df['score_delta'])}**)",
            f"- **میانه تاخیر (p50):** `{df['latency_median_before_ms']} ms` → `{df['latency_median_after_ms']} ms` (**{sign(df['latency_median_delta_ms'])} ms**)",
            "",
            "| محور | تغییر امتیاز |",
            "|---|---|",
        ]
    else:
        lines += [
            f"# Bot Dossier Diff: `{df['target_before']}` -> `{df['target_after']}`",
            "",
            f"- **Overall Score:** `{df['score_before']}` -> `{df['score_after']}` (**{sign(df['score_delta'])}**)",
            f"- **Median Latency (p50):** `{df['latency_median_before_ms']} ms` -> `{df['latency_median_after_ms']} ms` (**{sign(df['latency_median_delta_ms'])} ms**)",
            "",
            "| Pillar | Delta |",
            "|---|---|",
        ]

    for pillar, delta in (df.get("pillar_deltas") or {}).items():
        lines.append(f"| {pillar} | `{sign(delta)}` |")
    lines.append("")

    sections = [
        ("commands_added", "دستورات اضافه‌شده", "Commands Added"),
        ("commands_removed", "دستورات حذف‌شده", "Commands Removed"),
        ("callbacks_added", "Callbackهای جدید", "Callbacks Added"),
        ("callbacks_removed", "Callbackهای حذف‌شده", "Callbacks Removed"),
        ("states_added", "صفحات جدید", "States Added"),
        ("states_removed", "صفحات حذف‌شده", "States Removed"),
        ("findings_resolved", "یافته‌های برطرف‌شده", "Findings Resolved"),
        ("findings_added", "یافته‌های جدید", "New Findings"),
    ]
    for key, fa_lbl, en_lbl in sections:
        items = df.get(key) or []
        if items:
            lines.append(f"### {fa_lbl if fa else en_lbl} ({len(items)})")
            for item in items[:20]:
                lines.append(f"- `{item}`")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_terminal_summary(payload: dict[str, Any]) -> str:
    """Compact human-readable summary for `send`, `click`, `peek`, `audit`, or `diff` JSON."""
    if "diff" in payload or "score_delta" in payload:
        df = payload.get("diff") or payload
        return (
            f"Diff {df.get('target_before')} -> {df.get('target_after')} | "
            f"Score: {df.get('score_before')} -> {df.get('score_after')} ({df.get('score_delta'):+d}) | "
            f"p50: {df.get('latency_median_before_ms')}ms -> {df.get('latency_median_after_ms')}ms | "
            f"+{len(df.get('states_added') or [])}/-{len(df.get('states_removed') or [])} states, "
            f"+{len(df.get('callbacks_added') or [])}/-{len(df.get('callbacks_removed') or [])} callbacks"
        )

    if "report" in payload or "overall_score" in payload:
        rep = payload.get("report") or payload
        pillars = rep.get("pillar_scores") or {}
        inv = rep.get("feature_inventory") or {}
        lines = [
            f"Target: {rep.get('target')} | Score: {rep.get('overall_score')}/100 ({_score_badge(int(rep.get('overall_score', 0)))})",
            f"UI Paradigm: {inv.get('ui_paradigm', '-')} | Commands: {inv.get('registered_command_count', 0)} | Mini Apps: {len(inv.get('mini_apps') or [])}",
            "Pillars: " + ", ".join(f"{k}={v}" for k, v in pillars.items()),
            f"Findings: {len(rep.get('findings') or [])} | Recommendations: {len(rep.get('recommendations') or [])}",
        ]
        for rec in (rep.get("recommendations") or [])[:5]:
            lines.append(f"  - [{str(rec.get('priority', '')).upper()}] {rec.get('title_en')}")
        return "\n".join(lines)

    if "effect" in payload and "message_id" in payload:
        lines = [
            f"Click #{payload['message_id']}: effect={payload.get('effect')} latency={payload.get('latency_ms')}ms"
        ]
        cb = payload.get("callback_answer")
        if cb and (cb.get("message") or cb.get("url")):
            lines.append(
                f"  callback_answer: alert={cb.get('alert')} msg={cb.get('message')!r} url={cb.get('url')!r}"
            )
        if payload.get("edited_message"):
            em = payload["edited_message"]
            text = (em.get("text") or "").replace("\n", " | ")[:80]
            lines.append(f"  edited #{em['id']}: text={text!r}")
        for r in payload.get("replies") or []:
            text = (r.get("text") or "").replace("\n", " | ")[:80]
            lines.append(f"  reply #{r['id']}: text={text!r}")
        return "\n".join(lines)

    messages = payload.get("replies") if "replies" in payload else payload.get("messages", [])
    if not messages:
        return "  (no messages)"
    lines = []
    for r in messages:
        m = r.get("media") or {}
        b = r.get("buttons") or {}
        text = (r.get("text") or "").replace("\n", " | ")[:70]
        lines.append(
            f"  #{r['id']}: media={m.get('kind')} text={text!r} kb={b.get('type')} rows={b.get('rows')}"
        )
        if r.get("album"):
            for part in r.get("album_items", []):
                lines.append(
                    f"     album part #{part['id']}: media={(part.get('media') or {}).get('kind')}"
                )
    return "\n".join(lines)
