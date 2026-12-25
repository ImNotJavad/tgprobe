"""Modular deterministic offline reverse-engineering analyzer and optimization advisor.

Consumes a `BotDossier` (in memory or loaded from JSON) with zero network calls
and produces:
- Complete feature inventory & capability profile
- Callback-data routing schema, 64-byte checks, and IDOR / security hints
- True response-latency telemetry (min/avg/p50/p95/max + slowest actions)
- 5-pillar scorecard (Discoverability, UX, Performance, Reliability, Security)
- Accurate dead-end detection (zero false positives on Reply menus, cancel
  confirmations, or budget-unexplored states)
- Alert-storm detection (`UX-06`), callback-timeout detection (`REL-05`), and
  potential IDOR client-ID detection (`SEC-05`)
- Bilingual (English + Persian) diagnostic findings & optimization blueprint
"""

from __future__ import annotations

import json
import re
import statistics
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import urlparse

from .graph import generate_mermaid
from .models import AuditReport, BotDossier, Finding, Recommendation, to_dict

_PERSIAN_RE = re.compile(r"[\u0600-\u06FF]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_LATIN_RE = re.compile(r"[A-Za-z]{3,}")

_ERROR_LEAK_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|Exception:|Error:\s*\d{3}|SQLAlchemy|OperationalError|psycopg|KeyError|TypeError|AttributeError|NoneType|Internal Server Error|502 Bad Gateway)",
    re.IGNORECASE,
)

_SENSITIVE_CB_RE = re.compile(
    r"(?:price|amount|cost|role|admin|is_admin|balance|discount|token|secret|password|phone)",
    re.IGNORECASE,
)

_MONETIZATION_TEXT_RE = re.compile(
    r"(?:premium|vip|subscription|pro plan|stars|upgrade|billing|invoice|پرداخت|اشتراک|ویژه|تعرفه|کیف\s*پول|خرید)",
    re.IGNORECASE,
)

_TERMINAL_CONFIRM_RE = re.compile(
    r"(?:"
    r"لغو\s*شد|انصراف|موفقیت\s*(?:لغو|انجام|تغییر)|عملیات\s*شما\s*با\s*موفقیت"
    r"|cancelled|canceled|operation\s*aborted|successfully\s*(?:changed|saved|updated)"
    r")",
    re.IGNORECASE,
)


def _clamp(value: int, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, value))


def _percentile(values: list[int], pct: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    return ordered[max(0, min(idx, len(ordered) - 1))]


def _detect_languages(texts: list[str]) -> list[str]:
    joined = "\n".join(texts)
    langs: list[str] = []
    if _PERSIAN_RE.search(joined):
        langs.append("fa/ar")
    if _LATIN_RE.search(joined):
        langs.append("en")
    if _CYRILLIC_RE.search(joined):
        langs.append("ru/cyrillic")
    return langs or ["unknown"]


def _analyze_callbacks(
    states: list[dict[str, Any]], operator_user_id: int | None = None
) -> dict[str, Any]:
    callbacks: dict[str, int] = {}
    for st in states:
        for btn in (st.get("buttons") or []) + (st.get("secondary_buttons") or []):
            cb = btn.get("callback_data")
            if cb:
                byte_len = btn.get("callback_bytes")
                if byte_len is None:
                    byte_len = len(cb.encode("utf-8", errors="replace"))
                callbacks[cb] = max(callbacks.get(cb, 0), int(byte_len))

    if not callbacks:
        return {
            "unique_count": 0,
            "detected_format": "none",
            "separator": None,
            "max_bytes": 0,
            "near_64b_limit": [],
            "namespaces": {},
            "sensitive_hints": [],
            "user_id_embedded": [],
            "sequential_id_count": 0,
            "samples": [],
        }

    delims = Counter()
    json_count = 0
    qs_count = 0
    namespaces = Counter()
    sensitive_hints: list[str] = []
    user_id_embedded: list[str] = []
    sequential_id_count = 0
    op_uid_str = str(operator_user_id) if operator_user_id else ""

    for cb in callbacks:
        stripped = cb.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                json.loads(stripped)
                json_count += 1
            except ValueError:
                pass
        if "=" in cb and "&" in cb:
            qs_count += 1

        for sep in (":", "|", "/", "_", "-", ";"):
            if sep in cb:
                delims[sep] += 1

        if _SENSITIVE_CB_RE.search(cb):
            sensitive_hints.append(cb)
        if (op_uid_str and op_uid_str in cb) or "<USER_ID>" in cb:
            user_id_embedded.append(cb)
        elif not op_uid_str and re.search(r"(?:^|[:_|/])\d{8,12}(?:$|[:_|/])", cb):
            # Unsigned 8-12 digit segment (excludes signed deltas like `-12960000`)
            if not re.search(r"(?:time|duration|delay|sec|ttl|custom)", cb, re.IGNORECASE):
                user_id_embedded.append(cb)
        if re.search(r"[:_|/-]\d{1,8}(?:$|[:_|/-])", cb):
            sequential_id_count += 1

    primary_sep: str | None = None
    if json_count >= len(callbacks) * 0.5:
        fmt = "json"
    elif qs_count >= len(callbacks) * 0.5:
        fmt = "query_string"
    elif delims:
        primary_sep, sep_hits = delims.most_common(1)[0]
        fmt = f"delimited({primary_sep})" if sep_hits >= max(1, len(callbacks) * 0.3) else "slug"
    else:
        fmt = "slug"

    for cb in callbacks:
        if fmt == "json":
            try:
                obj = json.loads(cb)
                if isinstance(obj, dict):
                    ns = str(
                        obj.get("a")
                        or obj.get("action")
                        or obj.get("cmd")
                        or next(iter(obj), "json")
                    )
                    namespaces[ns] += 1
                    continue
            except ValueError:
                pass
        if primary_sep and primary_sep in cb:
            namespaces[cb.split(primary_sep, 1)[0]] += 1
        else:
            namespaces[cb[:20]] += 1

    near_limit = [cb for cb, blen in callbacks.items() if blen >= 52]
    return {
        "unique_count": len(callbacks),
        "detected_format": fmt,
        "separator": primary_sep,
        "max_bytes": max(callbacks.values()),
        "near_64b_limit": sorted(near_limit)[:10],
        "namespaces": dict(namespaces.most_common(12)),
        "sensitive_hints": sorted(sensitive_hints)[:10],
        "user_id_embedded": sorted(user_id_embedded)[:10],
        "sequential_id_count": sequential_id_count,
        "samples": sorted(callbacks.keys())[:15],
    }


def _analyze_performance(transitions: list[dict[str, Any]]) -> dict[str, Any]:
    timed = [
        {
            "action": f"{t.get('action_type')}: {t.get('label')}",
            "latency_ms": int(t["latency_ms"]),
            "effect": t.get("effect"),
        }
        for t in transitions
        if t.get("latency_ms") is not None
        and t.get("effect") not in ("skipped", "no_response", "error")
    ]
    values = [x["latency_ms"] for x in timed]
    if not values:
        return {
            "measured_actions": 0,
            "min_ms": 0,
            "avg_ms": 0,
            "median_ms": 0,
            "p95_ms": 0,
            "max_ms": 0,
            "slowest_actions": [],
        }

    slowest = sorted(timed, key=lambda x: x["latency_ms"], reverse=True)[:5]
    return {
        "measured_actions": len(values),
        "min_ms": min(values),
        "avg_ms": int(round(statistics.mean(values))),
        "median_ms": int(round(statistics.median(values))),
        "p95_ms": _percentile(values, 95),
        "max_ms": max(values),
        "slowest_actions": slowest,
    }


def _extract_domains(urls: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Split URLs (including schemeless Telegram entities like `t.me/...`) by host."""
    ext_domains: set[str] = set()
    tg_links: set[str] = set()
    http_urls: set[str] = set()

    for url in urls:
        raw = (url or "").strip()
        if not raw:
            continue
        has_scheme = "://" in raw
        parsed = urlparse(raw if has_scheme else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if has_scheme and parsed.scheme == "http":
            http_urls.add(raw)
        if host in ("t.me", "telegram.me", "telegram.dog"):
            tg_links.add(raw)
        elif host and "." in host:
            ext_domains.add(host)

    return sorted(ext_domains), sorted(tg_links), sorted(http_urls)


def detect_true_dead_ends(
    states: list[dict[str, Any]],
    transitions: list[dict[str, Any]],
    *,
    has_persistent_reply_kb: bool,
) -> list[str]:
    """Identify genuine UX dead-end sub-screens without false positives.

    Excludes:
    - Depth-0 root screens
    - States with a Back/Home button
    - States that display a persistent `reply` keyboard (the main menu itself)
    - Terminal cancellation / confirmation responses (`عملیات لغو شد`, etc.)
    - Inline sub-menus that were never explored because crawl budget ran out
      (unless they are inline menus lacking a Back button — those are flagged
      separately only when truly stranded)
    - Leaf text answers inside bots that already keep a persistent reply menu docked
    """
    outgoing_real: set[str] = {
        t["from_state"]
        for t in transitions
        if t.get("to_state") and t.get("from_state") != "START"
    }
    dead_ends: list[str] = []
    for st in states:
        sid = st["state_id"]
        if int(st.get("depth", 0)) < 1:
            continue
        if st.get("has_back_button"):
            continue
        ktype = st.get("keyboard_type")
        # A screen that displays a Reply Keyboard IS navigable via the persistent menu.
        if ktype == "reply" or st.get("secondary_keyboard_type") == "reply":
            continue
        # Cancellation/confirmation replies are intentionally terminal.
        if _TERMINAL_CONFIRM_RE.search(st.get("sample_text") or ""):
            continue

        btns = st.get("buttons") or []
        if ktype == "inline" and btns:
            # Inline sub-menu at depth >= 1 without any Back button is a real navigation gap
            # ONLY if it was explored and led nowhere OR has no Back button at depth >= 1.
            # If it wasn't explored due to budget, check whether it's an inline menu missing Back.
            if st.get("explored", True) and sid not in outgoing_real:
                dead_ends.append(sid)
            elif not st.get("explored", True) and not has_persistent_reply_kb:
                dead_ends.append(sid)
        else:
            # Pure text leaf at depth >= 1: in an inline-only bot (no docked reply menu),
            # a text leaf without Back truly strands the user.
            if not has_persistent_reply_kb and sid not in outgoing_real:
                dead_ends.append(sid)

    return dead_ends


def _detect_alert_storms(transitions: list[dict[str, Any]]) -> list[str]:
    """Find screens where 3+ active buttons return the exact same error/rejection alert."""
    grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
    for t in transitions:
        if t.get("effect") not in ("callback_alert", "callback_toast"):
            continue
        msg = ((t.get("callback_answer") or {}).get("message") or "").strip()
        if msg:
            grouped[(t.get("from_state") or "", msg)].append(t.get("label") or "")

    evidence: list[str] = []
    for (sid, msg), labels in grouped.items():
        if len(labels) >= 3:
            sample_labels = ", ".join(labels[:4])
            evidence.append(f"{sid}: {len(labels)} buttons ({sample_labels}) -> {msg[:70]!r}")
    return evidence


# ------------------------- per-pillar check helpers -----------------------


def _check_discoverability(
    profile: dict[str, Any],
    transitions: list[dict[str, Any]],
    scores: dict[str, int],
    findings: list[Finding],
    recs: list[Recommendation],
) -> None:
    if not profile.get("commands"):
        scores["discoverability"] -= 25
        findings.append(
            Finding(
                id="DISC-01",
                category="discoverability",
                severity="medium",
                title_en="No registered BotFather command menu",
                title_fa="عدم ثبت منوی دستورات (setMyCommands) در BotFather",
                detail_en="BotInfo exposes 0 registered slash commands, reducing first-time discoverability in Telegram's '/' menu.",
                detail_fa="در پروفایل رسمی بات هیچ دستور `/` ثبت نشده است؛ کاربران جدید از طریق منوی دستورات تلگرام نمی‌توانند امکانات بات را ببینند.",
            )
        )
        recs.append(
            Recommendation(
                id="REC-CMD-MENU",
                priority="medium",
                area="Discoverability",
                title_en="Register a scoped command menu via setMyCommands",
                title_fa="ثبت منوی دستورات استاندارد با setMyCommands",
                rationale_en="A curated command menu acts as built-in navigation and improves retention on first open.",
                rationale_fa="منوی دستورات تلگرام مسیرهای کلیدی بات را همان لحظه ورود به کاربر نشان می‌دهد و نرخ رها کردن بات را کم می‌کند.",
                action_en="Expose 4-7 concise commands (e.g. /start, /menu, /help, /settings, /cancel) and localize them via language_code.",
                action_fa="۴ تا ۷ دستور کلیدی (مثل `/start`، `/menu`، `/help`، `/settings`، `/cancel`) با توضیحات کوتاه و پشتیبانی چندزبانه ثبت کنید.",
            )
        )

    if not profile.get("description") or not profile.get("about"):
        scores["discoverability"] -= 15
        findings.append(
            Finding(
                id="DISC-02",
                category="discoverability",
                severity="low",
                title_en="Incomplete bot bio or start description",
                title_fa="ناقص بودن توضیحات پروفایل (About / Description)",
                detail_en="Missing `about` or `description` leaves the empty-chat onboarding screen blank before users tap Start.",
                detail_fa="خالی بودن بخش About یا Description باعث می‌شود صفحه پیش از شروع (قبل از زدن Start) بدون توضیح و ارزش پیشنهادی باشد.",
            )
        )

    help_tr = [t for t in transitions if t.get("label") == "/help"]
    if help_tr and all(t.get("effect") in ("no_response", "error") for t in help_tr):
        scores["discoverability"] -= 15
        findings.append(
            Finding(
                id="DISC-03",
                category="discoverability",
                severity="low",
                title_en="/help command returned no response",
                title_fa="بی‌پاسخ ماندن دستور /help",
                detail_en="Standard /help command produced no reply, leaving stuck users without guidance.",
                detail_fa="دستور استاندارد `/help` هیچ پاسخی برنگرداند و کاربر هنگام سردرگمی راهنمایی دریافت نمی‌کند.",
            )
        )


def _check_ux(
    *,
    forced_join_states: list[str],
    dead_ends: list[str],
    replied_click_count: int,
    edited_count: int,
    overcrowded: list[str],
    max_depth: int,
    alert_storms: list[str],
    scores: dict[str, int],
    findings: list[Finding],
    recs: list[Recommendation],
) -> None:
    if forced_join_states:
        scores["ux"] -= 15
        findings.append(
            Finding(
                id="UX-01",
                category="ux",
                severity="info",
                title_en="Forced channel-join gate detected",
                title_fa="تشخیص گیت عضویت اجباری در کانال",
                detail_en="Users are required to join external Telegram channels before accessing core features; deep crawl may be partially gated.",
                detail_fa="ربات قبل از ارائه سرویس، کاربر را ملزم به عضویت در کانال می‌کند. این کار اصطکاک ورود را بالا می‌برد و ممکن است بخش‌هایی از منوها پشت این گیت پنهان مانده باشند.",
                evidence=forced_join_states,
            )
        )
        recs.append(
            Recommendation(
                id="REC-SOFT-GATE",
                priority="medium",
                area="Onboarding UX",
                title_en="Replace hard join-wall with a soft preview or delayed gate",
                title_fa="تبدیل عضویت اجباری سخت به پیش‌نمایش اولیه (Soft Gate)",
                rationale_en="Forcing channel membership before demonstrating value causes high drop-off among new users.",
                rationale_fa="اجبار به عضویت در کانال قبل از اینکه کاربر ارزشی از بات ببیند، باعث خروج بخش بزرگی از کاربران جدید می‌شود.",
                action_en="Allow 1-2 free demo actions or show clear interactive previews before requesting channel subscription.",
                action_fa="اجازه دهید کاربر ۱ تا ۲ درخواست نمونه یا منوی اصلی را ببیند و سپس برای امکانات بیشتر یا نامحدود درخواست عضویت بدهید.",
            )
        )

    if dead_ends:
        scores["ux"] -= min(25, len(dead_ends) * 8)
        findings.append(
            Finding(
                id="UX-02",
                category="ux",
                severity="medium",
                title_en=f"{len(dead_ends)} dead-end sub-screen(s) without a Back button",
                title_fa=f"وجود {len(dead_ends)} زیرصفحه بن‌بست بدون دکمه بازگشت",
                detail_en="Sub-menus without a clear Back/Main Menu button force users to scroll up or manually retype /start.",
                detail_fa="در برخی زیرمنوها دکمه «بازگشت» یا «منوی اصلی» وجود ندارد و کاربر مجبور است پیام‌های قبلی را اسکرول کند یا دوباره `/start` بزند.",
                evidence=dead_ends[:8],
            )
        )
        recs.append(
            Recommendation(
                id="REC-BACK-NAV",
                priority="high",
                area="Navigation UX",
                title_en="Add consistent Back / Home buttons on every sub-screen",
                title_fa="افزودن دکمه استاندارد «بازگشت / منوی اصلی» به همه زیرمنوها",
                rationale_en="Consistent breadcrumbs and back navigation eliminate dead-ends and lower chat clutter.",
                rationale_fa="وجود دکمه بازگشت یکنواخت از سردرگمی کاربر جلوگیری می‌کند و نرخ بازگشت به منوی اصلی را بالا می‌برد.",
                action_en="Append a standard footer row `[⬅️ Back] [🏠 Main Menu]` via a shared keyboard builder helper.",
                action_fa="یک سازنده کیبورد مشترک (Keyboard Builder) بسازید که به صورت خودکار ردیف `[⬅️ بازگشت] [🏠 منوی اصلی]` را به همه زیرصفحه‌ها اضافه کند.",
            )
        )

    if replied_click_count >= 3 and edited_count == 0:
        scores["ux"] -= 12
        findings.append(
            Finding(
                id="UX-03",
                category="ux",
                severity="medium",
                title_en="Inline buttons send new messages instead of editing in-place",
                title_fa="ارسال پیام جدید به‌جای ویرایش پیام قبلی در کلیک دکمه‌های اینلاین",
                detail_en=f"{replied_click_count} inline clicks spawned new messages and 0 edited in-place, creating chat clutter.",
                detail_fa=f"در {replied_click_count} کلیک اینلاین پیام جدید ارسال شده و هیچ ادیت درجایی انجام نشده است که باعث شلوغی تاریخچه چت می‌شود.",
            )
        )
        recs.append(
            Recommendation(
                id="REC-EDIT-IN-PLACE",
                priority="high",
                area="Architecture & UX",
                title_en="Use editMessageText / editMessageMedia for SPA-like menu navigation",
                title_fa="استفاده از editMessageText برای ناوبری تمیز (سبک SPA)",
                rationale_en="Editing the active menu message keeps chat history clean and feels significantly faster and more modern.",
                rationale_fa="ویرایش پیام منو به‌جای ارسال پیام‌های پیاپی، حس یک اپلیکیشن یکپارچه (SPA) می‌دهد و چت کاربر را شلوغ نمی‌کند.",
                action_en="Route navigation callbacks to `editMessageText` (with `MessageNotModified` guard) and reserve `sendMessage` for final results/files.",
                action_fa="برای جابه‌جایی بین منوها از `editMessageText` (همراه با مدیریت خطای `MessageNotModified`) استفاده کنید و ارسال پیام جدید را فقط برای خروجی نهایی یا فایل‌ها نگه دارید.",
            )
        )

    if overcrowded:
        scores["ux"] -= 10
        findings.append(
            Finding(
                id="UX-04",
                category="ux",
                severity="low",
                title_en="Overcrowded keyboard screens (>12 buttons)",
                title_fa="صفحات شلوغ با تعداد زیاد دکمه (بیش از ۱۲ دکمه)",
                detail_en="Dense button grids overwhelm mobile users and increase accidental taps.",
                detail_fa="قرار دادن تعداد زیاد دکمه در یک پیام روی موبایل خوانایی را کم می‌کند و باعث کلیک اشتباه می‌شود.",
                evidence=overcrowded[:6],
            )
        )
        recs.append(
            Recommendation(
                id="REC-PAGINATION",
                priority="medium",
                area="UX",
                title_en="Paginate or group dense menus (6-8 items per page)",
                title_fa="صفحه‌بندی یا دسته‌بندی منوهای شلوغ (۶ تا ۸ دکمه در هر صفحه)",
                rationale_en="Compact 2-column grids with pagination keep cognitive load low on small screens.",
                rationale_fa="چیدمان ۲ ستونه با حداکثر ۶ تا ۸ آیتم و صفحه‌بندی، تجربه کاربری بسیار روان‌تری در موبایل می‌سازد.",
                action_en="Introduce cursor/offset pagination (`page:<section>:<n>`) or move complex pickers into a Telegram Mini App.",
                action_fa="صفحه‌بندی سبک (`page:<section>:<n>`) اضافه کنید یا انتخابگرهای پیچیده را به یک Telegram Mini App منتقل کنید.",
            )
        )

    if max_depth >= 4:
        scores["ux"] -= 8
        findings.append(
            Finding(
                id="UX-05",
                category="ux",
                severity="low",
                title_en=f"Deep menu hierarchy (depth {max_depth})",
                title_fa=f"عمق زیاد درخت منوها (عمق {max_depth})",
                detail_en="Requiring 4+ taps to reach actions slows down repeat tasks.",
                detail_fa="نیاز به ۴ کلیک یا بیشتر برای رسیدن به عملکرد اصلی، سرعت کار کاربر را کاهش می‌دهد.",
            )
        )

    if alert_storms:
        scores["ux"] -= 12
        findings.append(
            Finding(
                id="UX-06",
                category="ux",
                severity="medium",
                title_en="Multiple visible menu buttons return identical rejection/error alerts",
                title_fa="بازگرداندن Alert خطای یکسان توسط چند دکمه فعال در یک منو",
                detail_en="Showing unavailable options as active buttons that immediately fail with an alert frustrates users and signals UI/backend drift.",
                detail_fa="نمایش گزینه‌های غیرمجاز به‌عنوان دکمه فعال که بلافاصله Alert خطا می‌دهند باعث نارضایتی کاربر و نشان‌دهنده ناهماهنگی UI با قوانین بک‌اند است.",
                evidence=alert_storms[:4],
            )
        )
        recs.append(
            Recommendation(
                id="REC-DYNAMIC-MENU",
                priority="high",
                area="UX Consistency",
                title_en="Render menu options dynamically from active backend constraints",
                title_fa="تولید پویا و هماهنگ دکمه‌های منو بر اساس قوانین واقعی بک‌اند",
                rationale_en="Hiding or clearly labeling disallowed options eliminates frustrating trial-and-error taps.",
                rationale_fa="حذف یا غیرفعال‌سازی گزینه‌های غیرمجاز از منو باعث می‌شود کاربر با آزمون و خطای تکراری و پیام‌های خطا مواجه نشود.",
                action_en="Drive keyboard generation from the same validation config (e.g. min/max duration, stock, user tier) that enforces callback rules.",
                action_fa="ساختار دکمه‌های کیبورد را مستقیماً از همان کانفیگ قوانین بک‌اند (مثل حداقل/حداکثر مدت مجاز یا سطح کاربر) تولید کنید.",
            )
        )


def _check_performance(
    performance: dict[str, Any],
    scores: dict[str, int],
    findings: list[Finding],
    recs: list[Recommendation],
) -> None:
    avg_ms = performance["avg_ms"]
    p95_ms = performance["p95_ms"]
    if p95_ms > 5000:
        scores["performance"] -= 35
        sev = "high"
    elif p95_ms > 2500 or avg_ms > 1800:
        scores["performance"] -= 18
        sev = "medium"
    else:
        return

    slow_evidence = [f"{s['action']} ({s['latency_ms']} ms)" for s in performance["slowest_actions"][:3]]
    findings.append(
        Finding(
            id="PERF-01",
            category="performance",
            severity=sev,
            title_en=f"High response latency (avg {avg_ms} ms, p95 {p95_ms} ms)",
            title_fa=f"تاخیر بالای پاسخ‌دهی (میانگین {avg_ms}ms، صدک ۹۵: {p95_ms}ms)",
            detail_en="Slow transitions feel unresponsive in Telegram and encourage users to double-tap buttons.",
            detail_fa="تاخیر زیاد در پاسخ‌گویی باعث می‌شود کاربر تصور کند بات هنگ کرده و دکمه‌ها را چند بار پشت سر هم بزند.",
            evidence=slow_evidence,
        )
    )
    recs.append(
        Recommendation(
            id="REC-PERF-CACHE",
            priority="high" if sev == "high" else "medium",
            area="Performance",
            title_en="Acknowledge callbacks immediately & cache static menu payloads",
            title_fa="پاسخ فوری به کالبک و کش کردن منوهای پرتکرار",
            rationale_en="Calling `answerCallbackQuery` immediately removes Telegram's loading spinner; caching Redis/in-memory menu data cuts round-trips dramatically.",
            rationale_fa="فراخوانی فوری `answerCallbackQuery` و ارسال اکشن `typing` حس سرعت را بالا می‌برد و کش کردن داده‌های ثابت در Redis/حافظه، تاخیر دیتابیس را حذف می‌کند.",
            action_en="Use async I/O + connection pooling, cache read-heavy menus (30-300s TTL), offload heavy jobs to a worker queue, and send immediate loading feedback.",
            action_fa="از Async I/O و Connection Pool استفاده کنید، منوهای خواندنی را کش کنید (TTL کوتاه)، کارهای سنگین را به صف پس‌زمینه (Worker Queue) ببرید و بلافاصله پیام «در حال پردازش...» یا `sendChatAction` بفرستید.",
        )
    )


def _check_reliability(
    profile: dict[str, Any],
    states: list[dict[str, Any]],
    transitions: list[dict[str, Any]],
    unknown_probe: dict[str, Any] | None,
    callback_timeouts: list[dict[str, Any]],
    scores: dict[str, int],
    findings: list[Finding],
    recs: list[Recommendation],
) -> None:
    registered_cmd_set = {
        (c.get("command") or "").strip().lower()
        for c in (profile.get("commands") or [])
        if c.get("command")
    } | {"/start"}
    no_resp = [
        t
        for t in transitions
        if t.get("effect") == "no_response"
        and (
            t.get("action_type") != "command"
            or (t.get("label") or "").strip().lower() in registered_cmd_set
        )
    ]
    errors = [t for t in transitions if t.get("effect") == "error"]

    if no_resp:
        scores["reliability"] -= min(30, len(no_resp) * 10)
        findings.append(
            Finding(
                id="REL-01",
                category="reliability",
                severity="high" if len(no_resp) >= 2 else "medium",
                title_en=f"{len(no_resp)} action(s) produced no response (silent/broken handlers)",
                title_fa=f"بی‌پاسخ ماندن {len(no_resp)} اکشن (دکمه یا دستور خراب / بدون هندلر)",
                detail_en="Buttons or commands that neither reply, edit, nor return a callback toast leave Telegram's spinner stuck.",
                detail_fa="دکمه‌ها یا دستوراتی که هیچ پاسخی (نه پیام جدید، نه ادیت و نه Toast کالبک) نمی‌دهند باعث چرخش طولانی لودینگ تلگرام و حس خرابی بات می‌شوند.",
                evidence=[
                    f"{t.get('from_state')}: {t.get('label')} ({t.get('callback_data') or t.get('action_type')})"
                    for t in no_resp[:6]
                ],
            )
        )
        recs.append(
            Recommendation(
                id="REC-FALLBACK-HANDLER",
                priority="high",
                area="Reliability",
                title_en="Add catch-all callback & command fallback handlers",
                title_fa="افزودن هندلر پیش‌فرض (Fallback) برای کالبک‌ها و دستورات ناشناخته",
                rationale_en="Unmatched callbacks from stale menus should gracefully inform the user instead of timing out silently.",
                rationale_fa="اگر کاربری روی دکمه پیام قدیمی یا منقضی کلیک کرد، بات باید فوراً پاسخ مناسب بدهد تا اسپینر تلگرام قفل نشود.",
                action_en="Always call `answerCallbackQuery` in a global middleware/fallback and refresh expired menus gracefully.",
                action_fa="یک Middleware سراسری بگذارید که همیشه `answerCallbackQuery` را پاسخ دهد و در صورت نامعتبر بودن وضعیت، پیام راهنما یا دکمه بازگشت به منو نمایش دهد.",
            )
        )

    if errors:
        scores["reliability"] -= min(30, len(errors) * 12)
        findings.append(
            Finding(
                id="REL-02",
                category="reliability",
                severity="high",
                title_en=f"{len(errors)} interaction error(s) observed during crawl",
                title_fa=f"بروز {len(errors)} خطا هنگام تعامل با ربات",
                detail_en="One or more clicks or commands triggered Telegram/RPC errors or timeouts.",
                detail_fa="در حین کلیک روی دکمه‌ها یا ارسال دستورات خطای RPC یا تایم‌اوت رخ داد.",
                evidence=[f"{t.get('label')}: {t.get('error')}" for t in errors[:5]],
            )
        )

    leaked_error_states = [
        s["state_id"] for s in states if _ERROR_LEAK_RE.search(s.get("sample_text") or "")
    ]
    if leaked_error_states:
        scores["reliability"] -= 25
        scores["security"] -= 15
        findings.append(
            Finding(
                id="REL-03",
                category="reliability",
                severity="high",
                title_en="Technical error details leaked in user-facing messages",
                title_fa="نشت پیام‌های خطای فنی (Traceback / Exception) به کاربر",
                detail_en="Raw exceptions or backend error text appeared directly in bot replies.",
                detail_fa="جزئیات خطاهای داخلی سرور یا کد مستقیماً در پاسخ به کاربر نمایش داده شده است که هم تجربه کاربری بدی دارد و هم اطلاعات معماری را لو می‌دهد.",
                evidence=leaked_error_states,
            )
        )

    if unknown_probe and not unknown_probe.get("responded"):
        scores["reliability"] -= 8
        findings.append(
            Finding(
                id="REL-04",
                category="reliability",
                severity="low",
                title_en="Unknown commands are silently ignored",
                title_fa="نادیده گرفتن بی‌صدای دستورات نامعتبر",
                detail_en="Sending an unrecognized command produced no fallback guidance.",
                detail_fa="ارسال یک دستور ناشناخته هیچ پیام راهنما یا خطای دوستانه‌ای برنگرداند.",
            )
        )

    if callback_timeouts:
        scores["reliability"] -= min(20, len(callback_timeouts) * 7)
        scores["ux"] -= min(15, len(callback_timeouts) * 5)
        findings.append(
            Finding(
                id="REL-05",
                category="reliability",
                severity="medium",
                title_en=f"{len(callback_timeouts)} inline button(s) timed out without answerCallbackQuery()",
                title_fa=f"عدم فراخوانی answerCallbackQuery در {len(callback_timeouts)} دکمه اینلاین (تایم‌اوت کالبک)",
                detail_en="The bot did not acknowledge the callback query, leaving a spinning clock/loader in the user's Telegram client.",
                detail_fa="ربات پس از کلیک روی دکمه، `answerCallbackQuery` را صدا نزده است؛ در نتیجه آیکون لودینگ روی دکمه کاربر گیر می‌کند.",
                evidence=[
                    f"{t.get('from_state')}: {t.get('label')} ({t.get('callback_data') or ''})"
                    for t in callback_timeouts[:6]
                ],
            )
        )
        if not any(rec.id == "REC-FALLBACK-HANDLER" for rec in recs):
            recs.append(
                Recommendation(
                    id="REC-ANSWER-CB",
                    priority="high",
                    area="UX & Reliability",
                    title_en="Call answerCallbackQuery() immediately at the start of every callback handler",
                    title_fa="فراخوانی فوری answerCallbackQuery در ابتدای هر هندلر کالبک",
                    rationale_en="Acknowledging callback queries immediately removes Telegram's loading animation and prevents BotResponseTimeoutError.",
                    rationale_fa="پاسخ فوری به CallbackQuery انیمیشن لودینگ تلگرام را متوقف می‌کند و حس سرعت و کیفیت ربات را به‌شدت افزایش می‌دهد.",
                    action_en="Add a middleware or decorator that always invokes `answerCallbackQuery` (with an optional short status toast) even when an exception occurs.",
                    action_fa="یک Middleware یا Decorator سراسری اضافه کنید که در همه شرایط (حتی هنگام خطا) `answerCallbackQuery` را فراخوانی کند.",
                )
            )


def _check_security_and_architecture(
    profile: dict[str, Any],
    callback_schema: dict[str, Any],
    http_urls: list[str],
    collects_personal_data: list[str],
    has_monetization: bool,
    webapps: list[dict[str, str]],
    states: list[dict[str, Any]],
    overcrowded: list[str],
    scores: dict[str, int],
    findings: list[Finding],
    recs: list[Recommendation],
) -> None:
    if callback_schema["near_64b_limit"]:
        scores["security"] -= 8
        findings.append(
            Finding(
                id="ARCH-01",
                category="architecture",
                severity="medium",
                title_en="Callback payloads approaching Telegram's 64-byte hard limit",
                title_fa="نزدیک بودن طول callback_data به سقف ۶۴ بایتی تلگرام",
                detail_en=f"Max observed callback payload is {callback_schema['max_bytes']} bytes (limit: 64 bytes).",
                detail_fa=f"بیشترین طول `callback_data` برابر {callback_schema['max_bytes']} بایت است (سقف تلگرام ۶۴ بایت است و با اضافه شدن پارامتر جدید باعث کرش می‌شود).",
                evidence=callback_schema["near_64b_limit"][:5],
            )
        )
        recs.append(
            Recommendation(
                id="REC-CB-COMPACT",
                priority="medium",
                area="Architecture",
                title_en="Compact callback_data using short action codes or server-side state tokens",
                title_fa="کوتاه‌سازی callback_data با کدهای فشرده یا کلید وضعیت سمت سرور",
                rationale_en="Keeping callbacks compact (e.g. `m:3:p2` or short Redis token) prevents `BUTTON_DATA_INVALID` crashes.",
                rationale_fa="کوتاه نگه داشتن `callback_data` یا ذخیره وضعیت در Redis با یک شناسه کوتاه، مانع خطای `BUTTON_DATA_INVALID` و تمیزتر شدن روتینگ می‌شود.",
                action_en="Adopt a typed compact callback factory (like aiogram CallbackData) or store complex payloads server-side keyed by an 8-char ID.",
                action_fa="از الگوی Typed CallbackData فشرده استفاده کنید یا پارامترهای طولانی را با کلید ۸ کاراکتری در Redis/دیتابیس ذخیره کنید.",
            )
        )

    if callback_schema["sensitive_hints"]:
        scores["security"] -= 15
        findings.append(
            Finding(
                id="SEC-01",
                category="security",
                severity="medium",
                title_en="Potentially sensitive fields visible in client callback_data",
                title_fa="وجود فیلدهای حساس (مثل قیمت/نقش/مبلغ) در callback_data",
                detail_en="Callback payloads contain keywords like price/amount/role/admin; ensure the server never trusts client-supplied callback values without re-verification.",
                detail_fa="در متن `callback_data` کلیدواژه‌هایی مثل price/amount/admin دیده شد. کاربران پیشرفته می‌توانند `callback_data` دلخواه ارسال کنند؛ بنابراین اعتبارسنجی باید کاملاً سمت سرور باشد.",
                evidence=callback_schema["sensitive_hints"][:5],
            )
        )
        recs.append(
            Recommendation(
                id="REC-SERVER-AUTHZ",
                priority="high",
                area="Security",
                title_en="Validate permissions and prices server-side on every callback",
                title_fa="اعتبارسنجی کامل دسترسی‌ها و قیمت‌ها در سمت سرور برای هر کالبک",
                rationale_en="Telegram clients can craft arbitrary callback_data strings; trusting price or role parameters in callbacks is a classic vulnerability.",
                rationale_fa="ارسال `callback_data` دست‌کاری‌شده در MTProto بسیار ساده است؛ هرگز مبلغ، تخفیف یا سطح دسترسی ادمین را از خود `callback_data` نخوانید.",
                action_en="Pass only opaque resource IDs in `callback_data` and recompute authorization, ownership, and pricing from your database on every request.",
                action_fa="در `callback_data` فقط شناسه آیتم را بفرستید و بررسی مالکیت، نقش کاربر و قیمت نهایی را همیشه از دیتابیس سمت سرور محاسبه کنید.",
            )
        )

    if callback_schema.get("user_id_embedded"):
        scores["security"] -= 10
        findings.append(
            Finding(
                id="SEC-05",
                category="security",
                severity="medium",
                title_en="Numeric Telegram user ID embedded inside client callback_data (IDOR review surface)",
                title_fa="قرار گرفتن آیدی عددی کاربر درون callback_data (ریسک بالقوه IDOR)",
                detail_en="Callback payloads embed a Telegram user ID. Never trust the user ID inside callback_data for ownership/authorization — always check `callback_query.from_user.id` server-side.",
                detail_fa="در `callback_data` آیدی عددی کاربر قرار داده شده است. اگر سرور به‌جای `from_user.id` به آیدی داخل `callback_data` اعتماد کند، آسیب‌پذیری IDOR ایجاد می‌شود.",
                evidence=callback_schema["user_id_embedded"][:5],
            )
        )
        if not any(rec.id == "REC-SERVER-AUTHZ" for rec in recs):
            recs.append(
                Recommendation(
                    id="REC-IDOR-CHECK",
                    priority="high",
                    area="Security",
                    title_en="Enforce ownership checks via callback_query.from_user.id, not callback_data",
                    title_fa="احراز مالکیت سرویس از روی from_user.id به‌جای آیدی داخل callback_data",
                    rationale_en="Embedding user_id in callback_data is redundant and risky if handlers read it without matching `from_user.id`.",
                    rationale_fa="درج `user_id` در کالبک غیرضروری است و در صورت عدم تطبیق با فرستنده واقعی پیام می‌تواند به دسترسی غیرمجاز به سرویس دیگران منجر شود.",
                    action_en="Remove user_id from callback payloads or strictly assert `cb_user_id == query.from_user.id` in middleware.",
                    action_fa="آیدی کاربر را از `callback_data` حذف کنید یا در Middleware به‌طور قطعی `cb_user_id == query.from_user.id` را بررسی کنید.",
                )
            )

    if http_urls:
        scores["security"] -= 12
        findings.append(
            Finding(
                id="SEC-02",
                category="security",
                severity="medium",
                title_en="Unencrypted HTTP links exposed in bot messages/buttons",
                title_fa="وجود لینک‌های غیرامن HTTP (بدون TLS) در پیام‌ها یا دکمه‌ها",
                detail_en="Some external links use plain `http://` instead of `https://`.",
                detail_fa="برخی لینک‌های خارجی به‌جای `https://` از `http://` استفاده می‌کنند.",
                evidence=http_urls[:5],
            )
        )

    if not profile.get("privacy_policy_url") and (collects_personal_data or has_monetization):
        scores["security"] -= 10
        findings.append(
            Finding(
                id="SEC-03",
                category="security",
                severity="low",
                title_en="No privacy policy URL set despite data/payment signals",
                title_fa="عدم ثبت لینک حریم خصوصی (Privacy Policy) با وجود دریافت اطلاعات یا پرداخت",
                detail_en="Telegram supports setting a native privacy policy URL in BotFather for bots collecting user data or payments.",
                detail_fa="بات نشانه‌هایی از دریافت اطلاعات کاربر یا پرداخت دارد اما لینک Privacy Policy در BotFather ثبت نشده است.",
            )
        )

    if profile.get("reads_all_group_messages") and profile.get("can_join_groups"):
        scores["security"] -= 5
        findings.append(
            Finding(
                id="SEC-04",
                category="security",
                severity="info",
                title_en="Group privacy mode is disabled (bot reads all group messages)",
                title_fa="غیرفعال بودن Group Privacy Mode (خواندن همه پیام‌های گروه)",
                detail_en="Unless the bot specifically moderates or analyzes group chats, enabling privacy mode reduces server load and improves user trust.",
                detail_fa="اگر بات برای مدیریت یا تحلیل گروه طراحی نشده، فعال کردن Privacy Mode هم بار سرور را کم می‌کند و هم اعتماد کاربران را بالا می‌برد.",
            )
        )

    # Mini App recommendation — never contradict `has_main_app=True`!
    if profile.get("has_main_app") and not webapps and overcrowded:
        recs.append(
            Recommendation(
                id="REC-LINK-MAIN-APP",
                priority="medium",
                area="Product & UX",
                title_en="Leverage the existing Main Mini App for dense interactive pickers",
                title_fa="استفاده از Main Mini App موجود برای فرم‌ها و انتخابگرهای شلوغ",
                rationale_en="BotInfo shows a Main Mini App is already enabled, yet complex multi-button pickers still run inside chat keyboards.",
                rationale_fa="در پروفایل بات Main Mini App فعال است، اما انتخابگرهای شلوغ (مثل انتخاب زمان) هنوز با دکمه‌های متعدد داخل چت پیاده شده‌اند.",
                action_en="Expose `web_app` inline buttons linking directly to the Main Mini App for dense forms/pickers.",
                action_fa="دکمه‌های `web_app` مستقیم به Mini App برای فرم‌ها و انتخابگرهای پیچیده اضافه کنید.",
            )
        )
    elif not profile.get("has_main_app") and not webapps and (len(states) >= 6 or overcrowded):
        recs.append(
            Recommendation(
                id="REC-MINI-APP",
                priority="low",
                area="Product & Modernization",
                title_en="Consider a Telegram Mini App for complex forms, catalogs, or dashboards",
                title_fa="به‌کارگیری Telegram Mini App برای فرم‌ها، کاتالوگ‌ها یا داشبوردهای پیچیده",
                rationale_en="Bots with large multi-step trees or catalogs can deliver a dramatically richer UX via an embedded WebApp while keeping lightweight commands in chat.",
                rationale_fa="برای ربات‌هایی با منوهای گسترده، فروشگاه یا داشبورد، انتقال بخش‌های پیچیده به Mini App تجربه کاربری را چند پله حرفه‌ای‌تر می‌کند.",
                action_en="Keep quick triggers in chat commands and offload search/filter/checkout views to a fast Mini App authenticated via `initData` HMAC.",
                action_fa="کارهای سریع را در چت نگه دارید و بخش‌های جستجو، فیلتر، تنظیمات پیشرفته یا سبد خرید را با Mini App (همراه با اعتبارسنجی `initData`) پیاده‌سازی کنید.",
            )
        )

    if not profile.get("inline_mode") and len(states) >= 4:
        recs.append(
            Recommendation(
                id="REC-INLINE-MODE",
                priority="low",
                area="Growth & Virality",
                title_en="Evaluate adding Inline Mode (@bot query) for shareable results",
                title_fa="بررسی افزودن قابلیت Inline Mode برای اشتراک‌گذاری سریع در چت‌های دیگر",
                rationale_en="Inline queries let users invoke and share your bot's outputs directly inside other chats, driving organic growth.",
                rationale_fa="حالت Inline به کاربران اجازه می‌دهد خروجی بات شما را مستقیماً داخل گروه‌ها و چت‌های دیگر بفرستند که باعث رشد ارگانیک بات می‌شود.",
                action_en="Enable `/setinline` in BotFather if your bot serves searchable items, downloads, or shareable cards.",
                action_fa="اگر بات شما محتوا، جستجو یا کارت قابل اشتراک تولید می‌کند، با فعال‌سازی `/setinline` قابلیت استفاده مستقیم در همه چت‌ها را اضافه کنید.",
            )
        )


def analyze_dossier(dossier: BotDossier | dict[str, Any]) -> AuditReport:
    """Run full modular offline reverse-engineering analysis and optimization scoring."""
    data = to_dict(dossier)
    target = data.get("target") or (data.get("profile") or {}).get("handle") or "unknown"
    profile = data.get("profile") or {}
    states = data.get("states") or []
    transitions = data.get("transitions") or []
    unknown_probe = data.get("unknown_command_probe")
    inline_probe = data.get("inline_probe")
    operator_user_id = data.get("operator_user_id")

    all_texts = [profile.get("about") or "", profile.get("description") or ""] + [
        s.get("sample_text") or "" for s in states
    ]
    all_buttons = [
        b
        for s in states
        for b in ((s.get("buttons") or []) + (s.get("secondary_buttons") or []))
    ]
    all_urls = sorted(
        {
            *(u for s in states for u in (s.get("urls") or [])),
            *(w["url"] for s in states for w in (s.get("webapps") or []) if w.get("url")),
            *(
                [profile["menu_button"]["url"]]
                if (profile.get("menu_button") or {}).get("url")
                else []
            ),
            *(
                [profile["privacy_policy_url"]]
                if profile.get("privacy_policy_url")
                else []
            ),
        }
    )
    ext_domains, tg_links, http_urls = _extract_domains(all_urls)

    kb_types = Counter(
        kt
        for s in states
        for kt in (s.get("keyboard_type"), s.get("secondary_keyboard_type"))
        if kt
    )
    button_kinds = Counter(b.get("kind") for b in all_buttons if b.get("kind"))
    media_kinds = sorted({mk for s in states for mk in (s.get("media_kinds") or [])})

    webapps: list[dict[str, str]] = []
    seen_wa: set[str] = set()
    if (profile.get("menu_button") or {}).get("type") == "web_app":
        url = profile["menu_button"].get("url") or ""
        if url:
            seen_wa.add(url)
            webapps.append(
                {
                    "source": "menu_button",
                    "text": profile["menu_button"].get("text", ""),
                    "url": url,
                }
            )
    for s in states:
        for w in s.get("webapps") or []:
            if w.get("url") and w["url"] not in seen_wa:
                seen_wa.add(w["url"])
                webapps.append({"source": s["state_id"], "text": w.get("text", ""), "url": w["url"]})

    forced_join_states = [s["state_id"] for s in states if s.get("forced_join_detected")]
    has_monetization = bool(
        button_kinds.get("buy")
        or "invoice" in media_kinds
        or any(
            t.get("skipped_reason")
            in ("native_payment_button", "matched_payment_keyword", "matched_commerce_keyword")
            for t in transitions
        )
        or _MONETIZATION_TEXT_RE.search("\n".join(all_texts))
    )
    collects_personal_data = [
        k for k in ("request_phone", "request_geo", "request_peer") if button_kinds.get(k)
    ]

    edited_count = sum(1 for t in transitions if t.get("effect") in ("edited", "edited_and_replied"))
    replied_click_count = sum(
        1
        for t in transitions
        if t.get("action_type") == "inline_click" and t.get("effect") == "replied"
    )
    toast_count = sum(
        1 for t in transitions if t.get("effect") in ("callback_toast", "callback_alert")
    )

    if webapps and (
        profile.get("has_main_app") or (profile.get("menu_button") or {}).get("type") == "web_app"
    ):
        ui_paradigm = "Mini App Hybrid (WebApp + Bot)"
    elif kb_types.get("inline", 0) > 0 and kb_types.get("reply", 0) > 0:
        ui_paradigm = "Hybrid (Reply + Inline Keyboards)"
    elif kb_types.get("inline", 0) > 0:
        ui_paradigm = (
            "Inline SPA (In-Place Edit Navigation)"
            if edited_count >= replied_click_count and edited_count > 0
            else "Inline Message-Based Navigation"
        )
    elif kb_types.get("reply", 0) > 0:
        ui_paradigm = "Classic Reply Keyboard Menu"
    else:
        ui_paradigm = "Command / Text-Driven Bot"

    callback_schema = _analyze_callbacks(states, operator_user_id=operator_user_id)
    performance = _analyze_performance(transitions)

    feature_inventory = {
        "display_name": profile.get("display_name") or target,
        "username": profile.get("username"),
        "monthly_active_users": profile.get("active_users"),
        "registered_commands": profile.get("commands") or [],
        "registered_command_count": len(profile.get("commands") or []),
        "ui_paradigm": ui_paradigm,
        "keyboard_distribution": dict(kb_types),
        "button_kinds": dict(button_kinds),
        "media_kinds": media_kinds,
        "languages_detected": _detect_languages(all_texts),
        "inline_mode": bool(profile.get("inline_mode")),
        "inline_probe_results": (inline_probe or {}).get("result_count") if inline_probe else None,
        "mini_apps": webapps,
        "has_main_app": bool(profile.get("has_main_app")),
        "business_enabled": bool(profile.get("business")),
        "external_domains": ext_domains,
        "telegram_links": tg_links,
        "forced_join_gate": bool(forced_join_states),
        "forced_join_states": forced_join_states,
        "monetization_signals": has_monetization,
        "personal_data_requests": collects_personal_data,
        "can_join_groups": profile.get("can_join_groups"),
        "reads_all_group_messages": profile.get("reads_all_group_messages"),
        "privacy_policy_url": profile.get("privacy_policy_url"),
    }

    has_persistent_reply_kb = kb_types.get("reply", 0) > 0
    max_depth = max((int(s.get("depth", 0)) for s in states), default=0)
    dead_ends = detect_true_dead_ends(
        states, transitions, has_persistent_reply_kb=has_persistent_reply_kb
    )
    overcrowded = [
        f"{s['state_id']} ({len(s.get('buttons') or [])} buttons)"
        for s in states
        if len(s.get("buttons") or []) > 12
    ]
    callback_timeouts = [t for t in transitions if t.get("callback_timed_out")]
    alert_storms = _detect_alert_storms(transitions)

    architecture_profile = {
        "ui_paradigm": ui_paradigm,
        "states_discovered": len(states),
        "transitions_recorded": len(transitions),
        "max_menu_depth": max_depth,
        "in_place_edits": edited_count,
        "new_message_clicks": replied_click_count,
        "callback_toasts": toast_count,
        "callback_timeouts": len(callback_timeouts),
        "dead_end_states": dead_ends,
        "overcrowded_screens": overcrowded,
        "alert_storm_screens": alert_storms,
        "uses_rich_formatting": any(bool(s.get("entities")) for s in states),
    }

    findings: list[Finding] = []
    recs: list[Recommendation] = []
    scores = {
        "discoverability": 100,
        "ux": 100,
        "performance": 100,
        "reliability": 100,
        "security": 100,
    }

    _check_discoverability(profile, transitions, scores, findings, recs)
    _check_ux(
        forced_join_states=forced_join_states,
        dead_ends=dead_ends,
        replied_click_count=replied_click_count,
        edited_count=edited_count,
        overcrowded=overcrowded,
        max_depth=max_depth,
        alert_storms=alert_storms,
        scores=scores,
        findings=findings,
        recs=recs,
    )
    _check_performance(performance, scores, findings, recs)
    _check_reliability(
        profile, states, transitions, unknown_probe, callback_timeouts, scores, findings, recs
    )
    _check_security_and_architecture(
        profile,
        callback_schema,
        http_urls,
        collects_personal_data,
        has_monetization,
        webapps,
        states,
        overcrowded,
        scores,
        findings,
        recs,
    )

    pillar_scores = {k: _clamp(v) for k, v in scores.items()}
    overall = int(
        round(
            pillar_scores["ux"] * 0.28
            + pillar_scores["reliability"] * 0.25
            + pillar_scores["performance"] * 0.20
            + pillar_scores["discoverability"] * 0.14
            + pillar_scores["security"] * 0.13
        )
    )

    priority_rank = {"high": 0, "medium": 1, "low": 2}
    recs.sort(key=lambda r: priority_rank.get(r.priority, 3))
    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: sev_rank.get(f.severity, 4))

    mermaid = generate_mermaid(data, dead_end_ids=dead_ends)

    return AuditReport(
        target=target,
        overall_score=overall,
        pillar_scores=pillar_scores,
        feature_inventory=feature_inventory,
        callback_schema=callback_schema,
        performance=performance,
        architecture_profile=architecture_profile,
        findings=findings,
        recommendations=recs,
        mermaid=mermaid,
    )
