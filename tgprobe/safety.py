"""Safety guardrails and button/message classifiers for black-box bot crawling.

Protects the operator's Telegram account and avoids triggering unintended
payments, account deletions, persistent preference mutations (e.g. switching
bot language mid-crawl), or personal data sharing during automated crawls.
Supports both English and Persian (Farsi) UI labels and callback payloads, with
two safety profiles:
- `strict` (default): blocks both actual payments/destructive actions AND
  commerce/shop browsing triggers (`buy`, `خرید`, `شارژ`, `تمدید`).
- `explore`: allows opening read-only shop/tariff menus while STILL strictly
  blocking actual payment execution, gateways, wallet transfers/top-ups,
  native `buy` buttons, destructive actions, 2FA, and personal-data sharing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Button kinds that never need to be clicked (metadata is already visible).
PASSIVE_BUTTON_KINDS = frozenset(
    {
        "url",
        "web_app",
        "simple_web_app",
        "copy",
        "switch_inline",
        "user_profile",
        "disabled",
        "game",
        "url_auth",
    }
)

# Button kinds that expose personal data or initiate payment natively.
PAYMENT_BUTTON_KINDS = frozenset({"buy"})
PERSONAL_DATA_BUTTON_KINDS = frozenset(
    {"request_phone", "request_geo", "request_poll", "request_peer"}
)

# Callback payloads representing non-interactive decorative headers/labels.
_NOOP_CALLBACKS = frozenset(
    {"nothing", "noop", "no_op", "none", "null", "ignore", "empty", "disabled", "-", "0"}
)

# Hard payment execution patterns blocked in BOTH `strict` and `explore`.
_HARD_PAYMENT_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:pay|checkout|deposit|withdraw|donate|tip|top[\s_-]?up|transfer|invoice|stars|confirm[\s_-]?(?:pay|purchase|order)|wallet[\s_-]?pay|relive)\b"
    r"|پرداخت|واریز|برداشت|افزایش\s*موجودی|انتقال\s*(?:وجه|موجودی)|شارژ\s*حساب|شارژ\s*کیف|تسویه|درگاه\s*بانکی|کارت\s*به\s*کارت|تایید\s*(?:خرید|پرداخت|سفارش)|کسر\s*از\s*کیف"
    r")",
    re.IGNORECASE,
)

# Soft commerce/catalog patterns blocked in `strict`, allowed in `explore`.
_SOFT_COMMERCE_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:buy|purchase|charge|renew)\b"
    r"|خرید|شارژ|تمدید|بازگردانی"
    r")",
    re.IGNORECASE,
)

_DESTRUCTIVE_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:delete|remove|erase|destroy|wipe|purge|reset|revoke|deactivate|logout|log[\s_-]?out|sign[\s_-]?out|unsubscribe|terminate|close[\s_-]?account|ban|block)\b"
    r"|حذف|پاک\s*کردن|خروج\s*از\s*حساب|لغو\s*اشتراک|مسدود|ریست|دیلیت|غیرفعال\s*سازی|باطل\s*کردن"
    r")",
    re.IGNORECASE,
)

# Account-mutating preference toggles (e.g. changing bot language mid-crawl).
# Deliberately matches specific language-choice buttons, NOT the menu opener
# ("تغییر زبان 🌐" / "Change language 🌐") so the language menu itself IS visited!
_STATE_MUTATING_CB_RE = re.compile(
    r"^(?:lang|language|locale|set[_-]?lang)[:_/-][a-z]{2,5}$",
    re.IGNORECASE,
)
_STATE_MUTATING_TEXT_RE = re.compile(
    r"(?:"
    r"^\s*(?:english|russian|arabic|turkish|persian|farsi|deutsch|français|español|中文|فارسی|العربية|русский|türkçe)\b"
    r"|(?:🇬🇧|🇺🇸|🇷🇺|🇸🇦|🇹🇷|🇫🇷|🇩🇪|🇪🇸|🇨🇳|🇮🇷)"
    r")",
    re.IGNORECASE,
)

# Strictly navigation Back/Home buttons (NEVER includes Cancel/Abort!).
_BACK_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:back|return|main[\s_-]?menu|home)\b"
    r"|بازگشت|برگشت|منوی?\s*اصلی|صفحه\s*اصلی|خانه"
    r"|🔙|⬅️|↩️|↩|🏠"
    r")",
    re.IGNORECASE,
)

# Separate Cancel/Close patterns (destroys active wizard/flow).
_CANCEL_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:cancel|close|abort|exit|negate)\b"
    r"|انصراف|لغو|بستن"
    r"|✖️|❌"
    r")",
    re.IGNORECASE,
)

_PAGINATION_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:next|prev|previous|page|more)\b"
    r"|بعدی|قبلی|صفحه|بیشتر"
    r"|»|«|▶|◀|⏩|⏪|➡️|⬅"
    r"|\b\d+\s*/\s*\d+\b"
    r"|[۰-۹]+\s*/\s*[۰-۹]+"
    r")",
    re.IGNORECASE,
)

_FORCED_JOIN_PATTERNS = re.compile(
    r"(?:"
    r"join\s+(?:our|the|this)?\s*(?:channel|group|sponsor)"
    r"|must\s+join|subscribe\s+to\s+(?:our|the)?\s*channel|verify\s+(?:membership|join)"
    r"|عضو\s*(?:شوید|بشوید|نشده|کانال)|عضویت\s*اجباری|جوین\s*(?:شوید|بشوید|اجباری)|تایید\s*عضویت|بررسی\s*عضویت"
    r")",
    re.IGNORECASE,
)

_UNSAFE_COMMANDS = frozenset(
    {
        "/delete",
        "/deleteaccount",
        "/logout",
        "/reset",
        "/pay",
        "/buy",
        "/withdraw",
        "/unsubscribe",
        "/deactivate",
    }
)


@dataclass(frozen=True)
class SafetyVerdict:
    """Decision on whether an automated crawler may trigger a button or command."""

    allowed: bool
    category: str  # clickable | passive | noop | payment | destructive | personal_data | state_mutating
    reason: str | None = None


def is_noop_button(button: dict[str, Any]) -> bool:
    """Detect decorative/non-interactive label buttons (e.g. `callback_data='nothing'`)."""
    cb = (button.get("callback_data") or "").strip().lower()
    return bool(cb and cb in _NOOP_CALLBACKS)


def is_state_mutating_button(button: dict[str, Any]) -> bool:
    """Detect buttons that permanently mutate account preferences (e.g. language switcher)."""
    kind = (button.get("kind") or "").lower()
    if kind != "callback":
        return False
    text = (button.get("text") or "").strip()
    cb = (button.get("callback_data") or "").strip()
    # Don't block menu-opener labels like "تغییر زبان 🌐" or "Change language".
    if re.search(r"(?:change\s+lang|تغییر\s*زبان|انتخاب\s*زبان)", text, re.I):
        return False
    if _STATE_MUTATING_CB_RE.match(cb):
        return True
    if _STATE_MUTATING_TEXT_RE.search(text) and len(text) <= 24:
        return True
    return False


def evaluate_button(
    button: dict[str, Any],
    *,
    allow_unsafe: bool = False,
    allow_state_changes: bool = False,
    safety_profile: str = "strict",
    block_payments: bool = True,
    block_destructive: bool = True,
    block_personal_data: bool = True,
) -> SafetyVerdict:
    """Inspect a serialized button dict and decide if the crawler should click it."""
    kind = (button.get("kind") or "").lower()
    text = (button.get("text") or "").strip()
    cb_data = (button.get("callback_data") or "").strip()
    combined = f"{text} {cb_data}".strip()
    profile = (safety_profile or "strict").lower()

    if kind in PASSIVE_BUTTON_KINDS:
        return SafetyVerdict(allowed=False, category="passive", reason=f"passive_button:{kind}")

    if is_noop_button(button):
        return SafetyVerdict(allowed=False, category="noop", reason=f"noop_button:{cb_data}")

    if kind in PAYMENT_BUTTON_KINDS:
        if not allow_unsafe and block_payments:
            return SafetyVerdict(allowed=False, category="payment", reason="native_payment_button")

    if kind in PERSONAL_DATA_BUTTON_KINDS:
        if not allow_unsafe and block_personal_data:
            return SafetyVerdict(
                allowed=False,
                category="personal_data",
                reason=f"personal_data_button:{kind}",
            )

    if button.get("requires_password") and not allow_unsafe:
        return SafetyVerdict(
            allowed=False,
            category="personal_data",
            reason="requires_2fa_password",
        )

    if not allow_unsafe:
        if block_payments and _HARD_PAYMENT_PATTERNS.search(combined):
            return SafetyVerdict(
                allowed=False,
                category="payment",
                reason="matched_payment_keyword",
            )
        if block_payments and profile == "strict" and _SOFT_COMMERCE_PATTERNS.search(combined):
            return SafetyVerdict(
                allowed=False,
                category="payment",
                reason="matched_commerce_keyword",
            )
        if block_destructive and _DESTRUCTIVE_PATTERNS.search(combined):
            return SafetyVerdict(
                allowed=False,
                category="destructive",
                reason="matched_destructive_keyword",
            )

    if not allow_unsafe and not allow_state_changes and is_state_mutating_button(button):
        return SafetyVerdict(
            allowed=False,
            category="state_mutating",
            reason="state_mutating_preference",
        )

    return SafetyVerdict(allowed=True, category="clickable")


def evaluate_command(
    command: str, *, allow_unsafe: bool = False, safety_profile: str = "strict"
) -> SafetyVerdict:
    """Check whether sending a slash command is safe during automated exploration."""
    normalized = "/" + command.strip().lstrip("/").split()[0].lower()
    profile = (safety_profile or "strict").lower()
    if allow_unsafe:
        return SafetyVerdict(allowed=True, category="clickable")
    if normalized in _UNSAFE_COMMANDS:
        return SafetyVerdict(
            allowed=False,
            category="destructive",
            reason=f"unsafe_command:{normalized}",
        )
    if _HARD_PAYMENT_PATTERNS.search(normalized):
        return SafetyVerdict(
            allowed=False,
            category="payment",
            reason="matched_payment_command",
        )
    if profile == "strict" and _SOFT_COMMERCE_PATTERNS.search(normalized):
        return SafetyVerdict(
            allowed=False,
            category="payment",
            reason="matched_commerce_command",
        )
    if _DESTRUCTIVE_PATTERNS.search(normalized):
        return SafetyVerdict(
            allowed=False,
            category="destructive",
            reason="matched_destructive_command",
        )
    return SafetyVerdict(allowed=True, category="clickable")


def is_back_button(button: dict[str, Any]) -> bool:
    """Detect Back / Main Menu navigation buttons (excludes destructive Cancel/Abort)."""
    text = (button.get("text") or "").strip()
    cb = (button.get("callback_data") or "").strip()
    if is_cancel_button(button) and not _BACK_PATTERNS.search(text):
        return False
    return bool(
        _BACK_PATTERNS.search(text)
        or re.search(r"(?:^|[:_/-])(back|home|main)(?:$|[:_/-])", cb, re.I)
    )


def is_cancel_button(button: dict[str, Any]) -> bool:
    """Detect Cancel / Close / Abort buttons that terminate an active flow."""
    text = (button.get("text") or "").strip()
    cb = (button.get("callback_data") or "").strip()
    return bool(
        _CANCEL_PATTERNS.search(text)
        or re.search(r"(?:^|[:_/-])(cancel|abort|negate|close)(?:$|[:_/-])", cb, re.I)
    )


def is_pagination_button(button: dict[str, Any]) -> bool:
    """Detect pagination buttons (Next, Prev, 1/10, بعدی, قبلی, etc.)."""
    text = (button.get("text") or "").strip()
    cb = (button.get("callback_data") or "").strip()
    return bool(
        _PAGINATION_PATTERNS.search(text)
        or re.search(r"(?:^|[:_/-])(page|pg|next|prev)(?:$|[:_/-])", cb, re.I)
    )


def detect_forced_join(text: str, buttons: list[dict[str, Any]]) -> bool:
    """Heuristic check for forced channel-join / subscription gates."""
    if _FORCED_JOIN_PATTERNS.search(text or ""):
        return True
    has_tg_channel_url = any(
        b.get("kind") == "url" and "t.me/" in (b.get("url") or "").lower()
        for b in buttons
    )
    has_verify_btn = any(
        re.search(r"(?:joined|verify|check|عضو\s*شدم|تایید|بررسی)", b.get("text") or "", re.I)
        for b in buttons
    )
    return has_tg_channel_url and has_verify_btn
