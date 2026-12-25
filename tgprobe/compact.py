"""Token-efficient payload compactors optimized for LLM / AI-agent context windows.

Strips verbose forensic fields (UTF-16 entity tables, raw callback hex, null
defaults) while preserving every actionable detail an AI agent needs to drive
a live Telegram bot (`id`, `text`, button index/label/kind/callback/url, click
effect, callback toast/alert, timeout flags, and latency).
"""

from __future__ import annotations

from typing import Any


def compact_button(btn: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "i": btn.get("index"),
        "text": btn.get("text") or "",
        "kind": btn.get("kind") or "callback",
    }
    if btn.get("callback_data") is not None:
        out["cb"] = btn["callback_data"]
    if btn.get("url"):
        out["url"] = btn["url"]
    if btn.get("inline_query") is not None:
        out["inline_query"] = btn["inline_query"]
    if btn.get("copy_text"):
        out["copy_text"] = btn["copy_text"]
    if btn.get("requires_password"):
        out["requires_password"] = True
    return out


def compact_message(msg: dict[str, Any], *, max_text: int = 1200) -> dict[str, Any]:
    out: dict[str, Any] = {"id": msg.get("id")}
    text = msg.get("text") or ""
    if text:
        out["text"] = text if len(text) <= max_text else text[: max_text - 1] + "…"
    media = msg.get("media")
    if media:
        out["media"] = {k: v for k, v in media.items() if v is not None}
    kb = msg.get("buttons")
    if kb:
        out["kb"] = kb.get("type")
        btns = kb.get("buttons") or []
        if btns:
            out["buttons"] = [compact_button(b) for b in btns]
    if msg.get("album"):
        out["album_count"] = len(msg.get("album_items") or [])
    return out


def compact_click(obs: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "msg_id": obs.get("message_id"),
        "effect": obs.get("effect"),
        "latency_ms": obs.get("latency_ms"),
    }
    if obs.get("button_text"):
        out["button"] = obs["button_text"]
    cb = obs.get("callback_answer")
    if cb:
        if cb.get("message"):
            out["cb_alert" if cb.get("alert") else "cb_toast"] = cb["message"]
        if cb.get("url"):
            out["cb_url"] = cb["url"]
    if obs.get("callback_timed_out"):
        out["cb_timed_out"] = True
    if obs.get("edited_message"):
        out["edited"] = compact_message(obs["edited_message"])
    replies = obs.get("replies") or []
    if replies:
        out["replies"] = [compact_message(r) for r in replies]
    if obs.get("error"):
        out["error"] = obs["error"]
    return out


def compact_profile(profile: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "handle": profile.get("handle"),
        "id": profile.get("id"),
        "username": profile.get("username"),
        "name": profile.get("display_name"),
        "is_bot": profile.get("is_bot"),
    }
    if profile.get("active_users") is not None:
        out["mau"] = profile["active_users"]
    if profile.get("about"):
        out["about"] = profile["about"]
    if profile.get("description"):
        out["description"] = profile["description"]
    if profile.get("commands"):
        out["commands"] = [
            f"{c['command']} - {c['description']}" if c.get("description") else c["command"]
            for c in profile["commands"]
        ]
    if profile.get("menu_button"):
        out["menu_button"] = profile["menu_button"]
    flags = [
        name
        for name in (
            "inline_mode",
            "has_main_app",
            "business",
            "verified",
            "can_join_groups",
            "reads_all_group_messages",
        )
        if profile.get(name)
    ]
    out["flags"] = flags
    if profile.get("privacy_policy_url"):
        out["privacy_policy_url"] = profile["privacy_policy_url"]
    return out


def compact_audit(report: dict[str, Any]) -> dict[str, Any]:
    inv = report.get("feature_inventory") or {}
    cb = report.get("callback_schema") or {}
    perf = report.get("performance") or {}
    return {
        "target": report.get("target"),
        "score": report.get("overall_score"),
        "pillars": report.get("pillar_scores"),
        "ui_paradigm": inv.get("ui_paradigm"),
        "commands": inv.get("registered_command_count"),
        "callbacks": {
            "unique": cb.get("unique_count", 0),
            "format": cb.get("detected_format"),
            "max_bytes": cb.get("max_bytes", 0),
            "namespaces": cb.get("namespaces"),
        },
        "latency_ms": {
            "min": perf.get("min_ms", 0),
            "p50": perf.get("median_ms", 0),
            "p95": perf.get("p95_ms", 0),
            "max": perf.get("max_ms", 0),
        },
        "findings": [
            {
                "id": f.get("id"),
                "sev": f.get("severity"),
                "title": f.get("title_en"),
                **({"evidence": f["evidence"][:4]} if f.get("evidence") else {}),
            }
            for f in (report.get("findings") or [])
        ],
        "recommendations": [
            {
                "id": rec.get("id"),
                "prio": rec.get("priority"),
                "title": rec.get("title_en"),
                "action": rec.get("action_en"),
            }
            for rec in (report.get("recommendations") or [])
        ],
    }
