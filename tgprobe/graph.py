"""Mermaid flowchart exporter for discovered Telegram bot state graphs."""

from __future__ import annotations

import re
from typing import Any

from .models import BotDossier, to_dict

_BAD_CHARS = re.compile(r'["`<>\\\[\]{}|#;]')
_WS = re.compile(r"\s+")


def _clean_label(text: str, max_len: int = 36) -> str:
    cleaned = _BAD_CHARS.sub(" ", text or "")
    cleaned = _WS.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned or "Screen"


def generate_mermaid(
    dossier: BotDossier | dict[str, Any],
    *,
    dead_end_ids: list[str] | None = None,
) -> str:
    """Render a `BotDossier` into a valid Mermaid `flowchart TD` diagram."""
    data = to_dict(dossier)
    profile = data.get("profile") or {}
    states = data.get("states") or []
    transitions = data.get("transitions") or []

    registered_cmds = {
        (c.get("command") or "").strip().lower()
        for c in (profile.get("commands") or [])
        if c.get("command")
    } | {"/start"}

    bot_title = _clean_label(
        profile.get("username") and f"@{profile['username']}" or data.get("target") or "Bot",
        30,
    )

    lines: list[str] = [
        "flowchart TD",
        f'    START(["User -> {bot_title}"])',
    ]

    state_ids: set[str] = set()
    forced_join_ids: list[str] = []
    computed_dead_ends: list[str] = []

    outgoing_real: set[str] = {
        t["from_state"]
        for t in transitions
        if t.get("to_state") and t.get("from_state") != "START"
    }

    for st in states:
        sid = st["state_id"]
        state_ids.add(sid)
        title = _clean_label(st.get("title") or st.get("trigger") or sid, 34)
        kb = st.get("keyboard_type")
        badge = f" [{kb}]" if kb else ""
        lines.append(f'    {sid}["{sid}: {title}{badge}"]')

        if st.get("forced_join_detected"):
            forced_join_ids.append(sid)
        elif (
            dead_end_ids is None
            and st.get("depth", 0) >= 1
            and not st.get("has_back_button")
            and kb != "reply"
            and sid not in outgoing_real
        ):
            computed_dead_ends.append(sid)

    final_dead_ends = (
        [sid for sid in dead_end_ids if sid in state_ids and sid not in forced_join_ids]
        if dead_end_ids is not None
        else computed_dead_ends
    )

    seen_edges: set[tuple[str, str, str]] = set()
    skipped_idx = 0
    broken_idx = 0

    for tr in transitions:
        src = tr.get("from_state") or "START"
        dst = tr.get("to_state")
        raw_label = tr.get("label") or tr.get("action_type") or "action"
        label = _clean_label(raw_label, 28)
        effect = tr.get("effect") or ""

        if src != "START" and src not in state_ids:
            continue

        if dst and dst in state_ids:
            suffix = ""
            if effect in ("edited", "edited_and_replied"):
                suffix = " (edit)"
            edge_key = (src, dst, f"{label}{suffix}")
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                lines.append(f'    {src} -->|"{label}{suffix}"| {dst}')
        elif effect in ("callback_toast", "callback_alert"):
            cb_msg = _clean_label((tr.get("callback_answer") or {}).get("message") or effect, 24)
            edge_key = (src, src, f"{label}: {cb_msg}")
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                lines.append(f'    {src} -.->|"{label} -> {cb_msg}"| {src}')
        elif effect == "skipped":
            skipped_idx += 1
            node_id = f"SAFE_{skipped_idx}"
            reason = _clean_label(tr.get("skipped_reason") or "safety guard", 24)
            lines.append(f'    {node_id}[/"Skipped: {reason}"/]')
            lines.append(f'    {src} -.->|"{label}"| {node_id}')
        elif effect in ("no_response", "error"):
            # Do not clutter graph with red ERR nodes for unregistered speculative probes.
            if (
                tr.get("action_type") == "command"
                and effect == "no_response"
                and raw_label.strip().lower() not in registered_cmds
            ):
                continue
            broken_idx += 1
            node_id = f"ERR_{broken_idx}"
            tag = "No reply" if effect == "no_response" else "Error"
            lines.append(f'    {node_id}["{tag}"]')
            lines.append(f'    {src} -.->|"{label}"| {node_id}')

    # Add WebApp / Mini App leaf nodes if discovered.
    webapps: list[tuple[str, str, str]] = []
    seen_wa: set[str] = set()
    menu_btn = profile.get("menu_button") or {}
    if menu_btn.get("type") == "web_app" and menu_btn.get("url"):
        seen_wa.add(menu_btn["url"])
        webapps.append(("START", menu_btn.get("text") or "Menu App", menu_btn["url"]))
    for st in states:
        for wa in st.get("webapps") or []:
            u = wa.get("url")
            if u and u not in seen_wa:
                seen_wa.add(u)
                webapps.append((st["state_id"], wa.get("text") or "Mini App", u))

    for idx, (src, label, _url) in enumerate(webapps, start=1):
        wa_id = f"WEBAPP_{idx}"
        clean_wa = _clean_label(label, 28)
        lines.append(f'    {wa_id}[["Mini App: {clean_wa}"]]')
        lines.append(f'    {src} -.->|"open web_app"| {wa_id}')

    if forced_join_ids:
        lines.append("    classDef gate fill:#fff3cd,stroke:#d39e00,color:#333")
        lines.append(f"    class {','.join(forced_join_ids)} gate")
    if final_dead_ends:
        lines.append("    classDef deadend fill:#fdecea,stroke:#d93025,color:#333")
        lines.append(f"    class {','.join(final_dead_ends)} deadend")

    return "\n".join(lines)
