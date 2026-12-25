"""Automated black-box Telegram bot crawler and state-machine mapper (v2).

Explores a target bot like a real user:
1. Extracts official Telegram `BotInfo` metadata (zero messages sent).
2. Probes `/start`, all registered BotFather commands, and speculative discovery
   commands (using a compact `probe_timeout` so unregistered commands never stall).
3. Explores interactive inline menus and reply keyboards with:
   - Inline-first dual-queue BFS so deep inline sub-menus (Depth 2-3) are explored
     instead of being starved by duplicate persistent Reply Keyboards.
   - Global Reply Keyboard deduplication (shared persistent reply buttons across
     `/start` and `/cancel` are never clicked twice).
   - Multi-hop ancestor path replay (`_ensure_inline_state`) enabling true Depth 2-3
     exploration even on single-message SPA bots that edit in-place.
   - Exact `callback_data` clicks, `noop` label filtering (`cb:nothing`), and
     `state_mutating` preference protection (never flips the user's bot language).
   - Partial dossier snapshot support (`build_dossier`) for graceful `Ctrl+C` saves.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import deque
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from .models import (
    BotDossier,
    BotProfile,
    CrawlConfig,
    StateNode,
    Transition,
)
from .safety import (
    detect_forced_join,
    evaluate_button,
    evaluate_command,
    is_back_button,
    is_cancel_button,
    is_pagination_button,
)
from .serializer import group_albums, serialize_message

_URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)
_DYNAMIC_NUM_RE = re.compile(r"\b\d{2,}\b|[۰-۹]{2,}")
_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b")
_WS_RE = re.compile(r"\s+")

_UNKNOWN_PROBE_COMMAND = "/tgprobe_noop_check_9x"


def normalize_text_for_fingerprint(text: str) -> str:
    """Strip volatile tokens (timestamps, IDs, counters) so dynamic screens match."""
    cleaned = _TIME_RE.sub("<TIME>", text or "")
    cleaned = _DYNAMIC_NUM_RE.sub("<N>", cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip().lower()
    return cleaned[:240]


def extract_keyboards_from_messages(
    messages: list[dict[str, Any]],
) -> tuple[
    str | None,
    list[dict[str, Any]],
    int | None,
    str | None,
    list[dict[str, Any]],
]:
    """Return `(primary_type, primary_btns, primary_msg_id, secondary_type, secondary_btns)`."""
    inline_entry: tuple[list[dict[str, Any]], int | None] | None = None
    reply_entry: tuple[list[dict[str, Any]], int | None] | None = None
    force_entry: tuple[list[dict[str, Any]], int | None] | None = None

    for msg in messages:
        kb = msg.get("buttons")
        if not kb:
            continue
        ktype = kb.get("type")
        btns = list(kb.get("buttons") or [])
        mid = msg.get("id")
        if ktype == "inline" and btns:
            inline_entry = (btns, mid)
        elif ktype == "reply" and btns:
            reply_entry = (btns, mid)
        elif ktype == "force_reply":
            force_entry = (btns, mid)

    if inline_entry and reply_entry:
        return "inline", inline_entry[0], inline_entry[1], "reply", reply_entry[0]
    if inline_entry:
        return "inline", inline_entry[0], inline_entry[1], None, []
    if reply_entry:
        return "reply", reply_entry[0], reply_entry[1], None, []
    if force_entry:
        return "force_reply", force_entry[0], force_entry[1], None, []
    return None, [], (messages[-1].get("id") if messages else None), None, []


def extract_buttons_from_messages(
    messages: list[dict[str, Any]],
) -> tuple[str | None, list[dict[str, Any]], int | None]:
    """Backwards-compatible helper returning primary `(keyboard_type, buttons, owner_msg_id)`."""
    ktype, btns, mid, _, _ = extract_keyboards_from_messages(messages)
    return ktype, btns, mid


def extract_urls_and_webapps(
    messages: list[dict[str, Any]],
) -> tuple[list[str], list[dict[str, str]]]:
    """Collect unique external URLs and Telegram Mini App (WebApp) entries."""
    urls: list[str] = []
    seen_urls: set[str] = set()
    webapps: list[dict[str, str]] = []
    seen_webapps: set[str] = set()

    def _add_url(u: str | None) -> None:
        if u and u not in seen_urls:
            seen_urls.add(u)
            urls.append(u)

    for msg in messages:
        for match in _URL_RE.findall(msg.get("text") or ""):
            _add_url(match.rstrip(".,;:!?"))
        for ent in msg.get("entities") or []:
            _add_url(ent.get("url"))
        kb = msg.get("buttons") or {}
        for btn in kb.get("buttons") or []:
            if btn.get("kind") == "web_app":
                url = btn.get("url") or ""
                if url and url not in seen_webapps:
                    seen_webapps.add(url)
                    webapps.append({"text": btn.get("text") or "", "url": url})
            elif btn.get("url"):
                _add_url(btn.get("url"))

    return urls, webapps


def fingerprint_messages(messages: list[dict[str, Any]]) -> str:
    """Compute a stable SHA-1 fingerprint representing a bot screen/state."""
    kb_type, buttons, _, sec_type, sec_buttons = extract_keyboards_from_messages(messages)
    combined_text = "\n".join(m.get("text") or "" for m in messages)
    norm_text = normalize_text_for_fingerprint(combined_text)
    media_kinds = sorted(
        {
            (m.get("media") or {}).get("kind", "")
            for m in messages
            if m.get("media")
        }
    )
    btn_sig = [
        (
            b.get("kind"),
            normalize_text_for_fingerprint(b.get("text") or ""),
            (b.get("callback_data") or "").split(":")[0] if b.get("callback_data") else "",
        )
        for b in (buttons + sec_buttons)
    ]
    raw = f"{kb_type}|{sec_type}|{media_kinds}|{btn_sig}|{norm_text[:160]}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def _reply_keyboard_signature(buttons: list[dict[str, Any]]) -> str:
    labels = tuple((b.get("text") or "").strip() for b in buttons)
    return hashlib.sha1("|".join(labels).encode("utf-8")).hexdigest()[:10]


def derive_state_title(trigger: str, messages: list[dict[str, Any]]) -> str:
    """Build a short, readable title for a discovered state node."""
    for msg in messages:
        first_line = (msg.get("text") or "").strip().splitlines()
        if first_line:
            line = _WS_RE.sub(" ", first_line[0]).strip()
            if line:
                return line[:48] + ("..." if len(line) > 48 else "")
    return trigger[:48]


def _button_click_kwargs(btn: dict[str, Any]) -> dict[str, Any]:
    """Build safest click arguments: prefer exact `callback_data` bytes over raw index."""
    cb_hex = btn.get("callback_data_hex")
    if cb_hex:
        try:
            return {
                "data": bytes.fromhex(cb_hex),
                "index": btn.get("index"),
                "text": btn.get("text"),
            }
        except ValueError:
            pass
    return {"index": btn.get("index"), "text": btn.get("text")}


class BotCrawler:
    """Bounded dual-queue BFS explorer that maps a live Telegram bot into a `BotDossier`."""

    def __init__(
        self,
        bot: Any,
        config: CrawlConfig | None = None,
        *,
        on_progress: Any = None,
    ):
        self.bot = bot
        self.cfg = config or CrawlConfig()
        self._on_progress = on_progress

        self._profile: BotProfile = BotProfile(handle="")
        self._operator_user_id: int | None = None
        self._started_at: float = 0.0
        self._target: str = ""

        self._states_by_fp: dict[str, StateNode] = {}
        self._states_by_id: dict[str, StateNode] = {}
        self._state_order: list[StateNode] = []
        self._state_live_msg: dict[str, int] = {}
        self._msg_current_fp: dict[int, str] = {}
        self._state_root_cmd: dict[str, str] = {}
        self._state_parent_edge: dict[str, tuple[str, dict[str, Any]]] = {}

        self._transitions: list[Transition] = []
        self._warnings: list[str] = []
        self._inline_probe: Any = None
        self._unknown_probe: dict[str, Any] | None = None

        self._actions_taken: int = 0
        self._explored_states: set[str] = set()
        self._explored_reply_labels: set[str] = set()
        self._explored_reply_kbs: set[str] = set()

    def _register_state(
        self,
        messages: list[dict[str, Any]],
        *,
        trigger: str,
        depth: int,
        latency_ms: int | None,
        root_cmd: str | None = None,
        parent_edge: tuple[str, dict[str, Any]] | None = None,
    ) -> tuple[StateNode, bool]:
        fp = fingerprint_messages(messages)
        kb_type, buttons, owner_msg_id, sec_type, sec_buttons = extract_keyboards_from_messages(
            messages
        )
        if owner_msg_id is not None:
            self._msg_current_fp[owner_msg_id] = fp

        if fp in self._states_by_fp:
            existing = self._states_by_fp[fp]
            existing.visit_count += 1
            if owner_msg_id is not None:
                self._state_live_msg[existing.state_id] = owner_msg_id
            if root_cmd and existing.state_id not in self._state_root_cmd:
                self._state_root_cmd[existing.state_id] = root_cmd
            if parent_edge and existing.state_id not in self._state_parent_edge:
                self._state_parent_edge[existing.state_id] = parent_edge
            return existing, False

        state_id = f"S{len(self._state_order)}"
        combined_text = "\n---\n".join(m.get("text") or "" for m in messages if m.get("text"))
        media_kinds = sorted(
            {
                (m.get("media") or {}).get("kind", "")
                for m in messages
                if m.get("media")
            }
        )
        all_entities = [e for m in messages for e in (m.get("entities") or [])]
        urls, webapps = extract_urls_and_webapps(messages)
        all_btns = buttons + sec_buttons

        node = StateNode(
            state_id=state_id,
            fingerprint=fp,
            title=derive_state_title(trigger, messages),
            trigger=trigger,
            depth=depth,
            message_ids=[int(m["id"]) for m in messages if "id" in m],
            sample_text=combined_text[:1200],
            keyboard_type=kb_type,
            buttons=buttons,
            secondary_keyboard_type=sec_type,
            secondary_buttons=sec_buttons,
            media_kinds=media_kinds,
            entities=all_entities[:40],
            urls=urls,
            webapps=webapps,
            has_back_button=any(is_back_button(b) for b in all_btns),
            forced_join_detected=detect_forced_join(combined_text, all_btns),
            explored=not bool(all_btns),
            latency_ms=latency_ms,
        )
        self._states_by_fp[fp] = node
        self._states_by_id[state_id] = node
        self._state_order.append(node)
        if owner_msg_id is not None:
            self._state_live_msg[state_id] = owner_msg_id
        if root_cmd:
            self._state_root_cmd[state_id] = root_cmd
        if parent_edge:
            self._state_parent_edge[state_id] = parent_edge
        return node, True

    def _progress(self, msg: str) -> None:
        if self._on_progress is not None:
            self._on_progress(f"[{self._actions_taken}/{self.cfg.max_actions}] {msg}")

    def _budget_remaining(self, *, reserve: int = 0) -> bool:
        return (self._actions_taken + reserve) < self.cfg.max_actions

    def _remaining_actions(self) -> int:
        return max(0, self.cfg.max_actions - self._actions_taken)

    async def _send_command(
        self,
        target: str,
        command: str,
        *,
        timeout: float | None = None,
    ) -> tuple[list[dict[str, Any]], int, str | None]:
        """Send a command/text message and return `(grouped_replies, latency_ms, error)`."""
        self._actions_taken += 1
        eff_timeout = self.cfg.reply_timeout if timeout is None else timeout
        try:
            _sent, raw_replies, latency_ms = await self.bot.send_and_collect(
                target,
                text=command,
                timeout=eff_timeout,
                quiet=self.cfg.quiet_window,
            )
            grouped = group_albums([serialize_message(m) for m in raw_replies])
            return grouped, latency_ms, None
        except Exception as exc:  # noqa: BLE001
            return [], 0, f"{type(exc).__name__}: {exc}"

    async def _click_inline_button(
        self, target: str, msg_id: int, btn: dict[str, Any], *, timeout: float | None = None
    ) -> Any:
        """Click an inline button via `click_and_observe` with exact `data` when available."""
        self._actions_taken += 1
        kwargs = _button_click_kwargs(btn)
        return await self.bot.click_and_observe(
            target,
            msg_id,
            index=kwargs.get("index"),
            text=kwargs.get("text"),
            data=kwargs.get("data"),
            timeout=timeout if timeout is not None else self.cfg.reply_timeout,
            quiet=self.cfg.quiet_window,
        )

    def _reconstruct_path(self, state_id: str) -> tuple[str | None, list[dict[str, Any]]]:
        """Walk ancestor edges back to a root command: returns `(root_cmd, [btn1, btn2, ...])`."""
        steps: list[dict[str, Any]] = []
        cur = state_id
        visited: set[str] = set()
        while cur not in visited:
            visited.add(cur)
            if cur in self._state_root_cmd:
                steps.reverse()
                return self._state_root_cmd[cur], steps
            edge = self._state_parent_edge.get(cur)
            if not edge:
                break
            parent_id, btn = edge
            steps.append(btn)
            cur = parent_id
        return None, []

    async def _recover_inline_state(
        self,
        target: str,
        parent_state: StateNode,
        mutated_msg_id: int,
        current_buttons: list[dict[str, Any]],
    ) -> int | None:
        """Attempt to restore `parent_state` after an in-place inline message edit.

        Strictly clicks navigation Back buttons (`is_back_button`), NEVER Cancel
        buttons (`is_cancel_button`), so active flows are not destroyed.
        """
        if not self._budget_remaining():
            return None

        # Strategy 1: click a real Back button on the edited message.
        for btn in current_buttons:
            if btn.get("kind") == "callback" and is_back_button(btn) and not is_cancel_button(btn):
                obs = await self._click_inline_button(
                    target, mutated_msg_id, btn, timeout=min(self.cfg.reply_timeout, 6.0)
                )
                if obs.edited_message:
                    new_fp = fingerprint_messages([obs.edited_message])
                    self._msg_current_fp[mutated_msg_id] = new_fp
                    if new_fp == parent_state.fingerprint:
                        self._state_live_msg[parent_state.state_id] = mutated_msg_id
                        return mutated_msg_id
                break

        # Strategy 2: if this state came directly from a root command, re-issue it.
        root_cmd = self._state_root_cmd.get(parent_state.state_id)
        if root_cmd and self._budget_remaining():
            replies, _lat, err = await self._send_command(target, root_cmd)
            if not err and replies:
                new_fp = fingerprint_messages(replies)
                _, _, new_msg_id = extract_buttons_from_messages(replies)
                if new_msg_id is not None:
                    self._msg_current_fp[new_msg_id] = new_fp
                if new_fp == parent_state.fingerprint and new_msg_id is not None:
                    self._state_live_msg[parent_state.state_id] = new_msg_id
                    return new_msg_id

        return None

    async def _ensure_inline_state(self, target: str, state: StateNode) -> int | None:
        """Ensure a live `msg_id` currently displays `state`, replaying depth-1/2+ paths if needed."""
        msg_id = self._state_live_msg.get(state.state_id)
        if msg_id is not None and self._msg_current_fp.get(msg_id) == state.fingerprint:
            return msg_id

        if not self._budget_remaining():
            return None

        # Fast path 1: `msg_id` currently displays `state`'s direct parent -> click 1 edge!
        parent_info = self._state_parent_edge.get(state.state_id)
        if parent_info and msg_id is not None:
            parent_id, edge_btn = parent_info
            parent_node = self._states_by_id.get(parent_id)
            if parent_node and self._msg_current_fp.get(msg_id) == parent_node.fingerprint:
                obs = await self._click_inline_button(
                    target, msg_id, edge_btn, timeout=min(self.cfg.reply_timeout, 6.0)
                )
                resulting: list[dict[str, Any]] = []
                if obs.edited_message:
                    resulting.append(obs.edited_message)
                if obs.replies:
                    resulting.extend(obs.replies)
                if resulting:
                    new_fp = fingerprint_messages(resulting)
                    _, _, new_mid = extract_buttons_from_messages(resulting)
                    effective_mid = new_mid if new_mid is not None else msg_id
                    self._msg_current_fp[effective_mid] = new_fp
                    if new_fp == state.fingerprint:
                        self._state_live_msg[state.state_id] = effective_mid
                        return effective_mid

        # Fast path 2: multi-hop replay from root command -> [btn1, btn2, ...] for Depth 2+!
        root_cmd, steps = self._reconstruct_path(state.state_id)
        needed = (1 if root_cmd else 0) + len(steps)
        if root_cmd and needed <= min(4, self._remaining_actions() - 1):
            replies, _lat, err = await self._send_command(target, root_cmd)
            if err or not replies:
                return None
            cur_fp = fingerprint_messages(replies)
            _, _, cur_mid = extract_buttons_from_messages(replies)
            if cur_mid is not None:
                self._msg_current_fp[cur_mid] = cur_fp
            if not steps:
                if cur_fp == state.fingerprint and cur_mid is not None:
                    self._state_live_msg[state.state_id] = cur_mid
                    return cur_mid
                return None

            for step_btn in steps:
                if cur_mid is None or not self._budget_remaining():
                    return None
                obs = await self._click_inline_button(
                    target, cur_mid, step_btn, timeout=min(self.cfg.reply_timeout, 6.0)
                )
                resulting = []
                if obs.edited_message:
                    resulting.append(obs.edited_message)
                if obs.replies:
                    resulting.extend(obs.replies)
                if not resulting:
                    return None
                cur_fp = fingerprint_messages(resulting)
                _, _, next_mid = extract_buttons_from_messages(resulting)
                cur_mid = next_mid if next_mid is not None else cur_mid
                self._msg_current_fp[cur_mid] = cur_fp

            if cur_fp == state.fingerprint and cur_mid is not None:
                self._state_live_msg[state.state_id] = cur_mid
                return cur_mid

        return None

    def _enqueue_state(
        self,
        node: StateNode,
        inline_queue: deque[StateNode],
        reply_queue: deque[StateNode],
    ) -> None:
        if node.depth >= self.cfg.max_depth:
            return
        if node.keyboard_type == "inline" and node.buttons:
            inline_queue.append(node)
        elif node.keyboard_type == "reply" and node.buttons:
            reply_queue.append(node)
        if node.secondary_keyboard_type == "reply" and node.secondary_buttons:
            reply_queue.append(node)

    async def _explore_reply_buttons(
        self,
        target: str,
        state: StateNode,
        buttons: list[dict[str, Any]],
        inline_queue: deque[StateNode],
        reply_queue: deque[StateNode],
    ) -> None:
        """Press unseen reply keyboard buttons globally deduplicated across persistent menus."""
        kb_sig = _reply_keyboard_signature(buttons)
        if kb_sig in self._explored_reply_kbs:
            state.explored = True
            return

        pagination_clicks = 0
        back_clicks = 0
        explored = 0
        probe_reserve = 1 if self.cfg.probe_unknown_command else 0

        for btn in buttons:
            if not self._budget_remaining(reserve=probe_reserve):
                self._warnings.append("Action budget reached during reply keyboard crawl.")
                break
            if explored >= self.cfg.max_buttons_per_state:
                break

            label = (btn.get("text") or "").strip()
            if not label or label in self._explored_reply_labels:
                continue

            verdict = evaluate_button(
                btn,
                allow_unsafe=self.cfg.allow_unsafe,
                allow_state_changes=self.cfg.allow_state_changes,
                safety_profile=self.cfg.safety_profile,
            )
            if verdict.category in ("passive", "noop"):
                continue
            if not verdict.allowed:
                self._explored_reply_labels.add(label)
                self._transitions.append(
                    Transition(
                        from_state=state.state_id,
                        to_state=None,
                        action_type="reply_button",
                        label=label,
                        effect="skipped",
                        skipped_reason=verdict.reason,
                    )
                )
                continue

            if is_pagination_button(btn):
                if pagination_clicks >= self.cfg.max_pagination_steps:
                    continue
                pagination_clicks += 1

            if is_back_button(btn):
                if back_clicks >= 1:
                    continue
                back_clicks += 1

            self._explored_reply_labels.add(label)
            explored += 1
            replies, latency_ms, err = await self._send_command(target, label)
            self._progress(f"{state.state_id} reply {label!r} -> {len(replies)} reply ({latency_ms}ms)")
            if err:
                self._transitions.append(
                    Transition(
                        from_state=state.state_id,
                        to_state=None,
                        action_type="reply_button",
                        label=label,
                        effect="error",
                        latency_ms=latency_ms,
                        error=err,
                    )
                )
                continue
            if not replies:
                self._transitions.append(
                    Transition(
                        from_state=state.state_id,
                        to_state=None,
                        action_type="reply_button",
                        label=label,
                        effect="no_response",
                        latency_ms=latency_ms,
                    )
                )
                continue
            child, is_new = self._register_state(
                replies,
                trigger=f"{state.state_id} -> {label}",
                depth=state.depth + 1,
                latency_ms=latency_ms,
            )
            self._transitions.append(
                Transition(
                    from_state=state.state_id,
                    to_state=child.state_id,
                    action_type="reply_button",
                    label=label,
                    effect="replied",
                    latency_ms=latency_ms,
                )
            )
            if is_new:
                self._enqueue_state(child, inline_queue, reply_queue)

        if self._budget_remaining(reserve=probe_reserve):
            self._explored_reply_kbs.add(kb_sig)
            state.explored = True

    def build_dossier(self, *, partial: bool = False) -> BotDossier:
        """Assemble the `BotDossier` from all data collected so far (supports partial Ctrl+C saves)."""
        all_urls = sorted({u for s in self._state_order for u in s.urls})
        all_webapps = {w["url"]: w for s in self._state_order for w in s.webapps}
        if self._profile.menu_button.get("type") == "web_app" and self._profile.menu_button.get("url"):
            all_webapps[self._profile.menu_button["url"]] = {
                "text": self._profile.menu_button.get("text", "Menu"),
                "url": self._profile.menu_button["url"],
            }
        all_callbacks = sorted(
            {
                b["callback_data"]
                for s in self._state_order
                for b in (s.buttons + s.secondary_buttons)
                if b.get("callback_data")
            }
        )
        warnings = list(self._warnings)
        if partial:
            warnings.append("Crawl interrupted early; dossier contains partial results.")

        stats = {
            "duration_seconds": round(time.monotonic() - self._started_at, 2) if self._started_at else 0.0,
            "partial": partial,
            "actions_taken": self._actions_taken,
            "action_budget": self.cfg.max_actions,
            "safety_profile": self.cfg.safety_profile,
            "states_discovered": len(self._state_order),
            "states_explored": sum(1 for s in self._state_order if s.explored),
            "max_depth_reached": max((s.depth for s in self._state_order), default=0),
            "transitions_recorded": len(self._transitions),
            "edited_transitions": sum(
                1 for t in self._transitions if t.effect in ("edited", "edited_and_replied")
            ),
            "replied_transitions": sum(
                1 for t in self._transitions if t.effect in ("replied", "edited_and_replied")
            ),
            "callback_toast_transitions": sum(
                1 for t in self._transitions if t.effect in ("callback_toast", "callback_alert")
            ),
            "callback_timeout_count": sum(1 for t in self._transitions if t.callback_timed_out),
            "no_response_count": sum(1 for t in self._transitions if t.effect == "no_response"),
            "skipped_unsafe_count": sum(1 for t in self._transitions if t.effect == "skipped"),
            "error_count": sum(1 for t in self._transitions if t.effect == "error"),
            "unique_callbacks": len(all_callbacks),
            "unique_urls": len(all_urls),
            "unique_webapps": len(all_webapps),
            "flood_waits": getattr(self.bot, "flood_waits_encountered", 0),
        }

        return BotDossier(
            schema_version="2.0",
            generated_at=datetime.now(timezone.utc).isoformat(),
            target=self._target,
            profile=self._profile,
            crawl_config=asdict(self.cfg),
            states=self._state_order,
            transitions=self._transitions,
            inline_probe=self._inline_probe,
            unknown_command_probe=self._unknown_probe,
            operator_user_id=self._operator_user_id,
            stats=stats,
            warnings=warnings,
        )

    async def crawl(self, target: str) -> BotDossier:
        """Execute full reconnaissance + smart dual-queue BFS crawl + behavioral probes."""
        self._started_at = time.monotonic()
        self._target = target

        # Phase 1: Zero-message BotInfo reconnaissance + operator ID lookup.
        self._profile = await self.bot.get_bot_profile(target)
        if callable(getattr(self.bot, "get_self_id", None)):
            self._operator_user_id = await self.bot.get_self_id()

        if not self._profile.is_bot:
            self._warnings.append(
                f"Target {target} does not have Telegram's `bot` flag set; crawling may be incomplete."
            )

        # Phase 2: Build initial command list (registered vs speculative probes).
        registered_cmds: list[str] = ["/start"]
        seen_cmds: set[str] = {"/start"}
        speculative_cmds: set[str] = set()

        if self.cfg.probe_commands:
            for cmd_info in self._profile.commands:
                c = cmd_info.command.strip().lower()
                if c and c not in seen_cmds:
                    seen_cmds.add(c)
                    registered_cmds.append(c)

            # Always test /help as a UX convention; only probe /settings when
            # BotInfo has NO registered commands (avoiding wasted timeouts).
            spec_candidates = ("/help",) if self._profile.commands else ("/help", "/settings")
            for std in spec_candidates:
                if std not in seen_cmds:
                    seen_cmds.add(std)
                    registered_cmds.append(std)
                    speculative_cmds.add(std)

        for extra in self.cfg.extra_commands:
            c = "/" + extra.strip().lstrip("/").lower()
            if c and c not in seen_cmds:
                seen_cmds.add(c)
                registered_cmds.append(c)

        inline_queue: deque[StateNode] = deque()
        reply_queue: deque[StateNode] = deque()

        for cmd in registered_cmds:
            if not self._budget_remaining():
                self._warnings.append("Action budget reached while probing commands.")
                break

            verdict = evaluate_command(
                cmd,
                allow_unsafe=self.cfg.allow_unsafe,
                safety_profile=self.cfg.safety_profile,
            )
            if not verdict.allowed:
                self._transitions.append(
                    Transition(
                        from_state="START",
                        to_state=None,
                        action_type="command",
                        label=cmd,
                        effect="skipped",
                        skipped_reason=verdict.reason,
                    )
                )
                continue

            cmd_timeout = (
                min(self.cfg.reply_timeout, self.cfg.probe_timeout)
                if cmd in speculative_cmds
                else self.cfg.reply_timeout
            )
            replies, latency_ms, err = await self._send_command(target, cmd, timeout=cmd_timeout)
            self._progress(f"cmd {cmd} -> {len(replies)} reply ({latency_ms}ms)")
            if err:
                self._transitions.append(
                    Transition(
                        from_state="START",
                        to_state=None,
                        action_type="command",
                        label=cmd,
                        effect="error",
                        latency_ms=latency_ms,
                        error=err,
                    )
                )
                continue

            if not replies:
                self._transitions.append(
                    Transition(
                        from_state="START",
                        to_state=None,
                        action_type="command",
                        label=cmd,
                        effect="no_response",
                        latency_ms=latency_ms,
                    )
                )
                continue

            node, is_new = self._register_state(
                replies,
                trigger=cmd,
                depth=0,
                latency_ms=latency_ms,
                root_cmd=cmd,
            )
            self._transitions.append(
                Transition(
                    from_state="START",
                    to_state=node.state_id,
                    action_type="command",
                    label=cmd,
                    effect="replied",
                    latency_ms=latency_ms,
                )
            )
            if is_new:
                self._enqueue_state(node, inline_queue, reply_queue)

        # Phase 3: Dual-queue bounded BFS (Inline menus first -> deep exploration,
        # then unseen Reply Keyboard buttons globally deduplicated).
        probe_reserve = 1 if self.cfg.probe_unknown_command else 0
        while (inline_queue or reply_queue) and self._budget_remaining(reserve=probe_reserve):
            if inline_queue:
                state = inline_queue.popleft()
                if state.state_id in self._explored_states:
                    continue
                self._explored_states.add(state.state_id)

                if state.depth >= self.cfg.max_depth or not self.cfg.crawl_inline_buttons:
                    continue

                active_msg_id = await self._ensure_inline_state(target, state)
                if active_msg_id is None:
                    continue

                pagination_clicks = 0
                back_clicks = 0
                cancel_clicks = 0
                explored_buttons = 0
                seen_cb_keys: set[str] = set()

                # Explore constructive buttons BEFORE Cancel/Back buttons so Cancel
                # does not destroy the message mid-loop before sibling clicks finish!
                ordered_buttons = sorted(
                    state.buttons,
                    key=lambda b: (
                        2 if is_cancel_button(b) else (1 if is_back_button(b) else 0),
                        b.get("index", 0),
                    ),
                )

                finished_all = True
                for btn in ordered_buttons:
                    if not self._budget_remaining(reserve=probe_reserve):
                        self._warnings.append("Action budget reached during inline menu crawl.")
                        finished_all = False
                        break
                    if explored_buttons >= self.cfg.max_buttons_per_state:
                        break

                    cb_key = btn.get("callback_data") or f"idx:{btn.get('index')}:{btn.get('text')}"
                    if cb_key in seen_cb_keys:
                        continue
                    seen_cb_keys.add(cb_key)

                    verdict = evaluate_button(
                        btn,
                        allow_unsafe=self.cfg.allow_unsafe,
                        allow_state_changes=self.cfg.allow_state_changes,
                        safety_profile=self.cfg.safety_profile,
                    )
                    if verdict.category in ("passive", "noop"):
                        continue
                    if not verdict.allowed:
                        self._transitions.append(
                            Transition(
                                from_state=state.state_id,
                                to_state=None,
                                action_type="inline_click",
                                label=btn.get("text") or "",
                                callback_data=btn.get("callback_data"),
                                effect="skipped",
                                skipped_reason=verdict.reason,
                            )
                        )
                        continue

                    if is_pagination_button(btn):
                        if pagination_clicks >= self.cfg.max_pagination_steps:
                            continue
                        pagination_clicks += 1

                    if is_back_button(btn):
                        if back_clicks >= 1:
                            continue
                        back_clicks += 1

                    if is_cancel_button(btn):
                        if cancel_clicks >= 1:
                            continue
                        cancel_clicks += 1

                    explored_buttons += 1
                    obs = await self._click_inline_button(target, active_msg_id, btn)
                    self._progress(
                        f"{state.state_id} click {btn.get('text')!r} -> {obs.effect} ({obs.latency_ms}ms)"
                    )
                    cb_dict = asdict(obs.callback_answer) if obs.callback_answer else None

                    resulting_msgs: list[dict[str, Any]] = []
                    if obs.edited_message:
                        resulting_msgs.append(obs.edited_message)
                    if obs.replies:
                        resulting_msgs.extend(obs.replies)

                    to_state_id: str | None = None
                    if resulting_msgs:
                        child, is_new = self._register_state(
                            resulting_msgs,
                            trigger=f"{state.state_id} -> {btn.get('text') or btn.get('callback_data')}",
                            depth=state.depth + 1,
                            latency_ms=obs.latency_ms,
                            parent_edge=(state.state_id, btn),
                        )
                        to_state_id = child.state_id
                        if obs.edited_message:
                            self._msg_current_fp[active_msg_id] = child.fingerprint
                        if is_new:
                            self._enqueue_state(child, inline_queue, reply_queue)

                    self._transitions.append(
                        Transition(
                            from_state=state.state_id,
                            to_state=to_state_id,
                            action_type="inline_click",
                            label=btn.get("text") or "",
                            callback_data=btn.get("callback_data"),
                            effect=obs.effect,
                            latency_ms=obs.latency_ms,
                            callback_answer=cb_dict,
                            callback_timed_out=bool(getattr(obs, "callback_timed_out", False)),
                            error=obs.error,
                        )
                    )

                    # Restore parent message if it was edited in-place and more buttons remain.
                    if (
                        obs.edited_message
                        and fingerprint_messages([obs.edited_message]) != state.fingerprint
                    ):
                        edited_buttons = (
                            (obs.edited_message.get("buttons") or {}).get("buttons")
                        ) or []
                        recovered_id = await self._recover_inline_state(
                            target, state, active_msg_id, edited_buttons
                        )
                        if recovered_id is None:
                            break
                        active_msg_id = recovered_id

                if finished_all:
                    state.explored = True
            else:
                state = reply_queue.popleft()
                if state.depth >= self.cfg.max_depth or not self.cfg.crawl_reply_buttons:
                    continue
                reply_btns = (
                    state.buttons
                    if state.keyboard_type == "reply"
                    else state.secondary_buttons
                )
                if reply_btns:
                    await self._explore_reply_buttons(
                        target, state, reply_btns, inline_queue, reply_queue
                    )

        # Phase 4: Behavioral probes (unknown command with short probe_timeout + inline mode).
        if self.cfg.probe_unknown_command and self._budget_remaining():
            replies, latency_ms, err = await self._send_command(
                target,
                _UNKNOWN_PROBE_COMMAND,
                timeout=min(self.cfg.reply_timeout, self.cfg.probe_timeout),
            )
            self._progress(f"probe unknown -> {len(replies)} reply ({latency_ms}ms)")
            self._unknown_probe = {
                "command": _UNKNOWN_PROBE_COMMAND,
                "responded": bool(replies),
                "latency_ms": latency_ms,
                "reply_preview": (replies[0].get("text") or "")[:240] if replies else "",
                "error": err,
            }

        if self.cfg.probe_inline and self._profile.inline_mode:
            self._inline_probe = await self.bot.probe_inline(target, "")

        return self.build_dossier(partial=False)
