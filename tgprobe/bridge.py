"""Persistent stateful runtime and JSONL agent bridge for AI-driven bot testing.

`AgentRuntime` keeps a single Telethon `SessionBot` connection warm across an
entire AI agent session so interactive exploration (`tg_recon` -> `tg_send` ->
`tg_click` -> `tg_test`) executes with minimal latency while enforcing built-in
account safety guardrails (blocking payments, deletions, personal-data shares,
and accidental language mutations) and optional PII redaction.

`run_jsonl_bridge()` exposes `AgentRuntime` over newline-delimited JSON on
stdin/stdout (`tgprobe bridge`), making it trivial for custom Python, Node.js,
Go, LangGraph, or ADK agents to drive live Telegram bots.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Callable

from .analyzer import analyze_dossier
from .client import SessionBot
from .compact import compact_audit, compact_click, compact_message, compact_profile
from .config import Config
from .crawler import BotCrawler
from .diff import diff_dossiers
from .models import CrawlConfig, to_dict
from .reporter import redact_payload
from .safety import evaluate_button, evaluate_command
from .scenario import run_scenario
from .serializer import group_albums, serialize_message

# Canonical operation aliases accepted by both JSONL bridge and MCP server.
_OP_ALIASES = {
    "status": "tg_status",
    "recon": "tg_recon",
    "send": "tg_send",
    "click": "tg_click",
    "peek": "tg_peek",
    "inline": "tg_inline",
    "dialogs": "tg_dialogs",
    "audit": "tg_audit",
    "test": "tg_test",
    "diff": "tg_diff",
}


class AgentRuntime:
    """Stateful, safety-sandboxed Telegram bot session shared by MCP and JSONL bridge."""

    def __init__(
        self,
        cfg: Config,
        *,
        safety_profile: str = "strict",
        allow_state_changes: bool = False,
        allow_unsafe: bool = False,
        redact: bool = True,
        compact: bool = True,
        bot_factory: Callable[[Config], Any] | None = None,
    ):
        self.cfg = cfg
        self.safety_profile = safety_profile
        self.allow_state_changes = allow_state_changes
        self.allow_unsafe = allow_unsafe
        self.redact = redact
        self.compact = compact
        self._bot_factory = bot_factory or (lambda c: SessionBot(c))
        self._bot: Any = None
        self._operator_id: int | None = None

    async def _ensure_bot(self) -> Any:
        if self._bot is None:
            bot = self._bot_factory(self.cfg)
            if callable(getattr(bot, "connect", None)):
                await bot.connect()
            self._bot = bot
            if callable(getattr(bot, "get_self_id", None)):
                self._operator_id = await bot.get_self_id()
        return self._bot

    async def close(self) -> None:
        if self._bot is not None:
            client = getattr(self._bot, "client", None)
            if client is not None and callable(getattr(client, "disconnect", None)):
                await client.disconnect()
            elif callable(getattr(self._bot, "disconnect", None)):
                await self._bot.disconnect()
            self._bot = None

    def _finalize(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.redact:
            return redact_payload(payload, operator_user_id=self._operator_id)
        return payload

    async def _inspect_click_safety(
        self,
        bot: Any,
        handle: str,
        msg_id: int,
        *,
        index: int | None,
        text: str | None,
        data: str | None,
    ) -> dict[str, Any] | None:
        """Fetch target button metadata before clicking so the AI cannot bypass guardrails."""
        target_btn: dict[str, Any] | None = None
        try:
            peer = await bot.peer(handle)
            raw_msg = await bot.client.get_messages(peer, ids=msg_id)
            if raw_msg is not None:
                ser = serialize_message(raw_msg)
                for b in ((ser.get("buttons") or {}).get("buttons")) or []:
                    if data is not None and b.get("callback_data") == data:
                        target_btn = b
                        break
                    if text is not None and b.get("text") == text:
                        target_btn = b
                        break
                    if index is not None and b.get("index") == index:
                        target_btn = b
                        break
        except Exception:  # noqa: BLE001 - fall back to caller arguments
            target_btn = None

        if target_btn is None:
            target_btn = {
                "text": text or "",
                "kind": "callback",
                "callback_data": data or "",
            }

        verdict = evaluate_button(
            target_btn,
            allow_unsafe=self.allow_unsafe,
            allow_state_changes=self.allow_state_changes,
            safety_profile=self.safety_profile,
        )
        if not verdict.allowed and verdict.category not in ("passive", "noop"):
            return {
                "ok": False,
                "blocked": True,
                "category": verdict.category,
                "reason": verdict.reason,
                "button": target_btn.get("text") or target_btn.get("callback_data"),
                "hint": (
                    "Blocked by tgprobe AI safety sandbox. Pass --safety-profile explore, "
                    "--allow-state-changes, or --allow-unsafe when starting the server if intended."
                ),
            }
        return None

    async def dispatch(self, op: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute one named tool/operation and return a JSON-serializable result dict."""
        name = _OP_ALIASES.get(op.strip().lower(), op.strip().lower())
        params = dict(args or {})
        use_compact = bool(params.get("compact", self.compact))

        if name == "ping":
            return {"ok": True, "pong": True, "connected": self._bot is not None}

        if name == "tg_status":
            bot = await self._ensure_bot()
            uid = self._operator_id
            return self._finalize(
                {
                    "ok": True,
                    "connected": True,
                    "session_name": self.cfg.session_name,
                    "operator_user_id": uid,
                    "safety_profile": self.safety_profile,
                    "redact": self.redact,
                    "proxy": self.cfg.proxy_label or None,
                }
            )

        if name == "tg_recon":
            handle = str(params.get("bot") or "").strip()
            if not handle:
                return {"ok": False, "error": "missing required parameter: bot"}
            bot = await self._ensure_bot()
            profile = to_dict(await bot.get_bot_profile(handle))
            return self._finalize(
                {
                    "ok": True,
                    "profile": compact_profile(profile) if use_compact else profile,
                }
            )

        if name == "tg_send":
            handle = str(params.get("bot") or "").strip()
            text = params.get("text")
            file_path = params.get("file")
            if not handle:
                return {"ok": False, "error": "missing required parameter: bot"}
            if not text and not file_path:
                return {"ok": False, "error": "provide 'text' and/or 'file'"}

            if text and str(text).strip().startswith("/"):
                verdict = evaluate_command(
                    str(text),
                    allow_unsafe=self.allow_unsafe,
                    safety_profile=self.safety_profile,
                )
                if not verdict.allowed:
                    return {
                        "ok": False,
                        "blocked": True,
                        "category": verdict.category,
                        "reason": verdict.reason,
                        "command": text,
                    }

            bot = await self._ensure_bot()
            timeout = float(params.get("timeout", 12.0))
            quiet = float(params.get("quiet", 1.1))
            sent, raw_replies, latency_ms = await bot.send_and_collect(
                handle, text=text, file=file_path, timeout=timeout, quiet=quiet
            )
            grouped = group_albums([serialize_message(m) for m in raw_replies])
            return self._finalize(
                {
                    "ok": True,
                    "bot": handle,
                    "sent_id": getattr(sent, "id", None),
                    "latency_ms": latency_ms,
                    "replies": [compact_message(m) for m in grouped] if use_compact else grouped,
                }
            )

        if name == "tg_click":
            handle = str(params.get("bot") or "").strip()
            if not handle or params.get("msg_id") is None:
                return {"ok": False, "error": "missing required parameters: bot and msg_id"}
            msg_id = int(params["msg_id"])
            index = int(params["index"]) if params.get("index") is not None else None
            text = str(params["text"]) if params.get("text") is not None else None
            data_str = str(params["data"]) if params.get("data") is not None else None
            if index is None and text is None and data_str is None:
                return {"ok": False, "error": "provide one of: index, text, or data"}

            bot = await self._ensure_bot()
            blocked = await self._inspect_click_safety(
                bot, handle, msg_id, index=index, text=text, data=data_str
            )
            if blocked is not None:
                return self._finalize(blocked)

            obs = await bot.click_and_observe(
                handle,
                msg_id,
                index=index,
                text=text,
                data=data_str.encode("utf-8") if data_str is not None else None,
                timeout=float(params.get("timeout", 10.0)),
                quiet=float(params.get("quiet", 1.1)),
            )
            obs_dict = to_dict(obs)
            return self._finalize(
                {
                    "ok": obs_dict.get("effect") != "error",
                    **(compact_click(obs_dict) if use_compact else obs_dict),
                }
            )

        if name == "tg_peek":
            handle = str(params.get("bot") or "").strip()
            if not handle:
                return {"ok": False, "error": "missing required parameter: bot"}
            limit = min(50, max(1, int(params.get("limit", 5))))
            bot = await self._ensure_bot()
            raw_msgs = await bot.peek(handle, limit=limit)
            grouped = group_albums([serialize_message(m) for m in raw_msgs])
            return self._finalize(
                {
                    "ok": True,
                    "bot": handle,
                    "count": len(grouped),
                    "messages": [compact_message(m) for m in grouped] if use_compact else grouped,
                }
            )

        if name == "tg_inline":
            handle = str(params.get("bot") or "").strip()
            if not handle:
                return {"ok": False, "error": "missing required parameter: bot"}
            bot = await self._ensure_bot()
            res = to_dict(await bot.probe_inline(handle, str(params.get("query") or "")))
            return self._finalize({"ok": bool(res.get("supported")), "inline": res})

        if name == "tg_dialogs":
            bot = await self._ensure_bot()
            bots_only = bool(params.get("bots_only", True))
            limit = min(200, max(1, int(params.get("limit", 50))))
            items = await bot.dialogs(bots_only=bots_only, limit=limit)
            return self._finalize({"ok": True, "count": len(items), "dialogs": items})

        if name == "tg_audit":
            handle = str(params.get("bot") or "").strip()
            if not handle:
                return {"ok": False, "error": "missing required parameter: bot"}
            bot = await self._ensure_bot()
            crawl_cfg = CrawlConfig(
                max_depth=min(4, max(1, int(params.get("max_depth", 2)))),
                max_actions=min(80, max(5, int(params.get("max_actions", 30)))),
                max_buttons_per_state=min(20, max(2, int(params.get("max_buttons", 10)))),
                action_delay=float(params.get("delay", self.cfg.safety.min_action_delay)),
                reply_timeout=float(params.get("timeout", 10.0)),
                probe_timeout=float(params.get("probe_timeout", 4.0)),
                safety_profile=str(params.get("safety_profile") or self.safety_profile),
                allow_state_changes=self.allow_state_changes,
                allow_unsafe=self.allow_unsafe,
            )
            dossier = await BotCrawler(bot, crawl_cfg).crawl(handle)
            report = analyze_dossier(dossier)
            rep_dict = to_dict(report)
            return self._finalize(
                {
                    "ok": True,
                    "stats": dossier.stats,
                    "report": compact_audit(rep_dict) if use_compact else rep_dict,
                    "mermaid": report.mermaid,
                }
            )

        if name == "tg_test":
            spec = params.get("spec")
            spec_path = params.get("path")
            if spec is None and spec_path:
                p = Path(str(spec_path))
                if not p.is_file():
                    return {"ok": False, "error": f"scenario file not found: {p}"}
                spec = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(spec, dict):
                return {"ok": False, "error": "provide 'spec' (scenario object) or 'path'"}

            bot = await self._ensure_bot()
            result = await run_scenario(
                bot,
                spec,
                safety_profile=str(params.get("safety_profile") or self.safety_profile),
                allow_state_changes=self.allow_state_changes,
                allow_unsafe=self.allow_unsafe,
                compact=use_compact,
            )
            return self._finalize(result)

        if name == "tg_diff":
            before_path = Path(str(params.get("before") or ""))
            after_path = Path(str(params.get("after") or ""))
            if not before_path.is_file() or not after_path.is_file():
                return {"ok": False, "error": "provide valid 'before' and 'after' dossier.json paths"}
            d_before = json.loads(before_path.read_text(encoding="utf-8"))
            d_after = json.loads(after_path.read_text(encoding="utf-8"))
            return self._finalize({"ok": True, "diff": to_dict(diff_dossiers(d_before, d_after))})

        return {"ok": False, "error": f"unknown operation: {op!r}"}


async def run_jsonl_bridge(
    runtime: AgentRuntime,
    *,
    input_stream: Any = None,
    output_stream: Any = None,
) -> None:
    """Serve persistent newline-delimited JSON commands on stdin/stdout."""
    inp = input_stream if input_stream is not None else sys.stdin
    out = output_stream if output_stream is not None else sys.stdout

    def _write(obj: dict[str, Any]) -> None:
        out.write(json.dumps(obj, ensure_ascii=False) + "\n")
        out.flush()

    loop = asyncio.get_running_loop()
    try:
        while True:
            raw_line = await loop.run_in_executor(None, inp.readline)
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            req_id: Any = None
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise ValueError("request must be a JSON object")
                req_id = req.get("id")
                op = str(req.get("op") or req.get("tool") or "").strip()
                if op.lower() in ("quit", "exit", "shutdown"):
                    _write({"id": req_id, "ok": True, "status": "bye"})
                    break
                args = req.get("args")
                if args is None:
                    args = {k: v for k, v in req.items() if k not in ("id", "op", "tool")}
                res = await runtime.dispatch(op, args)
                _write({"id": req_id, **res})
            except Exception as exc:  # noqa: BLE001
                _write({"id": req_id, "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    finally:
        await runtime.close()
