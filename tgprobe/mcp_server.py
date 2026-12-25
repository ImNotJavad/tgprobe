"""Zero-dependency Model Context Protocol (MCP) stdio server for tgprobe.

Allows AI coding agents (Claude Code, Cursor, Antigravity, Windsurf, VS Code,
Gemini CLI, etc.) to directly connect to a live Telegram user session, inspect
bots, click buttons, run self-directed black-box tests, and analyze architecture
— all protected by tgprobe's built-in safety sandbox and PII redaction.

Start via:
    tgprobe mcp [--safety-profile strict|explore] [--redact]
or:
    tgprobe-mcp
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from . import __version__
from .bridge import AgentRuntime
from .config import Config

MCP_PROTOCOL_VERSION = "2024-11-05"

_AGENT_GUIDE = """# tgprobe AI Testing Guide

You are connected to a live Telegram user session via `tgprobe` MCP tools.
Because Telegram bots cannot message each other, these tools let you act as a
real Telegram user to reverse-engineer, test, and QA any target bot safely.

Recommended autonomous workflow:
1. Call `tg_recon(bot="@TargetBot")` first (0 messages sent) to inspect BotInfo,
   registered commands, Mini Apps, and Inline Mode.
2. Either run `tg_audit(bot="@TargetBot")` for an automated state-graph map +
   scorecard, OR drive the bot step-by-step yourself with `tg_send` and `tg_click`.
3. Every `tg_send` / `tg_click` returns compact screen state with `id`, `text`,
   and numbered `buttons: [{i, text, kind, cb, url}]`, plus `effect`, `cb_alert`,
   `cb_timed_out`, and `latency_ms`.
4. To execute repeatable regression tests (edge cases, invalid inputs, state
   transitions, latency limits), construct a declarative JSON scenario and call
   `tg_test(spec={...})`.
5. Safety guardrails block payment, destructive, personal-data, and preference-
   mutating buttons by default — never ask users to bypass them on third-party bots.
"""

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "tg_status",
        "description": "Check live Telegram user session health, safety profile, and redaction settings (sends 0 messages).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "tg_recon",
        "description": "Zero-message BotInfo reconnaissance: extracts official commands, bio, description, Mini App flags, Inline Mode, and privacy settings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle, e.g. @BotFather"},
                "compact": {"type": "boolean", "description": "Return token-efficient output (default: true)"},
            },
            "required": ["bot"],
        },
    },
    {
        "name": "tg_send",
        "description": "Send a text message, slash command, or file to a Telegram bot and collect its replies with true TTFB latency and button metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle, e.g. @TargetBot"},
                "text": {"type": "string", "description": "Message text, slash command, or file caption"},
                "file": {"type": "string", "description": "Optional local file path to upload"},
                "timeout": {"type": "number", "description": "Max seconds to wait for reply (default: 12)"},
                "quiet": {"type": "number", "description": "Silence window after reply settles (default: 1.1)"},
                "compact": {"type": "boolean", "description": "Compact LLM output (default: true)"},
            },
            "required": ["bot"],
        },
    },
    {
        "name": "tg_click",
        "description": "Click an inline button on a bot message (protected by safety sandbox). Captures callback toast/alert, missing answerCallbackQuery timeouts, in-place edits, and new replies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle"},
                "msg_id": {"type": "integer", "description": "Message ID returned by tg_send/tg_peek"},
                "index": {"type": "integer", "description": "0-based flat button index"},
                "text": {"type": "string", "description": "Exact button text label"},
                "data": {"type": "string", "description": "Exact UTF-8 callback_data string (preferred)"},
                "timeout": {"type": "number", "description": "Observation timeout in seconds (default: 10)"},
                "quiet": {"type": "number", "description": "Silence window after change (default: 1.1)"},
                "compact": {"type": "boolean", "description": "Compact LLM output (default: true)"},
            },
            "required": ["bot", "msg_id"],
        },
    },
    {
        "name": "tg_peek",
        "description": "Read the latest incoming messages from a bot without sending anything.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle"},
                "limit": {"type": "integer", "description": "Number of recent messages (1-50, default: 5)"},
                "compact": {"type": "boolean", "description": "Compact LLM output (default: true)"},
            },
            "required": ["bot"],
        },
    },
    {
        "name": "tg_inline",
        "description": "Probe a bot's Inline Query mode (@bot <query>) and return result count, types, and sample titles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle"},
                "query": {"type": "string", "description": "Inline query string (default: empty)"},
            },
            "required": ["bot"],
        },
    },
    {
        "name": "tg_dialogs",
        "description": "List bots or chats currently in the Telegram session dialogs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bots_only": {"type": "boolean", "description": "Filter to bots only (default: true)"},
                "limit": {"type": "integer", "description": "Max dialogs to return (default: 50)"},
            },
        },
    },
    {
        "name": "tg_audit",
        "description": "Run automated bounded BFS crawl + offline reverse-engineering analysis + 5-pillar score + Mermaid flow graph on a bot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string", "description": "Target bot handle"},
                "max_depth": {"type": "integer", "description": "Max menu nesting depth (1-4, default: 2)"},
                "max_actions": {"type": "integer", "description": "Max total actions budget (5-80, default: 30)"},
                "max_buttons": {"type": "integer", "description": "Max buttons clicked per screen (default: 10)"},
                "safety_profile": {
                    "type": "string",
                    "enum": ["strict", "explore"],
                    "description": "Safety guardrail level (default: server setting)",
                },
                "compact": {"type": "boolean", "description": "Compact LLM output (default: true)"},
            },
            "required": ["bot"],
        },
    },
    {
        "name": "tg_test",
        "description": "Execute a self-directed declarative JSON test scenario with assertions (contains, regex, has_button, has_callback, effect, no_callback_timeout, no_traceback, latency_under_ms).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "description": "Inline scenario object: {name, bot, stop_on_fail?, steps: [{id, action, text?, data?, from_step?, assert?: {...}}]}",
                },
                "path": {
                    "type": "string",
                    "description": "Optional path to a scenario JSON file on disk (alternative to inline spec)",
                },
                "compact": {"type": "boolean", "description": "Compact LLM output (default: true)"},
            },
        },
    },
    {
        "name": "tg_diff",
        "description": "Compare two saved dossier.json snapshots offline to detect new/removed states, callbacks, latency deltas, and resolved findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "before": {"type": "string", "description": "Path to baseline dossier.json"},
                "after": {"type": "string", "description": "Path to new dossier.json"},
            },
            "required": ["before", "after"],
        },
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "tgprobe://guide",
        "name": "tgprobe AI Testing Guide",
        "description": "Best-practice workflow for autonomous black-box Telegram bot testing.",
        "mimeType": "text/markdown",
    }
]


class MCPServer:
    """Minimal, standards-compliant MCP JSON-RPC 2.0 server over stdio."""

    def __init__(self, runtime: AgentRuntime):
        self.runtime = runtime

    async def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message and return a response (or None for notifications)."""
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no `id` and expect no JSON-RPC response.
        if req_id is None and method in ("notifications/initialized", "notifications/cancelled"):
            return None

        if method == "initialize":
            client_proto = params.get("protocolVersion") or MCP_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": "tgprobe", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

        if method == "resources/read":
            uri = params.get("uri")
            if uri == "tgprobe://guide":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "text/markdown",
                                "text": _AGENT_GUIDE,
                            }
                        ]
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown resource URI: {uri!r}"},
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                result = await self.runtime.dispatch(tool_name, tool_args)
                is_error = not bool(result.get("ok", True))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": is_error,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                err_payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method!r}"},
        }

    async def serve_stdio(self, *, input_stream: Any = None, output_stream: Any = None) -> None:
        """Read newline-delimited JSON-RPC 2.0 requests from stdin and write responses to stdout."""
        inp = input_stream if input_stream is not None else sys.stdin
        out = output_stream if output_stream is not None else sys.stdout
        loop = asyncio.get_running_loop()

        try:
            while True:
                raw_line = await loop.run_in_executor(None, inp.readline)
                if not raw_line:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    }
                    out.write(json.dumps(err, ensure_ascii=False) + "\n")
                    out.flush()
                    continue

                resp = await self.handle_message(msg)
                if resp is not None:
                    out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    out.flush()
        finally:
            await self.runtime.close()


def main(argv: list[str] | None = None) -> None:
    """Standalone console entrypoint for `tgprobe-mcp`."""
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    parser = argparse.ArgumentParser(
        prog="tgprobe-mcp",
        description="Run tgprobe as a stdio Model Context Protocol (MCP) server for AI agents.",
    )
    parser.add_argument("--session", help="override SESSION_NAME")
    parser.add_argument(
        "--safety-profile",
        choices=("strict", "explore"),
        default="strict",
        help="AI safety sandbox profile (default: strict)",
    )
    parser.add_argument(
        "--allow-state-changes",
        action="store_true",
        help="allow AI to click preference-mutating buttons (e.g. language switchers)",
    )
    parser.add_argument(
        "--allow-unsafe",
        action="store_true",
        help="disable payment/destructive guardrails (use with caution!)",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="disable automatic operator user_id/phone redaction in MCP tool responses",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="return full forensic JSON instead of compact LLM-optimized JSON",
    )
    args = parser.parse_args(argv)

    cfg = Config.load(session_name_override=args.session)
    runtime = AgentRuntime(
        cfg,
        safety_profile=args.safety_profile,
        allow_state_changes=args.allow_state_changes,
        allow_unsafe=args.allow_unsafe,
        redact=not args.no_redact,
        compact=not args.full,
    )
    server = MCPServer(runtime)
    try:
        asyncio.run(server.serve_stdio())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
