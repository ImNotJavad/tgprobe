"""Command-line interface for tgprobe (v2).

By default, every command emits a single UTF-8 JSON document on stdout:
    {"ok": true,  ...}   or   {"ok": false, "error": "..."}
Exit codes: 0 = success, 1 = runtime/bot error, 2 = CLI usage error, 130 = interrupted.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import importlib.metadata
import json
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .analyzer import analyze_dossier
from .bridge import AgentRuntime, run_jsonl_bridge
from .client import FloodLimitExceeded, NotAuthorized, SessionBot
from .compact import compact_audit, compact_click, compact_message, compact_profile
from .config import Config
from .crawler import BotCrawler
from .diff import diff_dossiers
from .llm import LLMError, run_llm_analysis
from .mcp_server import MCPServer
from .models import CrawlConfig, to_dict
from .reporter import (
    redact_payload,
    render_ai_prompt,
    render_diff_markdown,
    render_markdown,
    render_terminal_summary,
)
from .scenario import run_scenario
from .serializer import group_albums, serialize_message

# Ensure UTF-8 stdout/stderr even on legacy Windows code pages (for Persian/emoji).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass


def _emit(payload: dict[str, Any], code: int = 0) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    sys.exit(code)


def _fail(error: str, hint: str | None = None, code: int = 1) -> None:
    payload: dict[str, Any] = {"ok": False, "error": error}
    if hint:
        payload["hint"] = hint
    _emit(payload, code)


def _me(user: Any) -> dict[str, Any]:
    first = (getattr(user, "first_name", "") or "").strip()
    last = (getattr(user, "last_name", "") or "").strip()
    return {
        "id": user.id,
        "username": getattr(user, "username", None),
        "name": f"{first} {last}".strip(),
    }


def _safe_slug(handle: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", handle.lstrip("@")).strip("_")
    return slug or "bot"


# ---------------------------- session commands ----------------------------


async def cmd_doctor(args: argparse.Namespace, cfg: Config) -> None:
    try:
        telethon_version = importlib.metadata.version("telethon")
    except importlib.metadata.PackageNotFoundError:
        telethon_version = None

    _emit(
        {
            "ok": True,
            "version": __version__,
            "python": platform.python_version(),
            "telethon": telethon_version,
            "session_name": cfg.session_name,
            "session_file": str(cfg.session_file),
            "session_file_exists": cfg.session_file.exists(),
            "api_id_set": bool(cfg.api_id),
            "api_hash_set": bool(cfg.api_hash),
            "proxy": cfg.proxy_label or None,
            "safety": {
                "min_action_delay": cfg.safety.min_action_delay,
                "max_flood_wait": cfg.safety.max_flood_wait,
            },
            "llm": {
                "configured": cfg.llm.configured,
                "provider": cfg.llm.provider or None,
                "model": cfg.llm.effective_model or None,
                "proxy_configured": bool(cfg.llm.proxy_url),
            },
            "ready": cfg.ready and telethon_version is not None,
            "missing": cfg.missing,
        }
    )


async def cmd_login(args: argparse.Namespace, cfg: Config) -> None:
    if cfg.missing:
        _fail(
            "missing configuration: " + ", ".join(cfg.missing),
            "copy .env.example to .env and fill API_ID / API_HASH from https://my.telegram.org",
        )
    from telethon import TelegramClient

    cfg.ensure_session_dir()
    client = TelegramClient(
        str(cfg.session_path),
        cfg.api_id,
        cfg.api_hash,
        proxy=cfg.proxy,
        connection_retries=3,
        retry_delay=1,
        timeout=15,
    )
    await client.connect()
    try:
        if await client.is_user_authorized():
            me = await client.get_me()
            _emit({"ok": True, "status": "already logged in", "me": _me(me)})
            return

        phone = args.phone
        if not phone:
            phone = input("Phone number (international format, e.g. +98912...): ").strip()
        code = args.code

        def code_callback() -> str:
            return code or input("Login code Telegram sent you: ").strip()

        def password_callback() -> str:
            return getpass.getpass("Two-factor password (hidden): ")

        await client.start(
            phone=phone, code_callback=code_callback, password=password_callback
        )
        me = await client.get_me()
        _emit(
            {
                "ok": True,
                "status": "logged in",
                "me": _me(me),
                "session_file": str(cfg.session_file),
            }
        )
    finally:
        await client.disconnect()


async def cmd_status(args: argparse.Namespace, cfg: Config) -> None:
    """Read-only online health check of the stored session. Sends nothing."""
    if cfg.missing:
        _fail("missing configuration: " + ", ".join(cfg.missing))
    if not cfg.session_file.exists():
        _fail("session file not found", "run: tgprobe login")

    from telethon import TelegramClient, errors

    client = TelegramClient(
        str(cfg.session_path),
        cfg.api_id,
        cfg.api_hash,
        proxy=cfg.proxy,
        connection_retries=2,
        timeout=15,
    )
    started = time.monotonic()
    try:
        await client.connect()
        latency = round(time.monotonic() - started, 2)
        if not await client.is_user_authorized():
            _fail(
                "session is not authorized (expired, revoked or never logged in)",
                "run: tgprobe login",
            )
        me = await client.get_me()
        _emit(
            {
                "ok": True,
                "session_name": cfg.session_name,
                "connected": client.is_connected(),
                "authorized": True,
                "connect_seconds": latency,
                "dc_id": client.session.dc_id,
                "me": _me(me),
                "proxy": cfg.proxy_label or None,
            }
        )
    except (
        errors.AuthKeyUnregisteredError,
        errors.AuthKeyDuplicatedError,
        errors.SessionRevokedError,
        errors.SessionExpiredError,
        errors.UserDeactivatedError,
        errors.UserDeactivatedBanError,
    ) as exc:
        _fail(f"authorization error: {type(exc).__name__}", "run: tgprobe login")
    except (ConnectionError, OSError, asyncio.TimeoutError) as exc:
        _fail(
            f"connection error: {type(exc).__name__}: {exc}",
            "check PROXY in .env and ensure your proxy/VPN is running",
        )
    finally:
        await client.disconnect()


async def cmd_logout(args: argparse.Namespace, cfg: Config) -> None:
    revoked = False
    if args.revoke and cfg.ready and cfg.session_file.exists():
        from telethon import TelegramClient

        client = TelegramClient(
            str(cfg.session_path),
            cfg.api_id,
            cfg.api_hash,
            proxy=cfg.proxy,
            connection_retries=2,
            timeout=15,
        )
        try:
            await client.connect()
            if await client.is_user_authorized():
                revoked = bool(await client.log_out())
        finally:
            await client.disconnect()

    deleted: list[str] = []
    for suffix in (".session", ".session-journal"):
        path = Path(f"{cfg.session_path}{suffix}")
        if path.exists():
            path.unlink()
            deleted.append(str(path))
    _emit(
        {
            "ok": True,
            "revoked_on_telegram": revoked,
            "deleted": deleted or "nothing to delete",
        }
    )


async def cmd_dialogs(args: argparse.Namespace, cfg: Config) -> None:
    async with SessionBot(cfg) as bot:
        items = await bot.dialogs(bots_only=args.bots_only, limit=args.limit)
        _emit({"ok": True, "count": len(items), "dialogs": items})


# -------------------------- direct action commands ------------------------


async def cmd_send(args: argparse.Namespace, cfg: Config) -> None:
    if not args.text and not args.file:
        _fail("provide --text/-t and/or --file/-f", code=2)
    async with SessionBot(cfg) as bot:
        if args.no_wait:
            sent = await bot.send(args.to, text=args.text, file=args.file)
            s_msg = serialize_message(sent)
            payload: dict[str, Any] = {
                "ok": True,
                "sent": compact_message(s_msg) if args.compact else s_msg,
                "to": args.to,
            }
        else:
            sent, collected, latency_ms = await bot.send_and_collect(
                args.to,
                text=args.text,
                file=args.file,
                timeout=args.timeout,
                quiet=args.quiet,
            )
            grouped = group_albums([serialize_message(m) for m in collected])
            s_msg = serialize_message(sent)
            payload = {
                "ok": True,
                "sent": compact_message(s_msg) if args.compact else s_msg,
                "to": args.to,
                "latency_ms": latency_ms,
                "replies": [compact_message(m) for m in grouped] if args.compact else grouped,
            }
        _emit(payload)


async def cmd_peek(args: argparse.Namespace, cfg: Config) -> None:
    async with SessionBot(cfg) as bot:
        messages = await bot.peek(args.from_peer, limit=args.n)
        grouped = group_albums([serialize_message(m) for m in messages])
        _emit(
            {
                "ok": True,
                "from": args.from_peer,
                "count": len(grouped),
                "messages": [compact_message(m) for m in grouped] if args.compact else grouped,
            }
        )


async def cmd_wait(args: argparse.Namespace, cfg: Config) -> None:
    if not args.contains and not args.regex and args.after == 0:
        _fail("--contains or --regex or --after is required", code=2)
    async with SessionBot(cfg) as bot:
        found = await bot.wait_for(
            args.from_peer,
            contains=args.contains,
            regex=args.regex,
            after_id=args.after,
            timeout=args.timeout,
        )
        if found is None:
            _fail(f"no matching message within {args.timeout}s")
        _emit({"ok": True, "message": serialize_message(found)})


async def cmd_click(args: argparse.Namespace, cfg: Config) -> None:
    if args.index is None and args.text is None and args.data is None:
        _fail("--index, --text, or --data is required", code=2)
    raw_data = args.data.encode("utf-8") if args.data is not None else None
    async with SessionBot(cfg) as bot:
        obs = await bot.click_and_observe(
            args.from_peer,
            args.msg_id,
            index=args.index,
            text=args.text,
            data=raw_data,
            timeout=args.timeout,
            quiet=args.quiet,
        )
        obs_dict = to_dict(obs)
        payload = {
            "ok": obs.effect != "error",
            **(compact_click(obs_dict) if args.compact else obs_dict),
        }
        _emit(payload, 0 if payload["ok"] else 1)


async def cmd_inline(args: argparse.Namespace, cfg: Config) -> None:
    async with SessionBot(cfg) as bot:
        result = await bot.probe_inline(args.bot, args.query)
        _emit({"ok": result.supported, "inline": to_dict(result)}, 0 if result.supported else 1)


# ---------------------- reverse-engineering commands ----------------------


async def cmd_recon(args: argparse.Namespace, cfg: Config) -> None:
    """Extract official Telegram BotInfo without sending any messages."""
    async with SessionBot(cfg) as bot:
        profile = to_dict(await bot.get_bot_profile(args.bot))
        _emit({"ok": True, "profile": compact_profile(profile) if args.compact else profile})


def _crawl_config_from_args(args: argparse.Namespace, cfg: Config) -> CrawlConfig:
    return CrawlConfig(
        max_depth=args.max_depth,
        max_actions=args.max_actions,
        max_buttons_per_state=args.max_buttons,
        action_delay=args.delay if args.delay is not None else cfg.safety.min_action_delay,
        reply_timeout=args.timeout,
        probe_timeout=args.probe_timeout,
        quiet_window=args.quiet,
        probe_commands=not args.no_commands,
        probe_unknown_command=not args.no_probes,
        probe_inline=not args.no_probes,
        crawl_inline_buttons=not args.no_inline_crawl,
        crawl_reply_buttons=not args.no_reply_crawl,
        safety_profile=args.safety_profile,
        allow_state_changes=args.allow_state_changes,
        allow_unsafe=args.allow_unsafe,
        extra_commands=args.extra_cmd or [],
    )


async def cmd_crawl(args: argparse.Namespace, cfg: Config) -> None:
    crawl_cfg = _crawl_config_from_args(args, cfg)
    progress = (lambda line: print(line, file=sys.stderr, flush=True)) if args.verbose else None
    interrupted = False
    async with SessionBot(cfg, min_delay=crawl_cfg.action_delay) as bot:
        crawler = BotCrawler(bot, crawl_cfg, on_progress=progress)
        try:
            dossier = await crawler.crawl(args.bot)
        except (KeyboardInterrupt, asyncio.CancelledError):
            interrupted = True
            dossier = crawler.build_dossier(partial=True)

    dossier_dict = to_dict(dossier)
    if args.redact:
        dossier_dict = redact_payload(dossier_dict, operator_user_id=dossier.operator_user_id)

    if args.out:
        out_path = Path(args.out)
        if interrupted and out_path.suffix == ".json":
            out_path = out_path.with_name(f"{out_path.stem}.partial.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(dossier_dict, ensure_ascii=False, indent=2), encoding="utf-8")

    _emit(
        {
            "ok": not interrupted,
            "partial": interrupted,
            "saved_to": str(Path(args.out).resolve()) if args.out else None,
            "dossier": dossier_dict,
        },
        130 if interrupted else 0,
    )


def _write_audit_artifacts(
    out_dir: Path,
    dossier_dict: dict[str, Any],
    report_dict: dict[str, Any],
    *,
    lang: str,
    redact: bool = False,
    partial: bool = False,
) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    op_uid = dossier_dict.get("operator_user_id")
    save_dossier = redact_payload(dossier_dict, operator_user_id=op_uid) if redact else dossier_dict
    save_report = redact_payload(report_dict, operator_user_id=op_uid) if redact else report_dict

    dossier_name = "dossier.partial.json" if partial else "dossier.json"
    dossier_path = out_dir / dossier_name
    report_json_path = out_dir / "audit.json"
    mermaid_path = out_dir / "flow.mmd"
    report_md_path = out_dir / (f"report.{lang}.md" if lang != "en" else "report.md")
    ai_prompt_path = out_dir / "ai_prompt.md"

    dossier_path.write_text(
        json.dumps(save_dossier, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    report_json_path.write_text(
        json.dumps(save_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    mermaid_path.write_text((save_report.get("mermaid") or "") + "\n", encoding="utf-8")
    report_md_path.write_text(
        render_markdown(save_dossier, save_report, lang=lang, redact=False), encoding="utf-8"
    )
    ai_prompt_path.write_text(
        render_ai_prompt(save_dossier, save_report, lang=lang, redact=False), encoding="utf-8"
    )
    return {
        "dossier_json": str(dossier_path.resolve()),
        "audit_json": str(report_json_path.resolve()),
        "report_md": str(report_md_path.resolve()),
        "mermaid": str(mermaid_path.resolve()),
        "ai_prompt": str(ai_prompt_path.resolve()),
    }


async def cmd_audit(args: argparse.Namespace, cfg: Config) -> None:
    """Full end-to-end bot reverse-engineering, scoring, Mermaid graph, and optimization report."""
    crawl_cfg = _crawl_config_from_args(args, cfg)
    progress = (lambda line: print(line, file=sys.stderr, flush=True)) if args.verbose else None
    interrupted = False
    async with SessionBot(cfg, min_delay=crawl_cfg.action_delay) as bot:
        crawler = BotCrawler(bot, crawl_cfg, on_progress=progress)
        try:
            dossier = await crawler.crawl(args.bot)
        except (KeyboardInterrupt, asyncio.CancelledError):
            interrupted = True
            dossier = crawler.build_dossier(partial=True)

    # Analyze BEFORE redacting so IDOR detector can match operator_user_id!
    report = analyze_dossier(dossier)
    dossier_dict = to_dict(dossier)
    report_dict = to_dict(report)

    llm_warning: str | None = None
    if args.llm and not interrupted:
        try:
            llm_dossier = (
                redact_payload(dossier_dict, operator_user_id=dossier.operator_user_id)
                if args.redact
                else dossier_dict
            )
            llm_report = (
                redact_payload(report_dict, operator_user_id=dossier.operator_user_id)
                if args.redact
                else report_dict
            )
            report.llm_analysis = run_llm_analysis(cfg.llm, llm_dossier, llm_report, lang=args.lang)
            report.llm_provider = f"{cfg.llm.provider}/{cfg.llm.effective_model}"
            report_dict = to_dict(report)
        except LLMError as exc:
            llm_warning = str(exc)

    artifacts: dict[str, str] = {}
    if not args.no_save:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_dir = (
            Path(args.out_dir)
            if args.out_dir
            else Path("reports") / f"{_safe_slug(args.bot)}_{stamp}"
        )
        artifacts = _write_audit_artifacts(
            out_dir,
            dossier_dict,
            report_dict,
            lang=args.lang,
            redact=args.redact,
            partial=interrupted,
        )

    out_report = (
        redact_payload(report_dict, operator_user_id=dossier.operator_user_id)
        if args.redact
        else report_dict
    )
    out_dossier = (
        redact_payload(dossier_dict, operator_user_id=dossier.operator_user_id)
        if args.redact
        else dossier_dict
    )

    if args.format == "markdown":
        print(render_markdown(out_dossier, out_report, lang=args.lang, redact=False))
        sys.exit(130 if interrupted else 0)

    payload: dict[str, Any] = {
        "ok": not interrupted,
        "partial": interrupted,
        "target": args.bot,
        "lang": args.lang,
        "redacted": bool(args.redact),
        "overall_score": report.overall_score,
        "pillar_scores": report.pillar_scores,
        "stats": out_dossier.get("stats"),
        "artifacts": artifacts or None,
        "report": compact_audit(out_report) if args.compact else out_report,
    }
    if llm_warning:
        payload["llm_warning"] = llm_warning
    _emit(payload, 130 if interrupted else 0)


async def cmd_analyze(args: argparse.Namespace, cfg: Config) -> None:
    """Offline analysis of an existing `dossier.json` (zero Telegram calls)."""
    src = Path(args.dossier)
    if not src.is_file():
        _fail(f"dossier file not found: {src}")
    raw = json.loads(src.read_text(encoding="utf-8"))
    dossier_dict = raw.get("dossier", raw)

    report = analyze_dossier(dossier_dict)
    report_dict = to_dict(report)

    llm_warning: str | None = None
    if args.llm:
        try:
            op_uid = dossier_dict.get("operator_user_id")
            llm_d = redact_payload(dossier_dict, operator_user_id=op_uid) if args.redact else dossier_dict
            llm_r = redact_payload(report_dict, operator_user_id=op_uid) if args.redact else report_dict
            report.llm_analysis = run_llm_analysis(cfg.llm, llm_d, llm_r, lang=args.lang)
            report.llm_provider = f"{cfg.llm.provider}/{cfg.llm.effective_model}"
            report_dict = to_dict(report)
        except LLMError as exc:
            llm_warning = str(exc)

    artifacts: dict[str, str] = {}
    if args.out_dir:
        artifacts = _write_audit_artifacts(
            Path(args.out_dir),
            dossier_dict,
            report_dict,
            lang=args.lang,
            redact=args.redact,
        )

    op_uid = dossier_dict.get("operator_user_id")
    out_report = redact_payload(report_dict, operator_user_id=op_uid) if args.redact else report_dict
    out_dossier = redact_payload(dossier_dict, operator_user_id=op_uid) if args.redact else dossier_dict

    if args.format == "markdown":
        print(render_markdown(out_dossier, out_report, lang=args.lang, redact=False))
        sys.exit(0)

    payload: dict[str, Any] = {
        "ok": True,
        "target": report.target,
        "lang": args.lang,
        "redacted": bool(args.redact),
        "overall_score": report.overall_score,
        "pillar_scores": report.pillar_scores,
        "artifacts": artifacts or None,
        "report": compact_audit(out_report) if args.compact else out_report,
    }
    if llm_warning:
        payload["llm_warning"] = llm_warning
    _emit(payload)


async def cmd_diff(args: argparse.Namespace, cfg: Config) -> None:
    """Compare two saved `dossier.json` files offline and report regressions/changes."""
    p_before = Path(args.before)
    p_after = Path(args.after)
    if not p_before.is_file():
        _fail(f"before dossier file not found: {p_before}")
    if not p_after.is_file():
        _fail(f"after dossier file not found: {p_after}")

    d_before = json.loads(p_before.read_text(encoding="utf-8"))
    d_after = json.loads(p_after.read_text(encoding="utf-8"))
    diff = diff_dossiers(d_before, d_after)

    if args.format == "markdown":
        print(render_diff_markdown(diff, lang=args.lang))
        sys.exit(0)

    _emit({"ok": True, "diff": to_dict(diff)})


async def cmd_test(args: argparse.Namespace, cfg: Config) -> None:
    """Execute a declarative JSON test scenario with rich assertions."""
    if args.scenario == "-":
        spec = json.load(sys.stdin)
    else:
        src = Path(args.scenario)
        if not src.is_file():
            _fail(f"scenario file not found: {src}")
        spec = json.loads(src.read_text(encoding="utf-8"))

    async with SessionBot(cfg) as bot:
        op_id = await bot.get_self_id()
        result = await run_scenario(
            bot,
            spec,
            safety_profile=args.safety_profile,
            allow_state_changes=args.allow_state_changes,
            allow_unsafe=args.allow_unsafe,
            compact=args.compact,
        )
    if args.redact:
        result = redact_payload(result, operator_user_id=op_id)
    _emit(result, 0 if result.get("ok") else 1)


async def cmd_mcp(args: argparse.Namespace, cfg: Config) -> None:
    """Serve tgprobe over stdio using Model Context Protocol (MCP) JSON-RPC 2.0."""
    runtime = AgentRuntime(
        cfg,
        safety_profile=args.safety_profile,
        allow_state_changes=args.allow_state_changes,
        allow_unsafe=args.allow_unsafe,
        redact=not args.no_redact,
        compact=not args.full,
    )
    server = MCPServer(runtime)
    await server.serve_stdio()


async def cmd_bridge(args: argparse.Namespace, cfg: Config) -> None:
    """Serve persistent line-delimited JSONL commands over stdin/stdout for custom AI agents."""
    runtime = AgentRuntime(
        cfg,
        safety_profile=args.safety_profile,
        allow_state_changes=args.allow_state_changes,
        allow_unsafe=args.allow_unsafe,
        redact=not args.no_redact,
        compact=not args.full,
    )
    await run_jsonl_bridge(runtime)


async def cmd_summary(args: argparse.Namespace, cfg: Config) -> None:
    """Print a compact human-readable summary of any tgprobe JSON output."""
    if args.file:
        data = json.loads(Path(args.file).read_text(encoding="utf-8"))
    else:
        data = json.load(sys.stdin)
    print(render_terminal_summary(data))
    sys.exit(0)


# ------------------------------- argparse ---------------------------------


def _add_crawl_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("bot", help="target bot handle, e.g. @BotFather")
    p.add_argument("--max-depth", type=int, default=3, help="max menu nesting depth (default: 3)")
    p.add_argument("--max-actions", type=int, default=35, help="max total actions budget (default: 35)")
    p.add_argument("--max-buttons", type=int, default=12, help="max buttons clicked per screen (default: 12)")
    p.add_argument("--delay", type=float, default=None, help="minimum seconds between actions")
    p.add_argument("--timeout", type=float, default=10.0, help="reply wait timeout, seconds (default: 10)")
    p.add_argument("--probe-timeout", type=float, default=4.0, help="timeout for speculative probes (default: 4)")
    p.add_argument("--quiet", type=float, default=1.1, help="silence window before replies finalize")
    p.add_argument("--extra-cmd", action="append", help="extra slash command to probe (repeatable)")
    p.add_argument("--no-commands", action="store_true", help="only send /start (skip other commands)")
    p.add_argument("--no-probes", action="store_true", help="skip unknown-command and inline probes")
    p.add_argument("--no-inline-crawl", action="store_true", help="do not click inline buttons")
    p.add_argument("--no-reply-crawl", action="store_true", help="do not press reply keyboard buttons")
    p.add_argument(
        "--safety-profile",
        choices=("strict", "explore"),
        default="strict",
        help="strict blocks commerce/shop triggers too; explore allows read-only catalogs while blocking payments/deletes",
    )
    p.add_argument(
        "--allow-state-changes",
        action="store_true",
        help="allow clicking preference-mutating buttons such as language switchers",
    )
    p.add_argument(
        "--allow-unsafe",
        action="store_true",
        help="disable payment/destructive button safety guardrails (use with caution!)",
    )
    p.add_argument(
        "--redact",
        action="store_true",
        help="scrub operator Telegram user ID and phone numbers from outputs and saved reports",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="stream live crawl progress to stderr (keeps stdout pure JSON)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tgprobe",
        description="Black-box Telegram bot reverse-engineering, crawler, and optimization auditor.",
        epilog="Outputs UTF-8 JSON on stdout by default. Run 'tgprobe doctor' to verify setup.",
    )
    parser.add_argument("--version", action="version", version=f"tgprobe {__version__}")
    parser.add_argument("--session", help="override SESSION_NAME for this invocation")
    sub = parser.add_subparsers(dest="command")

    # Session & health commands
    p = sub.add_parser("doctor", help="show local setup status (no network needed)")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("status", help="read-only online check: connected + authorized")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("login", help="one-time interactive Telegram user login")
    p.add_argument("--phone", help="phone number in international format")
    p.add_argument("--code", help="login code Telegram sent you")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("logout", help="delete local session file (optionally revoke on Telegram)")
    p.add_argument("--revoke", action="store_true", help="also log out / revoke session on Telegram servers")
    p.set_defaults(func=cmd_logout)

    p = sub.add_parser("dialogs", help="list chats/dialogs in the logged-in account")
    p.add_argument("--bots-only", action="store_true", help="only show Telegram bots")
    p.add_argument("--limit", type=int, default=100, help="max dialogs to return (default: 100)")
    p.set_defaults(func=cmd_dialogs)

    # Direct interaction commands
    p = sub.add_parser("send", help="send text or a file to a bot and collect replies")
    p.add_argument("to", help="recipient handle, e.g. @YourBot")
    p.add_argument("--text", "-t", help="message text (or caption with --file)")
    p.add_argument("--file", "-f", help="path to a file to upload")
    p.add_argument("--timeout", type=float, default=15.0, help="reply wait window, seconds")
    p.add_argument("--quiet", type=float, default=1.1, help="silence before replies finalize")
    p.add_argument("--no-wait", action="store_true", help="send without collecting replies")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.set_defaults(func=cmd_send)

    p = sub.add_parser("peek", help="show the latest incoming messages from a bot")
    p.add_argument("from_peer", help="dialog handle, e.g. @YourBot")
    p.add_argument("-n", type=int, default=10, help="how many messages to inspect")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.set_defaults(func=cmd_peek)

    p = sub.add_parser("wait", help="block until a matching message arrives")
    p.add_argument("from_peer", help="dialog handle")
    p.add_argument("--contains", help="case-insensitive substring to match")
    p.add_argument("--regex", help="case-insensitive regex to match")
    p.add_argument("--after", type=int, default=0, help="only inspect message IDs above this")
    p.add_argument("--timeout", type=float, default=30.0, help="give up after N seconds")
    p.set_defaults(func=cmd_wait)

    p = sub.add_parser("click", help="click an inline button (captures toast, in-place edits, and replies)")
    p.add_argument("from_peer", help="dialog handle")
    p.add_argument("--msg-id", type=int, required=True, help="bot message ID")
    p.add_argument("--index", type=int, help="flat 0-based button index")
    p.add_argument("--text", help="exact button label")
    p.add_argument("--data", help="exact UTF-8 callback_data string")
    p.add_argument("--timeout", type=float, default=10.0, help="observation window, seconds")
    p.add_argument("--quiet", type=float, default=1.1, help="silence window before finalizing")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.set_defaults(func=cmd_click)

    p = sub.add_parser("inline", help="probe a bot's inline query results (@bot query)")
    p.add_argument("bot", help="target bot handle")
    p.add_argument("query", nargs="?", default="", help="inline query text (default: empty)")
    p.set_defaults(func=cmd_inline)

    # Reverse-engineering & audit commands
    p = sub.add_parser("recon", help="zero-message BotInfo metadata extraction")
    p.add_argument("bot", help="target bot handle, e.g. @BotFather")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("crawl", help="crawl a bot's commands and menus into a JSON dossier")
    _add_crawl_args(p)
    p.add_argument("--out", "-o", help="optional path to write dossier JSON")
    p.set_defaults(func=cmd_crawl)

    p = sub.add_parser("audit", help="full recon + crawl + offline analysis + Mermaid + optimization report")
    _add_crawl_args(p)
    p.add_argument("--lang", choices=("en", "fa"), default="en", help="report language (en or fa)")
    p.add_argument("--format", choices=("json", "markdown"), default="json", help="stdout output format")
    p.add_argument("--out-dir", help="directory to save report.md, flow.mmd, dossier.json, ai_prompt.md")
    p.add_argument("--no-save", action="store_true", help="do not write report artifacts to disk")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.add_argument("--llm", action="store_true", help="append optional deep AI analysis (requires LLM_* env)")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("analyze", help="re-analyze a saved dossier.json completely offline")
    p.add_argument("dossier", help="path to dossier.json")
    p.add_argument("--lang", choices=("en", "fa"), default="en", help="report language (en or fa)")
    p.add_argument("--format", choices=("json", "markdown"), default="json", help="stdout output format")
    p.add_argument("--out-dir", help="optional directory to save rendered report artifacts")
    p.add_argument("--redact", action="store_true", help="scrub operator user ID and phones from output")
    p.add_argument("--compact", action="store_true", help="compact token-efficient JSON for LLMs")
    p.add_argument("--llm", action="store_true", help="append optional deep AI analysis (requires LLM_* env)")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("diff", help="compare two saved dossier.json snapshots offline")
    p.add_argument("before", help="baseline dossier.json path")
    p.add_argument("after", help="new dossier.json path")
    p.add_argument("--lang", choices=("en", "fa"), default="en", help="report language for markdown output")
    p.add_argument("--format", choices=("json", "markdown"), default="json", help="stdout output format")
    p.set_defaults(func=cmd_diff)

    # AI-agent & declarative testing commands
    p = sub.add_parser("test", help="run a declarative JSON test scenario with assertions")
    p.add_argument("scenario", help="path to scenario.json, or '-' to read JSON from stdin")
    p.add_argument("--safety-profile", choices=("strict", "explore"), default="strict")
    p.add_argument("--allow-state-changes", action="store_true")
    p.add_argument("--allow-unsafe", action="store_true")
    p.add_argument("--redact", action="store_true", help="scrub operator user ID and phones")
    p.add_argument("--compact", action="store_true", default=True, help="compact JSON output (default: true)")
    p.add_argument("--full", dest="compact", action="store_false", help="emit full forensic JSON")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("mcp", help="run as a stdio Model Context Protocol (MCP) server for AI agents")
    p.add_argument("--safety-profile", choices=("strict", "explore"), default="strict")
    p.add_argument("--allow-state-changes", action="store_true")
    p.add_argument("--allow-unsafe", action="store_true")
    p.add_argument("--no-redact", action="store_true", help="disable automatic operator PII redaction")
    p.add_argument("--full", action="store_true", help="emit full forensic JSON instead of compact")
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("bridge", help="run persistent stdin/stdout JSONL bridge for custom AI agents")
    p.add_argument("--safety-profile", choices=("strict", "explore"), default="strict")
    p.add_argument("--allow-state-changes", action="store_true")
    p.add_argument("--allow-unsafe", action="store_true")
    p.add_argument("--no-redact", action="store_true", help="disable automatic operator PII redaction")
    p.add_argument("--full", action="store_true", help="emit full forensic JSON instead of compact")
    p.set_defaults(func=cmd_bridge)

    p = sub.add_parser("summary", help="print a compact human summary from tgprobe JSON (file or stdin)")
    p.add_argument("file", nargs="?", help="JSON file path (defaults to stdin)")
    p.set_defaults(func=cmd_summary)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        sys.exit(2)

    cfg = Config.load(session_name_override=args.session)
    try:
        asyncio.run(args.func(args, cfg))
    except KeyboardInterrupt:
        _fail("interrupted by user", code=130)
    except NotAuthorized as exc:
        _fail(str(exc), "run: tgprobe login   (or tgs.cmd login)")
    except FloodLimitExceeded as exc:
        _fail(str(exc), "wait before retrying or increase MAX_FLOOD_WAIT / MIN_ACTION_DELAY")
    except Exception as exc:  # noqa: BLE001 - CLI boundary reported as JSON
        _fail(f"{type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
