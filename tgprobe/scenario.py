"""Declarative black-box test scenario runner for AI agents and CI pipelines.

Allows an AI agent (or developer) to express pure, self-directed Telegram bot
test flows in JSON and execute them with rich assertions and built-in safety
guardrails.

Example scenario JSON:
    {
      "name": "create-flow-smoke",
      "bot": "@MyTargetBot",
      "steps": [
        {
          "id": "start",
          "action": "send",
          "text": "/start",
          "assert": {
            "replied": true,
            "no_traceback": true,
            "latency_under_ms": 2000
          }
        },
        {
          "id": "open_settings",
          "action": "click",
          "from_step": "start",
          "data": "menu:settings",
          "assert": {
            "effect": ["edited", "replied"],
            "no_callback_timeout": true,
            "contains": "Settings"
          }
        }
      ]
    }
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from .compact import compact_click, compact_message, compact_profile
from .models import to_dict
from .safety import evaluate_button, evaluate_command
from .serializer import group_albums, serialize_message

_TRACEBACK_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|Exception:|SQLAlchemy|OperationalError|KeyError:|TypeError:|AttributeError:|NoneType|Internal Server Error|502 Bad Gateway)",
    re.IGNORECASE,
)


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x) for x in val]
    return [str(val)]


def _evaluate_assertions(
    assertions: dict[str, Any],
    *,
    messages: list[dict[str, Any]],
    effect: str | None = None,
    latency_ms: int | None = None,
    callback_answer: dict[str, Any] | None = None,
    callback_timed_out: bool = False,
    profile: dict[str, Any] | None = None,
    inline_result: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run declarative assertions against one step's observed result."""
    checks: list[dict[str, Any]] = []
    if not assertions:
        return checks

    cb_text = (callback_answer or {}).get("message") or ""
    all_texts = [m.get("text") or "" for m in messages]
    if cb_text:
        all_texts.append(cb_text)
    joined_text = "\n".join(all_texts)
    joined_lower = joined_text.lower()

    all_buttons: list[dict[str, Any]] = []
    kb_types: list[str] = []
    media_kinds: list[str] = []
    for m in messages:
        kb = m.get("buttons") or {}
        if kb.get("type"):
            kb_types.append(kb["type"])
        all_buttons.extend(kb.get("buttons") or [])
        media = m.get("media") or {}
        if media.get("kind"):
            media_kinds.append(media["kind"])

    def _record(name: str, passed: bool, detail: str = "") -> None:
        entry: dict[str, Any] = {"check": name, "passed": bool(passed)}
        if detail and not passed:
            entry["detail"] = detail
        checks.append(entry)

    if "replied" in assertions:
        expected = bool(assertions["replied"])
        actual = bool(messages) or bool(cb_text)
        _record("replied", actual == expected, f"expected replied={expected}, got {actual}")

    if "reply_count_min" in assertions:
        need = int(assertions["reply_count_min"])
        _record(
            "reply_count_min",
            len(messages) >= need,
            f"expected >= {need} messages, got {len(messages)}",
        )

    if "reply_count_max" in assertions:
        cap = int(assertions["reply_count_max"])
        _record(
            "reply_count_max",
            len(messages) <= cap,
            f"expected <= {cap} messages, got {len(messages)}",
        )

    for needle in _as_list(assertions.get("contains")):
        ok = needle.lower() in joined_lower
        _record(f"contains:{needle}", ok, f"substring {needle!r} not found in output")

    for forbidden in _as_list(assertions.get("not_contains")):
        ok = forbidden.lower() not in joined_lower
        _record(f"not_contains:{forbidden}", ok, f"forbidden substring {forbidden!r} appeared")

    if "regex" in assertions:
        pat = str(assertions["regex"])
        ok = re.search(pat, joined_text, re.IGNORECASE) is not None
        _record(f"regex:{pat}", ok, f"pattern {pat!r} did not match output")

    for btn_needle in _as_list(assertions.get("has_button")):
        ok = any(btn_needle.lower() in (b.get("text") or "").lower() for b in all_buttons)
        _record(f"has_button:{btn_needle}", ok, f"button matching {btn_needle!r} not found")

    for cb_needle in _as_list(assertions.get("has_callback")):
        ok = any(
            (b.get("callback_data") or "") == cb_needle
            or (b.get("callback_data") or "").startswith(cb_needle)
            for b in all_buttons
        )
        _record(f"has_callback:{cb_needle}", ok, f"callback matching {cb_needle!r} not found")

    if "keyboard_type" in assertions:
        expected_kb = str(assertions["keyboard_type"]).lower()
        if expected_kb == "none":
            ok = not kb_types
        else:
            ok = expected_kb in kb_types
        _record("keyboard_type", ok, f"expected keyboard_type={expected_kb!r}, got {kb_types}")

    if "media_kind" in assertions:
        expected_mk = str(assertions["media_kind"]).lower()
        ok = expected_mk in media_kinds
        _record("media_kind", ok, f"expected media_kind={expected_mk!r}, got {media_kinds}")

    if "effect" in assertions:
        allowed = [x.lower() for x in _as_list(assertions["effect"])]
        ok = (effect or "").lower() in allowed
        _record("effect", ok, f"expected effect in {allowed}, got {effect!r}")

    if "callback_alert_contains" in assertions:
        needle = str(assertions["callback_alert_contains"])
        ok = bool(cb_text) and needle.lower() in cb_text.lower()
        _record(
            "callback_alert_contains",
            ok,
            f"expected callback answer containing {needle!r}, got {cb_text!r}",
        )

    if assertions.get("no_callback_timeout"):
        _record(
            "no_callback_timeout",
            not callback_timed_out,
            "bot did not call answerCallbackQuery() in time",
        )

    if assertions.get("no_traceback"):
        leaked = _TRACEBACK_RE.search(joined_text)
        _record(
            "no_traceback",
            leaked is None,
            f"technical error leaked: {leaked.group(0)!r}" if leaked else "",
        )

    if "latency_under_ms" in assertions and latency_ms is not None:
        cap_ms = int(assertions["latency_under_ms"])
        _record(
            "latency_under_ms",
            latency_ms <= cap_ms,
            f"latency {latency_ms}ms exceeded {cap_ms}ms",
        )

    # Recon-specific assertions
    if profile is not None:
        if "is_bot" in assertions:
            ok = bool(profile.get("is_bot")) == bool(assertions["is_bot"])
            _record("is_bot", ok, f"expected is_bot={assertions['is_bot']}")
        if "inline_mode" in assertions:
            ok = bool(profile.get("inline_mode")) == bool(assertions["inline_mode"])
            _record("inline_mode", ok, f"expected inline_mode={assertions['inline_mode']}")
        if "has_main_app" in assertions:
            ok = bool(profile.get("has_main_app")) == bool(assertions["has_main_app"])
            _record("has_main_app", ok, f"expected has_main_app={assertions['has_main_app']}")
        for cmd in _as_list(assertions.get("has_command")):
            norm = "/" + cmd.lstrip("/").lower()
            registered = {
                (c.get("command") or "").lower() for c in (profile.get("commands") or [])
            }
            _record(f"has_command:{norm}", norm in registered, f"command {norm} not in BotInfo")

    # Inline-probe assertions
    if inline_result is not None:
        if "inline_supported" in assertions:
            ok = bool(inline_result.get("supported")) == bool(assertions["inline_supported"])
            _record("inline_supported", ok, f"expected supported={assertions['inline_supported']}")
        if "inline_count_min" in assertions:
            need = int(assertions["inline_count_min"])
            got = int(inline_result.get("result_count") or 0)
            _record("inline_count_min", got >= need, f"expected >= {need} inline results, got {got}")

    return checks


def _pick_interactive_msg_id(messages: list[dict[str, Any]]) -> int | None:
    for m in reversed(messages):
        if (m.get("buttons") or {}).get("type") == "inline":
            return int(m["id"])
    return int(messages[-1]["id"]) if messages else None


async def run_scenario(
    bot: Any,
    spec: dict[str, Any],
    *,
    safety_profile: str = "strict",
    allow_state_changes: bool = False,
    allow_unsafe: bool = False,
    compact: bool = True,
) -> dict[str, Any]:
    """Execute a declarative JSON scenario against `bot` and return a structured report."""
    started = time.monotonic()
    name = str(spec.get("name") or "unnamed-scenario")
    default_bot = str(spec.get("bot") or "")
    steps = spec.get("steps") or []
    stop_on_fail = bool(spec.get("stop_on_fail", False))

    if not isinstance(steps, list) or not steps:
        raise ValueError("scenario must contain a non-empty 'steps' list")

    step_msg_ids: dict[str, int] = {}
    step_messages: dict[str, list[dict[str, Any]]] = {}
    last_msg_id: int | None = None
    results: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0
    skipped_count = 0

    for idx, step in enumerate(steps):
        step_id = str(step.get("id") or f"step_{idx + 1}")
        action = str(step.get("action") or "").strip().lower()
        target = str(step.get("bot") or default_bot)
        assertions = step.get("assert") or {}

        if action != "sleep" and not target:
            raise ValueError(f"step {step_id!r} missing 'bot' handle (set top-level or per-step 'bot')")

        step_out: dict[str, Any] = {"id": step_id, "action": action, "bot": target}

        try:
            if action == "sleep":
                secs = min(30.0, max(0.0, float(step.get("seconds", 1.0))))
                await asyncio.sleep(secs)
                step_out["ok"] = True
                step_out["slept_seconds"] = secs
                passed_count += 1
                results.append(step_out)
                continue

            if action == "recon":
                profile = to_dict(await bot.get_bot_profile(target))
                checks = _evaluate_assertions(assertions, messages=[], profile=profile)
                ok = all(c["passed"] for c in checks)
                step_out["ok"] = ok
                step_out["profile"] = compact_profile(profile) if compact else profile
                step_out["assertions"] = checks

            elif action == "send":
                text = step.get("text")
                file_path = step.get("file")
                if text and str(text).strip().startswith("/"):
                    verdict = evaluate_command(
                        str(text), allow_unsafe=allow_unsafe, safety_profile=safety_profile
                    )
                    if not verdict.allowed:
                        step_out["ok"] = False
                        step_out["blocked"] = True
                        step_out["reason"] = verdict.reason
                        skipped_count += 1
                        results.append(step_out)
                        if stop_on_fail:
                            break
                        continue

                timeout = float(step.get("timeout", 12.0))
                quiet = float(step.get("quiet", 1.1))
                sent, raw_replies, latency_ms = await bot.send_and_collect(
                    target, text=text, file=file_path, timeout=timeout, quiet=quiet
                )
                grouped = group_albums([serialize_message(m) for m in raw_replies])
                mid = _pick_interactive_msg_id(grouped)
                if mid is not None:
                    step_msg_ids[step_id] = mid
                    last_msg_id = mid
                step_messages[step_id] = grouped

                checks = _evaluate_assertions(
                    assertions,
                    messages=grouped,
                    effect="replied" if grouped else "no_response",
                    latency_ms=latency_ms,
                )
                step_out["ok"] = all(c["passed"] for c in checks)
                step_out["sent_id"] = getattr(sent, "id", None)
                step_out["latency_ms"] = latency_ms
                step_out["replies"] = (
                    [compact_message(m) for m in grouped] if compact else grouped
                )
                step_out["assertions"] = checks

            elif action == "click":
                ref_step = step.get("from_step")
                if step.get("msg_id") is not None:
                    msg_id = int(step["msg_id"])
                elif ref_step:
                    if ref_step not in step_msg_ids:
                        raise LookupError(f"from_step {ref_step!r} did not produce a message ID")
                    msg_id = step_msg_ids[ref_step]
                elif last_msg_id is not None:
                    msg_id = last_msg_id
                else:
                    raise ValueError("click step requires msg_id, from_step, or a preceding send/click")

                # Safety-check the targeted button before clicking!
                target_btn: dict[str, Any] | None = None
                candidate_msgs = step_messages.get(ref_step, []) if ref_step else []
                for m in candidate_msgs:
                    if m.get("id") == msg_id:
                        for b in ((m.get("buttons") or {}).get("buttons")) or []:
                            if step.get("data") is not None and b.get("callback_data") == step["data"]:
                                target_btn = b
                                break
                            if step.get("text") is not None and b.get("text") == step["text"]:
                                target_btn = b
                                break
                            if step.get("index") is not None and b.get("index") == step["index"]:
                                target_btn = b
                                break
                if target_btn is None:
                    target_btn = {
                        "text": step.get("text") or "",
                        "kind": "callback",
                        "callback_data": step.get("data") or "",
                    }
                verdict = evaluate_button(
                    target_btn,
                    allow_unsafe=allow_unsafe,
                    allow_state_changes=allow_state_changes,
                    safety_profile=safety_profile,
                )
                if not verdict.allowed and verdict.category not in ("passive", "noop"):
                    step_out["ok"] = False
                    step_out["blocked"] = True
                    step_out["reason"] = verdict.reason
                    skipped_count += 1
                    results.append(step_out)
                    if stop_on_fail:
                        break
                    continue

                raw_data = str(step["data"]).encode("utf-8") if step.get("data") is not None else None
                obs = await bot.click_and_observe(
                    target,
                    msg_id,
                    index=step.get("index"),
                    text=step.get("text"),
                    data=raw_data,
                    timeout=float(step.get("timeout", 10.0)),
                    quiet=float(step.get("quiet", 1.1)),
                )
                obs_dict = to_dict(obs)
                resulting: list[dict[str, Any]] = []
                if obs_dict.get("edited_message"):
                    resulting.append(obs_dict["edited_message"])
                resulting.extend(obs_dict.get("replies") or [])

                mid = _pick_interactive_msg_id(resulting)
                if mid is not None:
                    step_msg_ids[step_id] = mid
                    last_msg_id = mid
                step_messages[step_id] = resulting

                checks = _evaluate_assertions(
                    assertions,
                    messages=resulting,
                    effect=obs_dict.get("effect"),
                    latency_ms=obs_dict.get("latency_ms"),
                    callback_answer=obs_dict.get("callback_answer"),
                    callback_timed_out=bool(obs_dict.get("callback_timed_out")),
                )
                step_out["ok"] = (obs_dict.get("effect") != "error") and all(c["passed"] for c in checks)
                step_out["observation"] = compact_click(obs_dict) if compact else obs_dict
                step_out["assertions"] = checks

            elif action == "peek":
                raw_msgs = await bot.peek(target, limit=int(step.get("limit", 5)))
                grouped = group_albums([serialize_message(m) for m in raw_msgs])
                mid = _pick_interactive_msg_id(grouped)
                if mid is not None:
                    step_msg_ids[step_id] = mid
                    last_msg_id = mid
                step_messages[step_id] = grouped
                checks = _evaluate_assertions(assertions, messages=grouped)
                step_out["ok"] = all(c["passed"] for c in checks)
                step_out["messages"] = (
                    [compact_message(m) for m in grouped] if compact else grouped
                )
                step_out["assertions"] = checks

            elif action == "inline":
                res = to_dict(await bot.probe_inline(target, str(step.get("query") or "")))
                checks = _evaluate_assertions(
                    assertions,
                    messages=[],
                    latency_ms=res.get("latency_ms"),
                    inline_result=res,
                )
                step_out["ok"] = all(c["passed"] for c in checks)
                step_out["inline"] = res
                step_out["assertions"] = checks

            else:
                raise ValueError(
                    f"unsupported step action {action!r} (expected: recon, send, click, peek, inline, sleep)"
                )

        except Exception as exc:  # noqa: BLE001
            step_out["ok"] = False
            step_out["error"] = f"{type(exc).__name__}: {exc}"

        if step_out.get("ok"):
            passed_count += 1
        else:
            failed_count += 1
        results.append(step_out)
        if stop_on_fail and not step_out.get("ok"):
            break

    return {
        "ok": failed_count == 0 and skipped_count == 0,
        "name": name,
        "bot": default_bot or None,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "summary": {
            "total": len(results),
            "passed": passed_count,
            "failed": failed_count,
            "blocked": skipped_count,
        },
        "steps": results,
    }
