"""Telethon message, button, media, entity, and BotInfo serializer.

Supports Telethon 1.46+ unified `KeyboardButton(text, type)` schemas as well as
legacy Telethon `KeyboardButtonCallback`/`KeyboardButtonUrl` attributes via
duck-typing fallbacks.
"""

from __future__ import annotations

from typing import Any

from telethon.tl.types import (
    DocumentAttributeAnimated,
    DocumentAttributeAudio,
    DocumentAttributeFilename,
    DocumentAttributeSticker,
    DocumentAttributeVideo,
    MessageEntityBotCommand,
    MessageEntityMention,
    MessageEntityTextUrl,
    MessageEntityUrl,
    ReplyInlineMarkup,
    ReplyKeyboardForceReply,
    ReplyKeyboardHide,
    ReplyKeyboardMarkup,
)

from .models import BotCommandInfo, BotProfile, CallbackAnswerInfo


def _attr(document: Any, attr_type: type) -> Any:
    for attr in getattr(document, "attributes", None) or ():
        if isinstance(attr, attr_type):
            return attr
    return None


def decode_callback_data(raw: bytes | str | None) -> tuple[str | None, str | None, int | None]:
    """Return `(utf8_or_latin1_preview, hex_string, byte_len)` for callback bytes."""
    if raw is None:
        return None, None, None
    if isinstance(raw, str):
        raw_bytes = raw.encode("utf-8", errors="replace")
        return raw, raw_bytes.hex(), len(raw_bytes)
    byte_len = len(raw)
    hex_str = raw.hex()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = f"hex:{hex_str}"
    return text, hex_str, byte_len


def serialize_button(button: Any, *, row: int, col: int, index: int, is_inline: bool) -> dict[str, Any]:
    """Serialize one Telegram button (Telethon 1.46+ `button.type` or legacy TL)."""
    text = getattr(button, "text", "") or ""
    info: dict[str, Any] = {
        "text": text,
        "row": row,
        "col": col,
        "index": index,
        "kind": "callback" if is_inline else "reply",
    }

    btype = getattr(button, "type", None)
    btype_name = type(btype).__name__ if btype is not None else type(button).__name__

    # --- Telethon 1.46+ unified KeyboardButton(text, type=InlineButtonType* | ButtonType*) ---
    if btype is not None:
        if btype_name == "InlineButtonTypeCallback":
            cb_text, cb_hex, cb_len = decode_callback_data(getattr(btype, "data", None))
            info["kind"] = "callback"
            info["callback_data"] = cb_text
            info["callback_data_hex"] = cb_hex
            info["callback_bytes"] = cb_len
            if getattr(btype, "requires_password", None):
                info["requires_password"] = True
        elif btype_name == "InlineButtonTypeUrl":
            info["kind"] = "url"
            info["url"] = getattr(btype, "url", None)
        elif btype_name in ("InlineButtonTypeWebView", "ButtonTypeSimpleWebView"):
            info["kind"] = "web_app"
            info["url"] = getattr(btype, "url", None)
        elif btype_name == "InlineButtonTypeUrlAuth":
            info["kind"] = "url_auth"
            info["url"] = getattr(btype, "url", None)
        elif btype_name == "InlineButtonTypeSwitchInline":
            info["kind"] = "switch_inline"
            info["inline_query"] = getattr(btype, "query", "") or ""
            info["same_peer"] = bool(getattr(btype, "same_peer", False))
        elif btype_name == "InlineButtonTypeCopy":
            info["kind"] = "copy"
            info["copy_text"] = getattr(btype, "copy_text", None)
        elif btype_name == "InlineButtonTypeBuy":
            info["kind"] = "buy"
        elif btype_name == "InlineButtonTypeGame":
            info["kind"] = "game"
        elif btype_name == "InlineButtonTypeUserProfile":
            info["kind"] = "user_profile"
            info["user_id"] = getattr(btype, "user_id", None)
        elif btype_name == "InlineButtonTypeDisabled":
            info["kind"] = "disabled"
        elif btype_name == "ButtonTypeRequestPhone":
            info["kind"] = "request_phone"
        elif btype_name == "ButtonTypeRequestGeoLocation":
            info["kind"] = "request_geo"
        elif btype_name == "ButtonTypeRequestPoll":
            info["kind"] = "request_poll"
        elif btype_name == "ButtonTypeRequestPeer":
            info["kind"] = "request_peer"
        elif btype_name == "ButtonTypeDefault":
            info["kind"] = "reply"
        else:
            info["kind"] = btype_name.lower()
        return info

    # --- Legacy Telethon TL button classes fallback ---
    if hasattr(button, "data") and getattr(button, "data", None) is not None:
        cb_text, cb_hex, cb_len = decode_callback_data(button.data)
        info["kind"] = "callback"
        info["callback_data"] = cb_text
        info["callback_data_hex"] = cb_hex
        info["callback_bytes"] = cb_len
    elif hasattr(button, "url") and getattr(button, "url", None):
        info["kind"] = "web_app" if "WebView" in btype_name else "url"
        info["url"] = button.url
    elif hasattr(button, "query"):
        info["kind"] = "switch_inline"
        info["inline_query"] = getattr(button, "query", "") or ""
        info["same_peer"] = bool(getattr(button, "same_peer", False))
    elif hasattr(button, "copy_text"):
        info["kind"] = "copy"
        info["copy_text"] = button.copy_text
    elif "Buy" in btype_name:
        info["kind"] = "buy"
    elif "RequestPhone" in btype_name:
        info["kind"] = "request_phone"
    elif "RequestGeo" in btype_name:
        info["kind"] = "request_geo"
    elif "RequestPoll" in btype_name:
        info["kind"] = "request_poll"
    elif "RequestPeer" in btype_name:
        info["kind"] = "request_peer"
    elif not is_inline:
        info["kind"] = "reply"

    return info


def serialize_buttons(message: Any) -> dict[str, Any] | None:
    """Extract keyboard markup including full per-button reverse-engineering metadata."""
    markup = getattr(message, "reply_markup", None)
    if markup is None:
        return None

    if isinstance(markup, ReplyKeyboardForceReply):
        return {
            "type": "force_reply",
            "placeholder": getattr(markup, "placeholder", None),
            "rows": [],
            "buttons": [],
        }

    if isinstance(markup, ReplyKeyboardHide):
        return {"type": "hide", "rows": [], "buttons": []}

    is_inline = isinstance(markup, ReplyInlineMarkup)
    is_reply = isinstance(markup, ReplyKeyboardMarkup)
    if not (is_inline or is_reply):
        # Support duck-typed mocks/wrappers with `.rows`
        if not hasattr(markup, "rows"):
            return None

    rows_text: list[list[str]] = []
    flat_buttons: list[dict[str, Any]] = []
    idx = 0
    for r_idx, row in enumerate(getattr(markup, "rows", None) or ()):
        row_labels: list[str] = []
        for c_idx, btn in enumerate(getattr(row, "buttons", None) or ()):
            serialized = serialize_button(btn, row=r_idx, col=c_idx, index=idx, is_inline=is_inline)
            row_labels.append(serialized["text"])
            flat_buttons.append(serialized)
            idx += 1
        rows_text.append(row_labels)

    payload: dict[str, Any] = {
        "type": "inline" if is_inline else "reply",
        "rows": rows_text,
        "buttons": flat_buttons,
    }
    if is_reply:
        payload["resize"] = bool(getattr(markup, "resize", False))
        payload["single_use"] = bool(getattr(markup, "single_use", False))
        payload["persistent"] = bool(getattr(markup, "persistent", False))
        placeholder = getattr(markup, "placeholder", None)
        if placeholder:
            payload["placeholder"] = placeholder
    return payload


def serialize_media(message: Any) -> dict[str, Any] | None:
    """Extract rich media metadata from a Telegram message."""
    if getattr(message, "photo", None) is not None:
        return {"kind": "photo"}

    gif = getattr(message, "gif", None)
    if gif is not None:
        return {
            "kind": "animation",
            "mime": getattr(gif, "mime_type", None),
            "bytes": getattr(gif, "size", None),
        }

    video = getattr(message, "video", None)
    if video is not None:
        video_attr = _attr(video, DocumentAttributeVideo)
        is_round = bool(getattr(video_attr, "round_message", False))
        return {
            "kind": "video_note" if is_round else "video",
            "duration": getattr(video_attr, "duration", None),
            "bytes": getattr(video, "size", None),
        }

    voice = getattr(message, "voice", None)
    if voice is not None:
        audio_attr = _attr(voice, DocumentAttributeAudio)
        return {
            "kind": "voice",
            "duration": getattr(audio_attr, "duration", None),
            "bytes": getattr(voice, "size", None),
        }

    audio = getattr(message, "audio", None)
    if audio is not None:
        audio_attr = _attr(audio, DocumentAttributeAudio)
        return {
            "kind": "audio",
            "title": getattr(audio_attr, "title", None),
            "performer": getattr(audio_attr, "performer", None),
            "duration": getattr(audio_attr, "duration", None),
            "bytes": getattr(audio, "size", None),
        }

    sticker = getattr(message, "sticker", None)
    if sticker is not None:
        st_attr = _attr(sticker, DocumentAttributeSticker)
        return {"kind": "sticker", "emoji": getattr(st_attr, "alt", None)}

    document = getattr(message, "document", None)
    if document is not None:
        if _attr(document, DocumentAttributeAnimated) is not None:
            return {
                "kind": "animation",
                "mime": getattr(document, "mime_type", None),
                "bytes": getattr(document, "size", None),
            }
        fname = _attr(document, DocumentAttributeFilename)
        return {
            "kind": "document",
            "file_name": getattr(fname, "file_name", None),
            "mime": getattr(document, "mime_type", None),
            "bytes": getattr(document, "size", None),
        }

    poll = getattr(message, "poll", None)
    if poll is not None:
        poll_obj = getattr(poll, "poll", poll)
        question = getattr(poll_obj, "question", "")
        if hasattr(question, "text"):
            question = question.text
        return {
            "kind": "poll",
            "question": str(question),
            "quiz": bool(getattr(poll_obj, "quiz", False)),
        }

    invoice = getattr(message, "invoice", None)
    if invoice is not None:
        return {
            "kind": "invoice",
            "title": getattr(invoice, "title", None),
            "currency": getattr(invoice, "currency", None),
            "total_amount": getattr(invoice, "total_amount", None),
        }

    if getattr(message, "contact", None) is not None:
        return {"kind": "contact"}
    if getattr(message, "venue", None) is not None:
        return {"kind": "venue"}
    if getattr(message, "geo", None) is not None:
        return {"kind": "location"}
    if getattr(message, "dice", None) is not None:
        return {
            "kind": "dice",
            "emoji": getattr(message.dice, "emoticon", None),
            "value": getattr(message.dice, "value", None),
        }
    web_page = getattr(message, "web_page", None)
    if web_page is not None:
        return {
            "kind": "web_page",
            "url": getattr(web_page, "url", None),
            "site_name": getattr(web_page, "site_name", None),
            "title": getattr(web_page, "title", None),
        }
    return None


def _utf16_slice(text: str, offset: int, length: int) -> str:
    """Slice Telegram message text using Telegram's UTF-16 code-unit offsets."""
    if not text or length <= 0 or offset < 0:
        return ""
    encoded = text.encode("utf-16-le")
    start = offset * 2
    end = (offset + length) * 2
    if start >= len(encoded):
        return ""
    return encoded[start:end].decode("utf-16-le", errors="replace")


def serialize_entities(message: Any) -> list[dict[str, Any]]:
    """Extract formatting, URLs, mentions, and bot commands from message entities."""
    text = getattr(message, "message", None) or ""
    raw_entities = getattr(message, "entities", None) or ()
    result: list[dict[str, Any]] = []
    for ent in raw_entities:
        offset = getattr(ent, "offset", 0)
        length = getattr(ent, "length", 0)
        snippet = _utf16_slice(text, offset, length)
        ent_name = type(ent).__name__.removeprefix("MessageEntity").lower()
        entry: dict[str, Any] = {
            "type": ent_name,
            "offset": offset,
            "length": length,
            "text": snippet,
        }
        if isinstance(ent, MessageEntityTextUrl) or hasattr(ent, "url"):
            url = getattr(ent, "url", None)
            if url:
                entry["url"] = url
        elif isinstance(ent, MessageEntityUrl):
            entry["url"] = snippet
        elif isinstance(ent, MessageEntityBotCommand):
            entry["command"] = snippet
        elif isinstance(ent, MessageEntityMention):
            entry["mention"] = snippet
        result.append(entry)
    return result


def serialize_message(message: Any) -> dict[str, Any]:
    """Convert one Telethon Message into a JSON-ready dictionary."""
    date = getattr(message, "date", None)
    edit_date = getattr(message, "edit_date", None)
    grouped_id = getattr(message, "grouped_id", None)
    return {
        "id": message.id,
        "date": date.isoformat() if date else None,
        "edit_date": edit_date.isoformat() if edit_date else None,
        "out": bool(getattr(message, "out", False)),
        "text": getattr(message, "message", None) or "",
        "media": serialize_media(message),
        "buttons": serialize_buttons(message),
        "entities": serialize_entities(message),
        "grouped_id": str(grouped_id) if grouped_id else None,
    }


def group_albums(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group messages sharing a `grouped_id` even if another message interleaved."""
    result: list[dict[str, Any]] = []
    album_index: dict[str, int] = {}

    for item in items:
        gid = item.get("grouped_id")
        clone = dict(item)
        clone.pop("grouped_id", None)
        if gid is not None and gid in album_index:
            parent = result[album_index[gid]]
            parent["album_items"].append(clone)
            # Propagate caption if only a later album item carried text.
            if not parent.get("text") and clone.get("text"):
                parent["text"] = clone["text"]
            if not parent.get("buttons") and clone.get("buttons"):
                parent["buttons"] = clone["buttons"]
        else:
            if gid is not None:
                clone["album"] = True
                clone["album_items"] = [dict(clone)]
                clone["album_items"][0].pop("album", None)
                clone["album_items"][0].pop("album_items", None)
                album_index[gid] = len(result)
            result.append(clone)

    return result


def serialize_callback_answer(answer: Any) -> CallbackAnswerInfo | None:
    """Convert Telethon's `BotCallbackAnswer` (returned by `msg.click`) into a model."""
    if answer is None:
        return None
    if not any(hasattr(answer, attr) for attr in ("message", "alert", "url", "cache_time")):
        return None
    return CallbackAnswerInfo(
        message=getattr(answer, "message", None),
        alert=bool(getattr(answer, "alert", False)),
        url=getattr(answer, "url", None),
        has_url=bool(getattr(answer, "has_url", False) or getattr(answer, "url", None)),
        cache_time=int(getattr(answer, "cache_time", 0) or 0),
        native_ui=bool(getattr(answer, "native_ui", False)),
    )


def serialize_bot_profile(handle: str, entity: Any, full_result: Any | None = None) -> BotProfile:
    """Build a complete `BotProfile` from a Telegram `User` + `users.UserFull`."""
    full_user = getattr(full_result, "full_user", full_result) if full_result is not None else None
    bot_info = getattr(full_user, "bot_info", None) if full_user is not None else None

    first = (getattr(entity, "first_name", "") or "").strip()
    last = (getattr(entity, "last_name", "") or "").strip()
    display_name = f"{first} {last}".strip() or handle

    commands: list[BotCommandInfo] = []
    if bot_info is not None:
        for cmd in getattr(bot_info, "commands", None) or ():
            raw_cmd = (getattr(cmd, "command", "") or "").lstrip("/")
            if raw_cmd:
                commands.append(
                    BotCommandInfo(
                        command=f"/{raw_cmd}",
                        description=(getattr(cmd, "description", "") or "").strip(),
                    )
                )

    menu_button: dict[str, Any] = {}
    raw_menu = getattr(bot_info, "menu_button", None) if bot_info is not None else None
    if raw_menu is not None:
        menu_cls = type(raw_menu).__name__
        if menu_cls == "BotMenuButton":
            menu_button = {
                "type": "web_app",
                "text": getattr(raw_menu, "text", ""),
                "url": getattr(raw_menu, "url", ""),
            }
        elif menu_cls == "BotMenuButtonCommands":
            menu_button = {"type": "commands"}
        else:
            menu_button = {"type": "default"}

    inline_placeholder = getattr(entity, "bot_inline_placeholder", None)

    return BotProfile(
        handle=handle,
        id=int(getattr(entity, "id", 0) or 0),
        username=getattr(entity, "username", None),
        display_name=display_name,
        is_bot=bool(getattr(entity, "bot", False)),
        verified=bool(getattr(entity, "verified", False)),
        scam=bool(getattr(entity, "scam", False)),
        fake=bool(getattr(entity, "fake", False)),
        restricted=bool(getattr(entity, "restricted", False)),
        active_users=getattr(entity, "bot_active_users", None),
        about=(getattr(full_user, "about", "") or "").strip() if full_user is not None else "",
        description=(getattr(bot_info, "description", "") or "").strip()
        if bot_info is not None
        else "",
        privacy_policy_url=getattr(bot_info, "privacy_policy_url", None)
        if bot_info is not None
        else None,
        commands=commands,
        menu_button=menu_button,
        inline_mode=inline_placeholder is not None,
        inline_placeholder=inline_placeholder,
        inline_geo=bool(getattr(entity, "bot_inline_geo", False)),
        can_join_groups=not bool(getattr(entity, "bot_nochats", False)),
        reads_all_group_messages=bool(getattr(entity, "bot_chat_history", False)),
        attach_menu=bool(getattr(entity, "bot_attach_menu", False)),
        has_main_app=bool(getattr(entity, "bot_has_main_app", False)),
        business=bool(getattr(entity, "bot_business", False)),
        forum_view=bool(getattr(entity, "bot_forum_view", False)),
        has_preview_medias=bool(getattr(bot_info, "has_preview_medias", False))
        if bot_info is not None
        else False,
    )
