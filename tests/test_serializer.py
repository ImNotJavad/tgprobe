"""Tests for Telethon 1.46+ message, button, media, album, and BotInfo serialization."""

from __future__ import annotations

import datetime
import unittest
from types import SimpleNamespace

from telethon.tl import types as tl

from tgprobe.serializer import (
    decode_callback_data,
    group_albums,
    serialize_bot_profile,
    serialize_message,
)


def _fake_message(**kwargs):
    defaults = {
        "id": 1,
        "date": datetime.datetime(2026, 1, 1, 12, 0, tzinfo=datetime.timezone.utc),
        "edit_date": None,
        "out": False,
        "message": "",
        "photo": None,
        "gif": None,
        "video": None,
        "voice": None,
        "audio": None,
        "sticker": None,
        "document": None,
        "poll": None,
        "invoice": None,
        "contact": None,
        "venue": None,
        "geo": None,
        "dice": None,
        "web_page": None,
        "reply_markup": None,
        "entities": None,
        "grouped_id": None,
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


class TestSerializer(unittest.TestCase):
    def test_inline_buttons_telethon_146_types(self) -> None:
        markup = tl.ReplyInlineMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(
                            text="Settings",
                            type=tl.InlineButtonTypeCallback(data=b"menu:settings"),
                        ),
                        tl.KeyboardButton(
                            text="Docs",
                            type=tl.InlineButtonTypeUrl(url="https://example.com/docs"),
                        ),
                    ]
                ),
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(
                            text="Open App",
                            type=tl.InlineButtonTypeWebView(url="https://app.example.com"),
                        ),
                        tl.KeyboardButton(
                            text="Share",
                            type=tl.InlineButtonTypeSwitchInline(query="top", same_peer=False),
                        ),
                        tl.KeyboardButton(
                            text="Copy Code",
                            type=tl.InlineButtonTypeCopy(copy_text="PROMO2026"),
                        ),
                        tl.KeyboardButton(
                            text="Pay 50 Stars",
                            type=tl.InlineButtonTypeBuy(),
                        ),
                    ]
                ),
            ]
        )
        msg = _fake_message(id=10, message="Main Menu", reply_markup=markup)
        data = serialize_message(msg)
        kb = data["buttons"]
        self.assertEqual(kb["type"], "inline")
        self.assertEqual(kb["rows"], [["Settings", "Docs"], ["Open App", "Share", "Copy Code", "Pay 50 Stars"]])
        kinds = [b["kind"] for b in kb["buttons"]]
        self.assertEqual(kinds, ["callback", "url", "web_app", "switch_inline", "copy", "buy"])
        self.assertEqual(kb["buttons"][0]["callback_data"], "menu:settings")
        self.assertEqual(kb["buttons"][0]["callback_bytes"], 13)
        self.assertEqual(kb["buttons"][1]["url"], "https://example.com/docs")
        self.assertEqual(kb["buttons"][2]["url"], "https://app.example.com")
        self.assertEqual(kb["buttons"][3]["inline_query"], "top")
        self.assertEqual(kb["buttons"][4]["copy_text"], "PROMO2026")

    def test_reply_keyboard_and_personal_data_buttons(self) -> None:
        markup = tl.ReplyKeyboardMarkup(
            rows=[
                tl.KeyboardButtonRow(
                    buttons=[
                        tl.KeyboardButton(text="Help", type=tl.ButtonTypeDefault()),
                        tl.KeyboardButton(text="Share Phone", type=tl.ButtonTypeRequestPhone()),
                        tl.KeyboardButton(text="Location", type=tl.ButtonTypeRequestGeoLocation()),
                    ]
                )
            ],
            resize=True,
        )
        data = serialize_message(_fake_message(id=11, reply_markup=markup))
        self.assertEqual(data["buttons"]["type"], "reply")
        self.assertTrue(data["buttons"]["resize"])
        self.assertEqual(
            [b["kind"] for b in data["buttons"]["buttons"]],
            ["reply", "request_phone", "request_geo"],
        )

    def test_binary_callback_data_falls_back_to_hex(self) -> None:
        text, hex_str, byte_len = decode_callback_data(b"\xff\xfe\x01")
        self.assertEqual(text, "hex:fffe01")
        self.assertEqual(hex_str, "fffe01")
        self.assertEqual(byte_len, 3)

    def test_entities_utf16_offsets_with_emojis(self) -> None:
        # '🚀 ' is 2 UTF-16 code units + 1 space = offset 3 for 'https://demo.io'
        text = "🚀 https://demo.io سلام"
        msg = _fake_message(
            id=12,
            message=text,
            entities=[tl.MessageEntityUrl(offset=3, length=15)],
        )
        data = serialize_message(msg)
        self.assertEqual(data["entities"][0]["text"], "https://demo.io")
        self.assertEqual(data["entities"][0]["url"], "https://demo.io")

    def test_entities_and_non_consecutive_album_grouping(self) -> None:
        m1 = serialize_message(
            _fake_message(
                id=1,
                message="Try /start on https://example.org",
                entities=[
                    tl.MessageEntityBotCommand(offset=4, length=6),
                    tl.MessageEntityUrl(offset=14, length=19),
                ],
                grouped_id=999,
                photo=object(),
            )
        )
        m2 = serialize_message(_fake_message(id=2, message="Separate note"))
        m3 = serialize_message(_fake_message(id=3, grouped_id=999, photo=object()))

        self.assertEqual(m1["entities"][0]["command"], "/start")
        self.assertEqual(m1["entities"][1]["url"], "https://example.org")

        grouped = group_albums([m1, m2, m3])
        self.assertEqual(len(grouped), 2)
        self.assertTrue(grouped[0]["album"])
        self.assertEqual(len(grouped[0]["album_items"]), 2)
        self.assertEqual(grouped[1]["id"], 2)

    def test_bot_profile_serialization(self) -> None:
        entity = SimpleNamespace(
            id=777,
            first_name="Shop",
            last_name="Bot",
            username="shop_demo_bot",
            bot=True,
            verified=False,
            scam=False,
            fake=False,
            restricted=False,
            bot_active_users=12500,
            bot_inline_placeholder="Search products...",
            bot_inline_geo=False,
            bot_nochats=True,
            bot_chat_history=False,
            bot_attach_menu=True,
            bot_has_main_app=True,
            bot_business=False,
            bot_forum_view=False,
        )
        bot_info = SimpleNamespace(
            description="Order items fast.",
            privacy_policy_url="https://shop.example.com/privacy",
            has_preview_medias=True,
            commands=[
                SimpleNamespace(command="start", description="Open main menu"),
                SimpleNamespace(command="orders", description="View your orders"),
            ],
            menu_button=tl.BotMenuButton(text="Store", url="https://shop.example.com/app"),
        )
        full = SimpleNamespace(full_user=SimpleNamespace(about="Official demo shop", bot_info=bot_info))
        profile = serialize_bot_profile("@shop_demo_bot", entity, full)
        self.assertEqual(profile.display_name, "Shop Bot")
        self.assertEqual(profile.active_users, 12500)
        self.assertTrue(profile.inline_mode)
        self.assertFalse(profile.can_join_groups)
        self.assertEqual(len(profile.commands), 2)
        self.assertEqual(profile.commands[0].command, "/start")
        self.assertEqual(profile.menu_button["type"], "web_app")
        self.assertEqual(profile.menu_button["url"], "https://shop.example.com/app")


if __name__ == "__main__":
    unittest.main()
