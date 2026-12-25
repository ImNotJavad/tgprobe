"""Backwards-compatibility re-export of `tgprobe.client`."""

from tgprobe.client import (
    FloodLimitExceeded,
    NotAuthorized,
    SessionBot,
    group_albums,
    serialize,
    serialize_message,
)

__all__ = [
    "FloodLimitExceeded",
    "NotAuthorized",
    "SessionBot",
    "group_albums",
    "serialize",
    "serialize_message",
]
