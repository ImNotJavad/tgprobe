"""Backwards-compatibility shim for the legacy `tgtest` package name.

New code should import from `tgprobe` directly.
"""

from tgprobe import __version__
from tgprobe.client import NotAuthorized, SessionBot, group_albums, serialize
from tgprobe.config import Config

__all__ = [
    "__version__",
    "Config",
    "NotAuthorized",
    "SessionBot",
    "group_albums",
    "serialize",
]
