"""Backwards-compatibility re-export of `tgprobe.config`."""

from tgprobe.config import ROOT, Config, LLMConfig, SafetyConfig, load_dotenv, parse_dotenv

__all__ = ["ROOT", "Config", "LLMConfig", "SafetyConfig", "load_dotenv", "parse_dotenv"]
