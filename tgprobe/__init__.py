"""tgprobe — Black-box Telegram bot inspector, crawler, and optimization auditor."""

from .config import Config, LLMConfig, SafetyConfig
from .models import (
    AuditReport,
    BotCommandInfo,
    BotDossier,
    BotProfile,
    CallbackAnswerInfo,
    ClickObservation,
    CrawlConfig,
    DossierDiff,
    Finding,
    InlineProbeResult,
    Recommendation,
    StateNode,
    Transition,
)

__version__ = "1.0.0b1"

__all__ = [
    "__version__",
    "AuditReport",
    "BotCommandInfo",
    "BotDossier",
    "BotProfile",
    "CallbackAnswerInfo",
    "ClickObservation",
    "Config",
    "CrawlConfig",
    "DossierDiff",
    "Finding",
    "InlineProbeResult",
    "LLMConfig",
    "Recommendation",
    "SafetyConfig",
    "StateNode",
    "Transition",
]
