"""Typed data models for tgprobe bot reconnaissance, crawling, auditing, and diffing."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


def to_dict(obj: Any) -> Any:
    """Recursively convert dataclasses into JSON-serializable plain dicts."""
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    if isinstance(obj, list):
        return [to_dict(x) for x in obj]
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    return obj


@dataclass
class CallbackAnswerInfo:
    """Response returned directly by Telegram's `answerCallbackQuery`."""

    message: str | None = None
    alert: bool = False
    url: str | None = None
    has_url: bool = False
    cache_time: int = 0
    native_ui: bool = False


@dataclass
class ClickObservation:
    """Full observed result of clicking an inline button (toast + edit + new replies)."""

    message_id: int
    button_index: int | None
    button_text: str | None
    effect: str  # edited | replied | edited_and_replied | callback_toast | callback_alert | callback_url | no_response | error
    latency_ms: int
    callback_answer: CallbackAnswerInfo | None = None
    callback_timed_out: bool = False
    edited_message: dict[str, Any] | None = None
    replies: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


@dataclass
class BotCommandInfo:
    """One command registered in Telegram's BotInfo (`setMyCommands`)."""

    command: str
    description: str = ""


@dataclass
class BotProfile:
    """Official bot metadata extracted via Telegram's `GetFullUserRequest`."""

    handle: str
    id: int = 0
    username: str | None = None
    display_name: str = ""
    is_bot: bool = True
    verified: bool = False
    scam: bool = False
    fake: bool = False
    restricted: bool = False
    active_users: int | None = None
    about: str = ""
    description: str = ""
    privacy_policy_url: str | None = None
    commands: list[BotCommandInfo] = field(default_factory=list)
    menu_button: dict[str, Any] = field(default_factory=dict)
    inline_mode: bool = False
    inline_placeholder: str | None = None
    inline_geo: bool = False
    can_join_groups: bool = True
    reads_all_group_messages: bool = False
    attach_menu: bool = False
    has_main_app: bool = False
    business: bool = False
    forum_view: bool = False
    has_preview_medias: bool = False


@dataclass
class StateNode:
    """One unique screen/state discovered while crawling a Telegram bot."""

    state_id: str
    fingerprint: str
    title: str
    trigger: str
    depth: int
    message_ids: list[int] = field(default_factory=list)
    sample_text: str = ""
    keyboard_type: str | None = None
    buttons: list[dict[str, Any]] = field(default_factory=list)
    secondary_keyboard_type: str | None = None
    secondary_buttons: list[dict[str, Any]] = field(default_factory=list)
    media_kinds: list[str] = field(default_factory=list)
    entities: list[dict[str, Any]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    webapps: list[dict[str, str]] = field(default_factory=list)
    has_back_button: bool = False
    forced_join_detected: bool = False
    explored: bool = False
    latency_ms: int | None = None
    visit_count: int = 1


@dataclass
class Transition:
    """Directed edge between two bot states triggered by a command or button."""

    from_state: str
    to_state: str | None
    action_type: str  # command | inline_click | reply_button | probe
    label: str
    callback_data: str | None = None
    effect: str = ""
    latency_ms: int | None = None
    callback_answer: dict[str, Any] | None = None
    callback_timed_out: bool = False
    skipped_reason: str | None = None
    error: str | None = None


@dataclass
class InlineProbeResult:
    """Result of probing a bot's inline mode (`@bot query`)."""

    supported: bool
    query: str = ""
    result_count: int = 0
    result_types: list[str] = field(default_factory=list)
    sample_titles: list[str] = field(default_factory=list)
    latency_ms: int | None = None
    error: str | None = None


@dataclass
class CrawlConfig:
    """Bounds and options controlling automated black-box bot exploration."""

    max_depth: int = 3
    max_actions: int = 35
    max_buttons_per_state: int = 12
    action_delay: float = 1.2
    reply_timeout: float = 12.0
    probe_timeout: float = 4.0
    quiet_window: float = 1.1
    probe_commands: bool = True
    probe_unknown_command: bool = True
    probe_inline: bool = True
    crawl_inline_buttons: bool = True
    crawl_reply_buttons: bool = True
    max_pagination_steps: int = 1
    safety_profile: str = "strict"  # strict | explore
    allow_state_changes: bool = False
    allow_unsafe: bool = False
    extra_commands: list[str] = field(default_factory=list)


@dataclass
class BotDossier:
    """Complete black-box reconnaissance and crawl artifact for a Telegram bot."""

    schema_version: str = "2.0"
    generated_at: str = ""
    target: str = ""
    profile: BotProfile = field(default_factory=lambda: BotProfile(handle=""))
    crawl_config: dict[str, Any] = field(default_factory=dict)
    states: list[StateNode] = field(default_factory=list)
    transitions: list[Transition] = field(default_factory=list)
    inline_probe: InlineProbeResult | None = None
    unknown_command_probe: dict[str, Any] | None = None
    operator_user_id: int | None = None
    redacted: bool = False
    stats: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """One diagnostic finding discovered by the offline analyzer."""

    id: str
    category: str  # discoverability | ux | performance | reliability | security | architecture
    severity: str  # high | medium | low | info
    title_en: str
    title_fa: str
    detail_en: str
    detail_fa: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class Recommendation:
    """Concrete, actionable optimization or re-architecture recommendation."""

    id: str
    priority: str  # high | medium | low
    area: str
    title_en: str
    title_fa: str
    rationale_en: str
    rationale_fa: str
    action_en: str
    action_fa: str


@dataclass
class AuditReport:
    """Structured analysis and optimization report derived from a BotDossier."""

    target: str
    overall_score: int
    pillar_scores: dict[str, int]
    feature_inventory: dict[str, Any]
    callback_schema: dict[str, Any]
    performance: dict[str, Any]
    architecture_profile: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    mermaid: str = ""
    llm_analysis: str | None = None
    llm_provider: str | None = None


@dataclass
class DossierDiff:
    """Structured comparison between two saved BotDossier snapshots."""

    target_before: str
    target_after: str
    score_before: int
    score_after: int
    score_delta: int
    pillar_deltas: dict[str, int] = field(default_factory=dict)
    commands_added: list[str] = field(default_factory=list)
    commands_removed: list[str] = field(default_factory=list)
    callbacks_added: list[str] = field(default_factory=list)
    callbacks_removed: list[str] = field(default_factory=list)
    states_added: list[str] = field(default_factory=list)
    states_removed: list[str] = field(default_factory=list)
    findings_added: list[str] = field(default_factory=list)
    findings_resolved: list[str] = field(default_factory=list)
    latency_median_before_ms: int = 0
    latency_median_after_ms: int = 0
    latency_median_delta_ms: int = 0
