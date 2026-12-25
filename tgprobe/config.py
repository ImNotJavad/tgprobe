"""Configuration loader for tgprobe.

Loads settings from environment variables with fallback to a local `.env` file
(zero external dependencies). Real environment variables always take precedence
over `.env` file values.

Required for live Telegram operations:
    API_ID, API_HASH  (from https://my.telegram.org)

Optional:
    SESSION_NAME      (default: "default")
    SESSION_DIR       (default: "<repo>/sessions")
    PROXY             (e.g. "socks5h://127.0.0.1:2080")
    MIN_ACTION_DELAY  (seconds between actions, default: 1.2)
    MAX_FLOOD_WAIT    (auto-sleep cap for FloodWaitError, default: 60)
    LLM_PROVIDER      ("gemini" or "openai")
    LLM_API_KEY       (optional API key for deep AI analysis)
    LLM_MODEL         (optional model override)
    LLM_BASE_URL      (optional custom endpoint for OpenAI-compatible APIs)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent

_PROXY_TYPES = {
    "socks5": "SOCKS5",
    "socks5h": "SOCKS5",
    "socks4": "SOCKS4",
    "http": "HTTP",
    "https": "HTTP",
}


def parse_dotenv(path: Path) -> dict[str, str]:
    """Parse a `.env` file into key-value pairs without mutating `os.environ`."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_dotenv(path: Path | None = None) -> None:
    """Populate `os.environ` from `.env` for keys not already present."""
    target = path or (ROOT / ".env")
    for key, value in parse_dotenv(target).items():
        if key not in os.environ:
            os.environ[key] = value


def _env_float(env: dict[str, str], key: str, default: float, errors: list[str]) -> float:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        if val < 0:
            raise ValueError("must be non-negative")
        return val
    except ValueError:
        errors.append(f"{key} must be a non-negative number")
        return default


def _env_int(env: dict[str, str], key: str, default: int, errors: list[str]) -> int:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        if val < 0:
            raise ValueError("must be non-negative")
        return val
    except ValueError:
        errors.append(f"{key} must be a non-negative integer")
        return default


@dataclass
class SafetyConfig:
    """Rate limiting and safety defaults protecting the user's Telegram account."""

    min_action_delay: float = 1.2
    max_flood_wait: int = 60
    block_destructive: bool = True
    block_payments: bool = True
    block_personal_data: bool = True


@dataclass
class LLMConfig:
    """Optional LLM configuration for deep AI-assisted reverse engineering."""

    provider: str = ""  # "gemini" | "openai"
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    proxy_url: str = ""
    timeout: float = 60.0

    @property
    def configured(self) -> bool:
        return bool(self.provider and self.api_key)

    @property
    def effective_model(self) -> str:
        if self.model:
            return self.model
        if self.provider == "gemini":
            return "gemini-2.5-flash"
        if self.provider == "openai":
            return "gpt-4o-mini"
        return ""


@dataclass
class Config:
    """Runtime configuration for tgprobe."""

    api_id: int = 0
    api_hash: str = ""
    session_name: str = "default"
    session_dir: Path = field(default_factory=lambda: ROOT / "sessions")
    proxy: dict | None = None
    proxy_label: str = ""
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    missing: list[str] = field(default_factory=list)

    @property
    def session_path(self) -> Path:
        """Path stem passed to Telethon (no side-effect directory creation)."""
        return self.session_dir / self.session_name

    def ensure_session_dir(self) -> Path:
        """Create the sessions directory on demand before writing a session."""
        self.session_dir.mkdir(parents=True, exist_ok=True)
        return self.session_path

    @property
    def session_file(self) -> Path:
        return Path(f"{self.session_path}.session")

    @property
    def ready(self) -> bool:
        return not self.missing

    @classmethod
    def load(
        cls,
        dotenv_path: Path | None = None,
        environ: dict[str, str] | None = None,
        session_name_override: str | None = None,
    ) -> Config:
        """Load configuration from `.env` + environment variables safely."""
        env: dict[str, str] = {}
        env.update(parse_dotenv(dotenv_path or (ROOT / ".env")))
        env.update(os.environ if environ is None else environ)

        missing: list[str] = []

        raw_api_id = (env.get("API_ID") or "").strip()
        api_id = 0
        if not raw_api_id:
            missing.append("API_ID")
        else:
            try:
                api_id = int(raw_api_id)
                if api_id <= 0:
                    raise ValueError
            except ValueError:
                missing.append("API_ID must be a positive integer")

        api_hash = (env.get("API_HASH") or "").strip()
        if not api_hash:
            missing.append("API_HASH")

        session_name = (
            session_name_override
            or (env.get("SESSION_NAME") or "default").strip()
            or "default"
        )
        # Prevent path traversal in session names.
        if "/" in session_name or "\\" in session_name or ".." in session_name:
            missing.append("SESSION_NAME must not contain path separators or '..'")

        raw_dir = (env.get("SESSION_DIR") or "").strip()
        session_dir = Path(raw_dir).expanduser().resolve() if raw_dir else (ROOT / "sessions")

        proxy = None
        proxy_label = ""
        raw_proxy = (env.get("PROXY") or "").strip()
        if raw_proxy:
            try:
                proxy, proxy_label = cls._parse_proxy(raw_proxy)
            except ValueError as exc:
                missing.append(str(exc))

        safety = SafetyConfig(
            min_action_delay=_env_float(env, "MIN_ACTION_DELAY", 1.2, missing),
            max_flood_wait=_env_int(env, "MAX_FLOOD_WAIT", 60, missing),
        )

        # LLM config supports both explicit LLM_* and standard GEMINI_API_KEY / OPENAI_API_KEY
        llm_provider = (env.get("LLM_PROVIDER") or "").strip().lower()
        llm_api_key = (env.get("LLM_API_KEY") or "").strip()
        if not llm_api_key:
            if (not llm_provider or llm_provider == "gemini") and env.get("GEMINI_API_KEY"):
                llm_provider = "gemini"
                llm_api_key = env["GEMINI_API_KEY"].strip()
            elif (not llm_provider or llm_provider == "openai") and env.get("OPENAI_API_KEY"):
                llm_provider = "openai"
                llm_api_key = env["OPENAI_API_KEY"].strip()
        if llm_api_key and not llm_provider:
            llm_provider = "gemini" if llm_api_key.startswith("AIza") else "openai"

        llm_proxy = (env.get("LLM_PROXY") or "").strip()
        if not llm_proxy and raw_proxy.lower().startswith(("http://", "https://")):
            llm_proxy = raw_proxy
        llm = LLMConfig(
            provider=llm_provider,
            api_key=llm_api_key,
            model=(env.get("LLM_MODEL") or "").strip(),
            base_url=(env.get("LLM_BASE_URL") or "").strip(),
            proxy_url=llm_proxy,
            timeout=_env_float(env, "LLM_TIMEOUT", 60.0, missing),
        )

        return cls(
            api_id=api_id,
            api_hash=api_hash,
            session_name=session_name,
            session_dir=session_dir,
            proxy=proxy,
            proxy_label=proxy_label,
            safety=safety,
            llm=llm,
            missing=missing,
        )

    @staticmethod
    def _parse_proxy(raw: str) -> tuple[dict | None, str]:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _PROXY_TYPES or not parsed.hostname or not parsed.port:
            raise ValueError("PROXY must look like scheme://host:port")
        try:
            from python_socks import ProxyType
        except ImportError as exc:  # pragma: no cover
            raise ValueError("python-socks is required when PROXY is set") from exc

        proxy: dict = {
            "proxy_type": getattr(ProxyType, _PROXY_TYPES[scheme]),
            "addr": parsed.hostname,
            "port": parsed.port,
            # socks5h resolves DNS through the proxy (rdns=True).
            "rdns": scheme == "socks5h",
        }
        if parsed.username:
            proxy["username"] = parsed.username
            proxy["password"] = parsed.password or ""
        return proxy, f"{scheme}://{parsed.hostname}:{parsed.port}"
