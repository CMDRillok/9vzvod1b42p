from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    db_path: Path
    secret_key: str
    bot_token: str = ""
    bot_username: str = ""
    host: str = "127.0.0.1"
    port: int = 8000
    session_https_only: bool = False
    invite_ttl_hours: int = 24


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _get_or_create_secret(data_dir: Path) -> str:
    env_secret = os.getenv("APP_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret

    secret_path = data_dir / ".secret_key"
    if secret_path.exists():
        stored = secret_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    data_dir.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_urlsafe(48)
    secret_path.write_text(secret, encoding="utf-8")
    try:
        secret_path.chmod(0o600)
    except OSError:
        pass
    return secret


def load_settings(env_file: str | Path | None = None) -> Settings:
    """Загружает настройки из окружения и .env (если файл есть)."""
    load_dotenv(Path(env_file) if env_file else BASE_DIR / ".env")

    data_dir = BASE_DIR / "data"
    db_path = Path(os.getenv("DATABASE_PATH", "data/contributions.db").strip() or "data/contributions.db")
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path

    bot_username = os.getenv("BOT_USERNAME", "").strip().lstrip("@")
    ttl_hours = max(1, _env_int("INVITE_TTL_HOURS", 24))

    return Settings(
        db_path=db_path,
        secret_key=_get_or_create_secret(data_dir),
        bot_token=os.getenv("BOT_TOKEN", "").strip(),
        bot_username=bot_username,
        host=os.getenv("HOST", "127.0.0.1").strip() or "127.0.0.1",
        port=_env_int("PORT", 8000),
        session_https_only=_env_bool("SESSION_HTTPS_ONLY", False),
        invite_ttl_hours=ttl_hours,
    )
