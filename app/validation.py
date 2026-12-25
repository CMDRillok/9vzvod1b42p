from __future__ import annotations

import re
from datetime import date
from urllib.parse import urlparse

MAX_NICKNAME_LENGTH = 64
MAX_CATEGORY_LENGTH = 48
MAX_ENTRY_TEXT_LENGTH = 2000
MAX_PROJECT_TITLE_LENGTH = 120
MAX_PROJECT_DESCRIPTION_LENGTH = 4000
MAX_PROJECT_PHOTO_BYTES = 5 * 1024 * 1024
MAX_PROOF_PHOTOS = 5
MAX_PROOF_PHOTO_BYTES = 5 * 1024 * 1024
MAX_PROOF_COMMENT_LENGTH = 2000
MAX_TELEGRAM_URL_LENGTH = 255
MAX_ADMIN_USERNAME_LENGTH = 32
MIN_PASSWORD_LENGTH = 8

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_TELEGRAM_USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{2,31}$")
_ALLOWED_TELEGRAM_HOSTS = {"t.me", "www.t.me", "telegram.me", "www.telegram.me"}


class ValidationError(ValueError):
    """Ошибка валидации, текст которой можно показать пользователю."""


def validate_admin_username(value: str) -> str:
    username = (value or "").strip()
    if not _USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "Логин администратора: 3–32 символа, только латинские буквы, цифры, точка, дефис и подчёркивание."
        )
    return username


def validate_user_login(value: str) -> str:
    login = (value or "").strip()
    if not _USERNAME_RE.fullmatch(login):
        raise ValidationError(
            "Логин: 3–32 символа, только латинские буквы, цифры, точка, дефис и подчёркивание."
        )
    return login


def validate_password(value: str) -> str:
    password = value or ""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Пароль должен быть не короче {MIN_PASSWORD_LENGTH} символов.")
    if len(password) > 256:
        raise ValidationError("Пароль слишком длинный.")
    return password


def validate_nickname(value: str) -> str:
    nickname = (value or "").strip()
    if not nickname:
        raise ValidationError("Укажите ник.")
    if len(nickname) > MAX_NICKNAME_LENGTH:
        raise ValidationError(f"Ник не должен быть длиннее {MAX_NICKNAME_LENGTH} символов.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in nickname):
        raise ValidationError("Ник не должен содержать управляющие символы.")
    return nickname


def normalize_telegram_url(value: str) -> str | None:
    """Приводит @username и t.me/... к https-ссылке; пустое значение допустимо."""
    raw = (value or "").strip()
    if not raw:
        return None
    if len(raw) > MAX_TELEGRAM_URL_LENGTH:
        raise ValidationError("Ссылка на Telegram слишком длинная.")
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValidationError("Ссылка на Telegram не должна содержать пробелы.")

    if raw.startswith("@"):
        raw = "https://t.me/" + raw[1:]
    elif raw.startswith("t.me/") or raw.startswith("telegram.me/"):
        raw = "https://" + raw
    elif not raw.startswith(("https://", "http://")):
        raise ValidationError("Укажите ссылку вида https://t.me/username или @username.")

    if raw.startswith("http://"):
        raw = "https://" + raw[len("http://") :]

    parsed = urlparse(raw)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_TELEGRAM_HOSTS:
        raise ValidationError("Ссылка должна вести на t.me или telegram.me.")
    if not parsed.path or parsed.path == "/":
        raise ValidationError("В ссылке на Telegram должен быть указан профиль или чат.")
    return raw


def validate_telegram_username(value: str) -> str:
    """Проверяет юзернейм для заявки и возвращает ссылку https://t.me/username."""
    raw = (value or "").strip()
    if not raw:
        raise ValidationError("Укажите Telegram-юзернейм.")
    if raw.startswith("@"):
        username = raw[1:]
    elif raw.startswith(("https://", "http://", "t.me/", "telegram.me/")):
        parsed_url = urlparse(normalize_telegram_url(raw) or "")
        if parsed_url.query or parsed_url.fragment or parsed_url.path.count("/") != 1:
            raise ValidationError("Укажите только юзернейм, например @username.")
        username = parsed_url.path.lstrip("/")
    else:
        username = raw
    if not _TELEGRAM_USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "Telegram-юзернейм: 3–32 символа, латинские буквы, цифры и подчёркивание, начинается с буквы."
        )
    return f"https://t.me/{username}"


def validate_category_name(value: str) -> str:
    name = (value or "").strip()
    if not name:
        raise ValidationError("Укажите название категории.")
    if len(name) > MAX_CATEGORY_LENGTH:
        raise ValidationError(f"Название категории не должно быть длиннее {MAX_CATEGORY_LENGTH} символов.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValidationError("Название категории не должно содержать управляющие символы.")
    return name


def parse_sign(value: object) -> int:
    raw = str(value).strip()
    if raw in {"1", "+1", "plus"}:
        return 1
    if raw in {"-1", "minus"}:
        return -1
    raise ValidationError("Выберите тип записи: заслуга или замечание.")


def sign_label(sign: int) -> str:
    return "Заслуга" if sign == 1 else "Замечание"


def validate_entry_text(value: str) -> str:
    text = (value or "").strip()
    if not text:
        raise ValidationError("Напишите, что именно сделал человек.")
    if len(text) > MAX_ENTRY_TEXT_LENGTH:
        raise ValidationError(f"Текст записи не должен быть длиннее {MAX_ENTRY_TEXT_LENGTH} символов.")
    return text


def parse_event_date(value: str, *, today: date | None = None) -> str:
    today = today or date.today()
    raw = (value or "").strip()
    if not raw:
        raw = today.isoformat()
    try:
        parsed = date.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError("Укажите дату в формате ГГГГ-ММ-ДД.") from exc
    if parsed.year < 2000:
        raise ValidationError("Дата выглядит слишком старой. Укажите дату начиная с 2000 года.")
    if parsed > today:
        raise ValidationError("Дата записи не может быть в будущем.")
    return parsed.isoformat()


def validate_project_title(value: str) -> str:
    title = (value or "").strip()
    if not title:
        raise ValidationError("Укажите название проекта.")
    if len(title) > MAX_PROJECT_TITLE_LENGTH:
        raise ValidationError(
            f"Название проекта не должно быть длиннее {MAX_PROJECT_TITLE_LENGTH} символов."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in title):
        raise ValidationError("Название проекта не должно содержать управляющие символы.")
    return title


def validate_project_description(value: str) -> str:
    description = (value or "").strip()
    if not description:
        raise ValidationError("Добавьте описание проекта.")
    if len(description) > MAX_PROJECT_DESCRIPTION_LENGTH:
        raise ValidationError(
            "Описание проекта не должно быть длиннее "
            f"{MAX_PROJECT_DESCRIPTION_LENGTH} символов."
        )
    return description


def parse_project_date(value: str, *, today: date | None = None) -> str:
    today = today or date.today()
    raw = (value or "").strip()
    if not raw:
        raise ValidationError("Укажите дату проекта.")
    try:
        parsed = date.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError("Укажите дату проекта в формате ГГГГ-ММ-ДД.") from exc
    if parsed.year < 2000:
        raise ValidationError(
            "Дата проекта выглядит слишком старой. Укажите дату начиная с 2000 года."
        )
    if parsed > today:
        raise ValidationError("Дата проекта не может быть в будущем.")
    return parsed.isoformat()


def validate_proof_comment(value: str) -> str:
    comment = (value or "").strip()
    if len(comment) > MAX_PROOF_COMMENT_LENGTH:
        raise ValidationError(
            f"Комментарий к пруфу не должен быть длиннее {MAX_PROOF_COMMENT_LENGTH} символов."
        )
    return comment


def detect_image_extension(data: bytes) -> str:
    """Проверяет сигнатуру изображения и возвращает безопасное расширение файла."""
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    raise ValidationError("Фотография должна быть в формате JPEG, PNG, WebP или GIF.")


def format_date_ru(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return date.fromisoformat(value[:10]).strftime("%d.%m.%Y")
    except ValueError:
        return value
