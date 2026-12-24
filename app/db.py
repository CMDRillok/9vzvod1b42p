from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .security import hash_password, new_invite_token, verify_password
from .validation import (
    ValidationError,
    normalize_telegram_url,
    parse_event_date,
    parse_sign,
    validate_admin_username,
    validate_category_name,
    validate_entry_text,
    validate_nickname,
    validate_password,
)

DEFAULT_CATEGORIES = (
    "Помощь",
    "Инициатива",
    "Качество работы",
    "Срыв срока",
    "Ошибка",
    "Нарушение",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname TEXT NOT NULL UNIQUE COLLATE NOCASE,
    nickname_folded TEXT NOT NULL UNIQUE,
    telegram_url TEXT,
    telegram_user_id INTEGER UNIQUE,
    telegram_username TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name_folded TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    admin_id INTEGER NOT NULL REFERENCES admins(id),
    sign INTEGER NOT NULL CHECK (sign IN (-1, 1)),
    category_id INTEGER NOT NULL REFERENCES categories(id),
    text TEXT NOT NULL,
    event_date TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT,
    deleted_at TEXT,
    deleted_by INTEGER REFERENCES admins(id)
);

CREATE INDEX IF NOT EXISTS idx_entries_person_active
    ON entries(person_id, deleted_at, event_date DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS entry_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id INTEGER NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    changed_by INTEGER NOT NULL REFERENCES admins(id),
    changed_at TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('edited', 'deleted')),
    sign INTEGER NOT NULL,
    category_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    event_date TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revisions_entry ON entry_revisions(entry_id);

CREATE TABLE IF NOT EXISTS telegram_invites (
    token TEXT PRIMARY KEY,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL REFERENCES admins(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_invites_person ON telegram_invites(person_id);
"""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def utc_now_iso() -> str:
    return to_iso(utc_now())


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
            seeded = conn.execute(
                "SELECT value FROM settings WHERE key = 'default_categories_seeded'"
            ).fetchone()
            if seeded is None:
                now = utc_now_iso()
                conn.executemany(
                    "INSERT OR IGNORE INTO categories(name, name_folded, created_at) VALUES (?, ?, ?)",
                    [(name, name.casefold(), now) for name in DEFAULT_CATEGORIES],
                )
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES ('default_categories_seeded', '1')"
                )

    # ------------------------------------------------------------------ settings

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO settings(key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

    # -------------------------------------------------------------------- admins

    def create_admin(self, username: str, password: str) -> int:
        username = validate_admin_username(username)
        password = validate_password(password)
        now = utc_now_iso()
        try:
            with self.connect() as conn:
                cur = conn.execute(
                    "INSERT INTO admins(username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, hash_password(password), now),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Администратор с таким логином уже существует.") from exc

    def get_admin(self, admin_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
        return dict(row) if row else None

    def get_admin_by_username(self, username: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM admins WHERE username = ?",
                ((username or "").strip(),),
            ).fetchone()
        return dict(row) if row else None

    def authenticate_admin(self, username: str, password: str) -> dict[str, Any] | None:
        admin = self.get_admin_by_username(username)
        if admin is None or not verify_password(password or "", admin["password_hash"]):
            return None
        return admin

    def list_admins(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, username, created_at FROM admins ORDER BY username COLLATE NOCASE"
            ).fetchall()
        return [dict(row) for row in rows]

    def count_admins(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM admins").fetchone()
        return int(row["n"])

    def set_admin_password(self, admin_id: int, password: str) -> None:
        password = validate_password(password)
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE admins SET password_hash = ? WHERE id = ?",
                (hash_password(password), admin_id),
            )
            if cur.rowcount == 0:
                raise ValidationError("Администратор не найден.")

    # --------------------------------------------------------------------- people

    def list_people(self, query: str = "") -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    p.*,
                    COUNT(e.id) AS entries_count,
                    COALESCE(SUM(CASE WHEN e.sign = 1 THEN 1 ELSE 0 END), 0) AS plus_count,
                    COALESCE(SUM(CASE WHEN e.sign = -1 THEN 1 ELSE 0 END), 0) AS minus_count
                FROM people p
                LEFT JOIN entries e
                    ON e.person_id = p.id AND e.deleted_at IS NULL
                GROUP BY p.id
                ORDER BY p.nickname COLLATE NOCASE
                """
            ).fetchall()
        people = [dict(row) for row in rows]
        needle = (query or "").strip().casefold()
        if needle:
            people = [p for p in people if needle in p["nickname"].casefold()]
        return people

    def get_person(self, person_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM people WHERE id = ?", (person_id,)).fetchone()
        return dict(row) if row else None

    def get_person_by_telegram_id(self, telegram_user_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM people WHERE telegram_user_id = ?",
                (telegram_user_id,),
            ).fetchone()
        return dict(row) if row else None

    def create_person(self, nickname: str, telegram_url: str | None) -> int:
        nickname = validate_nickname(nickname)
        url = normalize_telegram_url(telegram_url or "")
        now = utc_now_iso()
        try:
            with self.connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO people(nickname, nickname_folded, telegram_url, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (nickname, nickname.casefold(), url, now, now),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Человек с таким ником уже существует.") from exc

    def update_person(self, person_id: int, nickname: str, telegram_url: str | None) -> None:
        nickname = validate_nickname(nickname)
        url = normalize_telegram_url(telegram_url or "")
        try:
            with self.connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE people
                    SET nickname = ?, nickname_folded = ?, telegram_url = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (nickname, nickname.casefold(), url, utc_now_iso(), person_id),
                )
                if cur.rowcount == 0:
                    raise ValidationError("Человек не найден.")
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Человек с таким ником уже существует.") from exc

    def unbind_telegram(self, person_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                """
                UPDATE people
                SET telegram_user_id = NULL, telegram_username = NULL, updated_at = ?
                WHERE id = ?
                """,
                (utc_now_iso(), person_id),
            )
        return cur.rowcount > 0

    def get_overall_stats(self) -> dict[str, int]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM people) AS people_count,
                    (SELECT COUNT(*) FROM people WHERE telegram_user_id IS NOT NULL) AS bound_count,
                    (SELECT COUNT(*) FROM entries WHERE deleted_at IS NULL) AS entries_count,
                    (SELECT COUNT(*) FROM entries WHERE deleted_at IS NULL AND sign = 1) AS plus_count,
                    (SELECT COUNT(*) FROM entries WHERE deleted_at IS NULL AND sign = -1) AS minus_count
                """
            ).fetchone()
        return {key: int(row[key]) for key in row.keys()}

    # ----------------------------------------------------------------- categories

    def list_categories(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT c.*, COUNT(e.id) AS usage_count
                FROM categories c
                LEFT JOIN entries e ON e.category_id = c.id
                GROUP BY c.id
                ORDER BY c.name COLLATE NOCASE
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def get_category(self, category_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM categories WHERE id = ?", (category_id,)
            ).fetchone()
        return dict(row) if row else None

    def create_category(self, name: str) -> int:
        name = validate_category_name(name)
        try:
            with self.connect() as conn:
                cur = conn.execute(
                    "INSERT INTO categories(name, name_folded, created_at) VALUES (?, ?, ?)",
                    (name, name.casefold(), utc_now_iso()),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Категория с таким названием уже существует.") from exc

    def delete_category(self, category_id: int) -> None:
        with self.connect() as conn:
            category = conn.execute(
                "SELECT id FROM categories WHERE id = ?", (category_id,)
            ).fetchone()
            if category is None:
                raise ValidationError("Категория не найдена.")
            used = conn.execute(
                "SELECT COUNT(*) AS n FROM entries WHERE category_id = ?", (category_id,)
            ).fetchone()["n"]
            if used:
                raise ValidationError(
                    "Нельзя удалить категорию: по ней уже есть записи. Оставьте её как есть."
                )
            conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))

    # -------------------------------------------------------------------- entries

    def _validate_entry_fields(
        self,
        conn: sqlite3.Connection,
        sign: object,
        category_id: object,
        text: str,
        event_date: str,
    ) -> tuple[int, int, str, str]:
        clean_sign = parse_sign(sign)
        clean_text = validate_entry_text(text)
        clean_date = parse_event_date(event_date)
        try:
            category_id_int = int(category_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Выберите категорию.") from exc
        category = conn.execute(
            "SELECT id FROM categories WHERE id = ?", (category_id_int,)
        ).fetchone()
        if category is None:
            raise ValidationError("Выбранная категория не найдена.")
        return clean_sign, category_id_int, clean_text, clean_date

    @staticmethod
    def _active_entry_row(conn: sqlite3.Connection, entry_id: int) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT e.*, c.name AS category_name, a.username AS admin_username
            FROM entries e
            JOIN categories c ON c.id = e.category_id
            JOIN admins a ON a.id = e.admin_id
            WHERE e.id = ? AND e.deleted_at IS NULL
            """,
            (entry_id,),
        ).fetchone()

    def create_entry(
        self,
        person_id: int,
        admin_id: int,
        sign: object,
        category_id: object,
        text: str,
        event_date: str,
    ) -> int:
        with self.connect() as conn:
            person = conn.execute(
                "SELECT id FROM people WHERE id = ?", (person_id,)
            ).fetchone()
            if person is None:
                raise ValidationError("Человек не найден.")
            clean_sign, category_id_int, clean_text, clean_date = self._validate_entry_fields(
                conn, sign, category_id, text, event_date
            )
            now = utc_now_iso()
            cur = conn.execute(
                """
                INSERT INTO entries(
                    person_id, admin_id, sign, category_id, text, event_date, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (person_id, admin_id, clean_sign, category_id_int, clean_text, clean_date, now),
            )
            return int(cur.lastrowid)

    def get_entry(self, entry_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = self._active_entry_row(conn, entry_id)
        return dict(row) if row else None

    def list_entries(self, person_id: int) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT e.*, c.name AS category_name, a.username AS admin_username
                FROM entries e
                JOIN categories c ON c.id = e.category_id
                JOIN admins a ON a.id = e.admin_id
                WHERE e.person_id = ? AND e.deleted_at IS NULL
                ORDER BY e.event_date DESC, e.created_at DESC, e.id DESC
                """,
                (person_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_entry(
        self,
        entry_id: int,
        admin_id: int,
        sign: object,
        category_id: object,
        text: str,
        event_date: str,
    ) -> bool:
        """Обновляет запись, сохраняя предыдущую версию в истории."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old = self._active_entry_row(conn, entry_id)
            if old is None:
                raise ValidationError("Запись не найдена или уже удалена.")
            clean_sign, category_id_int, clean_text, clean_date = self._validate_entry_fields(
                conn, sign, category_id, text, event_date
            )
            unchanged = (
                old["sign"] == clean_sign
                and old["category_id"] == category_id_int
                and old["text"] == clean_text
                and old["event_date"] == clean_date
            )
            if unchanged:
                return False
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO entry_revisions(
                    entry_id, changed_by, changed_at, action,
                    sign, category_id, text, event_date
                ) VALUES (?, ?, ?, 'edited', ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    admin_id,
                    now,
                    old["sign"],
                    old["category_id"],
                    old["text"],
                    old["event_date"],
                ),
            )
            conn.execute(
                """
                UPDATE entries
                SET sign = ?, category_id = ?, text = ?, event_date = ?, updated_at = ?
                WHERE id = ?
                """,
                (clean_sign, category_id_int, clean_text, clean_date, now, entry_id),
            )
            return True

    def delete_entry(self, entry_id: int, admin_id: int) -> None:
        """Мягко удаляет запись, сохраняя её последнюю версию в истории."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old = self._active_entry_row(conn, entry_id)
            if old is None:
                raise ValidationError("Запись не найдена или уже удалена.")
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO entry_revisions(
                    entry_id, changed_by, changed_at, action,
                    sign, category_id, text, event_date
                ) VALUES (?, ?, ?, 'deleted', ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    admin_id,
                    now,
                    old["sign"],
                    old["category_id"],
                    old["text"],
                    old["event_date"],
                ),
            )
            conn.execute(
                "UPDATE entries SET deleted_at = ?, deleted_by = ?, updated_at = ? WHERE id = ?",
                (now, admin_id, now, entry_id),
            )

    def list_revisions_by_person(self, person_id: int) -> dict[int, list[dict[str, Any]]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    r.*, a.username AS admin_username, c.name AS category_name,
                    e.person_id AS person_id
                FROM entry_revisions r
                JOIN entries e ON e.id = r.entry_id
                JOIN admins a ON a.id = r.changed_by
                JOIN categories c ON c.id = r.category_id
                WHERE e.person_id = ?
                ORDER BY r.id DESC
                """,
                (person_id,),
            ).fetchall()
        grouped: dict[int, list[dict[str, Any]]] = {}
        for row in rows:
            item = dict(row)
            grouped.setdefault(item["entry_id"], []).append(item)
        return grouped

    def get_person_summary(self, person_id: int) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    c.id AS category_id,
                    c.name AS category_name,
                    SUM(CASE WHEN e.sign = 1 THEN 1 ELSE 0 END) AS plus_count,
                    SUM(CASE WHEN e.sign = -1 THEN 1 ELSE 0 END) AS minus_count
                FROM entries e
                JOIN categories c ON c.id = e.category_id
                WHERE e.person_id = ? AND e.deleted_at IS NULL
                GROUP BY c.id
                ORDER BY c.name COLLATE NOCASE
                """,
                (person_id,),
            ).fetchall()
        by_category = [
            {
                "category_id": int(row["category_id"]),
                "category_name": row["category_name"],
                "plus_count": int(row["plus_count"]),
                "minus_count": int(row["minus_count"]),
            }
            for row in rows
        ]
        plus = sum(item["plus_count"] for item in by_category)
        minus = sum(item["minus_count"] for item in by_category)
        return {
            "total": plus + minus,
            "plus_count": plus,
            "minus_count": minus,
            "by_category": by_category,
        }

    # --------------------------------------------------------------------- invites

    def create_invite(self, person_id: int, created_by: int, ttl_hours: int = 24) -> str:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            person = conn.execute(
                "SELECT id, telegram_user_id FROM people WHERE id = ?", (person_id,)
            ).fetchone()
            if person is None:
                raise ValidationError("Человек не найден.")
            if person["telegram_user_id"] is not None:
                raise ValidationError(
                    "Telegram уже привязан. Сначала отвяжите текущий аккаунт."
                )
            now = utc_now()
            token = new_invite_token()
            conn.execute(
                "DELETE FROM telegram_invites WHERE person_id = ? AND used_at IS NULL",
                (person_id,),
            )
            conn.execute(
                """
                INSERT INTO telegram_invites(
                    token, person_id, created_by, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    token,
                    person_id,
                    created_by,
                    to_iso(now),
                    to_iso(now + timedelta(hours=max(1, ttl_hours))),
                ),
            )
            return token

    def get_invite(self, token: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM telegram_invites WHERE token = ?", ((token or "").strip(),)
            ).fetchone()
        return dict(row) if row else None

    def bind_by_invite(
        self,
        token: str,
        telegram_user_id: int,
        telegram_username: str | None = None,
        *,
        now: datetime | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Привязывает Telegram по одноразовому токену.

        Статусы: ok, invalid, used, expired, already_bound, tg_already_bound.
        """
        now = now or utc_now()
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            invite = conn.execute(
                "SELECT * FROM telegram_invites WHERE token = ?",
                ((token or "").strip(),),
            ).fetchone()
            if invite is None:
                return "invalid", None
            if invite["used_at"] is not None:
                return "used", None
            try:
                expires_at = datetime.fromisoformat(invite["expires_at"])
            except ValueError:
                return "invalid", None
            if expires_at <= now:
                return "expired", None

            person = conn.execute(
                "SELECT * FROM people WHERE id = ?", (invite["person_id"],)
            ).fetchone()
            if person is None:
                return "invalid", None
            if person["telegram_user_id"] is not None:
                return "already_bound", None

            other = conn.execute(
                "SELECT id FROM people WHERE telegram_user_id = ?",
                (telegram_user_id,),
            ).fetchone()
            if other is not None:
                return "tg_already_bound", None

            now_iso = to_iso(now)
            username = (telegram_username or "").strip().lstrip("@") or None
            conn.execute(
                """
                UPDATE people
                SET telegram_user_id = ?, telegram_username = ?, updated_at = ?
                WHERE id = ?
                """,
                (telegram_user_id, username, now_iso, person["id"]),
            )
            conn.execute(
                "UPDATE telegram_invites SET used_at = ? WHERE token = ?",
                (now_iso, invite["token"]),
            )
            updated = conn.execute(
                "SELECT * FROM people WHERE id = ?", (person["id"],)
            ).fetchone()
            return "ok", dict(updated) if updated else None

    # ---------------------------------------------------------------------- backup

    def backup_to(self, destination: str | Path) -> Path:
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as src:
            dst = sqlite3.connect(destination)
            try:
                src.backup(dst)
            finally:
                dst.close()
        return destination
