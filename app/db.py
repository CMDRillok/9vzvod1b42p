from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from .security import hash_password, verify_password
from .validation import (
    ValidationError,
    normalize_telegram_url,
    parse_event_date,
    parse_project_date,
    parse_sign,
    validate_admin_username,
    validate_category_name,
    validate_entry_text,
    validate_nickname,
    validate_password,
    validate_project_description,
    validate_project_title,
    validate_telegram_username,
    validate_user_login,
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
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    telegram_url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'blocked')),
    person_id INTEGER UNIQUE REFERENCES people(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    approved_at TEXT,
    approved_by INTEGER REFERENCES admins(id)
);

CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);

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

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    event_date TEXT NOT NULL,
    photo_filename TEXT,
    admin_id INTEGER NOT NULL REFERENCES admins(id),
    created_at TEXT NOT NULL,
    updated_at TEXT,
    deleted_at TEXT,
    deleted_by INTEGER REFERENCES admins(id)
);

CREATE INDEX IF NOT EXISTS idx_projects_active
    ON projects(deleted_at, event_date DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS project_people (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
    added_at TEXT NOT NULL,
    PRIMARY KEY (project_id, person_id)
);

CREATE INDEX IF NOT EXISTS idx_project_people_person
    ON project_people(person_id, project_id);

CREATE TABLE IF NOT EXISTS project_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    changed_by INTEGER NOT NULL REFERENCES admins(id),
    changed_at TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('edited', 'deleted')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    event_date TEXT NOT NULL,
    participants TEXT NOT NULL,
    had_photo INTEGER NOT NULL CHECK (had_photo IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_project_revisions_project
    ON project_revisions(project_id);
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
            self._migrate_legacy_schema(conn)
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

    @staticmethod
    def _migrate_legacy_schema(conn: sqlite3.Connection) -> None:
        """Убирает поля и таблицы Telegram-бота из базы прежней версии."""
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(people)")}
        has_invites = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'telegram_invites'"
        ).fetchone() is not None
        legacy_columns = {"telegram_user_id", "telegram_username"} & columns
        if not legacy_columns and not has_invites:
            return

        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("PRAGMA legacy_alter_table = ON")
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DROP TABLE IF EXISTS people_migrated")
            conn.execute(
                """
                CREATE TABLE people_migrated (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nickname TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    nickname_folded TEXT NOT NULL UNIQUE,
                    telegram_url TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO people_migrated(
                    id, nickname, nickname_folded, telegram_url, created_at, updated_at
                )
                SELECT id, nickname, nickname_folded, telegram_url, created_at, updated_at
                FROM people
                """
            )
            conn.execute("DROP TABLE people")
            conn.execute("ALTER TABLE people_migrated RENAME TO people")
            conn.execute("DROP TABLE IF EXISTS telegram_invites")
            conn.execute("DELETE FROM settings WHERE key = 'bot_username'")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.execute("PRAGMA legacy_alter_table = OFF")
            conn.execute("PRAGMA foreign_keys = ON")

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

    # ---------------------------------------------------------------------- users

    def create_user(self, login: str, password: str, telegram_username: str) -> int:
        login = validate_user_login(login)
        password = validate_password(password)
        telegram_url = validate_telegram_username(telegram_username)
        now = utc_now_iso()
        try:
            with self.connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users(login, password_hash, telegram_url, status, created_at)
                    VALUES (?, ?, ?, 'pending', ?)
                    """,
                    (login, hash_password(password), telegram_url, now),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Пользователь с таким логином уже существует.") from exc

    def get_user(self, user_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def get_user_by_login(self, login: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE login = ?", ((login or "").strip(),)
            ).fetchone()
        return dict(row) if row else None

    def authenticate_user(self, login: str, password: str) -> dict[str, Any] | None:
        user = self.get_user_by_login(login)
        if user is None or not verify_password(password or "", user["password_hash"]):
            return None
        return user

    def get_user_by_person_id(self, person_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE person_id = ?", (person_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    u.id, u.login, u.telegram_url, u.status, u.person_id,
                    u.created_at, u.approved_at, u.approved_by,
                    p.nickname AS person_nickname
                FROM users u
                LEFT JOIN people p ON p.id = u.person_id
                ORDER BY
                    CASE u.status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END,
                    u.login COLLATE NOCASE
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def count_pending_users(self) -> int:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE status = 'pending'"
            ).fetchone()
        return int(row["n"])

    def approve_user(
        self,
        user_id: int,
        admin_id: int,
        *,
        mode: str,
        person_id: int | None = None,
    ) -> dict[str, Any]:
        """Подтверждает заявку: создаёт нового человека или привязывает существующего."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if user is None:
                raise ValidationError("Заявка не найдена.")
            if user["status"] != "pending":
                raise ValidationError("Заявка уже обработана.")

            now = utc_now_iso()
            telegram_action = "unchanged"
            if mode == "new":
                nickname = validate_nickname(user["login"])
                try:
                    cur = conn.execute(
                        """
                        INSERT INTO people(
                            nickname, nickname_folded, telegram_url, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (nickname, nickname.casefold(), user["telegram_url"], now, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ValidationError(
                        f"Человек с ником «{user['login']}» уже существует. "
                        "Привяжите заявку к существующему человеку."
                    ) from exc
                selected_person_id = int(cur.lastrowid)
                telegram_action = "created"
            elif mode == "existing":
                try:
                    selected_person_id = int(person_id)  # type: ignore[arg-type]
                except (TypeError, ValueError) as exc:
                    raise ValidationError("Выберите существующего человека.") from exc
                person = conn.execute(
                    "SELECT * FROM people WHERE id = ?", (selected_person_id,)
                ).fetchone()
                if person is None:
                    raise ValidationError("Выбранный человек не найден.")
                linked = conn.execute(
                    "SELECT login FROM users WHERE person_id = ? AND id != ?",
                    (selected_person_id, user_id),
                ).fetchone()
                if linked is not None:
                    raise ValidationError(
                        f"К человеку «{person['nickname']}» уже привязан аккаунт «{linked['login']}»."
                    )
                if not person["telegram_url"]:
                    conn.execute(
                        "UPDATE people SET telegram_url = ?, updated_at = ? WHERE id = ?",
                        (user["telegram_url"], now, selected_person_id),
                    )
                    telegram_action = "filled"
                elif person["telegram_url"] == user["telegram_url"]:
                    telegram_action = "same"
                else:
                    telegram_action = "kept"
            else:
                raise ValidationError("Выберите способ подтверждения.")

            conn.execute(
                """
                UPDATE users
                SET status = 'active', person_id = ?, approved_at = ?, approved_by = ?
                WHERE id = ?
                """,
                (selected_person_id, now, admin_id, user_id),
            )
            updated_user = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            person = conn.execute(
                "SELECT * FROM people WHERE id = ?", (selected_person_id,)
            ).fetchone()
            return {
                "user": dict(updated_user),
                "person": dict(person),
                "telegram_action": telegram_action,
            }

    def reject_user(self, user_id: int) -> None:
        with self.connect() as conn:
            user = conn.execute(
                "SELECT id, status FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user is None:
                raise ValidationError("Заявка не найдена.")
            if user["status"] != "pending":
                raise ValidationError("Отклонить можно только заявку, ожидающую подтверждения.")
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    def block_user(self, user_id: int) -> None:
        with self.connect() as conn:
            user = conn.execute(
                "SELECT id, status FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user is None:
                raise ValidationError("Пользователь не найден.")
            if user["status"] != "active":
                raise ValidationError("Заблокировать можно только активный аккаунт.")
            conn.execute("UPDATE users SET status = 'blocked' WHERE id = ?", (user_id,))

    def unblock_user(self, user_id: int) -> None:
        with self.connect() as conn:
            user = conn.execute(
                "SELECT id, status, person_id FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user is None:
                raise ValidationError("Пользователь не найден.")
            if user["status"] != "blocked":
                raise ValidationError("Разблокировать можно только заблокированный аккаунт.")
            new_status = "active" if user["person_id"] is not None else "pending"
            conn.execute(
                "UPDATE users SET status = ? WHERE id = ?", (new_status, user_id)
            )

    def delete_user(self, user_id: int) -> None:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            if cur.rowcount == 0:
                raise ValidationError("Пользователь не найден.")

    # --------------------------------------------------------------------- people

    def list_people(self, query: str = "") -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    p.*,
                    COUNT(e.id) AS entries_count,
                    COALESCE(SUM(CASE WHEN e.sign = 1 THEN 1 ELSE 0 END), 0) AS plus_count,
                    COALESCE(SUM(CASE WHEN e.sign = -1 THEN 1 ELSE 0 END), 0) AS minus_count,
                    (SELECT u.login FROM users u WHERE u.person_id = p.id LIMIT 1) AS account_login,
                    (SELECT u.status FROM users u WHERE u.person_id = p.id LIMIT 1) AS account_status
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

    def get_overall_stats(self) -> dict[str, int]:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM people) AS people_count,
                    (SELECT COUNT(*) FROM users WHERE status = 'active' AND person_id IS NOT NULL) AS linked_count,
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

    # -------------------------------------------------------------------- projects

    @staticmethod
    def _normalize_person_ids(person_ids: object) -> list[int]:
        if person_ids is None:
            raw: list[object] = []
        elif isinstance(person_ids, (str, int)):
            raw = [person_ids]
        else:
            try:
                raw = list(person_ids)  # type: ignore[arg-type]
            except TypeError as exc:
                raise ValidationError("Выберите участников из списка.") from exc
        normalized: set[int] = set()
        for item in raw:
            if item is None or (isinstance(item, str) and not item.strip()):
                continue
            try:
                person_id = int(item)
            except (TypeError, ValueError) as exc:
                raise ValidationError("Выберите участников из списка.") from exc
            if person_id <= 0:
                raise ValidationError("Выберите участников из списка.")
            normalized.add(person_id)
        return sorted(normalized)

    @staticmethod
    def _validate_project_fields(
        conn: sqlite3.Connection,
        title: str,
        description: str,
        event_date: str,
        person_ids: object,
    ) -> tuple[str, str, str, list[int]]:
        clean_title = validate_project_title(title)
        clean_description = validate_project_description(description)
        clean_date = parse_project_date(event_date)
        clean_person_ids = Database._normalize_person_ids(person_ids)
        for person_id in clean_person_ids:
            exists = conn.execute(
                "SELECT id FROM people WHERE id = ?", (person_id,)
            ).fetchone()
            if exists is None:
                raise ValidationError("Выбранный участник не найден.")
        return clean_title, clean_description, clean_date, clean_person_ids

    @staticmethod
    def _project_people_map(
        conn: sqlite3.Connection, project_ids: list[int]
    ) -> dict[int, list[dict[str, Any]]]:
        if not project_ids:
            return {}
        placeholders = ",".join("?" for _ in project_ids)
        rows = conn.execute(
            f"""
            SELECT pp.project_id, p.id, p.nickname, p.telegram_url
            FROM project_people pp
            JOIN people p ON p.id = pp.person_id
            WHERE pp.project_id IN ({placeholders})
            ORDER BY p.nickname COLLATE NOCASE, p.id
            """,
            tuple(project_ids),
        ).fetchall()
        grouped: dict[int, list[dict[str, Any]]] = {project_id: [] for project_id in project_ids}
        for row in rows:
            grouped[int(row["project_id"])].append(
                {
                    "id": int(row["id"]),
                    "nickname": row["nickname"],
                    "telegram_url": row["telegram_url"],
                }
            )
        return grouped

    def _hydrate_projects(
        self, conn: sqlite3.Connection, rows: Iterable[sqlite3.Row]
    ) -> list[dict[str, Any]]:
        projects = [dict(row) for row in rows]
        people_map = self._project_people_map(conn, [p["id"] for p in projects])
        for project in projects:
            project["participants"] = people_map.get(project["id"], [])
        return projects

    @staticmethod
    def _active_project_row(
        conn: sqlite3.Connection, project_id: int
    ) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT p.*, a.username AS admin_username
            FROM projects p
            JOIN admins a ON a.id = p.admin_id
            WHERE p.id = ? AND p.deleted_at IS NULL
            """,
            (project_id,),
        ).fetchone()

    @staticmethod
    def _record_project_revision(
        conn: sqlite3.Connection,
        project: dict[str, Any],
        *,
        admin_id: int,
        changed_at: str,
        action: str,
    ) -> None:
        participants = [person["nickname"] for person in project["participants"]]
        conn.execute(
            """
            INSERT INTO project_revisions(
                project_id, changed_by, changed_at, action,
                title, description, event_date, participants, had_photo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                project["id"],
                admin_id,
                changed_at,
                action,
                project["title"],
                project["description"],
                project["event_date"],
                json.dumps(participants, ensure_ascii=False),
                1 if project["photo_filename"] else 0,
            ),
        )

    def create_project(
        self,
        title: str,
        description: str,
        event_date: str,
        person_ids: object,
        admin_id: int,
        *,
        photo_filename: str | None = None,
    ) -> int:
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            clean_title, clean_description, clean_date, clean_person_ids = (
                self._validate_project_fields(conn, title, description, event_date, person_ids)
            )
            now = utc_now_iso()
            cur = conn.execute(
                """
                INSERT INTO projects(
                    title, description, event_date, photo_filename, admin_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_title,
                    clean_description,
                    clean_date,
                    photo_filename,
                    admin_id,
                    now,
                ),
            )
            project_id = int(cur.lastrowid)
            if clean_person_ids:
                conn.executemany(
                    """
                    INSERT INTO project_people(project_id, person_id, added_at)
                    VALUES (?, ?, ?)
                    """,
                    [(project_id, person_id, now) for person_id in clean_person_ids],
                )
            return project_id

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = self._active_project_row(conn, project_id)
            if row is None:
                return None
            return self._hydrate_projects(conn, [row])[0]

    def list_projects(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*, a.username AS admin_username
                FROM projects p
                JOIN admins a ON a.id = p.admin_id
                WHERE p.deleted_at IS NULL
                ORDER BY p.event_date DESC, p.created_at DESC, p.id DESC
                """
            ).fetchall()
            return self._hydrate_projects(conn, rows)

    def list_projects_for_person(self, person_id: int) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT p.*, a.username AS admin_username
                FROM projects p
                JOIN admins a ON a.id = p.admin_id
                JOIN project_people mine ON mine.project_id = p.id AND mine.person_id = ?
                WHERE p.deleted_at IS NULL
                ORDER BY p.event_date DESC, p.created_at DESC, p.id DESC
                """,
                (person_id,),
            ).fetchall()
            return self._hydrate_projects(conn, rows)

    def update_project(
        self,
        project_id: int,
        admin_id: int,
        title: str,
        description: str,
        event_date: str,
        person_ids: object,
        *,
        photo_filename: str | None = None,
        remove_photo: bool = False,
    ) -> dict[str, Any]:
        """Обновляет проект и сохраняет прежнюю версию в истории."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old_row = self._active_project_row(conn, project_id)
            if old_row is None:
                raise ValidationError("Проект не найден или уже удалён.")
            old = self._hydrate_projects(conn, [old_row])[0]
            clean_title, clean_description, clean_date, clean_person_ids = (
                self._validate_project_fields(conn, title, description, event_date, person_ids)
            )
            old_person_ids = sorted(person["id"] for person in old["participants"])
            old_photo = old["photo_filename"]
            if photo_filename:
                new_photo = photo_filename
            elif remove_photo:
                new_photo = None
            else:
                new_photo = old_photo
            unchanged = (
                old["title"] == clean_title
                and old["description"] == clean_description
                and old["event_date"] == clean_date
                and old_person_ids == clean_person_ids
                and old_photo == new_photo
            )
            if unchanged:
                return {"changed": False, "old_photo": old_photo}

            now = utc_now_iso()
            self._record_project_revision(
                conn, old, admin_id=admin_id, changed_at=now, action="edited"
            )
            conn.execute(
                """
                UPDATE projects
                SET title = ?, description = ?, event_date = ?, photo_filename = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    clean_title,
                    clean_description,
                    clean_date,
                    new_photo,
                    now,
                    project_id,
                ),
            )
            if old_person_ids != clean_person_ids:
                conn.execute(
                    "DELETE FROM project_people WHERE project_id = ?", (project_id,)
                )
                conn.executemany(
                    """
                    INSERT INTO project_people(project_id, person_id, added_at)
                    VALUES (?, ?, ?)
                    """,
                    [
                        (project_id, person_id, now)
                        for person_id in clean_person_ids
                    ],
                )
            return {"changed": True, "old_photo": old_photo}

    def delete_project(self, project_id: int, admin_id: int) -> None:
        """Мягко удаляет проект, сохраняя его последнюю версию в истории."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            old_row = self._active_project_row(conn, project_id)
            if old_row is None:
                raise ValidationError("Проект не найден или уже удалён.")
            old = self._hydrate_projects(conn, [old_row])[0]
            now = utc_now_iso()
            self._record_project_revision(
                conn, old, admin_id=admin_id, changed_at=now, action="deleted"
            )
            conn.execute(
                """
                UPDATE projects
                SET deleted_at = ?, deleted_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (now, admin_id, now, project_id),
            )

    def list_project_revisions(self, project_id: int) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT r.*, a.username AS admin_username
                FROM project_revisions r
                JOIN admins a ON a.id = r.changed_by
                WHERE r.project_id = ?
                ORDER BY r.id DESC
                """,
                (project_id,),
            ).fetchall()
        revisions: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                parsed = json.loads(item["participants"])
            except (TypeError, ValueError):
                parsed = []
            item["participants"] = parsed if isinstance(parsed, list) else []
            item["had_photo"] = bool(item["had_photo"])
            revisions.append(item)
        return revisions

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
