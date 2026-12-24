from __future__ import annotations

from datetime import timedelta

import pytest

from app.db import DEFAULT_CATEGORIES, Database, to_iso, utc_now
from app.validation import ValidationError


def category_id(db: Database, name: str = "Помощь") -> int:
    return next(c["id"] for c in db.list_categories() if c["name"] == name)


def test_initialize_seeds_categories_once(tmp_path):
    database = Database(tmp_path / "journal.db")
    database.initialize()
    database.initialize()
    names = [category["name"] for category in database.list_categories()]
    assert sorted(names) == sorted(DEFAULT_CATEGORIES)
    assert len(names) == len(set(names))


def test_admin_authentication(db, admin):
    assert admin["username"] == "admin"
    assert db.authenticate_admin("admin", "password123") is not None
    assert db.authenticate_admin("ADMIN", "password123") is not None
    assert db.authenticate_admin("admin", "wrong-password") is None
    assert db.authenticate_admin("nobody", "password123") is None


def test_people_validation_and_counts(db, admin):
    person_id = db.create_person("Сокол", "@sokol")
    assert db.get_person(person_id)["telegram_url"] == "https://t.me/sokol"

    with pytest.raises(ValidationError):
        db.create_person("сокол", None)  # уникальность ника без учёта регистра

    with pytest.raises(ValidationError):
        db.create_person("   ", None)

    with pytest.raises(ValidationError):
        db.create_person("Барс", "https://example.com/not-telegram")

    plus_category = category_id(db, "Помощь")
    minus_category = category_id(db, "Нарушение")
    db.create_entry(person_id, admin["id"], 1, plus_category, "Помог с погрузкой", "2026-12-20")
    db.create_entry(person_id, admin["id"], -1, minus_category, "Опоздал на построение", "2026-12-21")

    people = db.list_people()
    assert len(people) == 1
    assert people[0]["plus_count"] == 1
    assert people[0]["minus_count"] == 1
    assert people[0]["entries_count"] == 2
    assert len(db.list_people("сок")) == 1
    assert len(db.list_people("барс")) == 0


def test_entry_edit_and_soft_delete_keep_history(db, admin):
    person_id = db.create_person("Сокол", None)
    plus_id = category_id(db, "Помощь")
    minus_id = category_id(db, "Нарушение")
    entry_id = db.create_entry(
        person_id, admin["id"], 1, plus_id, "Первая версия", "2026-12-20"
    )

    assert db.update_entry(
        entry_id, admin["id"], -1, minus_id, "Вторая версия", "2026-12-21"
    ) is True
    assert db.update_entry(
        entry_id, admin["id"], -1, minus_id, "Вторая версия", "2026-12-21"
    ) is False

    entry = db.get_entry(entry_id)
    assert entry["text"] == "Вторая версия"
    assert entry["sign"] == -1
    assert entry["updated_at"] is not None

    summary = db.get_person_summary(person_id)
    assert summary == {
        "total": 1,
        "plus_count": 0,
        "minus_count": 1,
        "by_category": [
            {"category_id": minus_id, "category_name": "Нарушение", "plus_count": 0, "minus_count": 1}
        ],
    }

    db.delete_entry(entry_id, admin["id"])
    assert db.get_entry(entry_id) is None
    assert db.list_entries(person_id) == []
    assert db.get_person_summary(person_id)["total"] == 0

    revisions = db.list_revisions_by_person(person_id)[entry_id]
    assert [revision["action"] for revision in revisions] == ["deleted", "edited"]
    assert revisions[0]["text"] == "Вторая версия"
    assert revisions[1]["text"] == "Первая версия"

    with pytest.raises(ValidationError):
        db.update_entry(entry_id, admin["id"], 1, plus_id, "Нельзя", "2026-12-20")


def test_categories_add_and_delete_rules(db, admin):
    person_id = db.create_person("Сокол", None)
    new_id = db.create_category("Наставничество")
    with pytest.raises(ValidationError):
        db.create_category("наставничество")

    used_category = category_id(db, "Помощь")
    db.create_entry(person_id, admin["id"], 1, used_category, "Текст", "2026-12-20")
    with pytest.raises(ValidationError):
        db.delete_category(used_category)

    db.delete_category(new_id)
    assert all(category["name"] != "Наставничество" for category in db.list_categories())


def test_invite_flow_and_errors(db, admin):
    first_id = db.create_person("Сокол", "@sokol")
    second_id = db.create_person("Барс", "@bars")

    token = db.create_invite(first_id, admin["id"], 24)

    # После успешной привязки новую ссылку создать нельзя.
    status, person = db.bind_by_invite(token, 111, "sokol_tg")
    assert status == "ok"
    assert person["telegram_user_id"] == 111
    assert person["telegram_username"] == "sokol_tg"
    assert db.get_person_by_telegram_id(111)["id"] == first_id

    assert db.bind_by_invite(token, 222)[0] == "used"
    with pytest.raises(ValidationError):
        db.create_invite(first_id, admin["id"], 24)

    second_token = db.create_invite(second_id, admin["id"], 24)
    assert db.bind_by_invite(second_token, 111, "other")[0] == "tg_already_bound"
    assert db.get_person(second_id)["telegram_user_id"] is None

    # Отвязка и повторная привязка к другому Telegram.
    assert db.unbind_telegram(first_id) is True
    new_token = db.create_invite(first_id, admin["id"], 24)
    status, person = db.bind_by_invite(new_token, 333, None)
    assert status == "ok"
    assert person["telegram_user_id"] == 333


def test_invite_replacement_expiry_and_already_bound(db, admin):
    person_id = db.create_person("Сокол", None)
    old_token = db.create_invite(person_id, admin["id"], 24)
    new_token = db.create_invite(person_id, admin["id"], 24)

    assert db.bind_by_invite(old_token, 111)[0] == "invalid"
    expired_at = utc_now() + timedelta(hours=25)
    assert db.bind_by_invite(new_token, 111, now=expired_at)[0] == "expired"
    assert db.get_person(person_id)["telegram_user_id"] is None

    # Готовим два активных приглашения: одно используется, второе должно увидеть already_bound.
    valid_token = db.create_invite(person_id, admin["id"], 24)
    now = utc_now()
    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO telegram_invites(token, person_id, created_by, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("manual-token", person_id, admin["id"], to_iso(now), to_iso(now + timedelta(hours=24))),
        )
    assert db.bind_by_invite(valid_token, 111)[0] == "ok"
    assert db.bind_by_invite("manual-token", 222)[0] == "already_bound"
    assert db.bind_by_invite("missing-token", 222)[0] == "invalid"


def test_backup_creates_readable_copy(db, admin, tmp_path):
    db.create_person("Сокол", None)
    destination = tmp_path / "backups" / "copy.db"
    db.backup_to(destination)
    copied = Database(destination)
    assert copied.get_person(1)["nickname"] == "Сокол"
