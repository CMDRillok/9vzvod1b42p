from __future__ import annotations

import sqlite3

import pytest

from app.db import DEFAULT_CATEGORIES, Database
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
    assert people[0]["account_login"] is None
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


def test_user_registration_validation_and_pending(db):
    with pytest.raises(ValidationError):
        db.create_user("ab", "password123", "@sokol")
    with pytest.raises(ValidationError):
        db.create_user("bad login", "password123", "@sokol")
    with pytest.raises(ValidationError):
        db.create_user("sokol", "short", "@sokol")
    with pytest.raises(ValidationError):
        db.create_user("sokol", "password123", "")
    with pytest.raises(ValidationError):
        db.create_user("sokol", "password123", "@bad-name")
    with pytest.raises(ValidationError):
        db.create_user("sokol", "password123", "https://t.me/sokol/extra")

    user_id = db.create_user("Sokol", "password123", "@Sokol_TG")
    user = db.get_user(user_id)
    assert user["login"] == "Sokol"
    assert user["status"] == "pending"
    assert user["person_id"] is None
    assert user["telegram_url"] == "https://t.me/Sokol_TG"
    assert user["password_hash"] != "password123"
    assert db.count_pending_users() == 1

    # Логин уникален без учёта регистра.
    with pytest.raises(ValidationError):
        db.create_user("sokol", "password123", "@other")

    assert db.authenticate_user("sokol", "password123")["id"] == user_id
    assert db.authenticate_user("sokol", "wrong-password") is None
    assert db.authenticate_user("nobody", "password123") is None

    # Разные форматы юзернейма приводятся к одной ссылке.
    second_id = db.create_user("bars", "password123", "t.me/bars_tg")
    assert db.get_user(second_id)["telegram_url"] == "https://t.me/bars_tg"


def test_user_approval_creates_person(db, admin):
    user_id = db.create_user("sokol", "password123", "@sokol_tg")
    assert db.approve_user(user_id, admin["id"], mode="new")["telegram_action"] == "created"

    user = db.get_user(user_id)
    assert user["status"] == "active"
    assert user["person_id"] is not None
    assert user["approved_at"] is not None
    assert user["approved_by"] == admin["id"]
    assert db.count_pending_users() == 0

    person = db.get_person(user["person_id"])
    assert person["nickname"] == "sokol"
    assert person["telegram_url"] == "https://t.me/sokol_tg"
    assert db.get_user_by_person_id(person["id"])["id"] == user_id

    listed = db.list_people()
    assert listed[0]["account_login"] == "sokol"
    assert listed[0]["account_status"] == "active"
    assert db.get_overall_stats()["linked_count"] == 1

    with pytest.raises(ValidationError):
        db.approve_user(user_id, admin["id"], mode="new")

    # Если ник уже занят, создание нового человека не проходит.
    db.create_person("Bars", None)
    second_id = db.create_user("bars", "password123", "@bars")
    with pytest.raises(ValidationError):
        db.approve_user(second_id, admin["id"], mode="new")
    assert db.get_user(second_id)["status"] == "pending"


def test_user_approval_existing_person_telegram_rules(db, admin):
    empty_id = db.create_person("Сокол", None)
    first_user = db.create_user("sokol", "password123", "@sokol")
    result = db.approve_user(first_user, admin["id"], mode="existing", person_id=empty_id)
    assert result["telegram_action"] == "filled"
    assert db.get_person(empty_id)["telegram_url"] == "https://t.me/sokol"

    old_tg_id = db.create_person("Барс", "@old_bars")
    second_user = db.create_user("bars", "password123", "@new_bars")
    result = db.approve_user(second_user, admin["id"], mode="existing", person_id=old_tg_id)
    assert result["telegram_action"] == "kept"
    assert db.get_person(old_tg_id)["telegram_url"] == "https://t.me/old_bars"

    same_tg_id = db.create_person("Волк", "@volk")
    third_user = db.create_user("volk", "password123", "t.me/volk")
    result = db.approve_user(third_user, admin["id"], mode="existing", person_id=same_tg_id)
    assert result["telegram_action"] == "same"
    assert db.get_person(same_tg_id)["telegram_url"] == "https://t.me/volk"

    # К одной странице нельзя привязать второй аккаунт.
    fourth_user = db.create_user("other", "password123", "@other")
    with pytest.raises(ValidationError):
        db.approve_user(fourth_user, admin["id"], mode="existing", person_id=empty_id)

    with pytest.raises(ValidationError):
        db.approve_user(fourth_user, admin["id"], mode="existing", person_id=9999)
    with pytest.raises(ValidationError):
        db.approve_user(fourth_user, admin["id"], mode="unknown")
    assert db.get_user(fourth_user)["status"] == "pending"


def test_user_reject_block_unblock_and_delete(db, admin):
    pending_id = db.create_user("sokol", "password123", "@sokol")
    with pytest.raises(ValidationError):
        db.block_user(pending_id)
    db.reject_user(pending_id)
    assert db.get_user(pending_id) is None

    user_id = db.create_user("sokol", "password123", "@sokol")
    result = db.approve_user(user_id, admin["id"], mode="new")
    person_id = result["person"]["id"]

    db.block_user(user_id)
    assert db.get_user(user_id)["status"] == "blocked"
    assert db.get_person(person_id) is not None
    with pytest.raises(ValidationError):
        db.block_user(user_id)

    db.unblock_user(user_id)
    assert db.get_user(user_id)["status"] == "active"
    with pytest.raises(ValidationError):
        db.reject_user(user_id)

    db.delete_user(user_id)
    assert db.get_user(user_id) is None
    assert db.get_person(person_id) is not None

    # Логин освободился, можно зарегистрироваться заново.
    assert db.create_user("sokol", "password999", "@new_sokol") > 0


def test_legacy_telegram_schema_is_migrated(tmp_path):
    path = tmp_path / "legacy.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO settings(key, value) VALUES ('bot_username', 'old_bot');

        CREATE TABLE people (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nickname TEXT NOT NULL UNIQUE COLLATE NOCASE,
            nickname_folded TEXT NOT NULL UNIQUE,
            telegram_url TEXT,
            telegram_user_id INTEGER UNIQUE,
            telegram_username TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        INSERT INTO people(
            nickname, nickname_folded, telegram_url,
            telegram_user_id, telegram_username, created_at, updated_at
        ) VALUES ('Сокол', 'сокол', 'https://t.me/sokol', 777, 'sokol', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');

        CREATE TABLE telegram_invites (
            token TEXT PRIMARY KEY,
            person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        );
        INSERT INTO telegram_invites(token, person_id, created_by, created_at, expires_at)
        VALUES ('token', 1, 1, '2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    database = Database(path)
    database.initialize()

    with database.connect() as check_conn:
        columns = {row["name"] for row in check_conn.execute("PRAGMA table_info(people)")}
        assert "telegram_user_id" not in columns
        assert "telegram_username" not in columns
        invites = check_conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'telegram_invites'"
        ).fetchone()
        assert invites is None
        assert check_conn.execute("PRAGMA foreign_key_check").fetchall() == []

    person = database.get_person(1)
    assert person["nickname"] == "Сокол"
    assert person["telegram_url"] == "https://t.me/sokol"
    assert database.get_setting("bot_username") is None

    admin_id = database.create_admin("admin", "password123")
    category = category_id(database, "Помощь")
    entry_id = database.create_entry(1, admin_id, 1, category, "Проверка", "2026-12-20")
    assert database.get_entry(entry_id)["person_id"] == 1


def test_projects_create_validate_update_history_and_soft_delete(db, admin):
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", None)

    with pytest.raises(ValidationError):
        db.create_project("   ", "Описание", "2026-12-20", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "   ", "2026-12-20", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "Описание", "", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "Описание", "2999-01-01", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "Описание", "2026-12-20", ["9999"], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "Описание", "2026-12-20", ["not-an-id"], admin["id"])

    project_id = db.create_project(
        "Ремонт класса",
        "Покрасили стены и собрали мебель",
        "2026-12-20",
        [str(bars_id), str(sokol_id), str(sokol_id)],
        admin["id"],
        photo_filename="old.png",
    )
    project = db.get_project(project_id)
    assert project["title"] == "Ремонт класса"
    assert project["description"] == "Покрасили стены и собрали мебель"
    assert project["event_date"] == "2026-12-20"
    assert project["photo_filename"] == "old.png"
    assert project["admin_username"] == "admin"
    assert [person["nickname"] for person in project["participants"]] == ["Барс", "Сокол"]
    assert [p["id"] for p in db.list_projects()] == [project_id]
    assert [p["id"] for p in db.list_projects_for_person(sokol_id)] == [project_id]
    assert [p["id"] for p in db.list_projects_for_person(bars_id)] == [project_id]

    third_id = db.create_person("Волк", None)
    assert db.list_projects_for_person(third_id) == []

    result = db.update_project(
        project_id,
        admin["id"],
        "Ремонт класса",
        "Покрасили стены, собрали мебель и проверили свет",
        "2026-12-20",
        [str(sokol_id)],
        photo_filename="new.jpg",
    )
    assert result == {"changed": True, "old_photo": "old.png"}
    project = db.get_project(project_id)
    assert project["photo_filename"] == "new.jpg"
    assert [person["nickname"] for person in project["participants"]] == ["Сокол"]
    assert db.list_projects_for_person(bars_id) == []

    unchanged = db.update_project(
        project_id,
        admin["id"],
        "Ремонт класса",
        "Покрасили стены, собрали мебель и проверили свет",
        "2026-12-20",
        [str(sokol_id)],
    )
    assert unchanged == {"changed": False, "old_photo": "new.jpg"}

    result = db.update_project(
        project_id,
        admin["id"],
        "Ремонт класса",
        "Покрасили стены, собрали мебель и проверили свет",
        "2026-12-20",
        [],
        remove_photo=True,
    )
    assert result == {"changed": True, "old_photo": "new.jpg"}
    project = db.get_project(project_id)
    assert project["photo_filename"] is None
    assert project["participants"] == []

    revisions = db.list_project_revisions(project_id)
    assert [revision["action"] for revision in revisions] == ["edited", "edited"]
    assert revisions[0]["participants"] == ["Сокол"]
    assert revisions[0]["had_photo"] is True
    assert revisions[0]["title"] == "Ремонт класса"
    assert revisions[0]["admin_username"] == "admin"
    assert revisions[1]["participants"] == ["Барс", "Сокол"]
    assert revisions[1]["had_photo"] is True
    assert revisions[1]["description"] == "Покрасили стены и собрали мебель"

    db.delete_project(project_id, admin["id"])
    assert db.get_project(project_id) is None
    assert db.list_projects() == []
    assert db.list_projects_for_person(sokol_id) == []
    revisions = db.list_project_revisions(project_id)
    assert [revision["action"] for revision in revisions] == ["deleted", "edited", "edited"]
    assert revisions[0]["participants"] == []
    assert revisions[0]["had_photo"] is False

    with pytest.raises(ValidationError):
        db.update_project(
            project_id, admin["id"], "Нельзя", "Проект удалён", "2026-12-20", []
        )
    with pytest.raises(ValidationError):
        db.delete_project(project_id, admin["id"])


def test_project_title_and_description_limits(db, admin):
    with pytest.raises(ValidationError):
        db.create_project("я" * 121, "Описание", "2026-12-20", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект", "я" * 4001, "2026-12-20", [], admin["id"])
    with pytest.raises(ValidationError):
        db.create_project("Проект\nс переводом", "Описание", "2026-12-20", [], admin["id"])


def test_proofs_approval_attaches_author_and_reject_does_not(db, admin):
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", None)
    sokol_user = db.create_user("sokol", "password123", "@sokol")
    db.approve_user(sokol_user, admin["id"], mode="existing", person_id=sokol_id)
    project_id = db.create_project(
        "Субботник", "Убрали территорию", "2026-12-20", [bars_id], admin["id"]
    )
    assert db.count_pending_proofs() == 0

    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, project_id, "Без фото", [])
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, project_id, "Много", ["p.png"] * 6)
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, project_id, "Путь", ["../secret.png"])
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, 9999, "Нет проекта", ["p.png"])
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, project_id, "я" * 2001, ["p.png"])
    with pytest.raises(ValidationError):
        db.create_proof(9999, None, None, "Нет человека", ["p.png"])
    pending_user = db.create_user("pending", "password123", "@pending")
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, pending_user, None, "Нельзя", ["p.png"])
    with pytest.raises(ValidationError):
        db.create_proof(bars_id, sokol_user, None, "Чужой аккаунт", ["p.png"])
    assert db.list_proofs() == []

    # Самостоятельный пруф без проекта можно одобрить — он никого не прикрепляет.
    standalone_id = db.create_proof(sokol_id, sokol_user, None, "", ["one.png"])
    assert db.count_pending_proofs() == 1
    standalone = db.get_proof(standalone_id)
    assert standalone["status"] == "pending"
    assert standalone["project_id"] is None
    assert standalone["comment"] == ""
    assert standalone["author_nickname"] == "Сокол"
    assert standalone["author_telegram_url"] == "https://t.me/sokol"
    assert standalone["project_title"] is None
    assert [photo["filename"] for photo in standalone["photos"]] == ["one.png"]
    result = db.approve_proof(standalone_id, admin["id"])
    assert result["newly_attached"] is False
    assert result["proof"]["status"] == "approved"
    assert result["proof"]["reviewed_by"] == admin["id"]
    assert result["proof"]["reviewer_username"] == "admin"
    assert result["proof"]["reviewed_at"] is not None
    assert db.count_pending_proofs() == 0
    with pytest.raises(ValidationError):
        db.approve_proof(standalone_id, admin["id"])
    with pytest.raises(ValidationError):
        db.reject_proof(standalone_id, admin["id"])

    # Одобрение пруфа с проектом автоматически прикрепляет автора к проекту.
    proof_id = db.create_proof(
        sokol_id, sokol_user, str(project_id), "Фото уборки", ["a.png", "b.gif"]
    )
    assert db.count_pending_proofs() == 1
    before = db.get_project(project_id)
    assert [p["nickname"] for p in before["participants"]] == ["Барс"]
    result = db.approve_proof(proof_id, admin["id"])
    assert result["newly_attached"] is True
    assert result["proof"]["status"] == "approved"
    assert result["proof"]["project_id"] == project_id
    assert result["proof"]["project_title"] == "Субботник"
    assert result["proof"]["project_deleted"] is False
    project = db.get_project(project_id)
    assert [p["nickname"] for p in project["participants"]] == ["Барс", "Сокол"]
    assert project["updated_at"] is not None
    revisions = db.list_project_revisions(project_id)
    assert len(revisions) == 1
    assert revisions[0]["action"] == "edited"
    assert revisions[0]["participants"] == ["Барс"]
    assert revisions[0]["admin_username"] == "admin"
    assert db.list_projects_for_person(sokol_id)[0]["id"] == project_id

    # Повторное одобрение другого пруфа не дублирует участника и историю.
    second_id = db.create_proof(
        sokol_id, sokol_user, project_id, "Ещё пруф", ["c.webp"]
    )
    second = db.approve_proof(second_id, admin["id"])
    assert second["newly_attached"] is False
    assert [p["nickname"] for p in db.get_project(project_id)["participants"]] == [
        "Барс",
        "Сокол",
    ]
    assert len(db.list_project_revisions(project_id)) == 1

    # Отклонение не прикрепляет автора, но пруф остаётся в его списке.
    volk_id = db.create_person("Волк", None)
    volk_user = db.create_user("volk", "password123", "@volk")
    db.approve_user(volk_user, admin["id"], mode="existing", person_id=volk_id)
    rejected_id = db.create_proof(
        volk_id, volk_user, project_id, "Чужой пруф", ["d.png"]
    )
    rejected = db.reject_proof(rejected_id, admin["id"])
    assert rejected["status"] == "rejected"
    assert rejected["reviewer_username"] == "admin"
    assert rejected["reviewed_at"] is not None
    assert [p["nickname"] for p in db.get_project(project_id)["participants"]] == [
        "Барс",
        "Сокол",
    ]
    with pytest.raises(ValidationError):
        db.approve_proof(rejected_id, admin["id"])
    assert db.list_proofs_for_person(volk_id)[0]["project_title"] == "Субботник"

    all_proofs = db.list_proofs()
    assert {proof["id"] for proof in all_proofs} == {
        standalone_id,
        proof_id,
        second_id,
        rejected_id,
    }

    # Удаление аккаунта не удаляет пруф и его автора.
    db.delete_user(volk_user)
    volk_proof = db.get_proof(rejected_id)
    assert volk_proof is not None
    assert volk_proof["user_id"] is None
    assert volk_proof["author_nickname"] == "Волк"

    # Мягкое удаление скрывает пруф из всех списков.
    db.delete_proof(standalone_id, admin["id"])
    assert db.get_proof(standalone_id) is None
    assert all(proof["id"] != standalone_id for proof in db.list_proofs())
    assert all(
        proof["id"] != standalone_id for proof in db.list_proofs_for_person(sokol_id)
    )
    with pytest.raises(ValidationError):
        db.delete_proof(standalone_id, admin["id"])
    with pytest.raises(ValidationError):
        db.approve_proof(standalone_id, admin["id"])

    # Пруф к удалённому проекту остаётся видимым, но прикрепить автора уже нельзя.
    pending_project_proof = db.create_proof(
        sokol_id, sokol_user, project_id, "До удаления", ["e.png"]
    )
    assert db.count_pending_proofs() == 1
    db.delete_project(project_id, admin["id"])
    listed = {proof["id"]: proof for proof in db.list_proofs()}
    assert listed[pending_project_proof]["project_deleted"] is True
    assert listed[pending_project_proof]["project_title"] == "Субботник"
    with pytest.raises(ValidationError):
        db.approve_proof(pending_project_proof, admin["id"])
    assert db.get_proof(pending_project_proof)["status"] == "pending"
    rejected = db.reject_proof(pending_project_proof, admin["id"])
    assert rejected["status"] == "rejected"
    assert len(db.list_project_revisions(project_id)) == 2
    with pytest.raises(ValidationError):
        db.create_proof(sokol_id, sokol_user, project_id, "После", ["f.png"])


def test_backup_creates_readable_copy(db, admin, tmp_path):
    db.create_person("Сокол", None)
    destination = tmp_path / "backups" / "copy.db"
    db.backup_to(destination)
    copied = Database(destination)
    assert copied.get_person(1)["nickname"] == "Сокол"
