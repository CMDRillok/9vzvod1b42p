from __future__ import annotations

from datetime import date, timedelta
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from tests.conftest import extract_csrf, get_csrf, login

TODAY = date.today().isoformat()
TOMORROW = (date.today() + timedelta(days=1)).isoformat()


def csrf(client: TestClient, path: str = "/people") -> str:
    return get_csrf(client, path)


def test_login_required(client: TestClient):
    response = client.get("/people", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert "Вход для администраторов" in login_page.text
    assert "Журнал вклада" in login_page.text


def test_login_rejects_wrong_credentials_and_missing_csrf(client: TestClient, admin):
    page = client.get("/login")
    token = extract_csrf(page.text)

    response = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password", "csrf_token": token},
    )
    assert response.status_code == 400
    assert "Неверный логин или пароль" in response.text
    assert "value=\"admin\"" in response.text

    response = client.post(
        "/login",
        data={"username": "admin", "password": "password123", "csrf_token": "bad-token"},
    )
    assert response.status_code == 403
    assert "Сессия устарела" in response.text

    response = client.get("/people", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_login_and_logout(logged_client: TestClient, db):
    client = logged_client
    page = client.get("/people")
    assert page.status_code == 200
    assert "Вы вошли как admin" in page.text
    assert "Пока нет ни одного человека" in page.text

    token = extract_csrf(page.text)
    response = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    response = client.get("/people", follow_redirects=False)
    assert response.status_code == 303

    # Старый CSRF-токен после выхода не работает.
    response = client.post(
        "/login",
        data={"username": "admin", "password": "password123", "csrf_token": token},
    )
    assert response.status_code == 403


def test_full_person_entries_history_search_and_security_headers(logged_client: TestClient, db):
    client = logged_client
    token = csrf(client, "/people/new")
    response = client.post(
        "/people/new",
        data={"nickname": "Сокол", "telegram_url": "@sokol", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    person_url = response.headers["location"]
    assert person_url == "/people/1"

    page = client.get(person_url)
    assert page.status_code == 200
    assert "Сокол" in page.text
    assert "t.me/sokol" in page.text
    assert "Записей пока нет" in page.text
    assert "Бот не привязан" in page.text
    assert "Привязать Telegram" in page.text

    # CSP и защитные заголовки.
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff"
    assert "<script>" not in page.text  # инлайн-скриптов нет

    categories = {c["name"]: str(c["id"]) for c in db.list_categories()}
    token = extract_csrf(page.text)

    response = client.post(
        "/people/1/entries",
        data={
            "sign": "1",
            "category_id": categories["Помощь"],
            "text": "Помог собрать оборудование",
            "event_date": TODAY,
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Запись добавлена" in response.text
    assert "Помог собрать оборудование" in response.text
    assert "Заслуга" in response.text
    assert "По категориям" in response.text
    assert 'id="entry-1"' in response.text

    token = extract_csrf(response.text)
    response = client.post(
        "/people/1/entries",
        data={
            "sign": "-1",
            "category_id": categories["Нарушение"],
            "text": "Не выполнил задачу в срок",
            "event_date": TODAY,
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Не выполнил задачу в срок" in response.text

    summary = db.get_person_summary(1)
    assert summary["total"] == 2
    assert summary["plus_count"] == 1
    assert summary["minus_count"] == 1
    assert {row["category_name"]: (row["plus_count"], row["minus_count"]) for row in summary["by_category"]} == {
        "Помощь": (1, 0),
        "Нарушение": (0, 1),
    }

    # Редактирование сохраняет старую версию в истории.
    edit_page = client.get("/entries/1/edit")
    assert edit_page.status_code == 200
    assert "Помог собрать оборудование" in edit_page.text
    token = extract_csrf(edit_page.text)
    response = client.post(
        "/entries/1/edit",
        data={
            "sign": "1",
            "category_id": categories["Помощь"],
            "text": "Помог собрать оборудование и проверил его",
            "event_date": TODAY,
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Запись изменена" in response.text
    assert "Помог собрать оборудование и проверил его" in response.text
    assert "История изменений (1)" in response.text
    assert "Помог собрать оборудование" in response.text  # старая версия осталась в истории

    # Удаление записи убирает её из ленты и сводки.
    token = extract_csrf(response.text)
    response = client.post(
        "/entries/2/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Запись удалена" in response.text
    assert "Не выполнил задачу в срок" not in response.text
    summary = db.get_person_summary(1)
    assert summary["total"] == 1
    assert summary["plus_count"] == 1
    assert summary["minus_count"] == 0
    assert db.get_entry(2) is None

    # Удалённую запись нельзя открыть для редактирования.
    assert client.get("/entries/2/edit").status_code == 404

    # Поиск по нику не зависит от регистра, в том числе для кириллицы.
    response = client.get("/people", params={"q": "сок"})
    assert response.status_code == 200
    assert "Сокол" in response.text
    assert "Найдено: 1 из 1" in response.text

    response = client.get("/people", params={"q": "барс"})
    assert response.status_code == 200
    assert "Никого не найдено" in response.text


def test_entry_validation_errors_are_shown(logged_client: TestClient, db):
    client = logged_client
    token = csrf(client, "/people/new")
    client.post(
        "/people/new",
        data={"nickname": "Барс", "telegram_url": "", "csrf_token": token},
        follow_redirects=False,
    )
    category_id = str(db.list_categories()[0]["id"])
    page = client.get("/people/1")
    token = extract_csrf(page.text)

    response = client.post(
        "/people/1/entries",
        data={
            "sign": "1",
            "category_id": category_id,
            "text": "   ",
            "event_date": TODAY,
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Напишите, что именно сделал человек" in response.text
    assert "Барс" in response.text
    assert db.list_entries(1) == []

    response = client.post(
        "/people/1/entries",
        data={
            "sign": "1",
            "category_id": category_id,
            "text": "Запись",
            "event_date": TOMORROW,
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Дата записи не может быть в будущем" in response.text

    response = client.post(
        "/people/1/entries",
        data={
            "sign": "0",
            "category_id": category_id,
            "text": "Запись",
            "event_date": TODAY,
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Выберите тип записи" in response.text

    response = client.post(
        "/people/1/entries",
        data={
            "sign": "1",
            "category_id": "9999",
            "text": "Запись",
            "event_date": TODAY,
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Выбранная категория не найдена" in response.text


def test_person_validation_and_edit(logged_client: TestClient, db):
    client = logged_client
    token = csrf(client, "/people/new")
    response = client.post(
        "/people/new",
        data={"nickname": "Сокол", "telegram_url": "@sokol", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303

    page = client.get("/people/new")
    token = extract_csrf(page.text)
    response = client.post(
        "/people/new",
        data={"nickname": "Сокол", "telegram_url": "@other", "csrf_token": token},
    )
    assert response.status_code == 400
    assert "уже существует" in response.text
    assert "@other" in response.text

    page = client.get("/people/1/edit")
    assert page.status_code == 200
    assert "Редактировать человека" in page.text
    token = extract_csrf(page.text)
    response = client.post(
        "/people/1/edit",
        data={
            "nickname": "Сокол",
            "telegram_url": "https://example.com/sokol",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Ссылка должна вести на t.me" in response.text

    response = client.post(
        "/people/1/edit",
        data={"nickname": "Сокол-2", "telegram_url": "t.me/sokol2", "csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Данные человека сохранены" in response.text
    assert "Сокол-2" in response.text
    assert "t.me/sokol2" in response.text
    assert db.get_person(1)["nickname"] == "Сокол-2"


def test_categories_page(logged_client: TestClient, db):
    client = logged_client
    page = client.get("/categories")
    assert page.status_code == 200
    assert "Помощь" in page.text
    assert "Нарушение" in page.text
    token = extract_csrf(page.text)

    response = client.post(
        "/categories",
        data={"name": "Наставничество", "csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Категория добавлена" in response.text
    assert "Наставничество" in response.text
    new_category = next(c for c in db.list_categories() if c["name"] == "Наставничество")

    response = client.post(
        "/categories",
        data={"name": "наставничество", "csrf_token": token},
    )
    assert response.status_code == 400
    assert "уже существует" in response.text
    assert 'value="наставничество"' in response.text

    # Категорию без записей удалить можно.
    response = client.post(
        f"/categories/{new_category['id']}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Категория удалена" in response.text
    assert all(c["name"] != "Наставничество" for c in db.list_categories())

    # Используемую категорию удалить нельзя.
    used = next(c for c in db.list_categories() if c["name"] == "Помощь")
    page = client.get("/people/new")
    token = extract_csrf(page.text)
    client.post(
        "/people/new",
        data={"nickname": "Сокол", "telegram_url": "", "csrf_token": token},
        follow_redirects=False,
    )
    page = client.get("/people/1")
    token = extract_csrf(page.text)
    client.post(
        "/people/1/entries",
        data={
            "sign": "1",
            "category_id": str(used["id"]),
            "text": "Помощь",
            "event_date": TODAY,
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    response = client.post(
        f"/categories/{used['id']}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Нельзя удалить категорию" in response.text
    assert db.get_category(used["id"]) is not None


def test_invite_binding_and_unbinding(logged_client: TestClient, db):
    client = logged_client
    token = csrf(client, "/people/new")
    client.post(
        "/people/new",
        data={"nickname": "Сокол", "telegram_url": "", "csrf_token": token},
        follow_redirects=False,
    )
    page = client.get("/people/1")
    token = extract_csrf(page.text)
    response = client.post(
        "/people/1/invite",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    location = response.headers["location"]
    parsed = urlparse(location)
    assert parsed.path == "/people/1"
    invite_token = parse_qs(parsed.query)["invite"][0]

    response = client.get(location)
    assert response.status_code == 200
    invite_url = f"https://t.me/test_bot?start=bind_{invite_token}"
    assert invite_url in response.text
    assert "Одноразовая ссылка готова" in response.text
    assert "сработает один раз" in response.text

    status, person = db.bind_by_invite(invite_token, 777, "sokol_tg")
    assert status == "ok" and person["telegram_user_id"] == 777

    response = client.get("/people/1")
    assert "Бот привязан" in response.text
    assert "@sokol_tg" in response.text
    assert "Отвязать Telegram" in response.text
    # Старая ссылка привязки больше не показывается.
    assert invite_url not in response.text

    token = extract_csrf(response.text)
    response = client.post(
        "/people/1/unbind",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Telegram отвязан" in response.text
    assert "Бот не привязан" in response.text
    assert db.get_person(1)["telegram_user_id"] is None

    # После отвязки можно создать новую ссылку; имя бота берётся из настроек.
    token = extract_csrf(page.text)
    response = client.post("/people/1/invite", data={"csrf_token": token}, follow_redirects=False)
    new_location = response.headers["location"]
    assert new_location.startswith("/people/1?invite=")
    new_token = parse_qs(urlparse(new_location).query)["invite"][0]
    response = client.get(new_location)
    assert f"https://t.me/test_bot?start=bind_{new_token}" in response.text

    # Имя бота, сохранённое запущенным ботом, важнее значения из .env.
    db.set_setting("bot_username", "real_bot")
    response = client.get(new_location)
    assert f"https://t.me/real_bot?start=bind_{new_token}" in response.text


def test_invite_without_bot_username_shows_command(tmp_path):
    from app.config import Settings
    from app.main import create_app

    settings = Settings(
        db_path=tmp_path / "nobot.db",
        secret_key="test-secret-key-" * 4,
        bot_username="",
    )
    app = create_app(settings, start_bot=False)
    app.state.db.create_admin("admin", "password123")
    with TestClient(app) as client:
        login(client)
        page = client.get("/people/new")
        client.post(
            "/people/new",
            data={"nickname": "Сокол", "telegram_url": "", "csrf_token": extract_csrf(page.text)},
            follow_redirects=False,
        )
        page = client.get("/people/1")
        response = client.post(
            "/people/1/invite",
            data={"csrf_token": extract_csrf(page.text)},
            follow_redirects=False,
        )
        new_url = response.headers["location"]
        token = parse_qs(urlparse(new_url).query)["invite"][0]
        response = client.get(new_url)
        assert "Бот ещё не запускался" in response.text
        assert f"/start bind_{token}" in response.text
        assert "?start=bind_" not in response.text


def test_not_found_page(logged_client: TestClient):
    client = logged_client
    response = client.get("/people/999")
    assert response.status_code == 404
    assert "Ничего не найдено" in response.text
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert "Ничего не найдено" in response.text
