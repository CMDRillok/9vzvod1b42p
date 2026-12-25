from __future__ import annotations

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.conftest import extract_csrf, get_csrf, login, login_user, register_user

TODAY = date.today().isoformat()
TOMORROW = (date.today() + timedelta(days=1)).isoformat()
PNG_BYTES = b"\x89PNG\r\n\x1a\nproject-photo-png"
GIF_BYTES = b"GIF89a project-photo-gif"


def project_data(
    token: str,
    *,
    title: str,
    description: str,
    event_date: str = TODAY,
    person_ids: list[str] | None = None,
) -> dict[str, object]:
    data: dict[str, object] = {
        "title": title,
        "description": description,
        "event_date": event_date,
        "csrf_token": token,
    }
    if person_ids:
        data["person_ids"] = person_ids
    return data


def csrf(client: TestClient, path: str = "/people") -> str:
    return get_csrf(client, path)


def test_public_landing_login_required_and_favicon(client: TestClient, admin):
    response = client.get("/")
    assert response.status_code == 200
    assert "Я участник" in response.text
    assert "Регистрация" in response.text
    assert "Вход для администраторов" in response.text
    assert "favicon.svg" in response.text
    assert "/favicon.ico" in response.text

    response = client.get("/people", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert "Вход для администраторов" in login_page.text
    assert "Журнал вклада" in login_page.text

    # Браузер больше не получает 404 на значок сайта.
    favicon = client.get("/favicon.ico")
    assert favicon.status_code == 200
    assert favicon.headers["content-type"] == "image/x-icon"
    assert favicon.content.startswith(b"\x00\x00\x01\x00")

    svg = client.get("/static/favicon.svg")
    assert svg.status_code == 200
    assert svg.headers["content-type"].startswith("image/svg+xml")
    assert "<svg" in svg.text


def test_login_rejects_wrong_credentials_and_missing_csrf(client: TestClient, admin):
    page = client.get("/login")
    token = extract_csrf(page.text)

    response = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password", "csrf_token": token},
    )
    assert response.status_code == 400
    assert "Неверный логин или пароль" in response.text
    assert 'value="admin"' in response.text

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
    assert "Пользователи" in page.text

    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/people"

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
    assert "Аккаунт ещё не привязан" in page.text
    assert "Бот не привязан" not in page.text
    assert "Привязать Telegram" not in page.text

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


def test_registration_validation_errors(client: TestClient, db, admin):
    page = client.get("/account/register")
    assert page.status_code == 200
    assert "Регистрация участника" in page.text
    token = extract_csrf(page.text)

    response = client.post(
        "/account/register",
        data={
            "login": "sokol",
            "password": "password123",
            "password_repeat": "different123",
            "telegram_username": "@sokol_tg",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Пароли не совпадают" in response.text
    assert 'value="sokol"' in response.text
    assert 'value="@sokol_tg"' in response.text

    response = client.post(
        "/account/register",
        data={
            "login": "sokol",
            "password": "password123",
            "password_repeat": "password123",
            "telegram_username": "",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Укажите Telegram-юзернейм" in response.text

    response = client.post(
        "/account/register",
        data={
            "login": "sokol",
            "password": "password123",
            "password_repeat": "password123",
            "telegram_username": "@bad-name",
            "csrf_token": token,
        },
    )
    assert response.status_code == 400
    assert "Telegram-юзернейм" in response.text

    response = client.post(
        "/account/register",
        data={
            "login": "sokol",
            "password": "password123",
            "password_repeat": "password123",
            "telegram_username": "@sokol_tg",
            "csrf_token": "bad-token",
        },
    )
    assert response.status_code == 403
    assert db.get_user_by_login("sokol") is None

    register_user(client, "sokol", "password123", "@sokol_tg")

    with TestClient(client.app) as other_client:
        page = other_client.get("/account/register")
        response = other_client.post(
            "/account/register",
            data={
                "login": "SOKOL",
                "password": "password123",
                "password_repeat": "password123",
                "telegram_username": "@other",
                "csrf_token": extract_csrf(page.text),
            },
        )
    assert response.status_code == 400
    assert "уже существует" in response.text


def test_registration_pending_approval_and_personal_cabinet(app, admin, db):
    with TestClient(app) as admin_client, TestClient(app) as user_client:
        login(admin_client)
        register_user(user_client, "sokol", "password123", "@sokol_tg")

        # Сразу после регистрации человек входит, но видит только статус заявки.
        response = user_client.get("/my")
        assert response.status_code == 200
        assert "Заявка на рассмотрении" in response.text
        assert "sokol" in response.text
        assert "t.me/sokol_tg" in response.text
        assert "Всего записей" not in response.text

        response = user_client.get("/", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/my"

        # Рядовой не попадает в админ-разделы.
        for path in ("/people", "/people/1", "/users", "/categories", "/entries/1/edit"):
            response = user_client.get(path, follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/login"

        # Администратор видит заявку и данные Telegram из неё.
        users_page = admin_client.get("/users")
        assert users_page.status_code == 200
        assert "Ожидают подтверждения" in users_page.text
        assert "sokol" in users_page.text
        assert "t.me/sokol_tg" in users_page.text
        assert "1 заявок" in users_page.text
        assert db.get_user_by_login("sokol")["status"] == "pending"

        token = extract_csrf(users_page.text)
        response = admin_client.post(
            "/users/1/approve",
            data={"mode": "new", "csrf_token": token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Аккаунт «sokol» подтверждён" in response.text
        assert "привязан профиль «sokol»" in response.text
        assert "Активные аккаунты" in response.text
        assert "Новых заявок нет" in response.text

        user = db.get_user_by_login("sokol")
        assert user["status"] == "active"
        person = db.get_person(user["person_id"])
        assert person["nickname"] == "sokol"
        assert person["telegram_url"] == "https://t.me/sokol_tg"

        # Теперь личный кабинет показывает nickname, сводку и только свои записи.
        response = user_client.get("/my")
        assert response.status_code == 200
        assert "Личный кабинет" in response.text
        assert "Заявка на рассмотрении" not in response.text
        assert "Записей пока нет" in response.text

        categories = {c["name"]: c["id"] for c in db.list_categories()}
        other_person = db.create_person("Барс", "@bars")
        own_entry = db.create_entry(
            user["person_id"], admin["id"], 1, categories["Помощь"],
            "Своя запись", TODAY,
        )
        db.create_entry(
            other_person, admin["id"], -1, categories["Нарушение"],
            "Чужая запись", TODAY,
        )

        response = user_client.get("/my")
        assert response.status_code == 200
        assert "Своя запись" in response.text
        assert "Чужая запись" not in response.text
        assert "Всего записей" in response.text
        assert "По категориям" in response.text
        assert f'id="entry-{own_entry}"' in response.text
        assert "Изменить" not in response.text
        assert "Удалить" not in response.text
        assert "История изменений" not in response.text

        # Чужие записи и админ-действия по-прежнему закрыты.
        for path in (f"/people/{other_person}", f"/entries/{own_entry}/edit"):
            response = user_client.get(path, follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/login"


def test_approval_existing_person_and_telegram_conflict_warning(app, admin, db):
    existing_id = db.create_person("Сокол", "@old_sokol")
    empty_id = db.create_person("Барс", None)
    with (
        TestClient(app) as admin_client,
        TestClient(app) as first_client,
        TestClient(app) as second_client,
        TestClient(app) as third_client,
    ):
        login(admin_client)
        register_user(first_client, "sokol_acc", "password123", "@new_sokol")
        register_user(second_client, "bars_acc", "password123", "@new_bars")

        users_page = admin_client.get("/users")
        assert "Сокол" in users_page.text
        assert "Барс" in users_page.text
        token = extract_csrf(users_page.text)

        response = admin_client.post(
            "/users/1/approve",
            data={"mode": "existing", "person_id": str(existing_id), "csrf_token": token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Telegram-ссылка в профиле не изменена" in response.text
        assert db.get_person(existing_id)["telegram_url"] == "https://t.me/old_sokol"
        assert db.get_user_by_login("sokol_acc")["person_id"] == existing_id

        response = admin_client.post(
            "/users/2/approve",
            data={"mode": "existing", "person_id": str(empty_id), "csrf_token": token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Telegram-ссылка из заявки сохранена в профиле" in response.text
        assert db.get_person(empty_id)["telegram_url"] == "https://t.me/new_bars"
        assert db.get_user_by_login("bars_acc")["person_id"] == empty_id

        # Занятую страницу нельзя привязать второму аккаунту.
        register_user(third_client, "third_acc", "password123", "@third")
        third_id = db.get_user_by_login("third_acc")["id"]
        response = admin_client.post(
            f"/users/{third_id}/approve",
            data={"mode": "existing", "person_id": str(existing_id), "csrf_token": token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "уже привязан аккаунт" in response.text
        assert db.get_user(third_id)["status"] == "pending"


def test_reject_block_unblock_delete_web(app, admin, db):
    with TestClient(app) as admin_client, TestClient(app) as user_client:
        login(admin_client)
        register_user(user_client, "sokol", "password123", "@sokol_tg")

        page = admin_client.get("/users")
        token = extract_csrf(page.text)
        response = admin_client.post(
            "/users/1/reject",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Заявка отклонена" in response.text
        assert db.get_user_by_login("sokol") is None

        # После отклонения можно подать заявку с тем же логином.
        with TestClient(app) as retry_client:
            register_user(retry_client, "sokol", "password123", "@sokol_tg")
            user_id = db.get_user_by_login("sokol")["id"]
            page = admin_client.get("/users")
            token = extract_csrf(page.text)
            admin_client.post(
                f"/users/{user_id}/approve",
                data={"mode": "new", "csrf_token": token},
                follow_redirects=True,
            )
            person_id = db.get_user(user_id)["person_id"]

            # Блокировка закрывает доступ даже по уже открытой сессии.
            admin_client.post(
                f"/users/{user_id}/block",
                data={"csrf_token": token},
                follow_redirects=True,
            )
            assert db.get_user(user_id)["status"] == "blocked"
            response = retry_client.get("/my", follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/account/login"
            response = retry_client.get("/account/login")
            assert "Аккаунт заблокирован" in response.text

            page = retry_client.get("/account/login")
            response = retry_client.post(
                "/account/login",
                data={
                    "login": "sokol",
                    "password": "password123",
                    "csrf_token": extract_csrf(page.text),
                },
            )
            assert response.status_code == 403
            assert "Аккаунт заблокирован" in response.text

            # Разблокировка возвращает вход.
            page = admin_client.get("/users")
            token = extract_csrf(page.text)
            response = admin_client.post(
                f"/users/{user_id}/unblock",
                data={"csrf_token": token},
                follow_redirects=True,
            )
            assert response.status_code == 200
            assert "Аккаунт разблокирован" in response.text
            login_user(retry_client, "sokol", "password123")
            assert retry_client.get("/my").status_code == 200

            # Удаление аккаунта не удаляет страницу человека и записи.
            db.create_entry(
                person_id, admin["id"], 1,
                next(c["id"] for c in db.list_categories() if c["name"] == "Помощь"),
                "Запись остаётся", TODAY,
            )
            page = admin_client.get("/users")
            token = extract_csrf(page.text)
            response = admin_client.post(
                f"/users/{user_id}/delete",
                data={"csrf_token": token},
                follow_redirects=True,
            )
            assert response.status_code == 200
            assert "Аккаунт удалён" in response.text
            assert db.get_user(user_id) is None
            assert db.get_person(person_id) is not None
            assert len(db.list_entries(person_id)) == 1
            response = retry_client.get("/my", follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/account/login"


def test_account_login_errors_logout_and_role_separation(app, admin, db):
    with TestClient(app) as user_client, TestClient(app) as admin_client:
        login(admin_client)
        register_user(user_client, "sokol", "password123", "@sokol")
        page = user_client.get("/my")
        token = extract_csrf(page.text)
        response = user_client.post(
            "/account/logout", data={"csrf_token": token}, follow_redirects=False
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/"
        response = user_client.get("/my", follow_redirects=False)
        assert response.headers["location"] == "/account/login"

        page = user_client.get("/account/login")
        token = extract_csrf(page.text)
        response = user_client.post(
            "/account/login",
            data={"login": "sokol", "password": "wrong-password", "csrf_token": token},
        )
        assert response.status_code == 400
        assert "Неверный логин или пароль" in response.text
        assert 'value="sokol"' in response.text

        response = user_client.post(
            "/account/login",
            data={"login": "sokol", "password": "password123", "csrf_token": "bad"},
        )
        assert response.status_code == 403

        login_user(user_client, "sokol", "password123")
        assert user_client.get("/my").status_code == 200

        # Сессия участника не даёт доступа к админке, а сессия админа — к /my.
        response = user_client.get("/users", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/login"
        response = admin_client.get("/my", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/account/login"

        # Вход под другой ролью заменяет текущую сессию.
        page = user_client.get("/login")
        token = extract_csrf(page.text)
        response = user_client.post(
            "/login",
            data={"username": "admin", "password": "password123", "csrf_token": token},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/people"
        response = user_client.get("/my", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/account/login"


def test_not_found_page(logged_client: TestClient):
    client = logged_client
    response = client.get("/people/999")
    assert response.status_code == 404
    assert "Ничего не найдено" in response.text
    assert "К списку людей" in response.text
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert "Ничего не найдено" in response.text


def test_admin_projects_with_photo_edit_history_and_delete(
    logged_client: TestClient, db, admin, app
):
    client = logged_client
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", None)
    photos_dir = app.state.project_photos_dir

    people_page = client.get("/people")
    assert 'href="/projects"' in people_page.text

    projects_page = client.get("/projects")
    assert projects_page.status_code == 200
    assert "Проектов пока нет" in projects_page.text

    new_page = client.get("/projects/new")
    assert new_page.status_code == 200
    assert "Новый проект" in new_page.text
    assert "Сокол" in new_page.text
    assert "Барс" in new_page.text
    token = extract_csrf(new_page.text)

    # Без CSRF создать проект нельзя.
    response = client.post(
        "/projects/new",
        data=project_data("bad-token", title="Нельзя", description="Описание"),
    )
    assert response.status_code == 403
    assert db.list_projects() == []

    # Неподдерживаемый файл не сохраняется.
    response = client.post(
        "/projects/new",
        data=project_data(
            token,
            title="Проект с файлом",
            description="Описание для проверки",
            person_ids=[str(sokol_id)],
        ),
        files={"photo": ("notes.txt", b"not an image", "text/plain")},
    )
    assert response.status_code == 400
    assert "JPEG, PNG, WebP или GIF" in response.text
    assert 'value="Проект с файлом"' in response.text
    assert "Описание для проверки" in response.text
    assert list(photos_dir.iterdir()) == []

    # Пустой файл отклоняется.
    response = client.post(
        "/projects/new",
        data=project_data(token, title="Пустое фото", description="Описание"),
        files={"photo": ("empty.png", b"", "image/png")},
    )
    assert response.status_code == 400
    assert "Файл фотографии пуст" in response.text
    assert list(photos_dir.iterdir()) == []

    # Ошибка валидации после загрузки фото не оставляет файл-сироту.
    response = client.post(
        "/projects/new",
        data=project_data(
            token,
            title="   ",
            description="Описание остаётся в форме",
            person_ids=[str(sokol_id)],
        ),
        files={"photo": ("project.png", PNG_BYTES, "image/png")},
    )
    assert response.status_code == 400
    assert "Укажите название проекта" in response.text
    assert "Описание остаётся в форме" in response.text
    assert list(photos_dir.iterdir()) == []
    assert db.list_projects() == []

    # Создание проекта с фотографией и двумя участниками.
    response = client.post(
        "/projects/new",
        data=project_data(
            token,
            title="Субботник на полигоне",
            description="Собрали мусор и покрасили ограждение.",
            person_ids=[str(sokol_id), str(bars_id)],
        ),
        files={"photo": ("project.png", PNG_BYTES, "image/png")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/projects/1"

    project = db.get_project(1)
    assert project is not None
    old_photo = project["photo_filename"]
    assert old_photo and old_photo.endswith(".png")
    old_photo_path = photos_dir / old_photo
    assert old_photo_path.read_bytes() == PNG_BYTES
    assert [p["nickname"] for p in project["participants"]] == ["Барс", "Сокол"]

    detail = client.get("/projects/1")
    assert detail.status_code == 200
    assert "Субботник на полигоне" in detail.text
    assert "Собрали мусор и покрасили ограждение." in detail.text
    assert "Кто работал" in detail.text
    assert "Сокол" in detail.text
    assert "Барс" in detail.text
    assert f'href="/people/{sokol_id}"' in detail.text
    assert f'src="/projects/1/photo?v={old_photo}"' in detail.text
    assert "Редактировать" in detail.text
    assert "Удалить проект" in detail.text
    assert "История изменений" in detail.text
    assert "Создал(а) admin" in detail.text

    photo_response = client.get("/projects/1/photo")
    assert photo_response.status_code == 200
    assert photo_response.content == PNG_BYTES
    assert photo_response.headers["content-type"] == "image/png"
    assert "private" in photo_response.headers["cache-control"]

    listed = client.get("/projects")
    assert listed.status_code == 200
    assert "Субботник на полигоне" in listed.text
    assert "Кто работал:" in listed.text
    assert "Сокол" in listed.text
    assert "Барс" in listed.text

    person_page = client.get(f"/people/{sokol_id}")
    assert person_page.status_code == 200
    assert "Субботник на полигоне" in person_page.text
    assert 'class="project-chip" href="/projects/1"' in person_page.text

    # Редактирование: текущие значения, фото и участники отмечены.
    edit_page = client.get("/projects/1/edit")
    assert edit_page.status_code == 200
    assert "Текущая фотография" in edit_page.text
    assert f'name="person_ids" value="{sokol_id}" checked' in edit_page.text
    assert f'name="person_ids" value="{bars_id}" checked' in edit_page.text
    edit_token = extract_csrf(edit_page.text)

    # Ошибка с новым фото не меняет проект и не оставляет лишний файл.
    response = client.post(
        "/projects/1/edit",
        data=project_data(
            edit_token,
            title="   ",
            description="Новое описание",
            person_ids=[str(bars_id)],
        ),
        files={"photo": ("new.gif", GIF_BYTES, "image/gif")},
    )
    assert response.status_code == 400
    assert "Укажите название проекта" in response.text
    assert "Новое описание" in response.text
    assert db.get_project(1)["title"] == "Субботник на полигоне"
    assert db.get_project(1)["photo_filename"] == old_photo
    assert old_photo_path.exists()
    assert [p.name for p in photos_dir.iterdir()] == [old_photo]
    assert db.list_project_revisions(1) == []

    # Замена фото, описания и списка участников.
    response = client.post(
        "/projects/1/edit",
        data=project_data(
            edit_token,
            title="Субботник завершён",
            description="Собрали мусор, покрасили ограждение и вывезли ветки.",
            person_ids=[str(bars_id)],
        ),
        files={"photo": ("new.gif", GIF_BYTES, "image/gif")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/projects/1"

    project = db.get_project(1)
    new_photo = project["photo_filename"]
    assert new_photo and new_photo.endswith(".gif")
    assert new_photo != old_photo
    assert not old_photo_path.exists()
    assert (photos_dir / new_photo).read_bytes() == GIF_BYTES
    assert [p["nickname"] for p in project["participants"]] == ["Барс"]

    detail = client.get("/projects/1")
    assert "Проект изменён" in detail.text
    assert "Субботник завершён" in detail.text
    assert "вывезли ветки" in detail.text
    assert f'src="/projects/1/photo?v={new_photo}"' in detail.text

    revisions = db.list_project_revisions(1)
    assert len(revisions) == 1
    assert revisions[0]["title"] == "Субботник на полигоне"
    assert revisions[0]["participants"] == ["Барс", "Сокол"]
    assert revisions[0]["had_photo"] is True
    assert revisions[0]["action"] == "edited"

    # Без изменений история не растёт.
    unchanged = project_data(
        edit_token,
        title="Субботник завершён",
        description="Собрали мусор, покрасили ограждение и вывезли ветки.",
        person_ids=[str(bars_id)],
    )
    # Браузер отправляет multipart даже без выбранного файла.
    response = client.post(
        "/projects/1/edit",
        data=unchanged,
        files={"photo": ("", b"", "application/octet-stream")},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Изменений нет" in response.text
    assert len(db.list_project_revisions(1)) == 1
    assert db.get_project(1)["photo_filename"] == new_photo

    # Удаление фотографии.
    remove_data = dict(unchanged)
    remove_data["remove_photo"] = "1"
    response = client.post("/projects/1/edit", data=remove_data, follow_redirects=True)
    assert response.status_code == 200
    assert "Проект изменён" in response.text
    assert db.get_project(1)["photo_filename"] is None
    assert not (photos_dir / new_photo).exists()
    revisions = db.list_project_revisions(1)
    assert len(revisions) == 2
    assert revisions[0]["had_photo"] is True
    assert 'src="/projects/1/photo' not in response.text

    # Снова добавляем фото и мягко удаляем проект.
    response = client.post(
        "/projects/1/edit",
        data=unchanged,
        files={"photo": ("again.png", PNG_BYTES, "image/png")},
        follow_redirects=False,
    )
    assert response.status_code == 303
    final_photo = db.get_project(1)["photo_filename"]
    assert final_photo and final_photo.endswith(".png")
    assert (photos_dir / final_photo).exists()

    response = client.post(
        "/projects/1/delete",
        data={"csrf_token": edit_token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Проект удалён" in response.text
    assert "Проектов пока нет" in response.text
    assert "Субботник завершён" not in response.text
    assert db.get_project(1) is None
    assert client.get("/projects/1").status_code == 404
    assert client.get("/projects/1/photo").status_code == 404
    assert client.get("/projects/1/edit").status_code == 404

    revisions = db.list_project_revisions(1)
    assert [revision["action"] for revision in revisions] == [
        "deleted",
        "edited",
        "edited",
        "edited",
    ]
    assert revisions[0]["title"] == "Субботник завершён"
    assert revisions[0]["had_photo"] is True
    assert revisions[0]["participants"] == ["Барс"]


def test_participant_projects_visibility_photos_and_access(app, admin, db):
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", "@bars")
    volk_id = db.create_person("Волк", "@volk")
    user_id = db.create_user("sokol_acc", "password123", "@sokol_acc")
    db.approve_user(user_id, admin["id"], mode="existing", person_id=sokol_id)

    photos_dir = app.state.project_photos_dir
    own_photo = "own-photo.png"
    hidden_photo = "hidden-photo.png"
    (photos_dir / own_photo).write_bytes(PNG_BYTES)
    (photos_dir / hidden_photo).write_bytes(PNG_BYTES)

    own_id = db.create_project(
        "Свой проект",
        "Описание своего проекта",
        TODAY,
        [sokol_id, bars_id],
        admin["id"],
        photo_filename=own_photo,
    )
    hidden_id = db.create_project(
        "Чужой проект",
        "Секретное описание чужого проекта",
        TODAY,
        [volk_id],
        admin["id"],
        photo_filename=hidden_photo,
    )

    with TestClient(app) as user_client, TestClient(app) as pending_client, TestClient(
        app
    ) as anon_client:
        login_user(user_client, "sokol_acc", "password123")

        home = user_client.get("/my")
        assert home.status_code == 200
        assert "Мои проекты" in home.text
        assert "Свой проект" in home.text
        assert "Описание своего проекта" in home.text
        assert "Барс" in home.text
        assert "Сокол" in home.text
        assert "Чужой проект" not in home.text
        assert "Волк" not in home.text
        assert 'href="/projects"' in home.text

        listed = user_client.get("/projects")
        assert listed.status_code == 200
        assert "Свой проект" in listed.text
        assert "Кто работал:" in listed.text
        assert "Барс" in listed.text
        assert "Чужой проект" not in listed.text
        assert "Волк" not in listed.text
        assert "Изменить" not in listed.text
        assert "Удалить" not in listed.text
        assert "Новый проект" not in listed.text

        detail = user_client.get(f"/projects/{own_id}")
        assert detail.status_code == 200
        assert "Свой проект" in detail.text
        assert "Описание своего проекта" in detail.text
        assert "Кто работал" in detail.text
        assert "Сокол" in detail.text
        assert "Барс" in detail.text
        assert "Волк" not in detail.text
        assert "Редактировать" not in detail.text
        assert "Удалить" not in detail.text
        assert "История изменений" not in detail.text
        assert "Создал(а)" not in detail.text
        assert f'src="/projects/{own_id}/photo?v={own_photo}"' in detail.text

        own_photo_response = user_client.get(f"/projects/{own_id}/photo")
        assert own_photo_response.status_code == 200
        assert own_photo_response.content == PNG_BYTES

        hidden_detail = user_client.get(f"/projects/{hidden_id}")
        assert hidden_detail.status_code == 404
        assert "Секретное описание чужого проекта" not in hidden_detail.text
        assert user_client.get(f"/projects/{hidden_id}/photo").status_code == 404

        # Админские действия по проектам закрыты для участника.
        for path in (
            "/projects/new",
            f"/projects/{own_id}/edit",
            f"/projects/{hidden_id}/edit",
        ):
            response = user_client.get(path, follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/login"
        token = extract_csrf(listed.text)
        response = user_client.post(
            f"/projects/{own_id}/delete",
            data={"csrf_token": token},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/login"
        assert db.get_project(own_id) is not None

        # Заявка на подтверждении не показывает проекты.
        register_user(pending_client, "pending_acc", "password123", "@pending_acc")
        pending_page = pending_client.get("/projects")
        assert pending_page.status_code == 200
        assert "после подтверждения заявки" in pending_page.text
        assert "Свой проект" not in pending_page.text
        assert pending_client.get(f"/projects/{own_id}").status_code == 404
        assert pending_client.get(f"/projects/{own_id}/photo").status_code == 404

        # Без входа проекты недоступны.
        for path in ("/projects", f"/projects/{own_id}", f"/projects/{own_id}/photo"):
            response = anon_client.get(path, follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == "/login"


def test_participant_proofs_submission_validation_photos_and_access(app, admin, db):
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", None)
    sokol_user = db.create_user("sokol_acc", "password123", "@sokol_acc")
    db.approve_user(sokol_user, admin["id"], mode="existing", person_id=sokol_id)
    bars_user = db.create_user("bars_acc", "password123", "@bars_acc")
    db.approve_user(bars_user, admin["id"], mode="existing", person_id=bars_id)
    photos_dir = app.state.proof_photos_dir

    with (
        TestClient(app) as admin_client,
        TestClient(app) as user_client,
        TestClient(app) as other_client,
        TestClient(app) as pending_client,
        TestClient(app) as anon_client,
    ):
        login(admin_client)
        login_user(user_client, "sokol_acc", "password123")
        login_user(other_client, "bars_acc", "password123")

        home = user_client.get("/my")
        assert home.status_code == 200
        assert 'href="/proofs"' in home.text

        page = user_client.get("/proofs")
        assert page.status_code == 200
        assert "Вы пока не отправляли пруфы" in page.text
        assert 'href="/proofs/new"' in page.text

        form_page = user_client.get("/proofs/new")
        assert form_page.status_code == 200
        assert "Отправить пруф" in form_page.text
        assert "Без проекта — самостоятельный пруф" in form_page.text
        assert 'name="photos"' in form_page.text
        assert "multiple" in form_page.text
        assert "data-photo-paste" in form_page.text
        assert "data-photo-input" in form_page.text
        assert 'data-max-photos="5"' in form_page.text
        assert "data-photo-list" in form_page.text
        assert "data-photo-status" in form_page.text
        assert "<kbd>Ctrl</kbd> + <kbd>V</kbd>" in form_page.text
        script = user_client.get("/static/app.js")
        assert script.status_code == 200
        assert 'addEventListener("paste"' in script.text
        assert "DataTransfer" in script.text
        token = extract_csrf(form_page.text)

        # Без CSRF пруф не создаётся и файл не сохраняется.
        response = user_client.post(
            "/proofs/new",
            data={"comment": "Без токена", "csrf_token": "bad-token"},
            files=[("photos", ("a.png", PNG_BYTES, "image/png"))],
        )
        assert response.status_code == 403
        assert "Сессия устарела" in response.text
        assert db.list_proofs() == []
        assert list(photos_dir.iterdir()) == []

        # Без фотографий пруф не принимается, комментарий остаётся в форме.
        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Комментарий остаётся"},
        )
        assert response.status_code == 400
        assert "Прикрепите хотя бы одну фотографию" in response.text
        assert "Комментарий остаётся" in response.text
        assert db.list_proofs() == []
        assert list(photos_dir.iterdir()) == []

        # Браузер может прислать пустую часть файла.
        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Пустой файл"},
            files=[("photos", ("", b"", "application/octet-stream"))],
        )
        assert response.status_code == 400
        assert "Прикрепите хотя бы одну фотографию" in response.text
        assert list(photos_dir.iterdir()) == []

        # Один неподдерживаемый файл отклоняет всю загрузку.
        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Смешанные файлы"},
            files=[
                ("photos", ("good.png", PNG_BYTES, "image/png")),
                ("photos", ("notes.txt", b"not an image", "text/plain")),
            ],
        )
        assert response.status_code == 400
        assert "JPEG, PNG, WebP или GIF" in response.text
        assert "Смешанные файлы" in response.text
        assert db.list_proofs() == []
        assert list(photos_dir.iterdir()) == []

        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Пустой файл"},
            files=[("photos", ("empty.png", b"", "image/png"))],
        )
        assert response.status_code == 400
        assert "Файл фотографии пуст" in response.text
        assert list(photos_dir.iterdir()) == []

        # Больше пяти фотографий нельзя.
        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Слишком много"},
            files=[
                ("photos", (f"photo-{index}.png", PNG_BYTES, "image/png"))
                for index in range(6)
            ],
        )
        assert response.status_code == 400
        assert "не больше 5 фотографий" in response.text
        assert "Слишком много" in response.text
        assert list(photos_dir.iterdir()) == []

        # Слишком большой файл отклоняется до сохранения.
        big_png = b"\x89PNG\r\n\x1a\n" + b"x" * (5 * 1024 * 1024)
        response = user_client.post(
            "/proofs/new",
            data={"csrf_token": token, "comment": "Большой файл"},
            files=[("photos", ("big.png", big_png, "image/png"))],
        )
        assert response.status_code == 400
        assert "не больше 5 МБ" in response.text
        assert list(photos_dir.iterdir()) == []

        # Самостоятельный пруф без проекта: две фотографии и комментарий.
        response = user_client.post(
            "/proofs/new",
            data={
                "csrf_token": token,
                "comment": "Сделал стенд для занятий",
                "project_id": "",
            },
            files=[
                ("photos", ("photo.png", PNG_BYTES, "image/png")),
                ("photos", ("photo.gif", GIF_BYTES, "image/gif")),
            ],
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/proofs"

        proofs = db.list_proofs_for_person(sokol_id)
        assert len(proofs) == 1
        proof = proofs[0]
        assert proof["status"] == "pending"
        assert proof["project_id"] is None
        assert proof["comment"] == "Сделал стенд для занятий"
        assert proof["user_id"] == sokol_user
        assert [photo["filename"][-4:] for photo in proof["photos"]] == [".png", ".gif"]
        assert {item.name for item in photos_dir.iterdir()} == {
            photo["filename"] for photo in proof["photos"]
        }
        first_photo = proof["photos"][0]
        assert (photos_dir / first_photo["filename"]).read_bytes() == PNG_BYTES
        photo_url = f"/proofs/{proof['id']}/photos/{first_photo['id']}"

        listed = user_client.get("/proofs")
        assert listed.status_code == 200
        assert "Пруф отправлен на проверку" in listed.text
        assert "Сделал стенд для занятий" in listed.text
        assert "На проверке" in listed.text
        assert "Без проекта" in listed.text
        assert f'src="{photo_url}?v={first_photo["filename"]}"' in listed.text
        assert "Одобрить" not in listed.text
        assert "Отклонить" not in listed.text
        assert "Удалить" not in listed.text

        own_photo = user_client.get(photo_url)
        assert own_photo.status_code == 200
        assert own_photo.content == PNG_BYTES
        assert own_photo.headers["content-type"] == "image/png"
        assert "private" in own_photo.headers["cache-control"]
        assert own_photo.headers["x-content-type-options"] == "nosniff"
        assert user_client.get(f"/proofs/{proof['id']}/photos/9999").status_code == 404

        # Другой участник не видит чужой пруф и его фотографию.
        other_list = other_client.get("/proofs")
        assert other_list.status_code == 200
        assert "Сделал стенд для занятий" not in other_list.text
        assert "Вы пока не отправляли пруфы" in other_list.text
        assert other_client.get(photo_url).status_code == 404

        # Администратор видит все пруфы, автора и кнопки решения.
        admin_page = admin_client.get("/proofs")
        assert admin_page.status_code == 200
        assert "Сделал стенд для занятий" in admin_page.text
        assert "Сокол" in admin_page.text
        assert f'href="/people/{sokol_id}"' in admin_page.text
        assert "На проверке" in admin_page.text
        assert "Одобрить" in admin_page.text
        assert "Отклонить" in admin_page.text
        assert "Удалить" in admin_page.text
        assert 'title="Пруфов ожидают проверки">1</span>' in admin_page.text
        assert admin_client.get(photo_url).content == PNG_BYTES

        # Заявка на подтверждении не отправляет и не видит пруфы.
        register_user(pending_client, "pending_acc", "password123", "@pending_acc")
        pending_page = pending_client.get("/proofs")
        assert pending_page.status_code == 200
        assert "после подтверждения заявки" in pending_page.text
        assert "Сделал стенд для занятий" not in pending_page.text
        pending_token = extract_csrf(pending_page.text)
        response = pending_client.post(
            "/proofs/new",
            data={"csrf_token": pending_token, "comment": "Нельзя"},
            files=[("photos", ("x.png", PNG_BYTES, "image/png"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/proofs"
        assert len(db.list_proofs()) == 1
        assert len(list(photos_dir.iterdir())) == 2
        pending_new = pending_client.get("/proofs/new", follow_redirects=True)
        assert "после подтверждения заявки" in pending_new.text

        # Без входа пруфы и фотографии недоступны.
        for path, expected in (
            ("/proofs", "/login"),
            ("/proofs/new", "/account/login"),
            (photo_url, "/login"),
        ):
            response = anon_client.get(path, follow_redirects=False)
            assert response.status_code == 303
            assert response.headers["location"] == expected


def test_proof_to_project_moderation_attaches_participant(app, admin, db):
    sokol_id = db.create_person("Сокол", "@sokol")
    bars_id = db.create_person("Барс", None)
    volk_id = db.create_person("Волк", "@volk")
    sokol_user = db.create_user("sokol_acc", "password123", "@sokol_acc")
    db.approve_user(sokol_user, admin["id"], mode="existing", person_id=sokol_id)
    volk_user = db.create_user("volk_acc", "password123", "@volk_acc")
    db.approve_user(volk_user, admin["id"], mode="existing", person_id=volk_id)
    project_id = db.create_project(
        "Субботник", "Убрали территорию", TODAY, [bars_id], admin["id"]
    )
    other_id = db.create_project(
        "Чужой проект", "Секретное описание", TODAY, [volk_id], admin["id"]
    )

    with (
        TestClient(app) as admin_client,
        TestClient(app) as user_client,
        TestClient(app) as volk_client,
    ):
        login(admin_client)
        login_user(user_client, "sokol_acc", "password123")
        login_user(volk_client, "volk_acc", "password123")

        # До одобрения пруфа участник ещё не прикреплён к проекту.
        assert user_client.get(f"/projects/{project_id}").status_code == 404
        form = user_client.get(f"/proofs/new?project_id={project_id}")
        assert form.status_code == 200
        assert f'<option value="{project_id}" selected>' in form.text
        assert "Чужой проект" in form.text  # в списке выбора видны только названия
        assert "Секретное описание" not in form.text
        assert "Без проекта — самостоятельный пруф" in form.text
        bad_form = user_client.get("/proofs/new?project_id=9999")
        assert bad_form.status_code == 200
        assert 'value="9999"' not in bad_form.text
        token = extract_csrf(form.text)

        response = user_client.post(
            "/proofs/new",
            data={
                "csrf_token": token,
                "comment": "Фото с субботника",
                "project_id": str(project_id),
            },
            files=[("photos", ("work.png", PNG_BYTES, "image/png"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/proofs"

        proof = db.list_proofs_for_person(sokol_id)[0]
        assert proof["status"] == "pending"
        assert proof["project_id"] == project_id
        assert proof["project_title"] == "Субботник"
        photo_url = f"/proofs/{proof['id']}/photos/{proof['photos'][0]['id']}"
        assert [p["nickname"] for p in db.get_project(project_id)["participants"]] == [
            "Барс"
        ]
        assert db.list_projects_for_person(sokol_id) == []
        my_page = user_client.get("/my")
        assert "Пруф отправлен на проверку" in my_page.text
        assert "Субботник" not in my_page.text
        assert user_client.get(f"/projects/{project_id}").status_code == 404

        listed = user_client.get("/proofs")
        assert listed.status_code == 200
        assert "На проверке" in listed.text
        assert "К проекту: Субботник" in listed.text
        assert "Фото с субботника" in listed.text
        assert "Одобрить" not in listed.text
        assert "Отклонить" not in listed.text
        assert "Удалить" not in listed.text

        admin_page = admin_client.get("/proofs")
        assert admin_page.status_code == 200
        assert "Проект: Субботник" in admin_page.text
        assert "Фото с субботника" in admin_page.text
        assert "Сокол" in admin_page.text
        assert f'href="/people/{sokol_id}"' in admin_page.text
        assert 'data-confirm="Одобрить пруф? Участник «Сокол» будет прикреплён к проекту «Субботник».' in admin_page.text
        admin_token = extract_csrf(admin_page.text)
        assert admin_client.get(photo_url).content == PNG_BYTES

        # Без CSRF и без прав администратора одобрить пруф нельзя.
        response = admin_client.post(
            f"/proofs/{proof['id']}/approve",
            data={"csrf_token": "bad-token"},
            follow_redirects=False,
        )
        assert response.status_code == 403
        assert db.get_proof(proof["id"])["status"] == "pending"
        response = user_client.post(
            f"/proofs/{proof['id']}/approve",
            data={"csrf_token": token},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/login"
        assert db.get_proof(proof["id"])["status"] == "pending"

        # Одобрение прикрепляет автора к проекту и сохраняет старую версию.
        response = admin_client.post(
            f"/proofs/{proof['id']}/approve",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Пруф одобрен. Участник «Сокол» прикреплён к проекту «Субботник»." in response.text
        assert "Одобрен" in response.text
        updated = db.get_proof(proof["id"])
        assert updated["status"] == "approved"
        assert updated["reviewer_username"] == "admin"
        assert updated["reviewed_at"] is not None
        assert [p["nickname"] for p in db.get_project(project_id)["participants"]] == [
            "Барс",
            "Сокол",
        ]
        revisions = db.list_project_revisions(project_id)
        assert len(revisions) == 1
        assert revisions[0]["action"] == "edited"
        assert revisions[0]["participants"] == ["Барс"]
        assert revisions[0]["admin_username"] == "admin"

        # После одобрения проект появляется у участника.
        listed = user_client.get("/proofs")
        assert "Одобрен" in listed.text
        assert "Одобрить" not in listed.text
        assert "Субботник" in user_client.get("/my").text
        projects_page = user_client.get("/projects")
        assert "Субботник" in projects_page.text
        assert "Чужой проект" not in projects_page.text
        detail = user_client.get(f"/projects/{project_id}")
        assert detail.status_code == 200
        assert "Убрали территорию" in detail.text
        assert "Сокол" in detail.text
        assert "Барс" in detail.text
        assert "Отправить пруф" in detail.text
        assert f'href="/proofs/new?project_id={project_id}"' in detail.text

        # Чужой проект и чужой пруф по-прежнему не видны другому участнику.
        assert volk_client.get(f"/projects/{project_id}").status_code == 404
        assert "Фото с субботника" not in volk_client.get("/proofs").text
        assert volk_client.get(photo_url).status_code == 404

        # Повторное решение по уже одобренному пруфу отклоняется.
        for action in ("approve", "reject"):
            response = admin_client.post(
                f"/proofs/{proof['id']}/{action}",
                data={"csrf_token": admin_token},
                follow_redirects=True,
            )
            assert "Решение по этому пруфу уже принято." in response.text
        assert len(db.list_project_revisions(project_id)) == 1

        # Второй пруф к тому же проекту можно отклонить — состав не меняется.
        response = user_client.post(
            "/proofs/new",
            data={
                "csrf_token": token,
                "comment": "Второй пруф",
                "project_id": str(project_id),
            },
            files=[("photos", ("second.png", PNG_BYTES, "image/png"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        proof2 = max(db.list_proofs_for_person(sokol_id), key=lambda p: p["id"])
        assert proof2["id"] != proof["id"]
        admin_token = extract_csrf(admin_client.get("/proofs").text)
        response = admin_client.post(
            f"/proofs/{proof2['id']}/reject",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Пруф отклонён. Участник не прикреплён к проекту." in response.text
        assert "Отклонён" in response.text
        assert db.get_proof(proof2["id"])["status"] == "rejected"
        assert [p["nickname"] for p in db.get_project(project_id)["participants"]] == [
            "Барс",
            "Сокол",
        ]
        assert len(db.list_project_revisions(project_id)) == 1
        user_listed = user_client.get("/proofs")
        assert "Второй пруф" in user_listed.text
        assert "Отклонён" in user_listed.text
        assert "Удалить" not in user_listed.text

        # Мягкое удаление скрывает пруф и закрывает его фотографии.
        photo2_url = f"/proofs/{proof2['id']}/photos/{proof2['photos'][0]['id']}"
        admin_token = extract_csrf(admin_client.get("/proofs").text)
        response = admin_client.post(
            f"/proofs/{proof2['id']}/delete",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Пруф удалён." in response.text
        assert "Второй пруф" not in response.text
        assert "Фото с субботника" in response.text
        assert db.get_proof(proof2["id"]) is None
        assert admin_client.get(photo2_url).status_code == 404
        assert user_client.get(photo2_url).status_code == 404
        assert "Второй пруф" not in user_client.get("/proofs").text
        response = admin_client.post(
            f"/proofs/{proof2['id']}/delete",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert "Пруф не найден или уже удалён." in response.text

        # Самостоятельный пруф (например, о выполнении приказа) одобряется без проекта.
        response = user_client.post(
            "/proofs/new",
            data={
                "csrf_token": token,
                "comment": "Выполнил приказ",
                "project_id": "",
            },
            files=[("photos", ("order.png", PNG_BYTES, "image/png"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        standalone = max(db.list_proofs_for_person(sokol_id), key=lambda p: p["id"])
        assert standalone["project_id"] is None
        admin_token = extract_csrf(admin_client.get("/proofs").text)
        response = admin_client.post(
            f"/proofs/{standalone['id']}/approve",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert "Пруф одобрен. Он остался самостоятельным (без проекта)." in response.text
        assert db.get_proof(standalone["id"])["status"] == "approved"

        # Пруф к удалённому проекту остаётся, но одобрить привязку уже нельзя.
        response = user_client.post(
            "/proofs/new",
            data={
                "csrf_token": token,
                "comment": "Пруф к чужому проекту",
                "project_id": str(other_id),
            },
            files=[("photos", ("other.png", PNG_BYTES, "image/png"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        deleted_project_proof = max(
            db.list_proofs_for_person(sokol_id), key=lambda p: p["id"]
        )
        admin_token = extract_csrf(admin_client.get("/proofs").text)
        response = admin_client.post(
            f"/projects/{other_id}/delete",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert "Проект удалён" in response.text
        admin_page = admin_client.get("/proofs")
        assert "проект удалён" in admin_page.text
        assert "Проект удалён — одобрить с привязкой нельзя." in admin_page.text
        assert "disabled" in admin_page.text
        response = admin_client.post(
            f"/proofs/{deleted_project_proof['id']}/approve",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert "Проект уже удалён" in response.text
        assert db.get_proof(deleted_project_proof["id"])["status"] == "pending"
        admin_token = extract_csrf(response.text)
        response = admin_client.post(
            f"/proofs/{deleted_project_proof['id']}/reject",
            data={"csrf_token": admin_token},
            follow_redirects=True,
        )
        assert "Пруф отклонён" in response.text
        assert db.get_proof(deleted_project_proof["id"])["status"] == "rejected"
