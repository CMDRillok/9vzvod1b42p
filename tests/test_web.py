from __future__ import annotations

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.conftest import extract_csrf, get_csrf, login, login_user, register_user

TODAY = date.today().isoformat()
TOMORROW = (date.today() + timedelta(days=1)).isoformat()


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
