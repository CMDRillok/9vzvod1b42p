from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "test.db",
        secret_key="test-secret-key-" * 4,
    )


@pytest.fixture
def app(settings: Settings):
    return create_app(settings)


@pytest.fixture
def db(app):
    return app.state.db


@pytest.fixture
def admin(db):
    db.create_admin("admin", "password123")
    return db.get_admin_by_username("admin")


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "На странице нет csrf_token"
    return match.group(1)


def get_csrf(client: TestClient, path: str = "/people") -> str:
    response = client.get(path)
    assert response.status_code == 200, response.text
    return extract_csrf(response.text)


def login(client: TestClient, username: str = "admin", password: str = "password123") -> None:
    page = client.get("/login")
    assert page.status_code == 200, page.text
    response = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": extract_csrf(page.text)},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


def register_user(
    client: TestClient,
    login_name: str = "sokol",
    password: str = "password123",
    telegram_username: str = "@sokol",
) -> None:
    page = client.get("/account/register")
    assert page.status_code == 200, page.text
    response = client.post(
        "/account/register",
        data={
            "login": login_name,
            "password": password,
            "password_repeat": password,
            "telegram_username": telegram_username,
            "csrf_token": extract_csrf(page.text),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


def login_user(
    client: TestClient,
    login_name: str = "sokol",
    password: str = "password123",
) -> None:
    page = client.get("/account/login")
    assert page.status_code == 200, page.text
    response = client.post(
        "/account/login",
        data={"login": login_name, "password": password, "csrf_token": extract_csrf(page.text)},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


@pytest.fixture
def logged_client(client, admin) -> TestClient:
    login(client)
    return client
