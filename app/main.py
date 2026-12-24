import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from .bot import run_bot
from .config import Settings, load_settings
from .db import Database, utc_now
from .security import new_csrf_token
from .validation import ValidationError, format_date_ru, sign_label

logger = logging.getLogger(__name__)

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"


def format_datetime_ru(value: str | None) -> str:
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone().strftime("%d.%m.%Y %H:%M")


class AuthRequired(Exception):
    """Пользователь не вошёл в админ-панель."""


def create_app(settings: Settings | None = None, *, start_bot: bool | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    db.initialize()

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.filters["date_ru"] = format_date_ru
    templates.env.filters["datetime_ru"] = format_datetime_ru
    templates.env.filters["sign_label"] = sign_label

    async def bot_runner(stop_event: asyncio.Event) -> None:
        try:
            await run_bot(settings, db, stop_event)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Telegram-бот остановлен из-за ошибки. Проверьте BOT_TOKEN и доступ в интернет.")

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        bot_task: asyncio.Task[None] | None = None
        stop_event = asyncio.Event()
        should_start_bot = bool(settings.bot_token) and (True if start_bot is None else start_bot)
        if should_start_bot:
            bot_task = asyncio.create_task(bot_runner(stop_event), name="telegram-bot")
        try:
            yield
        finally:
            if bot_task is not None:
                stop_event.set()
                try:
                    await asyncio.wait_for(bot_task, timeout=12)
                except TimeoutError:
                    logger.warning("Telegram-бот не завершился за 12 секунд — задача отменена.")
                except asyncio.CancelledError:
                    pass

    app = FastAPI(
        title="Журнал вклада",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db

    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="vklad_session",
        max_age=60 * 60 * 24 * 14,
        same_site="lax",
        https_only=settings.session_https_only,
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # ------------------------------------------------------------------ helpers

    def get_session_admin(request: Request) -> dict[str, Any] | None:
        raw_admin_id = request.session.get("admin_id")
        if raw_admin_id is None:
            return None
        try:
            admin_id = int(raw_admin_id)
        except (TypeError, ValueError):
            return None
        return db.get_admin(admin_id)

    def require_admin(request: Request) -> dict[str, Any]:
        admin = get_session_admin(request)
        if admin is None:
            if "admin_id" in request.session:
                request.session.clear()
            raise AuthRequired()
        request.state.admin = admin
        return admin

    AdminDep = Annotated[dict[str, Any], Depends(require_admin)]

    def get_csrf_token(request: Request) -> str:
        token = request.session.get("csrf_token")
        if not token:
            token = new_csrf_token()
            request.session["csrf_token"] = token
        return str(token)

    def require_csrf(request: Request, token: str) -> None:
        expected = request.session.get("csrf_token")
        if not expected or not token or not secrets.compare_digest(str(expected), str(token)):
            raise HTTPException(
                status_code=403,
                detail="Сессия устарела. Обновите страницу и попробуйте ещё раз.",
            )

    def add_flash(request: Request, message: str, level: str = "success") -> None:
        flashes = list(request.session.get("flashes") or [])
        flashes.append({"message": message, "level": level})
        request.session["flashes"] = flashes

    def render(
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        *,
        status_code: int = 200,
    ):
        template_context: dict[str, Any] = {
            "admin": getattr(request.state, "admin", None),
            "csrf_token": get_csrf_token(request),
            "flashes": request.session.pop("flashes", []),
            "current_path": request.url.path,
        }
        if context:
            template_context.update(context)
        return templates.TemplateResponse(
            request=request,
            name=name,
            context=template_context,
            status_code=status_code,
        )

    def bot_username() -> str:
        return ((db.get_setting("bot_username") or settings.bot_username or "").strip().lstrip("@"))

    def active_invite_view(token: str) -> dict[str, Any] | None:
        if not token:
            return None
        invite = db.get_invite(token)
        if invite is None or invite["used_at"] is not None:
            return None
        try:
            expires_at = datetime.fromisoformat(invite["expires_at"])
        except ValueError:
            return None
        if expires_at <= utc_now():
            return None
        username = bot_username()
        return {
            "token": token,
            "person_id": invite["person_id"],
            "expires_at": invite["expires_at"],
            "url": f"https://t.me/{username}?start=bind_{quote(token, safe='')}" if username else None,
            "command": f"/start bind_{token}",
        }

    def categories_context(new_name: str = "", error: str | None = None) -> dict[str, Any]:
        return {
            "categories": db.list_categories(),
            "new_name": new_name,
            "error": error,
        }

    def person_form_context(
        *,
        mode: str,
        nickname: str = "",
        telegram_url: str = "",
        person_id: int | None = None,
        errors: list[str] | None = None,
    ) -> dict[str, Any]:
        is_edit = mode == "edit"
        return {
            "mode": mode,
            "person_id": person_id,
            "form_action": f"/people/{person_id}/edit" if is_edit else "/people/new",
            "cancel_url": f"/people/{person_id}" if is_edit else "/people",
            "title": "Редактировать человека" if is_edit else "Новый человек",
            "submit_label": "Сохранить изменения" if is_edit else "Добавить человека",
            "nickname": nickname,
            "telegram_url": telegram_url,
            "errors": errors or [],
        }

    def person_page_context(
        person: dict[str, Any],
        *,
        form: dict[str, Any] | None = None,
        errors: list[str] | None = None,
        invite_token: str = "",
    ) -> dict[str, Any]:
        invite = active_invite_view(invite_token)
        if invite is not None and invite["person_id"] != person["id"]:
            invite = None
        if form is None:
            form = {
                "sign": "1",
                "category_id": "",
                "text": "",
                "event_date": date.today().isoformat(),
            }
        return {
            "person": person,
            "summary": db.get_person_summary(person["id"]),
            "entries": db.list_entries(person["id"]),
            "revisions": db.list_revisions_by_person(person["id"]),
            "categories": db.list_categories(),
            "form": form,
            "errors": errors or [],
            "invite": invite,
            "today": date.today().isoformat(),
        }

    def entry_form_context(
        *,
        entry: dict[str, Any],
        person: dict[str, Any],
        categories: list[dict[str, Any]],
        form: dict[str, Any],
        errors: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "entry": entry,
            "person": person,
            "categories": categories,
            "form": form,
            "errors": errors or [],
            "today": date.today().isoformat(),
            "form_action": f"/entries/{entry['id']}/edit",
            "cancel_url": f"/people/{person['id']}#entry-{entry['id']}",
        }

    # ------------------------------------------------------------- error handlers

    @app.exception_handler(AuthRequired)
    async def handle_auth_required(_: Request, __: AuthRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "Произошла ошибка."
        if exc.status_code == 404:
            detail = "Страница или запись не найдены."
        return render(
            request,
            "error.html",
            {"status_code": exc.status_code, "detail": detail},
            status_code=exc.status_code,
        )

    # --------------------------------------------------------------------- auth

    @app.get("/")
    def index(request: Request):
        if get_session_admin(request) is None:
            return RedirectResponse("/login", status_code=303)
        return RedirectResponse("/people", status_code=303)

    @app.get("/login")
    def login_page(request: Request):
        if get_session_admin(request) is not None:
            return RedirectResponse("/people", status_code=303)
        return render(request, "login.html", {"error": None, "username": ""})

    @app.post("/login")
    def login_submit(
        request: Request,
        username: str = Form(""),
        password: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        admin = db.authenticate_admin(username, password)
        if admin is None:
            return render(
                request,
                "login.html",
                {"error": "Неверный логин или пароль.", "username": username.strip()},
                status_code=400,
            )
        request.session.clear()
        request.session["admin_id"] = admin["id"]
        request.session["csrf_token"] = new_csrf_token()
        add_flash(request, f"Вы вошли как {admin['username']}.")
        return RedirectResponse("/people", status_code=303)

    @app.post("/logout")
    def logout(request: Request, admin: AdminDep, csrf_token: str = Form("")):
        require_csrf(request, csrf_token)
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # -------------------------------------------------------------------- people

    @app.get("/people")
    def people_list(request: Request, admin: AdminDep, q: str = ""):
        return render(
            request,
            "people.html",
            {
                "people": db.list_people(q),
                "query": q,
                "stats": db.get_overall_stats(),
            },
        )

    @app.get("/people/new")
    def person_new_page(request: Request, admin: AdminDep):
        return render(request, "person_form.html", person_form_context(mode="new"))

    @app.post("/people/new")
    def person_new_submit(
        request: Request,
        admin: AdminDep,
        nickname: str = Form(""),
        telegram_url: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            person_id = db.create_person(nickname, telegram_url)
        except ValidationError as exc:
            return render(
                request,
                "person_form.html",
                person_form_context(
                    mode="new",
                    nickname=nickname,
                    telegram_url=telegram_url,
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        add_flash(request, "Человек добавлен. Теперь можно привязать его Telegram и добавить записи.")
        return RedirectResponse(f"/people/{person_id}", status_code=303)

    @app.get("/people/{person_id}")
    def person_page(request: Request, person_id: int, admin: AdminDep, invite: str = ""):
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        return render(request, "person.html", person_page_context(person, invite_token=invite))

    @app.get("/people/{person_id}/edit")
    def person_edit_page(request: Request, person_id: int, admin: AdminDep):
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        return render(
            request,
            "person_form.html",
            person_form_context(
                mode="edit",
                person_id=person_id,
                nickname=person["nickname"],
                telegram_url=person["telegram_url"] or "",
            ),
        )

    @app.post("/people/{person_id}/edit")
    def person_edit_submit(
        request: Request,
        person_id: int,
        admin: AdminDep,
        nickname: str = Form(""),
        telegram_url: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        try:
            db.update_person(person_id, nickname, telegram_url)
        except ValidationError as exc:
            return render(
                request,
                "person_form.html",
                person_form_context(
                    mode="edit",
                    person_id=person_id,
                    nickname=nickname,
                    telegram_url=telegram_url,
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        add_flash(request, "Данные человека сохранены.")
        return RedirectResponse(f"/people/{person_id}", status_code=303)

    @app.post("/people/{person_id}/invite")
    def person_create_invite(
        request: Request,
        person_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        try:
            token = db.create_invite(person_id, admin["id"], settings.invite_ttl_hours)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
            return RedirectResponse(f"/people/{person_id}#binding", status_code=303)
        add_flash(
            request,
            f"Одноразовая ссылка создана. Она действует {settings.invite_ttl_hours} ч.",
        )
        return RedirectResponse(
            f"/people/{person_id}?invite={quote(token, safe='')}#binding",
            status_code=303,
        )

    @app.post("/people/{person_id}/unbind")
    def person_unbind(
        request: Request,
        person_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        db.unbind_telegram(person_id)
        add_flash(request, "Telegram отвязан. Доступ к записям через бота закрыт.", "warning")
        return RedirectResponse(f"/people/{person_id}#binding", status_code=303)

    # ------------------------------------------------------------------- entries

    @app.post("/people/{person_id}/entries")
    def entry_create_submit(
        request: Request,
        person_id: int,
        admin: AdminDep,
        sign: str = Form("1"),
        category_id: str = Form(""),
        text: str = Form(""),
        event_date: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        form = {
            "sign": sign,
            "category_id": category_id,
            "text": text,
            "event_date": event_date,
        }
        try:
            entry_id = db.create_entry(
                person_id, admin["id"], sign, category_id, text, event_date
            )
        except ValidationError as exc:
            context = person_page_context(person, form=form, errors=[str(exc)])
            return render(request, "person.html", context, status_code=400)
        add_flash(request, "Запись добавлена.")
        return RedirectResponse(f"/people/{person_id}#entry-{entry_id}", status_code=303)

    @app.get("/entries/{entry_id}/edit")
    def entry_edit_page(request: Request, entry_id: int, admin: AdminDep):
        entry = db.get_entry(entry_id)
        if entry is None:
            raise HTTPException(status_code=404)
        person = db.get_person(entry["person_id"])
        if person is None:
            raise HTTPException(status_code=404)
        form = {
            "sign": str(entry["sign"]),
            "category_id": str(entry["category_id"]),
            "text": entry["text"],
            "event_date": entry["event_date"],
        }
        return render(
            request,
            "entry_form.html",
            entry_form_context(
                entry=entry,
                person=person,
                categories=db.list_categories(),
                form=form,
            ),
        )

    @app.post("/entries/{entry_id}/edit")
    def entry_edit_submit(
        request: Request,
        entry_id: int,
        admin: AdminDep,
        sign: str = Form("1"),
        category_id: str = Form(""),
        text: str = Form(""),
        event_date: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        entry = db.get_entry(entry_id)
        if entry is None:
            raise HTTPException(status_code=404)
        person = db.get_person(entry["person_id"])
        if person is None:
            raise HTTPException(status_code=404)
        form = {
            "sign": sign,
            "category_id": category_id,
            "text": text,
            "event_date": event_date,
        }
        try:
            changed = db.update_entry(
                entry_id, admin["id"], sign, category_id, text, event_date
            )
        except ValidationError as exc:
            return render(
                request,
                "entry_form.html",
                entry_form_context(
                    entry=entry,
                    person=person,
                    categories=db.list_categories(),
                    form=form,
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        if changed:
            add_flash(
                request,
                "Запись изменена. Предыдущая версия сохранена в истории.",
            )
        else:
            add_flash(request, "Изменений нет.", "info")
        return RedirectResponse(f"/people/{person['id']}#entry-{entry_id}", status_code=303)

    @app.post("/entries/{entry_id}/delete")
    def entry_delete_submit(
        request: Request,
        entry_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        entry = db.get_entry(entry_id)
        if entry is None:
            raise HTTPException(status_code=404)
        person_id = entry["person_id"]
        try:
            db.delete_entry(entry_id, admin["id"])
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(
                request,
                "Запись удалена. Она сохранена в истории изменений.",
                "warning",
            )
        return RedirectResponse(f"/people/{person_id}", status_code=303)

    # ---------------------------------------------------------------- categories

    @app.get("/categories")
    def categories_page(request: Request, admin: AdminDep):
        return render(request, "categories.html", categories_context())

    @app.post("/categories")
    def category_create_submit(
        request: Request,
        admin: AdminDep,
        name: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.create_category(name)
        except ValidationError as exc:
            return render(
                request,
                "categories.html",
                categories_context(new_name=name, error=str(exc)),
                status_code=400,
            )
        add_flash(request, "Категория добавлена.")
        return RedirectResponse("/categories", status_code=303)

    @app.post("/categories/{category_id}/delete")
    def category_delete_submit(
        request: Request,
        category_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.delete_category(category_id)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(request, "Категория удалена.")
        return RedirectResponse("/categories", status_code=303)

    return app
