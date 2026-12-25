import secrets
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from .config import Settings, load_settings
from .db import Database
from .security import new_csrf_token
from .validation import (
    MAX_PROJECT_PHOTO_BYTES,
    MAX_PROOF_PHOTO_BYTES,
    MAX_PROOF_PHOTOS,
    ValidationError,
    detect_image_extension,
    format_date_ru,
    sign_label,
)

APP_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"
IMAGE_MEDIA_TYPES = {
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
}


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


class UserAuthRequired(Exception):
    """Участник не вошёл в личный кабинет."""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    db.initialize()
    project_photos_dir = settings.db_path.parent / "project_photos"
    project_photos_dir.mkdir(parents=True, exist_ok=True)
    proof_photos_dir = settings.db_path.parent / "proof_photos"
    proof_photos_dir.mkdir(parents=True, exist_ok=True)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.filters["date_ru"] = format_date_ru
    templates.env.filters["datetime_ru"] = format_datetime_ru
    templates.env.filters["sign_label"] = sign_label

    app = FastAPI(
        title="Журнал вклада",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.project_photos_dir = project_photos_dir
    app.state.proof_photos_dir = proof_photos_dir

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

    def get_session_user(request: Request) -> dict[str, Any] | None:
        raw_user_id = request.session.get("user_id")
        if raw_user_id is None:
            return None
        try:
            user_id = int(raw_user_id)
        except (TypeError, ValueError):
            return None
        return db.get_user(user_id)

    def require_admin(request: Request) -> dict[str, Any]:
        admin = get_session_admin(request)
        if admin is None:
            if "admin_id" in request.session:
                request.session.pop("admin_id", None)
            raise AuthRequired()
        request.state.admin = admin
        return admin

    def require_user(request: Request) -> dict[str, Any]:
        user = get_session_user(request)
        if user is None:
            if "user_id" in request.session:
                request.session.clear()
            raise UserAuthRequired()
        if user["status"] == "blocked":
            request.session.clear()
            add_flash(request, "Аккаунт заблокирован. Обратитесь к администратору.", "error")
            raise UserAuthRequired()
        request.state.user = user
        return user

    AdminDep = Annotated[dict[str, Any], Depends(require_admin)]
    UserDep = Annotated[dict[str, Any], Depends(require_user)]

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
        admin_view = getattr(request.state, "admin", None)
        if admin_view is None:
            admin_view = get_session_admin(request)
        user_view = None
        if admin_view is None:
            user_view = getattr(request.state, "user", None) or get_session_user(request)

        template_context: dict[str, Any] = {
            "admin": admin_view,
            "user": user_view,
            "auth_page": False,
            "pending_users_count": db.count_pending_users() if admin_view else 0,
            "pending_proofs_count": db.count_pending_proofs() if admin_view else 0,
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

    def auth_context(**extra: Any) -> dict[str, Any]:
        context: dict[str, Any] = {"auth_page": True, "admin": None, "user": None}
        context.update(extra)
        return context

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
    ) -> dict[str, Any]:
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
            "account": db.get_user_by_person_id(person["id"]),
            "projects": db.list_projects_for_person(person["id"]),
            "form": form,
            "errors": errors or [],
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

    def project_form_context(
        *,
        mode: str,
        project: dict[str, Any] | None = None,
        title: str = "",
        description: str = "",
        event_date: str = "",
        person_ids: list[str] | None = None,
        remove_photo: bool = False,
        errors: list[str] | None = None,
    ) -> dict[str, Any]:
        is_edit = mode == "edit" and project is not None
        return {
            "mode": mode,
            "project": project,
            "heading": "Редактировать проект" if is_edit else "Новый проект",
            "submit_label": "Сохранить изменения" if is_edit else "Создать проект",
            "form_action": f"/projects/{project['id']}/edit" if is_edit else "/projects/new",
            "cancel_url": f"/projects/{project['id']}" if is_edit else "/projects",
            "title": title,
            "description": description,
            "event_date": event_date or date.today().isoformat(),
            "people": db.list_people(),
            "selected_ids": [str(item) for item in (person_ids or [])],
            "remove_photo": remove_photo,
            "errors": errors or [],
            "today": date.today().isoformat(),
        }

    async def read_project_photo(photo: UploadFile | None) -> tuple[bytes, str] | None:
        if photo is None or not (photo.filename or "").strip():
            if photo is not None:
                await photo.close()
            return None
        try:
            data = await photo.read(MAX_PROJECT_PHOTO_BYTES + 1)
        finally:
            await photo.close()
        if not data:
            raise ValidationError("Файл фотографии пуст.")
        if len(data) > MAX_PROJECT_PHOTO_BYTES:
            limit_mb = MAX_PROJECT_PHOTO_BYTES // (1024 * 1024)
            raise ValidationError(
                f"Фотография больше {limit_mb} МБ. Выберите файл поменьше."
            )
        extension = detect_image_extension(data)
        return data, extension

    def save_image(directory: Path, data: bytes, extension: str) -> str:
        filename = f"{secrets.token_hex(16)}{extension}"
        target = directory / filename
        try:
            target.write_bytes(data)
        except OSError as exc:
            target.unlink(missing_ok=True)
            raise ValidationError(
                "Не удалось сохранить фотографию. Попробуйте ещё раз."
            ) from exc
        return filename

    def save_project_photo(data: bytes, extension: str) -> str:
        return save_image(project_photos_dir, data, extension)

    def delete_photo(directory: Path, filename: str | None) -> None:
        if not filename or Path(filename).name != filename:
            return
        (directory / filename).unlink(missing_ok=True)

    def delete_project_photo(filename: str | None) -> None:
        delete_photo(project_photos_dir, filename)

    def delete_proof_photo(filename: str | None) -> None:
        delete_photo(proof_photos_dir, filename)

    async def read_proof_photos(
        photos: list[UploadFile | str] | None,
    ) -> list[tuple[bytes, str]]:
        uploads = list(photos or [])
        files: list[tuple[bytes, str]] = []
        try:
            named: list[UploadFile] = []
            for upload in uploads:
                if isinstance(upload, str):
                    # Браузер присылает пустое поле файла как строку с filename="".
                    if not upload.strip():
                        continue
                    raise ValidationError("Прикрепите фотографию файлом.")
                if upload is not None and (upload.filename or "").strip():
                    named.append(upload)
            if len(named) > MAX_PROOF_PHOTOS:
                raise ValidationError(
                    f"К пруфу можно прикрепить не больше {MAX_PROOF_PHOTOS} фотографий."
                )
            for upload in named:
                data = await upload.read(MAX_PROOF_PHOTO_BYTES + 1)
                if not data:
                    raise ValidationError("Файл фотографии пуст.")
                if len(data) > MAX_PROOF_PHOTO_BYTES:
                    limit_mb = MAX_PROOF_PHOTO_BYTES // (1024 * 1024)
                    raise ValidationError(
                        f"Каждая фотография должна быть не больше {limit_mb} МБ."
                    )
                files.append((data, detect_image_extension(data)))
        finally:
            for upload in uploads:
                if isinstance(upload, UploadFile):
                    try:
                        await upload.close()
                    except Exception:
                        pass
        if not files:
            raise ValidationError("Прикрепите хотя бы одну фотографию.")
        return files

    def save_proof_photo(data: bytes, extension: str) -> str:
        return save_image(proof_photos_dir, data, extension)

    def normalize_selected_project_id(
        value: str, projects: list[dict[str, Any]]
    ) -> str:
        raw = (value or "").strip()
        if not raw:
            return ""
        try:
            candidate = int(raw)
        except ValueError:
            return ""
        if candidate <= 0 or not any(int(project["id"]) == candidate for project in projects):
            return ""
        return str(candidate)

    def proof_form_context(
        *,
        projects: list[dict[str, Any]],
        selected_project_id: str = "",
        comment: str = "",
        errors: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "projects": projects,
            "selected_project_id": normalize_selected_project_id(
                selected_project_id, projects
            ),
            "comment": comment,
            "errors": errors or [],
            "max_photos": MAX_PROOF_PHOTOS,
        }

    def resolve_viewer(
        request: Request,
    ) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
        admin = get_session_admin(request)
        if admin is not None:
            request.state.admin = admin
            return "admin", admin, None
        user = get_session_user(request)
        if user is None:
            raise AuthRequired()
        if user["status"] == "blocked":
            request.session.clear()
            add_flash(request, "Аккаунт заблокирован. Обратитесь к администратору.", "error")
            raise UserAuthRequired()
        request.state.user = user
        return "user", None, user

    # ------------------------------------------------------------- error handlers

    @app.exception_handler(AuthRequired)
    async def handle_auth_required(_: Request, __: AuthRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(UserAuthRequired)
    async def handle_user_auth_required(_: Request, __: UserAuthRequired):
        return RedirectResponse("/account/login", status_code=303)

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

    # ---------------------------------------------------------------- favicon/home

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return FileResponse(
            STATIC_DIR / "favicon.ico",
            media_type="image/x-icon",
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/")
    def index(request: Request):
        if get_session_admin(request) is not None:
            return RedirectResponse("/people", status_code=303)
        if get_session_user(request) is not None:
            return RedirectResponse("/my", status_code=303)
        return render(request, "index.html", auth_context())

    # ------------------------------------------------------------------ admin auth

    @app.get("/login")
    def login_page(request: Request):
        if get_session_admin(request) is not None:
            return RedirectResponse("/people", status_code=303)
        return render(
            request,
            "login.html",
            auth_context(error=None, username=""),
        )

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
                auth_context(
                    error="Неверный логин или пароль.",
                    username=username.strip(),
                ),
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

    # ---------------------------------------------------------------- participant auth

    @app.get("/account/register")
    def register_page(request: Request):
        user = get_session_user(request)
        if user is not None and user["status"] != "blocked":
            return RedirectResponse("/my", status_code=303)
        return render(
            request,
            "register.html",
            auth_context(
                errors=[],
                login="",
                telegram_username="",
            ),
        )

    @app.post("/account/register")
    def register_submit(
        request: Request,
        login: str = Form(""),
        password: str = Form(""),
        password_repeat: str = Form(""),
        telegram_username: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        errors: list[str] = []
        if password != password_repeat:
            errors.append("Пароли не совпадают.")
        if not errors:
            try:
                user_id = db.create_user(login, password, telegram_username)
            except ValidationError as exc:
                errors.append(str(exc))
            else:
                request.session.clear()
                request.session["user_id"] = user_id
                request.session["csrf_token"] = new_csrf_token()
                add_flash(
                    request,
                    "Заявка отправлена. Администратор проверит её — до подтверждения "
                    "записи недоступны.",
                    "info",
                )
                return RedirectResponse("/my", status_code=303)
        return render(
            request,
            "register.html",
            auth_context(
                errors=errors,
                login=login.strip(),
                telegram_username=telegram_username.strip(),
            ),
            status_code=400,
        )

    @app.get("/account/login")
    def account_login_page(request: Request):
        user = get_session_user(request)
        if user is not None:
            if user["status"] == "blocked":
                request.session.clear()
                add_flash(request, "Аккаунт заблокирован. Обратитесь к администратору.", "error")
            else:
                return RedirectResponse("/my", status_code=303)
        return render(
            request,
            "account_login.html",
            auth_context(error=None, login=""),
        )

    @app.post("/account/login")
    def account_login_submit(
        request: Request,
        login: str = Form(""),
        password: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        user = db.authenticate_user(login, password)
        if user is None:
            return render(
                request,
                "account_login.html",
                auth_context(error="Неверный логин или пароль.", login=login.strip()),
                status_code=400,
            )
        if user["status"] == "blocked":
            return render(
                request,
                "account_login.html",
                auth_context(
                    error="Аккаунт заблокирован. Обратитесь к администратору.",
                    login=user["login"],
                ),
                status_code=403,
            )
        request.session.clear()
        request.session["user_id"] = user["id"]
        request.session["csrf_token"] = new_csrf_token()
        add_flash(request, f"Вы вошли как {user['login']}.")
        return RedirectResponse("/my", status_code=303)

    @app.post("/account/logout")
    def account_logout(request: Request, csrf_token: str = Form("")):
        require_csrf(request, csrf_token)
        request.session.clear()
        return RedirectResponse("/", status_code=303)

    @app.get("/my")
    def my_page(request: Request, user: UserDep):
        person = None
        if user["status"] == "active" and user["person_id"] is not None:
            person = db.get_person(int(user["person_id"]))
        if person is None:
            return render(
                request,
                "my_pending.html",
                {
                    "user": user,
                    "telegram_url": user["telegram_url"],
                    "is_pending": user["status"] == "pending" or user["person_id"] is None,
                },
            )
        return render(
            request,
            "my.html",
            {
                "user": user,
                "person": person,
                "summary": db.get_person_summary(person["id"]),
                "entries": db.list_entries(person["id"]),
                "projects": db.list_projects_for_person(person["id"]),
            },
        )

    # ------------------------------------------------------------------- projects

    @app.get("/projects")
    def projects_page(request: Request):
        admin = get_session_admin(request)
        if admin is not None:
            request.state.admin = admin
            return render(
                request,
                "projects.html",
                {
                    "projects": db.list_projects(),
                    "viewer_role": "admin",
                    "can_manage": True,
                    "pending": False,
                },
            )
        user = get_session_user(request)
        if user is None:
            raise AuthRequired()
        if user["status"] == "blocked":
            request.session.clear()
            add_flash(request, "Аккаунт заблокирован. Обратитесь к администратору.", "error")
            raise UserAuthRequired()
        request.state.user = user
        pending = user["status"] != "active" or user["person_id"] is None
        projects = (
            []
            if pending
            else db.list_projects_for_person(int(user["person_id"]))
        )
        return render(
            request,
            "projects.html",
            {
                "projects": projects,
                "viewer_role": "user",
                "can_manage": False,
                "pending": pending,
            },
        )

    @app.get("/projects/new")
    def project_new_page(request: Request, admin: AdminDep):
        return render(
            request,
            "project_form.html",
            project_form_context(mode="new"),
        )

    @app.post("/projects/new")
    async def project_new_submit(
        request: Request,
        admin: AdminDep,
        title: str = Form(""),
        description: str = Form(""),
        event_date: str = Form(""),
        person_ids: list[str] = Form([]),
        photo: UploadFile | None = File(None),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        saved_photo: str | None = None
        try:
            upload = await read_project_photo(photo)
            if upload is not None:
                saved_photo = save_project_photo(*upload)
            project_id = db.create_project(
                title,
                description,
                event_date,
                person_ids,
                admin["id"],
                photo_filename=saved_photo,
            )
        except ValidationError as exc:
            delete_project_photo(saved_photo)
            return render(
                request,
                "project_form.html",
                project_form_context(
                    mode="new",
                    title=title,
                    description=description,
                    event_date=event_date,
                    person_ids=person_ids,
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        except BaseException:
            delete_project_photo(saved_photo)
            raise
        add_flash(request, "Проект создан.")
        return RedirectResponse(f"/projects/{project_id}", status_code=303)

    @app.get("/projects/{project_id}/edit")
    def project_edit_page(request: Request, project_id: int, admin: AdminDep):
        project = db.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404)
        return render(
            request,
            "project_form.html",
            project_form_context(
                mode="edit",
                project=project,
                title=project["title"],
                description=project["description"],
                event_date=project["event_date"],
                person_ids=[str(p["id"]) for p in project["participants"]],
            ),
        )

    @app.post("/projects/{project_id}/edit")
    async def project_edit_submit(
        request: Request,
        project_id: int,
        admin: AdminDep,
        title: str = Form(""),
        description: str = Form(""),
        event_date: str = Form(""),
        person_ids: list[str] = Form([]),
        remove_photo: str = Form(""),
        photo: UploadFile | None = File(None),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        project = db.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404)
        saved_photo: str | None = None
        try:
            upload = await read_project_photo(photo)
            if upload is not None:
                saved_photo = save_project_photo(*upload)
            result = db.update_project(
                project_id,
                admin["id"],
                title,
                description,
                event_date,
                person_ids,
                photo_filename=saved_photo,
                remove_photo=bool(remove_photo),
            )
        except ValidationError as exc:
            delete_project_photo(saved_photo)
            return render(
                request,
                "project_form.html",
                project_form_context(
                    mode="edit",
                    project=project,
                    title=title,
                    description=description,
                    event_date=event_date,
                    person_ids=person_ids,
                    remove_photo=bool(remove_photo),
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        except BaseException:
            delete_project_photo(saved_photo)
            raise
        updated = db.get_project(project_id)
        if saved_photo and (updated is None or updated["photo_filename"] != saved_photo):
            delete_project_photo(saved_photo)
        if result["old_photo"] and (
            updated is None or result["old_photo"] != updated["photo_filename"]
        ):
            delete_project_photo(result["old_photo"])
        if result["changed"]:
            add_flash(
                request,
                "Проект изменён. Предыдущая версия сохранена в истории.",
            )
        else:
            add_flash(request, "Изменений нет.", "info")
        return RedirectResponse(f"/projects/{project_id}", status_code=303)

    @app.post("/projects/{project_id}/delete")
    def project_delete_submit(
        request: Request,
        project_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.delete_project(project_id, admin["id"])
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(
                request,
                "Проект удалён. Он скрыт из списка и личных кабинетов; история сохранена.",
                "warning",
            )
        return RedirectResponse("/projects", status_code=303)

    @app.get("/projects/{project_id}")
    def project_page(request: Request, project_id: int):
        viewer_role, admin, user = resolve_viewer(request)
        project = db.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404)
        if viewer_role == "user":
            assert user is not None
            if user["status"] != "active" or user["person_id"] is None:
                raise HTTPException(status_code=404)
            attached_ids = {int(person["id"]) for person in project["participants"]}
            if int(user["person_id"]) not in attached_ids:
                raise HTTPException(status_code=404)
        can_manage = viewer_role == "admin"
        return render(
            request,
            "project.html",
            {
                "project": project,
                "can_manage": can_manage,
                "viewer_role": viewer_role,
                "revisions": (
                    db.list_project_revisions(project_id) if can_manage else []
                ),
            },
        )

    @app.get("/projects/{project_id}/photo")
    def project_photo(request: Request, project_id: int):
        viewer_role, admin, user = resolve_viewer(request)
        project = db.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404)
        if viewer_role == "user":
            assert user is not None
            if user["status"] != "active" or user["person_id"] is None:
                raise HTTPException(status_code=404)
            attached_ids = {int(person["id"]) for person in project["participants"]}
            if int(user["person_id"]) not in attached_ids:
                raise HTTPException(status_code=404)
        filename = project["photo_filename"]
        if not filename or Path(filename).name != filename:
            raise HTTPException(status_code=404)
        path = project_photos_dir / filename
        if not path.is_file():
            raise HTTPException(status_code=404)
        media_type = IMAGE_MEDIA_TYPES.get(path.suffix.lower(), "application/octet-stream")
        return FileResponse(
            path,
            media_type=media_type,
            headers={"Cache-Control": "private, no-cache"},
        )

    # -------------------------------------------------------------------- proofs

    @app.get("/proofs")
    def proofs_page(request: Request):
        viewer_role, admin, user = resolve_viewer(request)
        can_manage = viewer_role == "admin"
        pending = user is not None and (
            user["status"] != "active" or user["person_id"] is None
        )
        if can_manage:
            proofs = db.list_proofs()
        elif pending:
            proofs = []
        else:
            assert user is not None
            proofs = db.list_proofs_for_person(int(user["person_id"]))
        return render(
            request,
            "proofs.html",
            {
                "proofs": proofs,
                "viewer_role": viewer_role,
                "can_manage": can_manage,
                "pending": pending,
            },
        )

    @app.get("/proofs/new")
    def proof_new_page(request: Request, user: UserDep, project_id: str = ""):
        if user["status"] != "active" or user["person_id"] is None:
            add_flash(
                request,
                "Пруф можно отправить после подтверждения заявки администратором.",
                "info",
            )
            return RedirectResponse("/proofs", status_code=303)
        projects = db.list_projects()
        return render(
            request,
            "proof_form.html",
            proof_form_context(
                projects=projects,
                selected_project_id=project_id,
            ),
        )

    @app.post("/proofs/new")
    async def proof_new_submit(
        request: Request,
        user: UserDep,
        comment: str = Form(""),
        project_id: str = Form(""),
        photos: list[UploadFile | str] | None = File(None),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        if user["status"] != "active" or user["person_id"] is None:
            add_flash(
                request,
                "Пруф можно отправить после подтверждения заявки администратором.",
                "info",
            )
            return RedirectResponse("/proofs", status_code=303)
        projects = db.list_projects()
        saved_photos: list[str] = []
        try:
            uploads = await read_proof_photos(photos)
            for data, extension in uploads:
                saved_photos.append(save_proof_photo(data, extension))
            db.create_proof(
                int(user["person_id"]),
                int(user["id"]),
                project_id,
                comment,
                saved_photos,
            )
        except ValidationError as exc:
            for filename in saved_photos:
                delete_proof_photo(filename)
            return render(
                request,
                "proof_form.html",
                proof_form_context(
                    projects=projects,
                    selected_project_id=project_id,
                    comment=comment,
                    errors=[str(exc)],
                ),
                status_code=400,
            )
        except BaseException:
            for filename in saved_photos:
                delete_proof_photo(filename)
            raise
        add_flash(request, "Пруф отправлен на проверку.")
        return RedirectResponse("/proofs", status_code=303)

    @app.get("/proofs/{proof_id}/photos/{photo_id}")
    def proof_photo(request: Request, proof_id: int, photo_id: int):
        viewer_role, admin, user = resolve_viewer(request)
        proof = db.get_proof(proof_id)
        if proof is None:
            raise HTTPException(status_code=404)
        if viewer_role == "user":
            assert user is not None
            if (
                user["status"] != "active"
                or user["person_id"] is None
                or int(user["person_id"]) != int(proof["person_id"])
            ):
                raise HTTPException(status_code=404)
        photo = next(
            (item for item in proof["photos"] if item["id"] == photo_id), None
        )
        if photo is None:
            raise HTTPException(status_code=404)
        filename = photo["filename"]
        if Path(filename).name != filename:
            raise HTTPException(status_code=404)
        path = proof_photos_dir / filename
        if not path.is_file():
            raise HTTPException(status_code=404)
        media_type = IMAGE_MEDIA_TYPES.get(path.suffix.lower(), "application/octet-stream")
        return FileResponse(
            path,
            media_type=media_type,
            headers={"Cache-Control": "private, no-cache"},
        )

    @app.post("/proofs/{proof_id}/approve")
    def proof_approve_submit(
        request: Request,
        proof_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            result = db.approve_proof(proof_id, admin["id"])
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            proof = result["proof"]
            if proof["project_id"] is None:
                add_flash(request, "Пруф одобрен. Он остался самостоятельным (без проекта).")
            elif result["newly_attached"]:
                add_flash(
                    request,
                    f"Пруф одобрен. Участник «{proof['author_nickname']}» прикреплён "
                    f"к проекту «{proof['project_title']}».",
                )
            else:
                add_flash(
                    request,
                    f"Пруф одобрен. Участник «{proof['author_nickname']}» уже был "
                    f"прикреплён к проекту «{proof['project_title']}».",
                )
        return RedirectResponse("/proofs", status_code=303)

    @app.post("/proofs/{proof_id}/reject")
    def proof_reject_submit(
        request: Request,
        proof_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            proof = db.reject_proof(proof_id, admin["id"])
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            if proof["project_id"] is not None:
                add_flash(
                    request,
                    "Пруф отклонён. Участник не прикреплён к проекту.",
                    "warning",
                )
            else:
                add_flash(request, "Пруф отклонён.", "warning")
        return RedirectResponse("/proofs", status_code=303)

    @app.post("/proofs/{proof_id}/delete")
    def proof_delete_submit(
        request: Request,
        proof_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.delete_proof(proof_id, admin["id"])
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(request, "Пруф удалён.", "warning")
        return RedirectResponse("/proofs", status_code=303)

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
        add_flash(request, "Человек добавлен. Теперь можно внести записи.")
        return RedirectResponse(f"/people/{person_id}", status_code=303)

    @app.get("/people/{person_id}")
    def person_page(request: Request, person_id: int, admin: AdminDep):
        person = db.get_person(person_id)
        if person is None:
            raise HTTPException(status_code=404)
        return render(request, "person.html", person_page_context(person))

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

    # ----------------------------------------------------------------- categories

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

    # ---------------------------------------------------------------------- users

    @app.get("/users")
    def users_page(request: Request, admin: AdminDep):
        users = db.list_users()
        available_people = [person for person in db.list_people() if not person["account_login"]]
        return render(
            request,
            "users.html",
            {
                "pending_users": [u for u in users if u["status"] == "pending"],
                "active_users": [u for u in users if u["status"] == "active"],
                "blocked_users": [u for u in users if u["status"] == "blocked"],
                "available_people": available_people,
            },
        )

    @app.post("/users/{user_id}/approve")
    def user_approve_submit(
        request: Request,
        user_id: int,
        admin: AdminDep,
        mode: str = Form(""),
        person_id: str = Form(""),
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            result = db.approve_user(
                user_id,
                admin["id"],
                mode=mode,
                person_id=person_id or None,
            )
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
            return RedirectResponse("/users", status_code=303)

        user = result["user"]
        person = result["person"]
        add_flash(
            request,
            f"Аккаунт «{user['login']}» подтверждён: привязан профиль «{person['nickname']}».",
        )
        if result["telegram_action"] == "kept":
            add_flash(
                request,
                "Telegram-ссылка в профиле не изменена: там уже указана другая ссылка. "
                "При необходимости поправьте её на странице человека.",
                "warning",
            )
        elif result["telegram_action"] == "filled":
            add_flash(request, "Telegram-ссылка из заявки сохранена в профиле.", "info")
        return RedirectResponse("/users", status_code=303)

    @app.post("/users/{user_id}/reject")
    def user_reject_submit(
        request: Request,
        user_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.reject_user(user_id)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(request, "Заявка отклонена и удалена.", "warning")
        return RedirectResponse("/users", status_code=303)

    @app.post("/users/{user_id}/block")
    def user_block_submit(
        request: Request,
        user_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.block_user(user_id)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(request, "Аккаунт заблокирован. Вход для него закрыт.", "warning")
        return RedirectResponse("/users", status_code=303)

    @app.post("/users/{user_id}/unblock")
    def user_unblock_submit(
        request: Request,
        user_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.unblock_user(user_id)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(request, "Аккаунт разблокирован.")
        return RedirectResponse("/users", status_code=303)

    @app.post("/users/{user_id}/delete")
    def user_delete_submit(
        request: Request,
        user_id: int,
        admin: AdminDep,
        csrf_token: str = Form(""),
    ):
        require_csrf(request, csrf_token)
        try:
            db.delete_user(user_id)
        except ValidationError as exc:
            add_flash(request, str(exc), "error")
        else:
            add_flash(
                request,
                "Аккаунт удалён. Страница человека и его записи сохранены.",
                "warning",
            )
        return RedirectResponse("/users", status_code=303)

    return app
