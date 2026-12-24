from __future__ import annotations

import argparse
import getpass
import sys
from datetime import datetime
from pathlib import Path

from .config import BASE_DIR, load_settings
from .db import Database
from .validation import ValidationError, validate_password


def read_new_password() -> str | None:
    for _ in range(3):
        first = getpass.getpass("Пароль: ")
        second = getpass.getpass("Повторите пароль: ")
        if first != second:
            print("Пароли не совпадают. Попробуйте ещё раз.", file=sys.stderr)
            continue
        try:
            return validate_password(first)
        except ValidationError as exc:
            print(str(exc), file=sys.stderr)
    return None


def create_admin_interactive(db: Database, username: str) -> bool:
    username = username.strip()
    if not username:
        print("Логин не указан.", file=sys.stderr)
        return False
    password = read_new_password()
    if password is None:
        return False
    try:
        db.create_admin(username, password)
    except ValidationError as exc:
        print(str(exc), file=sys.stderr)
        return False
    print(f"Администратор «{username}» создан.")
    return True


def cmd_init(db: Database) -> int:
    db.initialize()
    print(f"База данных готова: {db.path}")
    categories = db.list_categories()
    print("Категории: " + ", ".join(category["name"] for category in categories))
    admin_count = db.count_admins()
    print(f"Администраторов: {admin_count}")
    if admin_count == 0:
        if not sys.stdin.isatty():
            print(
                "Администраторы ещё не созданы. Выполните:\n"
                "  python -m app.cli create-admin --username <логин>"
            )
            return 0
        answer = input("Создать администратора сейчас? [Д/н]: ").strip().lower()
        if answer not in {"н", "нет", "n", "no"}:
            username = input("Логин администратора: ").strip()
            create_admin_interactive(db, username)
            print(
                "Добавить остальных администраторов:\n"
                "  python -m app.cli create-admin --username <логин>"
            )
    return 0


def cmd_create_admin(db: Database, username: str | None) -> int:
    username = username or input("Логин администратора: ").strip()
    return 0 if create_admin_interactive(db, username) else 1


def cmd_set_password(db: Database, username: str) -> int:
    admin = db.get_admin_by_username(username)
    if admin is None:
        print(f"Администратор «{username}» не найден.", file=sys.stderr)
        return 1
    password = read_new_password()
    if password is None:
        return 1
    db.set_admin_password(admin["id"], password)
    print(f"Пароль администратора «{admin['username']}» изменён.")
    return 0


def cmd_list_admins(db: Database) -> int:
    admins = db.list_admins()
    if not admins:
        print("Администраторов пока нет.")
        return 0
    for admin in admins:
        print(f"{admin['id']:>3}  {admin['username']}")
    return 0


def cmd_backup(db: Database, output: str | None) -> int:
    if output:
        destination = Path(output).expanduser()
        if not destination.is_absolute():
            destination = Path.cwd() / destination
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        destination = BASE_DIR / "data" / "backups" / f"contributions-{stamp}.db"
    db.backup_to(destination)
    print(f"Резервная копия создана: {destination}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Управление журналом вклада: администраторы, база, резервные копии.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Создать базу, категории и первого администратора")

    create_parser = subparsers.add_parser("create-admin", help="Создать администратора")
    create_parser.add_argument("--username", help="Логин администратора")

    password_parser = subparsers.add_parser("set-password", help="Сменить пароль администратора")
    password_parser.add_argument("--username", required=True, help="Логин администратора")

    subparsers.add_parser("list-admins", help="Показать администраторов")

    backup_parser = subparsers.add_parser("backup", help="Создать резервную копию базы")
    backup_parser.add_argument("--output", help="Куда сохранить копию (по умолчанию data/backups/...)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()
    db = Database(settings.db_path)
    db.initialize()

    if args.command == "init":
        return cmd_init(db)
    if args.command == "create-admin":
        return cmd_create_admin(db, args.username)
    if args.command == "set-password":
        return cmd_set_password(db, args.username)
    if args.command == "list-admins":
        return cmd_list_admins(db)
    if args.command == "backup":
        return cmd_backup(db, args.output)
    parser.error("Неизвестная команда")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
