from __future__ import annotations

import logging

import uvicorn

from .config import load_settings
from .main import create_app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = load_settings()
    app = create_app(settings)
    admin_count = app.state.db.count_admins()

    print()
    print("Журнал вклада — 9 взвод, 1 батальон")
    print(f"Админ-панель: http://{settings.host}:{settings.port}")
    if admin_count == 0:
        print("Администраторы ещё не созданы. Выполните в соседнем терминале:")
        print("  .venv/bin/python -m app.cli init")
    if settings.bot_token:
        print("Telegram-бот: запускается вместе с панелью")
    else:
        print("Telegram-бот: BOT_TOKEN не задан, работает только админ-панель")
    print("Остановить: Ctrl+C")
    print(flush=True)

    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
