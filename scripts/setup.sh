#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -x .venv/bin/python ]; then
  echo "Создаю виртуальное окружение .venv…"
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

if [ ! -f .env ]; then
  cp .env.example .env
  echo
  echo "Создан файл .env."
  echo "Откройте его и впишите BOT_TOKEN от @BotFather, если нужен Telegram-бот."
fi

echo
.venv/bin/python -m app.cli init

echo
echo "Готово. Запуск: ./run.sh"
echo "Админ-панель: http://127.0.0.1:8000"
