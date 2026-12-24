#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Окружение ещё не готово. Сначала выполните: ./scripts/setup.sh"
  exit 1
fi

exec .venv/bin/python -m app
