from __future__ import annotations

import asyncio
import logging
from contextlib import suppress
from typing import Any

from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.types import (
    BotCommand,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    Message,
    ReplyKeyboardMarkup,
)
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest, TelegramUnauthorizedError

from .config import Settings
from .db import Database
from .validation import format_date_ru, sign_label

logger = logging.getLogger(__name__)

BTN_RECORDS = "📋 Мои записи"
BTN_SUMMARY = "📊 Сводка"

MAIN_KEYBOARD = ReplyKeyboardMarkup(
    keyboard=[[KeyboardButton(text=BTN_RECORDS), KeyboardButton(text=BTN_SUMMARY)]],
    resize_keyboard=True,
    input_field_placeholder="Выберите раздел",
)

UNBOUND_TEXT = (
    "Ваш Telegram ещё не привязан к профилю.\n\n"
    "Попросите администратора создать ссылку для привязки и откройте её."
)

BIND_MESSAGES = {
    "ok": "✅ Готово! Telegram привязан к профилю «{nickname}».\n\nТеперь здесь доступны ваши записи и сводка.",
    "used": "Эта ссылка уже использована. Если нужна новая — попросите администратора.",
    "expired": "Срок действия ссылки истёк. Попросите администратора создать новую.",
    "invalid": "Ссылка недействительна. Попросите администратора создать новую.",
    "already_bound": "Этот профиль уже привязан к другому Telegram. Попросите администратора отвязать его и создать новую ссылку.",
    "tg_already_bound": "Этот Telegram уже привязан к другому профилю. Обратитесь к администратору.",
}

MAX_PAGE_CHARS = 3300
MAX_ENTRIES_PER_PAGE = 5


def format_entry_block(entry: dict[str, Any]) -> str:
    emoji = "✅" if entry["sign"] == 1 else "⚠️"
    return (
        f"{emoji} {sign_label(entry['sign'])} · {entry['category_name']}\n"
        f"📅 {format_date_ru(entry['event_date'])}\n"
        f"{entry['text']}"
    )


def paginate_entries(
    entries: list[dict[str, Any]],
    *,
    max_chars: int = MAX_PAGE_CHARS,
    max_per_page: int = MAX_ENTRIES_PER_PAGE,
) -> list[list[str]]:
    """Разбивает записи на страницы так, чтобы сообщение помещалось в лимит Telegram."""
    if not entries:
        return []
    pages: list[list[str]] = []
    current: list[str] = []
    current_chars = 0
    for entry in entries:
        block = format_entry_block(entry)
        extra = len(block) + (2 if current else 0)
        if current and (len(current) >= max_per_page or current_chars + extra > max_chars):
            pages.append(current)
            current = []
            current_chars = 0
        current.append(block)
        current_chars += len(block) + (2 if len(current) > 1 else 0)
    if current:
        pages.append(current)
    return pages


def records_page_text(nickname: str, page_blocks: list[str], page: int, total_pages: int) -> str:
    header = f"Записи: {nickname}\nСтраница {page + 1} из {total_pages}\n\n"
    return header + "\n\n".join(page_blocks)


def records_keyboard(page: int, total_pages: int) -> InlineKeyboardMarkup | None:
    buttons: list[InlineKeyboardButton] = []
    if page > 0:
        buttons.append(InlineKeyboardButton(text="← Назад", callback_data=f"records:{page - 1}"))
    if page < total_pages - 1:
        buttons.append(
            InlineKeyboardButton(text="Вперёд →", callback_data=f"records:{page + 1}")
        )
    if not buttons:
        return None
    return InlineKeyboardMarkup(inline_keyboard=[buttons])


def format_summary(nickname: str, summary: dict[str, Any]) -> str:
    lines = [f"📊 Сводка: {nickname}", ""]
    lines.append(f"Всего записей: {summary['total']}")
    lines.append(f"✅ Заслуги: {summary['plus_count']}")
    lines.append(f"⚠️ Замечания: {summary['minus_count']}")

    by_category = summary.get("by_category") or []
    if not by_category:
        lines.extend(["", "Записей пока нет."])
        return "\n".join(lines)

    lines.extend(["", "По категориям:"])
    for item in by_category:
        parts: list[str] = []
        if item["plus_count"]:
            parts.append(f"+{item['plus_count']}")
        if item["minus_count"]:
            parts.append(f"−{item['minus_count']}")
        lines.append(f"• {item['category_name']}: {', '.join(parts)}")
    return "\n".join(lines)


def create_router(db: Database) -> Router:
    router = Router(name="contributions")
    router.message.filter(F.chat.type == "private")
    router.callback_query.filter(F.message.chat.type == "private")

    async def send_records(message: Message, person: dict[str, Any], page: int = 0) -> None:
        entries = db.list_entries(person["id"])
        if not entries:
            await message.answer(
                f"📋 Записи: {person['nickname']}\n\nЗаписей пока нет.",
                reply_markup=MAIN_KEYBOARD,
            )
            return
        pages = paginate_entries(entries)
        page = max(0, min(page, len(pages) - 1))
        await message.answer(
            records_page_text(person["nickname"], pages[page], page, len(pages)),
            reply_markup=records_keyboard(page, len(pages)),
        )

    async def send_summary(message: Message, person: dict[str, Any]) -> None:
        summary = db.get_person_summary(person["id"])
        await message.answer(format_summary(person["nickname"], summary), reply_markup=MAIN_KEYBOARD)

    async def send_unbound(message: Message) -> None:
        await message.answer(UNBOUND_TEXT)

    async def send_start(message: Message, person: dict[str, Any]) -> None:
        await message.answer(
            f"Здравствуйте, {person['nickname']}!\n\n"
            "Здесь можно посмотреть свои записи и сводку. Выберите раздел в меню ниже.",
            reply_markup=MAIN_KEYBOARD,
        )

    @router.message(CommandStart())
    async def cmd_start(message: Message, command: CommandObject) -> None:
        payload = (command.args or "").strip()
        if payload.startswith("bind_"):
            token = payload[len("bind_") :].strip()
            status, person = db.bind_by_invite(
                token,
                message.from_user.id,
                message.from_user.username,
            )
            template = BIND_MESSAGES.get(status, BIND_MESSAGES["invalid"])
            if status == "ok" and person is not None:
                await message.answer(
                    template.format(nickname=person["nickname"]),
                    reply_markup=MAIN_KEYBOARD,
                )
            else:
                await message.answer(template)
            return

        person = db.get_person_by_telegram_id(message.from_user.id)
        if person is None:
            await send_unbound(message)
        else:
            await send_start(message, person)

    @router.message(Command("records"))
    @router.message(F.text == BTN_RECORDS)
    async def cmd_records(message: Message) -> None:
        person = db.get_person_by_telegram_id(message.from_user.id)
        if person is None:
            await send_unbound(message)
            return
        await send_records(message, person)

    @router.message(Command("summary"))
    @router.message(F.text == BTN_SUMMARY)
    async def cmd_summary(message: Message) -> None:
        person = db.get_person_by_telegram_id(message.from_user.id)
        if person is None:
            await send_unbound(message)
            return
        await send_summary(message, person)

    @router.callback_query(F.data.startswith("records:"))
    async def on_records_page(callback: CallbackQuery) -> None:
        person = db.get_person_by_telegram_id(callback.from_user.id)
        if person is None:
            await callback.answer("Профиль не привязан", show_alert=True)
            return
        try:
            page = int((callback.data or "records:0").split(":", 1)[1])
        except (ValueError, IndexError):
            page = 0
        entries = db.list_entries(person["id"])
        if not entries:
            await callback.answer("Записей пока нет")
            return
        pages = paginate_entries(entries)
        page = max(0, min(page, len(pages) - 1))
        text = records_page_text(person["nickname"], pages[page], page, len(pages))
        keyboard = records_keyboard(page, len(pages))
        if isinstance(callback.message, Message):
            try:
                await callback.message.edit_text(text, reply_markup=keyboard)
            except TelegramBadRequest as exc:
                if "message is not modified" not in str(exc).lower():
                    logger.warning("Не удалось обновить страницу записей: %s", exc)
        await callback.answer()

    @router.message()
    async def fallback(message: Message) -> None:
        person = db.get_person_by_telegram_id(message.from_user.id)
        if person is None:
            await send_unbound(message)
        else:
            await message.answer(
                "Выберите раздел в меню ниже.",
                reply_markup=MAIN_KEYBOARD,
            )

    return router


async def run_bot(
    settings: Settings,
    db: Database,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Запускает long polling Telegram-бота.

    Если передан stop_event, бот останавливается после его установки.
    Сигналы процесса не перехватываются: ими управляет uvicorn.
    """
    if not settings.bot_token:
        return
    bot = Bot(token=settings.bot_token)
    dispatcher = Dispatcher()
    dispatcher.include_router(create_router(db))
    try:
        try:
            me = await bot.get_me()
        except TelegramUnauthorizedError:
            logger.error("Telegram отклонил BOT_TOKEN. Проверьте токен в .env.")
            return
        db.set_setting("bot_username", me.username)
        logger.info("Telegram-бот запущен: @%s", me.username)
        try:
            await bot.set_my_commands(
                [
                    BotCommand(command="start", description="Начать"),
                    BotCommand(command="records", description="Мои записи"),
                    BotCommand(command="summary", description="Сводка"),
                ]
            )
        except TelegramAPIError as exc:
            logger.warning("Не удалось установить команды бота: %s", exc)

        if stop_event is None:
            await dispatcher.start_polling(bot, handle_signals=False, close_bot_session=False)
            return

        polling_task = asyncio.create_task(
            dispatcher.start_polling(bot, handle_signals=False, close_bot_session=False),
            name="telegram-polling",
        )
        stop_task = asyncio.create_task(stop_event.wait(), name="telegram-stop")
        try:
            done, _ = await asyncio.wait(
                {polling_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if stop_task in done and not polling_task.done():
                try:
                    await dispatcher.stop_polling()
                except RuntimeError:
                    # Polling ещё не успел занять lock — просто отменяем задачу.
                    polling_task.cancel()
                finally:
                    stop_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await stop_task
                await polling_task
            else:
                stop_task.cancel()
                with suppress(asyncio.CancelledError):
                    await stop_task
                await polling_task
        except asyncio.CancelledError:
            polling_task.cancel()
            stop_task.cancel()
            await asyncio.gather(polling_task, stop_task, return_exceptions=True)
            raise
    finally:
        await bot.session.close()
