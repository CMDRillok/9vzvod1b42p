from __future__ import annotations

from app.bot import (
    create_router,
    format_entry_block,
    format_summary,
    paginate_entries,
    records_keyboard,
    records_page_text,
)


def make_entry(entry_id: int, text: str, sign: int = 1) -> dict:
    return {
        "id": entry_id,
        "sign": sign,
        "category_name": "Помощь" if sign == 1 else "Нарушение",
        "event_date": "2026-12-20",
        "text": text,
    }


def test_format_entry_block_contains_type_category_date_and_text():
    block = format_entry_block(make_entry(1, "Помог с погрузкой"))
    assert "✅ Заслуга" in block
    assert "Помощь" in block
    assert "20.12.2026" in block
    assert "Помог с погрузкой" in block

    negative = format_entry_block(make_entry(2, "Опоздал", sign=-1))
    assert "⚠️ Замечание" in negative
    assert "Нарушение" in negative
    assert "Опоздал" in negative


def test_format_summary_empty_and_grouped():
    empty = format_summary(
        "Сокол",
        {"total": 0, "plus_count": 0, "minus_count": 0, "by_category": []},
    )
    assert "Сводка: Сокол" in empty
    assert "Всего записей: 0" in empty
    assert "Записей пока нет." in empty

    text = format_summary(
        "Сокол",
        {
            "total": 4,
            "plus_count": 3,
            "minus_count": 1,
            "by_category": [
                {"category_name": "Помощь", "plus_count": 2, "minus_count": 0},
                {"category_name": "Нарушение", "plus_count": 0, "minus_count": 1},
                {"category_name": "Спор", "plus_count": 1, "minus_count": 1},
            ],
        },
    )
    assert "Всего записей: 4" in text
    assert "✅ Заслуги: 3" in text
    assert "⚠️ Замечания: 1" in text
    assert "• Помощь: +2" in text
    assert "• Нарушение: −1" in text
    assert "• Спор: +1, −1" in text


def test_paginate_entries_respects_count_and_telegram_length_limits():
    assert paginate_entries([]) == []

    short_entries = [make_entry(index, f"Запись номер {index}") for index in range(1, 7)]
    pages = paginate_entries(short_entries)
    assert len(pages) == 2
    assert len(pages[0]) == 5
    assert len(pages[1]) == 1

    long_entries = [make_entry(index, "а" * 2000) for index in range(1, 4)]
    long_pages = paginate_entries(long_entries)
    assert len(long_pages) == 3
    for page_index, blocks in enumerate(long_pages):
        text = records_page_text("Сокол", blocks, page_index, len(long_pages))
        assert len(text) <= 4096
        assert f"Страница {page_index + 1} из {len(long_pages)}" in text
    all_long_text = "\n\n".join(
        records_page_text("Сокол", blocks, index, len(long_pages))
        for index, blocks in enumerate(long_pages)
    )
    assert all_long_text.count("а" * 2000) == 3


def test_records_keyboard_navigation():
    assert records_keyboard(0, 1) is None

    first = records_keyboard(0, 3)
    assert first is not None
    assert [button.callback_data for button in first.inline_keyboard[0]] == ["records:1"]

    middle = records_keyboard(1, 3)
    assert middle is not None
    assert [button.callback_data for button in middle.inline_keyboard[0]] == [
        "records:0",
        "records:2",
    ]

    last = records_keyboard(2, 3)
    assert last is not None
    assert [button.callback_data for button in last.inline_keyboard[0]] == ["records:1"]


def test_create_router_importable(db):
    router = create_router(db)
    assert router.name == "contributions"
