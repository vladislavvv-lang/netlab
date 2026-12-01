"""Формат обмена с 1С."""
import pytest

from app import exchange
from tests.conftest import ROOT


def test_sample_from_1c_is_read_by_column_names():
    rows = exchange.read_devices((ROOT / "exchange" / exchange.DEVICES_FILE).read_text(encoding="utf-8"))
    assert len(rows) == 10 and rows[0][0] == 2
    assert rows[0][1]["Код"] == "ACC-1" and set(rows[0][1]) == set(exchange.DEVICE_COLUMNS)


def test_column_order_does_not_matter_and_empty_lines_skipped():
    text = "Роль;Код;Наименование;Модель;IPУправления;ИнвентарныйНомер\r\nядро;C-1;Ядро;;10.0.0.1;\r\n;;;;;\r\n"
    assert exchange.read_devices(text) == [(2, {"Код": "C-1", "Наименование": "Ядро", "Роль": "ядро", "Модель": "",
                                                "IPУправления": "10.0.0.1", "ИнвентарныйНомер": ""})]


def test_missing_columns_are_reported():
    with pytest.raises(ValueError, match="IPУправления"):
        exchange.read_devices("Код;Наименование;Роль;Модель;ИнвентарныйНомер\n")


@pytest.mark.parametrize("total, failed, errors, text", [
    (0, 0, 0, "Не проверялось"), (5, 0, 0, "Испытания пройдены"), (5, 1, 0, "Есть замечания"),
    (5, 0, 1, "Есть замечания")])
def test_verdict(total, failed, errors, text):
    assert exchange.verdict(total, failed, errors) == text


def test_results_file_has_bom_header_and_crlf():
    row = {"Код": "FW-1", "Наименование": "Межсетевой экран", "Дата": "06.12.2026", "Прогон": 2, "Сценариев": 7,
           "Пройдено": 7, "Провалено": 0, "Ошибок": 0, "Итог": "Испытания пройдены"}
    text = exchange.write_results([row])
    assert text.startswith("﻿Код;Наименование;Дата;Прогон;")
    assert text.endswith("FW-1;Межсетевой экран;06.12.2026;2;7;7;0;0;Испытания пройдены\r\n")
