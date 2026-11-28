"""Формат обмена с 1С: CSV, разделитель «;», UTF-8 (BOM допустим), первая строка - заголовки, ключ - Код.

Разбор и формирование файлов - чистые функции над текстом; чтение и запись файлов делает main.py.
"""
import csv
import io

DEVICE_COLUMNS = ("Код", "Наименование", "Роль", "Модель", "IPУправления", "ИнвентарныйНомер")
RESULT_COLUMNS = ("Код", "Наименование", "Дата", "Прогон", "Сценариев", "Пройдено", "Провалено", "Ошибок", "Итог")
DEVICES_FILE = "spravochnik_oborudovaniya.csv"
RESULTS_FILE = "rezultaty_ispytaniy.csv"


def read_devices(text):
    """Возвращает список (номер строки, словарь). Пустые строки пропускаются."""
    text = text.lstrip("﻿")
    reader = csv.DictReader(io.StringIO(text), delimiter=";")
    missing = [c for c in DEVICE_COLUMNS if c not in (reader.fieldnames or [])]
    if missing:
        raise ValueError("в файле нет колонок: " + ", ".join(missing))
    rows = []
    for line_no, row in enumerate(reader, start=2):
        if not any((v or "").strip() for k, v in row.items() if k):
            continue
        rows.append((line_no, {k: (row.get(k) or "") for k in DEVICE_COLUMNS}))
    return rows


def verdict(total, failed, errors):
    """Итог испытаний устройства для 1С."""
    if not total:
        return "Не проверялось"
    return "Есть замечания" if failed or errors else "Испытания пройдены"


def write_results(rows):
    """rows - словари с ключами RESULT_COLUMNS. Возвращает текст CSV с BOM для 1С и Excel."""
    out = io.StringIO()
    w = csv.writer(out, delimiter=";", lineterminator="\r\n")
    w.writerow(RESULT_COLUMNS)
    for r in rows:
        w.writerow([r[c] for c in RESULT_COLUMNS])
    return "﻿" + out.getvalue()
