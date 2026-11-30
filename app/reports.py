"""Запросы для отчётов, веб-панели и выгрузки в 1С. Только чтение, только параметры %s.

Три запроса из задания методички 4:
- группировка: traffic_by_service - итоги тестового трафика по протоколу, порту и исходу;
- соединение: acl_hits - строки ACL со счётчиком срабатываний (LEFT JOIN: строки без срабатываний тоже видны);
- фильтр по времени: traffic_timeline - трафик за последние N минут по 10-минутным интервалам.
"""
from datetime import datetime, timedelta, timezone

from . import exchange


def traffic_totals(repo):
    rows = repo.query("SELECT outcome, COUNT(*) AS n FROM dbo.flow GROUP BY outcome")
    return {r["outcome"]: r["n"] for r in rows}


def traffic_by_service(repo):
    return repo.query(
        "SELECT proto, port, COUNT(*) AS flows, "
        "SUM(CASE WHEN outcome = 'DELIVERED' THEN 1 ELSE 0 END) AS delivered, "
        "SUM(CASE WHEN outcome = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked, "
        "SUM(CASE WHEN outcome = 'UNREACHABLE' THEN 1 ELSE 0 END) AS unreachable "
        "FROM dbo.flow GROUP BY proto, port ORDER BY flows DESC, proto, port")


def acl_hits(repo):
    return repo.query(
        "SELECT d.code, d.acl_name, e.seq, e.action, e.proto, e.src, e.dst, e.port, e.remark, COUNT(h.flow_id) AS hits "
        "FROM dbo.acl_entry e JOIN dbo.device d ON d.id = e.device_id "
        "LEFT JOIN dbo.flow_hit h ON h.device_id = e.device_id AND h.seq = e.seq "
        "GROUP BY d.code, d.acl_name, e.seq, e.action, e.proto, e.src, e.dst, e.port, e.remark "
        "ORDER BY d.code, e.seq")


def traffic_timeline(repo, minutes=60, now=None):
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(minutes=minutes)).astimezone(timezone.utc).replace(tzinfo=None)
    return repo.query(
        "SELECT DATEADD(MINUTE, DATEDIFF(MINUTE, 0, ts_utc) / 10 * 10, 0) AS slot, "
        "SUM(CASE WHEN outcome = 'DELIVERED' THEN 1 ELSE 0 END) AS delivered, "
        "SUM(CASE WHEN outcome = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked, "
        "SUM(CASE WHEN outcome = 'UNREACHABLE' THEN 1 ELSE 0 END) AS unreachable "
        "FROM dbo.flow WHERE ts_utc >= %s "
        "GROUP BY DATEADD(MINUTE, DATEDIFF(MINUTE, 0, ts_utc) / 10 * 10, 0) ORDER BY slot", (since,))


def flows(repo, outcome=None, limit=200):
    where = "WHERE f.outcome = %s " if outcome else ""
    params = (limit, outcome) if outcome else (limit,)
    return repo.query(
        "SELECT TOP (%s) f.id, f.ts_utc, f.src_ip, f.dst_ip, f.proto, f.port, f.outcome, d.code AS acl_device, "
        "f.acl_seq, f.hops, f.down FROM dbo.flow f LEFT JOIN dbo.device d ON d.id = f.acl_device_id "
        + where + "ORDER BY f.id DESC", params)


def rejected(repo, limit=100):
    return repo.query("SELECT TOP (%s) id, received_at, source, raw, reason FROM dbo.rejected_input ORDER BY id DESC",
                      (limit,))


def device_summary(repo):
    return repo.query("SELECT code, name, run_id, started_at, total, passed, failed, errors "
                      "FROM dbo.v_device_last_run ORDER BY code")


def results_for_1c(repo, tz):
    """Строки для 1С (колонки exchange.RESULT_COLUMNS): итоги последнего прогона по каждому устройству."""
    rows = []
    for r in device_summary(repo):
        started = r["started_at"]
        day = started.replace(tzinfo=timezone.utc).astimezone(tz).strftime("%d.%m.%Y") if started else ""
        rows.append({"Код": r["code"], "Наименование": r["name"], "Дата": day,
                     "Прогон": r["run_id"] or 0, "Сценариев": r["total"], "Пройдено": r["passed"] or 0,
                     "Провалено": r["failed"] or 0, "Ошибок": r["errors"] or 0,
                     "Итог": exchange.verdict(r["total"], r["failed"] or 0, r["errors"] or 0)})
    return rows
