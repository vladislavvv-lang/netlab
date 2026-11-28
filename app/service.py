"""Сценарии работы стенда. Всё внешнее (хранилище, время) передаётся аргументами."""
import json
import logging
from collections import Counter
from datetime import datetime, timezone

from . import scenarios as engine
from . import validate
from .domain import BLOCKED

log = logging.getLogger(__name__)


def _raw(data):
    return json.dumps(data, ensure_ascii=False, default=str)


def load_scenarios(items, repo, source="load"):
    """Набор сценариев из файла: проверка каждого, новые добавляются, существующие обновляются по коду.
    Возвращает (добавлено, обновлено, список (номер в файле, код, причина))."""
    added = updated = 0
    rejected = []
    seen = set()
    for n, raw in enumerate(items, start=1):
        if isinstance(raw, dict):
            sc, errors = validate.check_scenario(raw)
        else:
            sc, errors = None, ["сценарий должен быть объектом"]
        if sc and sc.code in seen:
            sc, errors = None, [f"код {sc.code} повторяется в файле"]
        code = str(raw.get("code", "")) if isinstance(raw, dict) else ""
        if errors:
            rejected.append((n, code, "; ".join(errors)))
            repo.save_rejected(source, f"сценарий {n}: " + _raw(raw), "; ".join(errors))
            continue
        seen.add(sc.code)
        if repo.upsert_scenario(sc):
            added += 1
        else:
            updated += 1
    log.info("сценарии: добавлено %s, обновлено %s, отклонено %s", added, updated, len(rejected))
    return added, updated, rejected


def run_suite(repo, suite="basic", now=None):
    """Прогон включённых сценариев набора на текущем состоянии стенда. Возвращает (номер прогона, итоги)."""
    clock = now or (lambda: datetime.now(timezone.utc))
    started = clock()
    stand = repo.stand()
    outcomes = engine.run_scenarios(repo.scenarios(suite, enabled_only=True), stand)
    run_id = repo.save_run(suite, started, clock(), outcomes)
    s = engine.summary(outcomes)
    log.info("прогон %s (%s): сценариев %s, пройдено %s, провалено %s, ошибок %s", run_id, suite, s["total"],
             s["passed"], s["failed"], s["errors"])
    return run_id, outcomes


def check_traffic(raw, repo, down_link_ids=(), source="api"):
    """Разовая проверка пакета на стенде (форма «Проверить трафик» и API). Возвращает (trace, ошибки)."""
    packet, errors = validate.check_packet(raw)
    if errors:
        repo.save_rejected(source, _raw(raw), "; ".join(errors))
        return None, errors
    stand = repo.stand()
    down = [(x.a, x.b) for x in stand.links if x.id in set(down_link_ids)]
    return engine.check_path(stand, packet, down), []


def flow_record(raw, trace, down):
    """Строка журнала трафика: итог, строка ACL, которая остановила пакет (если остановила),
    и срабатывания - все строки ACL, совпавшие с пакетом на его пути."""
    blocked = trace.decisions[-1] if trace.outcome == BLOCKED else None
    return {"ts": raw["ts"], "src": raw["src"], "dst": raw["dst"], "proto": raw["proto"],
            "port": int(raw.get("port") or 0), "outcome": trace.outcome,
            "acl_device": blocked.device if blocked else None, "acl_seq": blocked.seq if blocked else None,
            "hits": [(d.device, d.seq) for d in trace.decisions if d.seq],
            "hops": max(len(trace.path) - 1, 0), "down": ", ".join(f"{a} – {b}" for a, b in down)}


def simulate(events, repo, source="simulate"):
    """Прогон тестового трафика: каждый поток проверяется и проходит через стенд с текущими отказами.
    events - пары (поток, отказавшие линки) от генератора. Возвращает счётчик итогов."""
    stand = repo.stand()
    stats = Counter()
    flows = []
    for raw, down in events:
        packet, errors = validate.check_packet(raw)
        if errors:
            repo.save_rejected(source, _raw(raw), "; ".join(errors))
            stats["ошибка данных"] += 1
            continue
        trace = engine.check_path(stand, packet, down)
        flows.append(flow_record(raw, trace, down))
        stats[trace.outcome] += 1
        if down:
            stats["при отказе линка"] += 1
    repo.save_flows(flows)
    return stats


def import_devices(rows, repo, source="import1c"):
    """Справочник оборудования из 1С: новые устройства добавляются, существующие обновляются по коду.
    Возвращает (добавлено, обновлено, список (номер строки, причина))."""
    added = updated = 0
    rejected = []
    seen_codes, seen_ips = set(), {}
    for line_no, row in rows:
        device, errors = validate.check_device_row(row)
        if device and device.code in seen_codes:
            device, errors = None, [f"код {device.code} повторяется в файле"]
        elif device and device.mgmt_ip in seen_ips:
            device, errors = None, [f"IP управления {device.mgmt_ip} уже у {seen_ips[device.mgmt_ip]}"]
        if errors:
            reason = "; ".join(errors)
            rejected.append((line_no, reason))
            repo.save_rejected(source, f"строка {line_no}: " + ";".join(str(v or "") for v in row.values()), reason)
            continue
        seen_codes.add(device.code)
        seen_ips[device.mgmt_ip] = device.code
        if repo.upsert_device(device):
            added += 1
        else:
            updated += 1
    log.info("справочник оборудования: добавлено %s, обновлено %s, отклонено %s", added, updated, len(rejected))
    return added, updated, rejected
