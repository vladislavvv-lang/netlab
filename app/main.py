"""Командная строка стенда: python -m app.main <команда>.

  init                           применить db/init.sql (повторный запуск безопасен)
  load [--file F]                загрузить набор сценариев из JSON (по умолчанию scenarios/basic.json)
  run [--suite S]                прогнать включённые сценарии набора и сохранить результат
  simulate --count N --seed S    прогнать тестовый трафик с внедрением отказов
  import1c [--file F]            загрузить справочник оборудования из 1С (CSV)
  export1c [--file F]            выгрузить итоги последнего прогона по оборудованию для 1С (CSV)
  config DEVICE [--diff FILE]    показать конфигурацию устройства (или отличия от эталонного файла)
  report                         отчёт в консоль
  spof                           отчёт «Единые точки отказа»: перебор одиночных и парных отказов
  serve                          запустить HTTP API и веб-панель
"""
import argparse
import difflib
import json
import logging
import sys
from collections import Counter
from datetime import timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import config, db, exchange, reports, service, simulate, spof
from .domain import KINDS
from .repository import MssqlRepository
from .settings import Settings

log = logging.getLogger("app")


def repo_for(settings):
    return MssqlRepository(db.connect(settings))


def cmd_init(settings, args):
    db.init_schema(settings)


def cmd_load(settings, args):
    path = Path(args.file or settings.scenarios_file)
    items = json.loads(path.read_text(encoding="utf-8"))
    added, updated, rejected = service.load_scenarios(items, repo_for(settings))
    log.info("набор %s: добавлено %s, обновлено %s, отклонено %s", path.name, added, updated, len(rejected))
    for n, code, reason in rejected:
        log.info("  сценарий %s %s: %s", n, code or "(без кода)", reason)


def cmd_run(settings, args):
    repo = repo_for(settings)
    run_id, outcomes = service.run_suite(repo, args.suite)
    for o in outcomes:
        mark = {"PASS": "ok  ", "FAIL": "FAIL", "ERROR": "ERR "}[o.status]
        print(f"  {mark} {o.code:<8} {KINDS[o.kind][:22]:<22} ожидание: {o.expect:<12} факт: {o.got}")
        if o.status != "PASS":
            for line in o.details:
                print(f"         {line}")
    total = Counter(o.status for o in outcomes)
    print(f"прогон {run_id}: сценариев {len(outcomes)}, пройдено {total['PASS']}, провалено {total['FAIL']}, "
          f"ошибок {total['ERROR']}")
    if args.strict and (total["FAIL"] or total["ERROR"]):
        sys.exit(1)


def cmd_simulate(settings, args):
    repo = repo_for(settings)
    stand = repo.stand()
    links = [(x.a, x.b) for x in stand.up_links()]
    events = simulate.generate(args.count, [n.cidr for n in stand.networks], links, seed=args.seed)
    stats = service.simulate(events, repo)
    log.info("тестовый трафик: %s потоков (seed=%s)", args.count, args.seed)
    for key in ("DELIVERED", "BLOCKED", "UNREACHABLE", "ошибка данных", "при отказе линка"):
        if stats[key]:
            log.info("  %-17s %s", key, stats[key])


def cmd_import1c(settings, args):
    path = Path(args.file or Path(settings.exchange_dir) / exchange.DEVICES_FILE)
    rows = exchange.read_devices(path.read_text(encoding="utf-8-sig"))
    added, updated, rejected = service.import_devices(rows, repo_for(settings))
    log.info("справочник %s: добавлено %s, обновлено %s, отклонено %s", path.name, added, updated, len(rejected))
    for line_no, reason in rejected:
        log.info("  строка %s: %s", line_no, reason)


def cmd_export1c(settings, args):
    path = Path(args.file or Path(settings.exchange_dir) / exchange.RESULTS_FILE)
    rows = reports.results_for_1c(repo_for(settings), ZoneInfo(settings.timezone))
    path.write_text(exchange.write_results(rows), encoding="utf-8")
    run = rows[0]["Прогон"] if rows else 0
    log.info("итоги прогона %s: %s устройств -> %s", run, len(rows), path)


def cmd_config(settings, args):
    stand = repo_for(settings).stand()
    device = stand.devices.get(args.device.upper())
    if device is None:
        sys.exit(f"устройства {args.device} нет на стенде")
    text = config.render_config(device, stand)
    if not args.diff:
        print(text, end="")
        return
    golden = Path(args.diff).read_text(encoding="utf-8").splitlines(keepends=True)
    diff = list(difflib.unified_diff(golden, text.splitlines(keepends=True), args.diff, f"{device.code} (стенд)"))
    print("".join(diff) if diff else "отличий от эталона нет", end="" if diff else "\n")


def cmd_report(settings, args):
    tz = ZoneInfo(settings.timezone)
    repo = repo_for(settings)
    stand = repo.stand()
    runs = repo.runs(1)
    print(f"Стенд: устройств {len(stand.devices)}, линков {len(stand.links)} (отключено "
          f"{sum(not x.enabled for x in stand.links)}), сетей {len(stand.networks)}, "
          f"строк ACL {sum(len(v) for v in stand.acls.values())}")
    if runs:
        r = runs[0]
        started = r["started_at"].replace(tzinfo=timezone.utc).astimezone(tz)
        print(f"\nПоследний прогон №{r['id']} ({r['suite']}, {started:%d.%m.%Y %H:%M}): сценариев {r['total']}, "
              f"пройдено {r['passed']}, провалено {r['failed']}, ошибок {r['errors']}")
    print("\nИтоги по оборудованию:")
    print(f"  {'Код':<8} {'Сцен.':>5} {'Пройд.':>6} {'Пров.':>5}  Итог")
    for r in reports.device_summary(repo):
        print(f"  {r['code']:<8} {r['total']:>5} {r['passed'] or 0:>6} {r['failed'] or 0:>5}  "
              f"{exchange.verdict(r['total'], r['failed'] or 0, r['errors'] or 0)}")
    totals = reports.traffic_totals(repo)
    if totals:
        print("\nТестовый трафик: " + ", ".join(f"{k} {v}" for k, v in sorted(totals.items())))
        unused = [h for h in reports.acl_hits(repo) if not h["hits"]]
        print("Строки ACL без срабатываний: " + (", ".join(f"{h['acl_name']}:{h['seq']}" for h in unused) or "нет"))
    print("\nЕдиные точки отказа (одиночный отказ разрывает связь; подробно - команда spof):")
    for x in spof.build(stand)["spof"]:
        print(f"  {spof.KIND_RU[x['kind']]:<10} {x['what']:<16} теряют связь пар: {len(x['lost'])}")


def cmd_spof(settings, args):
    print(spof.render_text(spof.build(repo_for(settings).stand())), end="")


def cmd_serve(settings, args):
    import uvicorn

    uvicorn.run("app.server:app", host="0.0.0.0", port=args.port, log_level="info")


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="python -m app.main", description="Тестовый стенд сетевого оборудования")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    p = sub.add_parser("load")
    p.add_argument("--file")
    p = sub.add_parser("run")
    p.add_argument("--suite", default="basic")
    p.add_argument("--strict", action="store_true", help="код возврата 1, если есть проваленные сценарии")
    p = sub.add_parser("simulate")
    p.add_argument("--count", type=int, default=500)
    p.add_argument("--seed", type=int, default=42)
    p = sub.add_parser("import1c")
    p.add_argument("--file")
    p = sub.add_parser("export1c")
    p.add_argument("--file")
    p = sub.add_parser("config")
    p.add_argument("device")
    p.add_argument("--diff", help="файл эталонной конфигурации")
    sub.add_parser("report")
    sub.add_parser("spof", help="отчёт «Единые точки отказа»")
    p = sub.add_parser("serve")
    p.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    settings = Settings.from_env()
    {"init": cmd_init, "load": cmd_load, "run": cmd_run, "simulate": cmd_simulate, "import1c": cmd_import1c,
     "export1c": cmd_export1c, "config": cmd_config, "report": cmd_report, "spof": cmd_spof,
     "serve": cmd_serve}[args.cmd](settings, args)


if __name__ == "__main__":
    main()
