"""Интеграционные тесты на настоящем SQL Server (база netlab_test).

Запускаются, если задан DB_HOST: docker compose --profile test run --rm --build test.
Без базы пропускаются, поэтому обычный pytest проходит у любого.
"""
import json
import os
from dataclasses import replace
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from app import db, exchange, reports, service, simulate
from app.repository import MssqlRepository
from app.settings import Settings
from tests.conftest import NOW, ROOT, STAND

pytestmark = pytest.mark.skipif(not os.environ.get("DB_HOST"), reason="нет базы: задайте DB_HOST")

SETTINGS = replace(Settings.from_env(), db_name="netlab_test")
BASIC = json.loads((ROOT / "scenarios" / "basic.json").read_text(encoding="utf-8"))
SAMPLE = Path(ROOT / "exchange" / exchange.DEVICES_FILE)


def reset(conn):
    """Чистая база с исходным стендом: все таблицы очищаются, init.sql заполняет стенд заново."""
    cur = conn.cursor()
    for table in ("run_result", "run", "flow_hit", "flow", "rejected_input", "scenario", "acl_entry", "network",
                  "link", "device"):
        cur.execute(f"DELETE FROM dbo.{table}")
    db.init_schema(SETTINGS)


@pytest.fixture(scope="module", autouse=True)
def schema():
    db.init_schema(SETTINGS)
    db.init_schema(SETTINGS)          # второй прогон: скрипт идемпотентный
    yield


@pytest.fixture
def repo():
    conn = db.connect(SETTINGS)
    reset(conn)
    yield MssqlRepository(conn)
    conn.close()


def test_schema_is_idempotent(repo):
    counts = repo.query("SELECT (SELECT COUNT(*) FROM dbo.device) AS devices, "
                        "(SELECT COUNT(*) FROM dbo.link) AS links, (SELECT COUNT(*) FROM dbo.network) AS networks, "
                        "(SELECT COUNT(*) FROM dbo.acl_entry) AS acl")[0]
    assert counts == {"devices": 7, "links": 7, "networks": 5, "acl": 15}


def test_stand_in_database_equals_test_stand(repo):
    """Стенд из db/init.sql совпадает со стендом, на котором идут тесты без базы."""
    stand = repo.stand()
    assert stand.devices == STAND.devices
    assert [(x.a, x.b, x.a_port, x.b_port) for x in stand.links] == [(x.a, x.b, x.a_port, x.b_port)
                                                                     for x in STAND.links]
    assert set(stand.networks) == set(STAND.networks)
    assert stand.acls == STAND.acls


def test_operator_edit_survives_repeated_init(repo):
    repo.delete_acl_entry("DIST-1", 10)
    db.init_schema(SETTINGS)
    assert [e.seq for e in repo.acl("DIST-1")] == [20, 30]


def test_run_is_saved_with_results(repo):
    service.load_scenarios(BASIC, repo)
    run_id, _ = service.run_suite(repo, now=lambda: NOW)
    run = repo.run(run_id)
    assert (run["total"], run["passed"], run["failed"]) == (30, 27, 3)
    failed = [x["code"] for x in run["results"] if x["status"] == "FAIL"]
    assert failed == ["ACL-07", "PATH-04", "CFG-01"]
    assert run["results"][10]["details"][0] == "путь: ACC-3 → DIST-1 → ACC-1"


def test_fix_in_database_makes_run_green(repo):
    service.load_scenarios(BASIC, repo)
    repo.delete_acl_entry("DIST-1", 10)
    run_id, outcomes = service.run_suite(repo, now=lambda: NOW)
    assert all(o.status == "PASS" for o in outcomes) and repo.runs(1)[0]["id"] == run_id


def test_check_constraints_protect_data(repo):
    import pymssql

    for sql in ("INSERT INTO dbo.acl_entry (device_id, seq, action, proto, src, dst, port) "
                "SELECT id, 99, 'allow', 'ip', 'any', 'any', 0 FROM dbo.device WHERE code = 'DIST-1'",
                "INSERT INTO dbo.link (a_id, a_port, b_id, b_port) SELECT id, 'x', id, 'y' FROM dbo.device "
                "WHERE code = 'ACC-1'",
                "INSERT INTO dbo.scenario (code, suite, name, kind, device_code, params, expect) "
                "VALUES ('X', 'b', 'x', 'acl', 'FW-1', 'не json', 'permit')"):
        with pytest.raises(pymssql.IntegrityError):
            repo.conn.cursor().execute(sql)


def test_simulated_traffic_and_acl_hits(repo):
    links = [(x.a, x.b) for x in STAND.links]
    events = list(simulate.generate(300, [n.cidr for n in STAND.networks], links, seed=42, start=NOW))
    stats = service.simulate(events, repo)
    totals = reports.traffic_totals(repo)
    assert sum(totals.values()) == 300 - stats["ошибка данных"]
    hits = {(h["code"], h["seq"]): h["hits"] for h in reports.acl_hits(repo)}
    assert len(hits) == 15 and hits[("DIST-2", 60)] > 0          # строки без срабатываний тоже в списке
    rejected = repo.query("SELECT COUNT(*) AS n FROM dbo.rejected_input WHERE source = 'simulate'")[0]["n"]
    assert rejected == stats["ошибка данных"]


def test_import_from_1c_file_twice_gives_no_duplicates(repo):
    rows = exchange.read_devices(SAMPLE.read_text(encoding="utf-8-sig"))
    assert service.import_devices(rows, repo)[:2] == (1, 7)
    added, updated, rejected = service.import_devices(rows, repo)
    assert (added, updated, len(rejected)) == (0, 8, 2)
    codes = [r["code"] for r in repo.query("SELECT code FROM dbo.device")]
    assert len(codes) == len(set(codes)) == 8
    assert repo.stand().devices["DIST-2"].acl_name == "SERVERS-IN"


def test_results_for_1c_include_devices_without_scenarios(repo):
    service.load_scenarios(BASIC, repo)
    service.import_devices(exchange.read_devices(SAMPLE.read_text(encoding="utf-8-sig")), repo)
    service.run_suite(repo, now=lambda: NOW)
    rows = {r["Код"]: r for r in reports.results_for_1c(repo, ZoneInfo("Europe/Kaliningrad"))}
    assert rows["ACC-4"]["Сценариев"] == 0 and rows["ACC-4"]["Итог"] == "Не проверялось"
    assert rows["DIST-1"]["Итог"] == "Есть замечания" and rows["DIST-1"]["Провалено"] == 3
    assert rows["FW-1"]["Итог"] == "Испытания пройдены" and rows["FW-1"]["Дата"] == "06.12.2026"


def test_web_pages_render(repo):
    from fastapi.testclient import TestClient

    from app.api import create_app

    service.load_scenarios(BASIC, repo)
    service.run_suite(repo, now=lambda: NOW)
    service.check_traffic({"proto": "tcp", "src": "bad"}, repo, source="web")
    service.simulate(simulate.generate(50, [n.cidr for n in STAND.networks], [], seed=1, start=NOW), repo)
    c = TestClient(create_app(lambda: MssqlRepository(db.connect(SETTINGS)), now=lambda: NOW))
    for path in ("/", "/stand", "/acl", "/scenarios", "/runs", "/check", "/failures", "/config/FW-1", "/traffic",
                 "/traffic?outcome=BLOCKED", "/rejected"):
        assert c.get(path).status_code == 200, path
    run_id = repo.runs(1)[0]["id"]
    page = c.get(f"/runs/{run_id}?status=FAIL").text
    assert "ACL-07" in page and "PATH-01" not in page
    assert len(c.get("/api/spof").json()["spof"]) == 7


def link_id(repo, a, b):
    """Номера линков в базе после очистки таблиц не начинаются с 1, поэтому линк ищется по концам."""
    return next(x.id for x in repo.links() if {x.a, x.b} == {a, b})


def test_access_key_protects_changes_in_database(repo):
    from fastapi.testclient import TestClient

    from app.api import create_app

    c = TestClient(create_app(lambda: MssqlRepository(db.connect(SETTINGS)), now=lambda: NOW, api_key="db-key"))
    uplink = link_id(repo, "CORE-1", "FW-1")
    assert c.patch(f"/api/links/{uplink}", json={"enabled": False}).status_code == 401
    assert c.delete("/api/acl/DIST-1/10", headers={"X-API-Key": "db-key-2"}).status_code == 403
    assert all(x.enabled for x in repo.links()) and [e.seq for e in repo.acl("DIST-1")] == [10, 20, 30]
    assert c.delete("/api/acl/DIST-1/10", headers={"X-API-Key": "db-key"}).status_code == 204
    assert c.patch(f"/api/links/{uplink}", json={"enabled": False}, headers={"X-API-Key": "db-key"}).status_code == 200
    assert [e.seq for e in repo.acl("DIST-1")] == [20, 30]
    assert not next(x for x in repo.links() if x.id == uplink).enabled


def test_cli_report_spof_and_export_read_database(repo, monkeypatch, capsys, tmp_path):
    """Команды report, spof и export1c работают с SQL Server (здесь - тестовая база netlab_test)."""
    from app import main

    monkeypatch.setenv("DB_NAME", SETTINGS.db_name)
    service.load_scenarios(BASIC, repo)
    service.run_suite(repo, now=lambda: NOW)
    repo.set_link_enabled(link_id(repo, "DIST-1", "DIST-2"), False)
    main.main(["report"])
    out = capsys.readouterr().out
    assert "Последний прогон" in out and "пройдено 27, провалено 3" in out and "Единые точки отказа" in out
    main.main(["spof"])
    out = capsys.readouterr().out
    assert "Уже отключены и считаются отказавшими: DIST-1 – DIST-2." in out and "единых точек отказа 9" in out
    target = tmp_path / exchange.RESULTS_FILE
    main.main(["export1c", "--file", str(target)])
    assert target.read_text(encoding="utf-8").startswith("\ufeffКод;Наименование;Дата;Прогон")
