"""Сервисный слой на хранилище в памяти: загрузка сценариев, прогон, разовая проверка, трафик, справочник."""
import json
from collections import Counter

from app import service, simulate
from app.domain import AclEntry
from app.repository import InMemoryRepository
from tests.conftest import NOW, ROOT, STAND


def test_load_basic_suite_then_again_gives_no_duplicates():
    repo = InMemoryRepository(STAND)
    items = json.loads((ROOT / "scenarios" / "basic.json").read_text(encoding="utf-8"))
    assert service.load_scenarios(items, repo) == (30, 0, [])
    assert service.load_scenarios(items, repo) == (0, 30, [])
    assert len(repo.scenarios()) == 30


def test_draft_suite_errors_are_saved_with_reason():
    repo = InMemoryRepository(STAND)
    items = json.loads((ROOT / "scenarios" / "draft.json").read_text(encoding="utf-8"))
    added, updated, rejected = service.load_scenarios(items + [items[0]], repo)
    assert (added, updated) == (1, 0)
    assert [code for _, code, _ in rejected] == ["DRAFT-02", "DRAFT-03", "DRAFT-04", "DRAFT-05", "DRAFT-01"]
    assert rejected[-1][2] == "код DRAFT-01 повторяется в файле"
    assert len(repo.rejected) == 5 and repo.rejected[0][0] == "load"


def test_run_suite_saves_run_and_counts(repo):
    run_id, outcomes = service.run_suite(repo, "basic", now=lambda: NOW)
    run = repo.run(run_id)
    assert (run["total"], run["passed"], run["failed"], run["errors"]) == (30, 27, 3, 0)
    assert run["results"][0]["name"] == "HTTPS от пользователей к серверам разрешён"


def test_disabled_scenarios_are_not_run(repo):
    for code in ("ACL-07", "PATH-04", "CFG-01"):
        repo.set_scenario_enabled(code, False)
    _, outcomes = service.run_suite(repo, now=lambda: NOW)
    assert len(outcomes) == 27 and all(o.status == "PASS" for o in outcomes)


def test_fixing_acl_turns_run_green(repo):
    repo.delete_acl_entry("DIST-1", 10)
    _, outcomes = service.run_suite(repo, now=lambda: NOW)
    assert Counter(o.status for o in outcomes) == {"PASS": 30}


def test_add_acl_entry_rejects_duplicate_and_device_without_acl(repo):
    repo.add_acl_entry("DIST-1", AclEntry("deny", "tcp", "10.0.40.0/24", "10.0.20.0/24", 22, 15))
    assert [e.seq for e in repo.acl("DIST-1")] == [10, 15, 20, 30]
    for code, seq in (("DIST-1", 15), ("CORE-1", 5)):
        try:
            repo.add_acl_entry(code, AclEntry("deny", "ip", "0.0.0.0/0", "0.0.0.0/0", 0, seq))
        except ValueError:
            continue
        raise AssertionError("ожидалась ошибка")


def test_check_traffic_with_failed_link(repo):
    trace, errors = service.check_traffic({"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.15", "port": "1541"},
                                          repo, down_link_ids=[3])
    assert errors == [] and trace.path == ("ACC-1", "DIST-1", "CORE-1", "DIST-2", "ACC-2")


def test_check_traffic_saves_bad_input(repo):
    trace, errors = service.check_traffic({"proto": "tcp", "src": "10.0.10.5", "dst": "x", "port": "443"}, repo,
                                          source="web")
    assert trace is None and repo.rejected == [("web", '{"proto": "tcp", "src": "10.0.10.5", "dst": "x", '
                                                       '"port": "443"}', "назначение: «x» – не IPv4-адрес")]


def events(count=400, seed=42):
    links = [(x.a, x.b) for x in STAND.links]
    return list(simulate.generate(count, [n.cidr for n in STAND.networks], links, seed=seed, start=NOW))


def test_generator_is_reproducible_with_seed():
    assert events(seed=7) == events(seed=7) and events(seed=7) != events(seed=8)


def test_generator_injects_failures_and_broken_records():
    evs = events()
    assert any(down for _, down in evs)
    stats = service.simulate(evs, InMemoryRepository(STAND))
    assert stats["ошибка данных"] > 0 and stats["при отказе линка"] > 0
    assert sum(stats[k] for k in ("DELIVERED", "BLOCKED", "UNREACHABLE", "ошибка данных")) == 400


def test_flow_record_points_to_deciding_acl_line():
    repo = InMemoryRepository(STAND)
    raw = {"ts": NOW, "src": "10.0.10.5", "dst": "10.0.20.10", "proto": "tcp", "port": 22}
    service.simulate([(raw, [])], repo)
    raw2 = dict(raw, src="203.0.113.7", dst="10.0.20.15", port=1541)
    service.simulate([(raw2, [])], repo)
    raw3 = dict(raw, src="203.0.113.7", port=443)
    service.simulate([(raw3, [])], repo)
    assert [(f["outcome"], f["acl_device"], f["acl_seq"], f["hits"]) for f in repo.flows] == [
        ("BLOCKED", "DIST-2", 60, [("DIST-1", 30), ("DIST-2", 60)]), ("BLOCKED", "FW-1", None, []),
        ("DELIVERED", None, None, [("FW-1", 50), ("DIST-2", 50)])]


def test_import_devices_from_1c_sample():
    from app import exchange

    repo = InMemoryRepository(STAND)
    rows = exchange.read_devices((ROOT / "exchange" / exchange.DEVICES_FILE).read_text(encoding="utf-8-sig"))
    added, updated, rejected = service.import_devices(rows, repo)
    assert (added, updated, len(rejected)) == (1, 7, 2)
    assert repo.devices["DIST-1"].acl_name == "GUEST-IN"            # ACL из 1С не приходит и не теряется
    assert repo.devices["ACC-1"].name == "Коммутатор доступа, отдел продаж (2 этаж)"


def test_import_rejects_duplicate_code_and_ip():
    repo = InMemoryRepository(STAND)
    row = {"Код": "ACC-5", "Наименование": "x", "Роль": "доступ", "Модель": "", "IPУправления": "10.0.99.50",
           "ИнвентарныйНомер": ""}
    rows = [(2, row), (3, dict(row)), (4, dict(row, Код="ACC-6"))]
    added, _, rejected = service.import_devices(rows, repo)
    assert added == 1 and rejected == [(3, "код ACC-5 повторяется в файле"),
                                       (4, "IP управления 10.0.99.50 уже у ACC-5")]
