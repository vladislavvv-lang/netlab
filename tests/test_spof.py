"""Отчёт «Единые точки отказа»: перебор одиночных и парных отказов, текст отчёта, API и страница панели."""
from dataclasses import replace

from fastapi.testclient import TestClient

from app import spof
from app.api import create_app
from app.domain import Device
from tests.conftest import STAND

# аплинки коммутаторов доступа и межсетевого экрана, сами DIST-1, DIST-2 и CORE-1
KNOWN_SPOF = {"DIST-1 – ACC-1", "DIST-2 – ACC-2", "DIST-1 – ACC-3", "CORE-1 – FW-1", "DIST-1", "DIST-2", "CORE-1"}
# треугольник ядро - распределение: каждый линк резервирован двумя другими
REDUNDANT = ("CORE-1 – DIST-1", "CORE-1 – DIST-2", "DIST-1 – DIST-2")


def test_every_link_and_device_is_checked():
    report = spof.build(STAND)
    assert (report["devices"], report["links"], report["checked"], report["pairs"]) == (7, 7, 14, 21)
    assert [x["kind"] for x in report["rows"]] == ["link"] * 7 + ["device"] * 7


def test_known_single_points_of_failure_are_found():
    report = spof.build(STAND)
    assert {x["what"] for x in report["spof"]} == KNOWN_SPOF
    rows = {x["what"]: x["lost"] for x in report["rows"]}
    assert rows["CORE-1 – FW-1"] == [("ACC-1", "FW-1"), ("ACC-2", "FW-1"), ("ACC-3", "FW-1"), ("CORE-1", "FW-1"),
                                     ("DIST-1", "FW-1"), ("DIST-2", "FW-1")]          # Интернет отрезан от всех
    assert len(rows["DIST-1"]) == 9 and all("ACC-1" in p or "ACC-3" in p for p in rows["DIST-1"])


def test_redundant_link_is_not_a_point_of_failure():
    report = spof.build(STAND)
    rows = {x["what"]: x["lost"] for x in report["rows"]}
    assert all(rows[link] == [] for link in REDUNDANT)
    assert not set(REDUNDANT) & {x["what"] for x in report["spof"]}


def test_leaf_device_failure_cuts_nobody_else():
    rows = {x["what"]: x["lost"] for x in spof.build(STAND)["rows"]}
    assert rows["ACC-1"] == rows["FW-1"] == []


def test_summary_starts_with_most_dangerous_failure():
    lost = [len(x["lost"]) for x in spof.build(STAND)["spof"]]
    assert lost == sorted(lost, reverse=True) and spof.build(STAND)["spof"][0]["what"] == "DIST-1"


def test_double_failures_inside_redundant_triangle():
    double = {x["what"]: len(x["lost"]) for x in spof.build(STAND)["double"]}
    assert double == {"CORE-1 – DIST-1 + CORE-1 – DIST-2": 10, "CORE-1 – DIST-1 + DIST-1 – DIST-2": 12,
                      "CORE-1 – DIST-2 + DIST-1 – DIST-2": 10}


def test_disabled_link_removes_redundancy():
    """Перемычка DIST-1 – DIST-2 отключена: линки к ядру остаются без резерва и попадают в итог."""
    stand = replace(STAND, links=tuple(replace(x, enabled=x.id != 3) for x in STAND.links))
    report = spof.build(stand)
    assert report["disabled"] == ["DIST-1 – DIST-2"] and report["checked"] == 13 and report["double"] == []
    assert {"CORE-1 – DIST-1", "CORE-1 – DIST-2"} <= {x["what"] for x in report["spof"]}


def test_device_without_links_is_listed_but_not_checked():
    stand = replace(STAND, devices=dict(STAND.devices, **{"ACC-4": Device("ACC-4", "Склад", "access")}))
    report = spof.build(stand)
    assert report["isolated"] == ["ACC-4"] and report["checked"] == 14
    assert "Не подключены к стенду и в перебор не входят: ACC-4." in spof.render_text(report)


def test_text_report_has_table_summary_and_double_failures():
    text = spof.render_text(spof.build(STAND))
    lines = text.splitlines()
    assert "Итог: проверено одиночных отказов 14, единых точек отказа 7." in lines
    assert "Парные отказы (каждый элемент по отдельности связь не рвёт, вместе – рвут): 3." in lines
    row = next(line for line in lines if line.split()[:4] == ["линк", "CORE-1", "–", "DIST-1"])
    assert row.split()[4:] == ["0", "–"]
    assert "ACC-1 ↔ FW-1" in text and max(len(line) for line in lines) <= 110


def test_ring_survives_any_single_failure_but_not_double():
    """Кольцо из трёх устройств: одиночный отказ не страшен, а два линка или линк и противоположное
    устройство рвут кольцо."""
    ring = replace(STAND, links=tuple(x for x in STAND.links if x.id in (1, 2, 3)))
    report = spof.build(ring)
    assert report["spof"] == [] and report["checked"] == 6
    assert {x["what"] for x in report["double"]} == {
        "CORE-1 – DIST-1 + CORE-1 – DIST-2", "CORE-1 – DIST-1 + DIST-1 – DIST-2", "CORE-1 – DIST-2 + DIST-1 – DIST-2",
        "CORE-1 – DIST-1 + DIST-2", "CORE-1 – DIST-2 + DIST-1", "DIST-1 – DIST-2 + CORE-1"}
    assert "единых точек отказа 0 – любой одиночный отказ стенд переживает." in spof.render_text(report)


def test_report_in_api_and_panel(repo):
    c = TestClient(create_app(lambda: repo))
    data = c.get("/api/spof").json()
    assert data["checked"] == 14 and {x["what"] for x in data["spof"]} == KNOWN_SPOF
    assert data["rows"][0] == {"what": "CORE-1 – DIST-1", "kind": "link", "down": [["CORE-1", "DIST-1"]], "lost": []}
    text = c.get("/api/spof.txt")
    assert text.status_code == 200 and text.text == spof.render_text(spof.build(repo.stand()))
    assert 'filename="spof.txt"' in text.headers["content-disposition"]
    page = c.get("/failures").text
    assert "Итог: единые точки отказа" in page and "CORE-1 – DIST-1 + DIST-1 – DIST-2" in page


def test_report_follows_link_switched_off_on_stand(repo):
    repo.set_link_enabled(3, False)
    data = TestClient(create_app(lambda: repo)).get("/api/spof").json()
    assert data["disabled"] == ["DIST-1 – DIST-2"] and len(data["spof"]) == 9
