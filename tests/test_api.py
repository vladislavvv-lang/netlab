"""HTTP API и страницы панели на хранилище в памяти (без базы). Клиент передаёт верный ключ доступа,
проверки самого ключа - в test_access.py."""
from fastapi.testclient import TestClient

from app.api import create_app
from tests.conftest import NOW

KEY = "stand-key-2026"


def client_for(repo):
    return TestClient(create_app(lambda: repo, now=lambda: NOW, api_key=KEY), headers={"X-API-Key": KEY})


def test_health(repo):
    assert client_for(repo).get("/api/health").json() == {"status": "ok", "version": "1.2.0", "devices": 7,
                                                          "scenarios": 30}


def test_check_packet_and_bad_input(repo):
    c = client_for(repo)
    r = c.post("/api/check", json={"proto": "tcp", "src": "10.0.40.15", "dst": "10.0.10.5", "port": 445})
    assert r.status_code == 200 and r.json()["outcome"] == "DELIVERED"        # дефект ACL гостей
    r = c.post("/api/check", json={"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.10", "port": 70000})
    assert r.status_code == 422 and r.json()["detail"] == ["порт: 70000 вне диапазона 1–65535"]


def test_fix_acl_through_api_and_rerun(repo):
    c = client_for(repo)
    assert c.get("/api/acl/DIST-1").json()["problems"]
    assert c.delete("/api/acl/DIST-1/10").status_code == 204
    assert c.delete("/api/acl/DIST-1/10").status_code == 404
    assert c.get("/api/acl/dist-1").json()["problems"] == []
    run = c.post("/api/runs").json()
    assert (run["total"], run["passed"]) == (30, 30)


def test_add_acl_entry_codes(repo):
    c = client_for(repo)
    body = {"seq": 15, "action": "deny", "proto": "tcp", "src": "10.0.40.0/24", "dst": "any", "port": 3389}
    assert c.post("/api/acl/DIST-1", json=body).status_code == 201
    assert c.post("/api/acl/DIST-1", json=body).status_code == 409
    assert c.post("/api/acl/DIST-1", json=dict(body, src="10.0.40.7/24")).status_code == 422
    assert c.post("/api/acl/CORE-1", json=dict(body, seq=5)).status_code == 409


def test_switch_link_and_scenario(repo):
    c = client_for(repo)
    assert c.patch("/api/links/7", json={"enabled": False}).json() == {"id": 7, "enabled": False}
    assert c.post("/api/check", json={"proto": "udp", "src": "10.0.10.5", "dst": "8.8.8.8",
                                      "port": 53}).json()["outcome"] == "UNREACHABLE"
    assert c.patch("/api/links/99", json={"enabled": False}).status_code == 404
    assert c.patch("/api/scenarios/acl-07", json={"enabled": False}).json()["enabled"] is False


def test_device_config_as_text(repo):
    r = client_for(repo).get("/api/devices/fw-1/config")
    assert r.status_code == 200 and r.text.startswith("! FW-1") and "FW-1.cfg" in r.headers["content-disposition"]


def test_pages_without_database(repo):
    c = client_for(repo)
    c.post("/runs", data={"suite": "basic"})
    for path in ("/stand", "/acl", "/scenarios", "/runs", "/runs/1", "/runs/1?status=FAIL", "/check", "/failures",
                 "/config/DIST-1"):
        assert c.get(path).status_code == 200, path
    assert c.get("/runs/9").status_code == 404


def test_web_forms(repo):
    c = client_for(repo)
    page = c.post("/check", data={"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.15", "port": "1541",
                                  "down_links": ["3"]}).text
    assert "Доставлен" in page and "ACC-1 → DIST-1 → CORE-1 → DIST-2 → ACC-2" in page
    page = c.post("/acl/DIST-1/add", data={"seq": "abc", "action": "deny", "proto": "tcp", "src": "any",
                                           "dst": "any"}).text
    assert "номер строки" in page
    r = c.post("/acl/DIST-1/10/delete", follow_redirects=False)
    assert r.status_code == 303 and [e.seq for e in repo.acl("DIST-1")] == [20, 30]
    r = c.post("/links/3/toggle", follow_redirects=False)
    assert r.status_code == 303 and not next(x for x in repo.links() if x.id == 3).enabled
