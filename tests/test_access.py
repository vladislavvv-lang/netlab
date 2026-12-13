"""Ключ доступа: строки ACL, линки и сценарии меняются только с верным ключом, чтение открыто всем."""
import importlib

import pytest
from fastapi.testclient import TestClient

from app.api import create_app, key_problem, local_path
from tests.conftest import NOW

KEY = "stand-key-2026"
ACL_LINE = {"seq": 15, "action": "deny", "proto": "tcp", "src": "10.0.40.0/24", "dst": "any", "port": 3389}
# все изменения стенда через API: метод, адрес, тело запроса, код ответа при верном ключе
CHANGES = [
    ("PATCH", "/api/links/7", {"enabled": False}, 200),
    ("POST", "/api/acl/DIST-1", ACL_LINE, 201),
    ("DELETE", "/api/acl/DIST-1/10", None, 204),
    ("PATCH", "/api/scenarios/ACL-07", {"enabled": False}, 200),
]
# те же изменения из форм веб-панели
FORMS = ["/links/3/toggle", "/acl/DIST-1/10/delete", "/scenarios/ACL-07/toggle"]


def client(repo, key=None, api_key=KEY):
    headers = {"X-API-Key": key} if key is not None else {}
    return TestClient(create_app(lambda: repo, now=lambda: NOW, api_key=api_key), headers=headers)


def snapshot(repo):
    """Всё, что могут поменять защищённые запросы: стенд и включённые сценарии."""
    return repo.stand(), {s.code: s.enabled for s in repo.scenarios()}


@pytest.mark.parametrize("method, url, body, ok", CHANGES)
def test_change_without_key_is_refused_with_401(repo, method, url, body, ok):
    before = snapshot(repo)
    r = client(repo).request(method, url, json=body)
    assert r.status_code == 401 and "X-API-Key" in r.json()["detail"]
    assert snapshot(repo) == before


@pytest.mark.parametrize("method, url, body, ok", CHANGES)
def test_change_with_wrong_key_is_refused_with_403(repo, method, url, body, ok):
    before = snapshot(repo)
    r = client(repo, key="stand-key-2025").request(method, url, json=body)
    assert r.status_code == 403 and r.json()["detail"] == "неверный ключ доступа"
    assert snapshot(repo) == before


@pytest.mark.parametrize("method, url, body, ok", CHANGES)
def test_change_with_valid_key_is_applied(repo, method, url, body, ok):
    before = snapshot(repo)
    r = client(repo, key=KEY).request(method, url, json=body)
    assert r.status_code == ok and snapshot(repo) != before


def test_invalid_data_is_not_validated_without_key(repo):
    """Без ключа запрос отклоняется раньше проверки данных: ошибки формата посторонним не показываются."""
    r = client(repo).post("/api/acl/DIST-1", json=dict(ACL_LINE, src="10.0.40.7/24"))
    assert r.status_code == 401
    assert client(repo, key=KEY).post("/api/acl/DIST-1", json=dict(ACL_LINE, src="10.0.40.7/24")).status_code == 422


def test_server_without_key_refuses_all_changes(repo):
    c = client(repo, key="", api_key="")
    for method, url, body, _ in CHANGES:
        r = c.request(method, url, json=body)
        assert r.status_code == 403 and "API_KEY" in r.json()["detail"], url


def test_reading_checks_and_runs_need_no_key(repo):
    c = client(repo)
    for url in ("/api/health", "/api/topology", "/api/acl/DIST-1", "/api/scenarios", "/api/devices/FW-1/config",
                "/", "/stand", "/acl", "/scenarios", "/failures"):
        assert c.get(url).status_code == 200, url
    r = c.post("/api/check", json={"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.10", "port": 443})
    assert r.status_code == 200 and r.json()["outcome"] == "DELIVERED"
    assert c.post("/api/runs").status_code == 201


@pytest.mark.parametrize("url", FORMS)
def test_panel_form_without_key_shows_page_with_reason(repo, url):
    before = snapshot(repo)
    r = client(repo).post(url, headers={"referer": "http://testserver/stand"}, follow_redirects=False)
    assert r.status_code == 401 and "Изменение не выполнено" in r.text and 'href="/stand"' in r.text
    assert snapshot(repo) == before


def test_key_field_in_panel(repo):
    c = client(repo)
    assert 'name="key"' in c.get("/acl").text                        # поле ввода ключа в шапке
    r = c.post("/key", data={"key": "stand-key-2025", "back": "/acl"}, follow_redirects=False)
    assert r.status_code == 403 and "неверный ключ доступа" in r.text and "set-cookie" not in r.headers
    r = c.post("/key", data={"key": KEY, "back": "/acl"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/acl"
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=strict" in r.headers["set-cookie"].lower()
    assert "ключ введён" in c.get("/acl").text and 'name="forget"' in c.get("/acl").text
    assert c.post("/acl/DIST-1/10/delete", follow_redirects=False).status_code == 303
    assert [e.seq for e in repo.acl("DIST-1")] == [20, 30]
    c.post("/key", data={"forget": "1", "back": "/stand"}, follow_redirects=False)
    assert c.post("/links/3/toggle", follow_redirects=False).status_code == 401
    assert all(x.enabled for x in repo.links())


def test_back_address_stays_inside_panel():
    assert local_path("/acl") == "/acl" and local_path("http://testserver/runs/1?status=FAIL") == "/runs/1"
    assert local_path("https://example.com/x") == "/x" and local_path("//example.com") == "/"
    assert local_path("/\\example.com") == "/" and local_path("acl") == "/" and local_path(None) == "/"


def test_key_check_rules():
    assert key_problem(KEY, KEY) is None
    assert key_problem(KEY, "")[0] == 401 and key_problem(KEY, None)[0] == 401
    assert key_problem(KEY, KEY + " ")[0] == 403 and key_problem(KEY, "ключ")[0] == 403
    assert key_problem("", KEY)[0] == 403


def test_server_takes_key_from_environment(monkeypatch):
    """Точка сборки app.server берёт ключ из переменной API_KEY. До базы запрос с неверным ключом не доходит."""
    import app.server

    monkeypatch.setenv("API_KEY", "  from-env  ")
    server = importlib.reload(app.server)
    assert server.settings.api_key == "from-env"
    r = TestClient(server.app).patch("/api/links/1", json={"enabled": False}, headers={"X-API-Key": "wrong"})
    assert r.status_code == 403
    monkeypatch.delenv("API_KEY")
    r = TestClient(importlib.reload(app.server).app).patch("/api/links/1", json={"enabled": False})
    assert r.status_code == 403 and "API_KEY" in r.json()["detail"]
