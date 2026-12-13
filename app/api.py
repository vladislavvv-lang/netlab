"""HTTP API и веб-панель стенда на FastAPI.

Хранилище создаётся фабрикой repo_factory на каждый запрос (своё соединение с базой) - в тестах
подставляется фабрика, которая возвращает InMemoryRepository.

Изменения стенда (строки ACL, линки, включение сценариев) - только с ключом доступа api_key: в API ключ
передаётся заголовком X-API-Key, в веб-панели его вводят в поле «Ключ доступа» (хранится в cookie).
Чтение, разовая проверка пакета и прогоны сценариев стенд не меняют и доступны без ключа.
"""
import hmac
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, Form, HTTPException, Request, Security
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from . import __version__, acl, config, diagram, reports, service, spof, validate
from .domain import EXPECT, KINDS, ROLES

HERE = Path(__file__).resolve().parent
OUTCOME_RU = {"DELIVERED": "Доставлен", "BLOCKED": "Заблокирован ACL", "UNREACHABLE": "Нет маршрута"}
STATUS_RU = {"PASS": "Пройден", "FAIL": "Провален", "ERROR": "Ошибка"}
KEY_HEADER = "X-API-Key"
KEY_COOKIE = "netlab_key"


class AccessDenied(Exception):
    """Попытка изменить стенд без ключа (401) или с неверным ключом (403)."""

    def __init__(self, status_code, detail):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def key_problem(expected, given):
    """Почему ключ не подходит: (код ответа, причина) или None, если подходит.
    Если на сервере ключ не задан, изменения запрещены всем: стенд не остаётся открытым по ошибке."""
    if not expected:
        return 403, "изменения отключены: на сервере не задан ключ доступа (переменная API_KEY)"
    if not given:
        return 401, f"нужен ключ доступа: заголовок {KEY_HEADER} или поле «Ключ доступа» в веб-панели"
    if not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
        return 403, "неверный ключ доступа"
    return None


def local_path(url, default="/"):
    """Путь внутри панели для возврата после ввода ключа: от адреса остаётся только путь, поэтому
    увести пользователя на другой сайт через поле back или заголовок Referer нельзя."""
    path = urlsplit(url or "").path
    return path if path.startswith("/") and not path.startswith("//") and "\\" not in path else default


class PacketIn(BaseModel):
    proto: str | None = None
    src: str | None = None
    dst: str | None = None
    port: int | str | None = None
    down_links: list[int] = []


class AclEntryIn(BaseModel):
    seq: int | str | None = None
    action: str | None = None
    proto: str | None = None
    src: str | None = None
    dst: str | None = None
    port: int | str | None = None
    remark: str | None = ""


class Switch(BaseModel):
    enabled: bool


def trace_json(trace):
    return {"outcome": trace.outcome, "path": list(trace.path), "src_device": trace.src_device,
            "dst_device": trace.dst_device, "reason": trace.reason,
            "acl": [{"device": d.device, "acl": d.acl_name, "action": d.action, "seq": d.seq, "entry": d.entry}
                    for d in trace.decisions]}


def create_app(repo_factory, tz_name="Europe/Kaliningrad", now=None, api_key=""):
    tz = ZoneInfo(tz_name)
    clock = now or (lambda: datetime.now(timezone.utc))
    app = FastAPI(title="Тестовый стенд сетевого оборудования", version=__version__)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    env = templates.env
    env.filters["local"] = lambda ts: ts.replace(tzinfo=timezone.utc).astimezone(tz).strftime("%d.%m.%Y %H:%M:%S")
    env.filters["outcome_ru"] = lambda s: OUTCOME_RU.get(s, s)
    env.filters["status_ru"] = lambda s: STATUS_RU.get(s, s)
    env.filters["kind_ru"] = lambda k: KINDS.get(k, k)
    env.filters["role_ru"] = lambda r: ROLES.get(r, r)
    env.filters["wild"] = acl._wild
    env.globals["expect_ru"] = lambda kind, value: EXPECT.get(kind, {}).get(value, value)

    @contextmanager
    def repo():
        r = repo_factory()
        try:
            yield r
        finally:
            close = getattr(getattr(r, "conn", None), "close", None)
            if close:
                close()

    def page(request, name, status_code=200, **ctx):
        ctx.setdefault("here", request.url.path)
        ctx["key_ok"] = key_problem(api_key, request.cookies.get(KEY_COOKIE)) is None
        return templates.TemplateResponse(request, name, {"active": name.split(".")[0], **ctx},
                                          status_code=status_code)

    def has_sql(r):
        return hasattr(r, "query")

    # ---------- ключ доступа ----------

    key_header = APIKeyHeader(name=KEY_HEADER, auto_error=False,
                              description="ключ доступа для изменений стенда (переменная окружения API_KEY)")

    def require_key(request: Request, key: str | None = Security(key_header)):
        """Зависимость маршрутов, меняющих стенд: ключ из заголовка (API) или из cookie (веб-панель)."""
        problem = key_problem(api_key, key or request.cookies.get(KEY_COOKIE))
        if problem:
            raise AccessDenied(*problem)

    changes = [Depends(require_key)]

    @app.exception_handler(AccessDenied)
    def access_denied(request: Request, exc: AccessDenied):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        back = local_path(request.headers.get("referer"))
        return page(request, "denied.html", status_code=exc.status_code, message=exc.detail, back=back,
                    here=back)

    @app.post("/key", include_in_schema=False)
    def enter_key(key: str = Form(""), forget: str = Form(""), back: str = Form("/")):
        """Поле «Ключ доступа» в шапке панели: верный ключ запоминается в cookie до закрытия браузера."""
        response = RedirectResponse(local_path(back), status_code=303)
        if forget:
            response.delete_cookie(KEY_COOKIE)
            return response
        problem = key_problem(api_key, key.strip())
        if problem:
            raise AccessDenied(*problem)
        response.set_cookie(KEY_COOKIE, key.strip(), httponly=True, samesite="strict")
        return response

    # ---------- API ----------

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return RedirectResponse("/static/favicon.svg")

    @app.get("/api/health")
    def health():
        with repo() as r:
            stand = r.stand()
            scenarios = len(r.scenarios())
        return {"status": "ok", "version": __version__, "devices": len(stand.devices), "scenarios": scenarios}

    @app.get("/api/topology")
    def api_topology():
        with repo() as r:
            stand = r.stand()
        return {"devices": [{"code": d.code, "name": d.name, "role": d.role, "model": d.model, "mgmt_ip": d.mgmt_ip,
                             "acl": d.acl_name} for d in sorted(stand.devices.values(), key=lambda d: d.code)],
                "links": [{"id": x.id, "a": x.a, "a_port": x.a_port, "b": x.b, "b_port": x.b_port, "enabled": x.enabled}
                          for x in stand.links],
                "networks": [{"cidr": n.cidr, "name": n.name, "vlan": n.vlan, "device": n.device}
                             for n in stand.networks]}

    @app.patch("/api/links/{link_id}", dependencies=changes)
    def api_link(link_id: int, body: Switch):
        with repo() as r:
            if not r.set_link_enabled(link_id, body.enabled):
                raise HTTPException(status_code=404, detail="линк не найден")
        return {"id": link_id, "enabled": body.enabled}

    @app.post("/api/check")
    def api_check(body: PacketIn):
        with repo() as r:
            trace, errors = service.check_traffic(body.model_dump(), r, body.down_links, source="api")
        if errors:
            raise HTTPException(status_code=422, detail=errors)
        return trace_json(trace)

    @app.get("/api/acl/{code}")
    def api_acl(code: str):
        with repo() as r:
            stand = r.stand()
        device = stand.devices.get(code.upper())
        if device is None or not device.acl_name:
            raise HTTPException(status_code=404, detail="на устройстве нет ACL")
        entries = stand.acls.get(device.code, ())
        return {"device": device.code, "acl": device.acl_name, "text": acl.render_acl(device.acl_name, entries),
                "problems": acl.lint(entries),
                "entries": [{"seq": e.seq, "action": e.action, "proto": e.proto, "src": e.src, "dst": e.dst,
                             "port": e.port, "remark": e.remark} for e in entries]}

    @app.post("/api/acl/{code}", status_code=201, dependencies=changes)
    def api_acl_add(code: str, body: AclEntryIn):
        entry, errors = validate.check_acl_entry(body.model_dump())
        if errors:
            raise HTTPException(status_code=422, detail=errors)
        with repo() as r:
            try:
                r.add_acl_entry(code.upper(), entry)
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc))
        return {"device": code.upper(), "seq": entry.seq}

    @app.delete("/api/acl/{code}/{seq}", status_code=204, dependencies=changes)
    def api_acl_delete(code: str, seq: int):
        with repo() as r:
            if not r.delete_acl_entry(code.upper(), seq):
                raise HTTPException(status_code=404, detail="строка не найдена")

    @app.get("/api/devices/{code}/config", response_class=PlainTextResponse)
    def api_config(code: str):
        with repo() as r:
            stand = r.stand()
        device = stand.devices.get(code.upper())
        if device is None:
            raise HTTPException(status_code=404, detail="устройство не найдено")
        return PlainTextResponse(config.render_config(device, stand),
                                 headers={"Content-Disposition": f'inline; filename="{device.code}.cfg"'})

    @app.get("/api/spof")
    def api_spof():
        """Отчёт «Единые точки отказа»: все одиночные отказы с потерянными парами, итог, парные отказы."""
        with repo() as r:
            stand = r.stand()
        return spof.build(stand)

    @app.get("/api/spof.txt", response_class=PlainTextResponse)
    def api_spof_text():
        """Тот же отчёт текстом - как выводит команда spof."""
        with repo() as r:
            stand = r.stand()
        return PlainTextResponse(spof.render_text(spof.build(stand)),
                                 headers={"Content-Disposition": 'inline; filename="spof.txt"'})

    @app.get("/api/scenarios")
    def api_scenarios(suite: str | None = None):
        with repo() as r:
            return [{"code": s.code, "name": s.name, "kind": s.kind, "device": s.device, "params": s.params,
                     "expect": s.expect, "suite": s.suite, "enabled": s.enabled} for s in r.scenarios(suite)]

    @app.patch("/api/scenarios/{code}", dependencies=changes)
    def api_scenario_switch(code: str, body: Switch):
        with repo() as r:
            if not r.set_scenario_enabled(code.upper(), body.enabled):
                raise HTTPException(status_code=404, detail="сценарий не найден")
        return {"code": code.upper(), "enabled": body.enabled}

    @app.post("/api/runs", status_code=201)
    def api_run(suite: str = "basic"):
        with repo() as r:
            run_id, _ = service.run_suite(r, suite, now=clock)
            return JSONResponse(jsonable_run(r.run(run_id)), status_code=201)

    @app.get("/api/runs/{run_id}")
    def api_run_get(run_id: int):
        with repo() as r:
            run = r.run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="прогон не найден")
        return jsonable_run(run)

    def jsonable_run(run):
        return {k: (v.replace(tzinfo=timezone.utc).isoformat() if isinstance(v, datetime) else v)
                for k, v in run.items()}

    # ---------- веб-панель ----------

    @app.get("/")
    def dashboard(request: Request):
        with repo() as r:
            stand = r.stand()
            runs = r.runs(5)
            totals = reports.traffic_totals(r) if has_sql(r) else {}
            devices = reports.device_summary(r) if has_sql(r) else []
        return page(request, "index.html", stand=stand, runs=runs, totals=totals, devices=devices,
                    spof=spof.build(stand)["spof"], svg=diagram.topology_svg(stand.devices, stand.links))

    @app.get("/stand")
    def stand_page(request: Request):
        with repo() as r:
            stand = r.stand()
        nets = {}
        for n in stand.networks:
            nets.setdefault(n.device, []).append(n)
        degree = {code: sum(code in (x.a, x.b) for x in stand.links) for code in stand.devices}
        return page(request, "stand.html", stand=stand, nets=nets, degree=degree,
                    devices=sorted(stand.devices.values(), key=lambda d: (diagram.ROW.get(d.role, 2), d.code)),
                    svg=diagram.topology_svg(stand.devices, stand.links))

    @app.post("/links/{link_id}/toggle", dependencies=changes)
    def toggle_link(link_id: int):
        with repo() as r:
            current = {x.id: x.enabled for x in r.links()}
            if link_id not in current:
                raise HTTPException(status_code=404, detail="линк не найден")
            r.set_link_enabled(link_id, not current[link_id])
        return RedirectResponse("/stand", status_code=303)

    def acl_page(request, error=None, form=None):
        with repo() as r:
            stand = r.stand()
            hits = {}
            if has_sql(r):
                hits = {(h["code"], h["seq"]): h["hits"] for h in reports.acl_hits(r)}
        devices = [d for d in sorted(stand.devices.values(), key=lambda d: d.code) if d.acl_name]
        lists = [{"device": d, "entries": stand.acls.get(d.code, ()), "problems": acl.lint(stand.acls.get(d.code, ())),
                  "text": acl.render_acl(d.acl_name, stand.acls.get(d.code, ()))} for d in devices]
        return page(request, "acl.html", lists=lists, hits=hits, has_hits=bool(hits), error=error,
                    form=form or {"action": "deny", "proto": "tcp"})

    @app.get("/acl")
    def acl_list(request: Request):
        return acl_page(request)

    @app.post("/acl/{code}/add", dependencies=changes)
    def acl_add(request: Request, code: str, seq: str = Form(""), action: str = Form(""), proto: str = Form(""),
                src: str = Form(""), dst: str = Form(""), port: str = Form(""), remark: str = Form("")):
        form = {"code": code, "seq": seq, "action": action, "proto": proto, "src": src, "dst": dst, "port": port,
                "remark": remark}
        entry, errors = validate.check_acl_entry(form)
        if not errors:
            with repo() as r:
                try:
                    r.add_acl_entry(code, entry)
                except ValueError as exc:
                    errors = [str(exc)]
        if errors:
            return acl_page(request, error={"code": code, "messages": errors}, form=form)
        return RedirectResponse(f"/acl#{code}", status_code=303)

    @app.post("/acl/{code}/{seq}/delete", dependencies=changes)
    def acl_delete(code: str, seq: int):
        with repo() as r:
            if not r.delete_acl_entry(code, seq):
                raise HTTPException(status_code=404, detail="строка не найдена")
        return RedirectResponse(f"/acl#{code}", status_code=303)

    @app.get("/scenarios")
    def scenarios_page(request: Request, suite: str | None = None):
        with repo() as r:
            items = r.scenarios()
        suites = sorted({s.suite for s in items})
        shown = [s for s in items if not suite or s.suite == suite]
        return page(request, "scenarios.html", items=shown, suites=suites, suite=suite or "")

    @app.post("/scenarios/{code}/toggle", dependencies=changes)
    def toggle_scenario(code: str):
        with repo() as r:
            current = {s.code: s.enabled for s in r.scenarios()}
            if code not in current:
                raise HTTPException(status_code=404, detail="сценарий не найден")
            r.set_scenario_enabled(code, not current[code])
        return RedirectResponse("/scenarios", status_code=303)

    @app.post("/runs")
    def start_run(suite: str = Form("basic")):
        with repo() as r:
            run_id, _ = service.run_suite(r, suite, now=clock)
        return RedirectResponse(f"/runs/{run_id}", status_code=303)

    @app.get("/runs")
    def runs_page(request: Request):
        with repo() as r:
            items = r.runs(50)
        return page(request, "runs.html", items=items)

    @app.get("/runs/{run_id}")
    def run_page(request: Request, run_id: int, status: str | None = None):
        with repo() as r:
            run = r.run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="прогон не найден")
        results = [x for x in run["results"] if not status or x["status"] == status]
        return page(request, "run.html", run=run, results=results, status=status or "")

    def check_page(request, form, trace=None, errors=None):
        with repo() as r:
            stand = r.stand()
        down = [(x.a, x.b) for x in stand.links if x.id in form["down_links"]]
        svg = diagram.topology_svg(stand.devices, stand.links, trace.path if trace else (), down)
        return page(request, "check.html", stand=stand, form=form, trace=trace, errors=errors, svg=svg)

    @app.get("/check")
    def check_form(request: Request):
        return check_page(request, {"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.10", "port": "443",
                                    "down_links": []})

    @app.post("/check")
    async def check_submit(request: Request):
        data = await request.form()
        form = {"proto": data.get("proto", ""), "src": data.get("src", ""), "dst": data.get("dst", ""),
                "port": data.get("port", ""),
                "down_links": [int(x) for x in data.getlist("down_links") if str(x).isdigit()]}
        with repo() as r:
            trace, errors = service.check_traffic(form, r, form["down_links"], source="web")
        return check_page(request, form, trace, errors)

    @app.get("/failures")
    def failures_page(request: Request):
        with repo() as r:
            stand = r.stand()
        return page(request, "failures.html", report=spof.build(stand), kind_ru=spof.KIND_RU)

    @app.get("/config/{code}")
    def config_page(request: Request, code: str):
        with repo() as r:
            stand = r.stand()
        device = stand.devices.get(code.upper())
        if device is None:
            raise HTTPException(status_code=404, detail="устройство не найдено")
        text = config.render_config(device, stand)
        problems = config.check_config(text, device, stand.acls.get(device.code, ()))
        return page(request, "config.html", device=device, text=text, problems=problems,
                    devices=sorted(stand.devices), active_code=device.code)

    @app.get("/traffic")
    def traffic_page(request: Request, outcome: str | None = None):
        with repo() as r:
            rows = reports.flows(r, outcome or None, limit=100)
            totals = reports.traffic_totals(r)
            services = reports.traffic_by_service(r)
        return page(request, "traffic.html", rows=rows, totals=totals, services=services, outcome=outcome or "")

    @app.get("/rejected")
    def rejected_page(request: Request):
        with repo() as r:
            rows = reports.rejected(r)
        return page(request, "rejected.html", rows=rows)

    return app
