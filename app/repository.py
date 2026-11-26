"""Хранилище стенда. Сервис знает только интерфейс (Protocol), а не конкретную базу:
InMemoryRepository - для тестов, MssqlRepository - Microsoft SQL Server (запросы только с параметрами %s)."""
import json
from dataclasses import replace
from datetime import datetime, timezone
from typing import Protocol

from .domain import AclEntry, Device, Link, Network, Scenario, Stand


def to_utc_naive(ts: datetime) -> datetime:
    """В базе время хранится в UTC без пояса (DATETIME2)."""
    return ts.astimezone(timezone.utc).replace(tzinfo=None)


def outcome_row(o):
    return {"code": o.code, "status": o.status, "expect": o.expect, "got": o.got, "details": list(o.details),
            "kind": o.kind, "device": o.device}


class Repository(Protocol):
    def stand(self) -> Stand: ...

    def links(self) -> list: ...

    def set_link_enabled(self, link_id: int, enabled: bool) -> bool: ...

    def acl(self, device_code: str) -> list: ...

    def add_acl_entry(self, device_code: str, entry: AclEntry) -> None: ...

    def delete_acl_entry(self, device_code: str, seq: int) -> bool: ...

    def scenarios(self, suite=None, enabled_only=False) -> list: ...

    def upsert_scenario(self, sc: Scenario) -> bool: ...

    def set_scenario_enabled(self, code: str, enabled: bool) -> bool: ...

    def save_run(self, suite: str, started: datetime, finished: datetime, outcomes: list) -> int: ...

    def runs(self, limit=20) -> list: ...

    def run(self, run_id: int): ...

    def save_flows(self, flows: list) -> None: ...

    def save_rejected(self, source: str, raw: str, reason: str) -> None: ...

    def upsert_device(self, device: Device) -> bool: ...


class InMemoryRepository:
    """Для тестов и для проверки логики без базы."""

    def __init__(self, stand: Stand, scenarios=()):
        self.devices = dict(stand.devices)
        self._links = [replace(x, id=x.id or i) for i, x in enumerate(stand.links, 1)]
        self.networks = list(stand.networks)
        self.acls = {k: list(v) for k, v in stand.acls.items()}
        self._scenarios = {s.code: s for s in scenarios}
        self._runs = []
        self.flows = []
        self.rejected = []

    def stand(self):
        return Stand(dict(self.devices), tuple(self._links), tuple(self.networks),
                     {k: tuple(sorted(v, key=lambda e: e.seq)) for k, v in self.acls.items()})

    def links(self):
        return list(self._links)

    def set_link_enabled(self, link_id, enabled):
        for i, x in enumerate(self._links):
            if x.id == link_id:
                self._links[i] = replace(x, enabled=enabled)
                return True
        return False

    def acl(self, device_code):
        return sorted(self.acls.get(device_code, []), key=lambda e: e.seq)

    def add_acl_entry(self, device_code, entry):
        device = self.devices.get(device_code)
        if device is None or not device.acl_name:
            raise ValueError(f"на устройстве {device_code} нет ACL")
        if any(e.seq == entry.seq for e in self.acls.get(device_code, [])):
            raise ValueError(f"строка {entry.seq} уже есть в {device.acl_name}")
        self.acls.setdefault(device_code, []).append(entry)

    def delete_acl_entry(self, device_code, seq):
        before = len(self.acls.get(device_code, []))
        self.acls[device_code] = [e for e in self.acls.get(device_code, []) if e.seq != seq]
        return len(self.acls[device_code]) < before

    def scenarios(self, suite=None, enabled_only=False):
        return [s for s in self._scenarios.values()
                if (suite is None or s.suite == suite) and (s.enabled or not enabled_only)]

    def upsert_scenario(self, sc):
        is_new = sc.code not in self._scenarios
        self._scenarios[sc.code] = sc
        return is_new

    def set_scenario_enabled(self, code, enabled):
        if code not in self._scenarios:
            return False
        self._scenarios[code] = replace(self._scenarios[code], enabled=enabled)
        return True

    def save_run(self, suite, started, finished, outcomes):
        run_id = len(self._runs) + 1
        counts = {k: sum(o.status == k for o in outcomes) for k in ("PASS", "FAIL", "ERROR")}
        names = {s.code: s.name for s in self._scenarios.values()}
        self._runs.append({"id": run_id, "suite": suite, "started_at": to_utc_naive(started),
                           "finished_at": to_utc_naive(finished), "total": len(outcomes), "passed": counts["PASS"],
                           "failed": counts["FAIL"], "errors": counts["ERROR"],
                           "results": [dict(outcome_row(o), name=names.get(o.code, "")) for o in outcomes]})
        return run_id

    def runs(self, limit=20):
        return [{k: v for k, v in r.items() if k != "results"} for r in reversed(self._runs)][:limit]

    def run(self, run_id):
        return next((r for r in self._runs if r["id"] == run_id), None)

    def save_flows(self, flows):
        self.flows.extend(flows)

    def save_rejected(self, source, raw, reason):
        self.rejected.append((source, raw, reason))

    def upsert_device(self, device):
        old = self.devices.get(device.code)
        self.devices[device.code] = replace(device, acl_name=old.acl_name if old else None)
        return old is None


class MssqlRepository:
    """SQL Server. Соединение приходит снаружи; значения - только через параметры %s."""

    def __init__(self, conn):
        self.conn = conn

    def _cur(self):
        return self.conn.cursor()

    def query(self, sql, params=()):
        cur = self.conn.cursor(as_dict=True)
        cur.execute(sql, params)
        return cur.fetchall()

    # ---------- стенд ----------

    def stand(self):
        devices = {r["code"]: Device(r["code"], r["name"], r["role"], r["model"], r["mgmt_ip"] or "",
                                     r["inventory"] or "", r["acl_name"])
                   for r in self.query("SELECT code, name, role, model, mgmt_ip, inventory, acl_name FROM dbo.device")}
        networks = tuple(Network(r["cidr"], r["code"], r["name"], r["vlan"]) for r in self.query(
            "SELECT n.cidr, n.name, n.vlan, d.code FROM dbo.network n JOIN dbo.device d ON d.id = n.device_id "
            "ORDER BY n.id"))
        acls = {}
        for r in self.query("SELECT d.code, e.seq, e.action, e.proto, e.src, e.dst, e.port, e.remark "
                            "FROM dbo.acl_entry e JOIN dbo.device d ON d.id = e.device_id ORDER BY d.code, e.seq"):
            acls.setdefault(r["code"], []).append(AclEntry(r["action"], r["proto"], r["src"], r["dst"], r["port"],
                                                           r["seq"], r["remark"]))
        return Stand(devices, tuple(self.links()), networks, {k: tuple(v) for k, v in acls.items()})

    def links(self):
        return [Link(r["a"], r["b"], r["a_port"], r["b_port"], bool(r["enabled"]), r["id"]) for r in self.query(
            "SELECT l.id, a.code AS a, l.a_port, b.code AS b, l.b_port, l.enabled FROM dbo.link l "
            "JOIN dbo.device a ON a.id = l.a_id JOIN dbo.device b ON b.id = l.b_id ORDER BY l.id")]

    def set_link_enabled(self, link_id, enabled):
        cur = self._cur()
        cur.execute("UPDATE dbo.link SET enabled = %s WHERE id = %s", (enabled, link_id))
        return cur.rowcount == 1

    def acl(self, device_code):
        return list(self.stand().acls.get(device_code, ()))

    def add_acl_entry(self, device_code, entry):
        rows = self.query("SELECT id, acl_name FROM dbo.device WHERE code = %s", (device_code,))
        if not rows or not rows[0]["acl_name"]:
            raise ValueError(f"на устройстве {device_code} нет ACL")
        if self.query("SELECT 1 AS x FROM dbo.acl_entry WHERE device_id = %s AND seq = %s", (rows[0]["id"], entry.seq)):
            raise ValueError(f"строка {entry.seq} уже есть в {rows[0]['acl_name']}")
        self._cur().execute(
            "INSERT INTO dbo.acl_entry (device_id, seq, action, proto, src, dst, port, remark) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (rows[0]["id"], entry.seq, entry.action, entry.proto, entry.src, entry.dst, entry.port, entry.remark))

    def delete_acl_entry(self, device_code, seq):
        cur = self._cur()
        cur.execute("DELETE e FROM dbo.acl_entry e JOIN dbo.device d ON d.id = e.device_id "
                    "WHERE d.code = %s AND e.seq = %s", (device_code, seq))
        return cur.rowcount == 1

    # ---------- сценарии и прогоны ----------

    def scenarios(self, suite=None, enabled_only=False):
        where, params = [], []
        if suite:
            where.append("suite = %s")
            params.append(suite)
        if enabled_only:
            where.append("enabled = 1")
        sql = ("SELECT code, name, kind, device_code, params, expect, suite, enabled FROM dbo.scenario "
               + ("WHERE " + " AND ".join(where) + " " if where else "") + "ORDER BY id")
        return [Scenario(r["code"], r["name"], r["kind"], r["device_code"], json.loads(r["params"]), r["expect"],
                         r["suite"], bool(r["enabled"])) for r in self.query(sql, tuple(params))]

    def upsert_scenario(self, sc):
        cur = self._cur()
        params = json.dumps(sc.params, ensure_ascii=False)
        cur.execute("UPDATE dbo.scenario SET suite = %s, name = %s, kind = %s, device_code = %s, params = %s, "
                    "expect = %s WHERE code = %s", (sc.suite, sc.name, sc.kind, sc.device, params, sc.expect, sc.code))
        if cur.rowcount:
            return False
        cur.execute("INSERT INTO dbo.scenario (code, suite, name, kind, device_code, params, expect, enabled) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (sc.code, sc.suite, sc.name, sc.kind, sc.device, params, sc.expect, sc.enabled))
        return True

    def set_scenario_enabled(self, code, enabled):
        cur = self._cur()
        cur.execute("UPDATE dbo.scenario SET enabled = %s WHERE code = %s", (enabled, code))
        return cur.rowcount == 1

    def save_run(self, suite, started, finished, outcomes):
        """Прогон и его результаты записываются одной транзакцией: либо всё, либо ничего."""
        counts = {k: sum(o.status == k for o in outcomes) for k in ("PASS", "FAIL", "ERROR")}
        self.conn.autocommit(False)
        try:
            cur = self._cur()
            cur.execute("INSERT INTO dbo.run (suite, started_at, finished_at, total, passed, failed, errors) "
                        "OUTPUT INSERTED.id VALUES (%s, %s, %s, %s, %s, %s, %s)",
                        (suite, to_utc_naive(started), to_utc_naive(finished), len(outcomes), counts["PASS"],
                         counts["FAIL"], counts["ERROR"]))
            run_id = cur.fetchone()[0]
            for o in outcomes:
                cur.execute("INSERT INTO dbo.run_result (run_id, scenario_id, status, expect, got, details) "
                            "SELECT %s, id, %s, %s, %s, %s FROM dbo.scenario WHERE code = %s",
                            (run_id, o.status, o.expect, o.got[:60], json.dumps(list(o.details), ensure_ascii=False),
                             o.code))
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise
        finally:
            self.conn.autocommit(True)
        return run_id

    def runs(self, limit=20):
        return self.query("SELECT TOP (%s) id, suite, started_at, finished_at, total, passed, failed, errors "
                          "FROM dbo.run ORDER BY id DESC", (limit,))

    def run(self, run_id):
        rows = self.query("SELECT id, suite, started_at, finished_at, total, passed, failed, errors FROM dbo.run "
                          "WHERE id = %s", (run_id,))
        if not rows:
            return None
        run = rows[0]
        run["results"] = [
            {"code": r["code"], "name": r["name"], "kind": r["kind"], "device": r["device_code"], "status": r["status"],
             "expect": r["expect"], "got": r["got"], "details": json.loads(r["details"])}
            for r in self.query("SELECT s.code, s.name, s.kind, s.device_code, rr.status, rr.expect, rr.got, "
                                "rr.details FROM dbo.run_result rr JOIN dbo.scenario s ON s.id = rr.scenario_id "
                                "WHERE rr.run_id = %s ORDER BY s.id", (run_id,))]
        return run

    # ---------- трафик, ошибки данных, справочник ----------

    def save_flows(self, flows):
        cur = self._cur()
        ids = {r["code"]: r["id"] for r in self.query("SELECT id, code FROM dbo.device")}
        for f in flows:
            cur.execute("INSERT INTO dbo.flow (ts_utc, src_ip, dst_ip, proto, port, outcome, acl_device_id, acl_seq, "
                        "hops, down) OUTPUT INSERTED.id VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (to_utc_naive(f["ts"]), f["src"], f["dst"], f["proto"], f["port"], f["outcome"],
                         ids.get(f["acl_device"]), f["acl_seq"], f["hops"], f["down"][:200]))
            flow_id = cur.fetchone()[0]
            for device, seq in f["hits"]:
                cur.execute("INSERT INTO dbo.flow_hit (flow_id, device_id, seq) VALUES (%s, %s, %s)",
                            (flow_id, ids[device], seq))

    def save_rejected(self, source, raw, reason):
        self._cur().execute("INSERT INTO dbo.rejected_input (source, raw, reason) VALUES (%s, %s, %s)",
                            (source, raw[:4000], reason[:500]))

    def upsert_device(self, device):
        cur = self._cur()
        cur.execute("UPDATE dbo.device SET name = %s, role = %s, model = %s, mgmt_ip = %s, inventory = %s, "
                    "updated_at = SYSUTCDATETIME() WHERE code = %s",
                    (device.name, device.role, device.model, device.mgmt_ip, device.inventory, device.code))
        if cur.rowcount:
            return False
        cur.execute("INSERT INTO dbo.device (code, name, role, model, mgmt_ip, inventory) "
                    "VALUES (%s, %s, %s, %s, %s, %s)",
                    (device.code, device.name, device.role, device.model, device.mgmt_ip, device.inventory))
        return True


def connect_mssql(settings, database=None):
    """Импорт драйвера внутри функции: код, которому база не нужна (тесты), его и не требует."""
    import pymssql

    return pymssql.connect(
        server=settings.db_host, port=settings.db_port, user=settings.db_user,
        password=settings.db_password, database=database or settings.db_name, autocommit=True,
    )
