"""Движок сценариев стенда. Сценарии описаны данными (вид, параметры, ожидание), движок проверяет их на
текущем состоянии стенда и возвращает PASS / FAIL / ERROR с подробностями. Все функции чистые.

Как в заготовке преподавателя (run_scenarios): сценарий -> фактический результат -> сравнение с ожиданием.
"""
from . import acl as aclmod
from . import config, topology
from .domain import (BLOCKED, DELIVERED, ERROR, FAIL, PASS, PERMIT, UNREACHABLE, AclDecision, Outcome, Packet, Trace,
                     UnknownDevice)


def _down_title(down):
    return ", ".join(x if isinstance(x, str) else f"{x[0]} – {x[1]}" for x in down)


def check_path(stand, packet, down=()):
    """Пакет проходит по кратчайшему пути от устройства источника до устройства назначения. На каждом
    устройстве пути, где применён ACL, ACL проверяет пакет. Итог: доставлен, заблокирован или нет маршрута."""
    src_net, dst_net = stand.device_of(packet.src), stand.device_of(packet.dst)
    if src_net is None or dst_net is None:
        missing = packet.src if src_net is None else packet.dst
        return Trace(UNREACHABLE, reason=f"адрес {missing} не принадлежит ни одной сети стенда")
    src, dst = src_net.device, dst_net.device
    path = topology.shortest_path(stand.up_links(), src, dst, down)
    if path is None:
        why = f"нет пути {src} → {dst}" + (f" при отказе: {_down_title(down)}" if down else "")
        return Trace(UNREACHABLE, src_device=src, dst_device=dst, reason=why)
    decisions = []
    for code in path:
        device = stand.devices.get(code)
        if device is None or not device.acl_name:
            continue
        action, entry = aclmod.first_match(stand.acls.get(code, ()), packet.proto, packet.src, packet.dst, packet.port)
        seq = None
        if entry is not None:
            seq = next(s for s, e in aclmod.numbered(stand.acls.get(code, ())) if e is entry)
        decisions.append(AclDecision(code, device.acl_name, action, seq,
                                     aclmod.entry_text(entry) if entry else "неявный deny"))
        if action != PERMIT:
            return Trace(BLOCKED, tuple(path), tuple(decisions), src, dst,
                         f"{device.acl_name} на {code}: " + (f"строка {seq}" if seq else "неявный deny"))
    return Trace(DELIVERED, tuple(path), tuple(decisions), src, dst)


def describe(trace):
    """Подробности для отчёта: путь и решения ACL."""
    lines = []
    if trace.path:
        lines.append("путь: " + " → ".join(trace.path))
    for d in trace.decisions:
        where = f"строка {d.seq}" if d.seq else "неявный deny"
        lines.append(f"{d.acl_name} на {d.device}: {d.action} ({where}: {d.entry})" if d.seq
                     else f"{d.acl_name} на {d.device}: deny (неявный deny в конце списка)")
    if trace.reason and trace.outcome == UNREACHABLE:
        lines.append(trace.reason)
    return lines


def _require(stand, *codes):
    for code in codes:
        if code not in stand.devices:
            raise UnknownDevice(code)


def _packet(params):
    return Packet(params["proto"], params["src"], params["dst"], params.get("port", 0))


def evaluate(sc, stand):
    """Фактический результат сценария: (got, details)."""
    p = sc.params
    _require(stand, sc.device)
    if sc.kind == "acl":
        device = stand.devices[sc.device]
        if not device.acl_name:
            raise ValueError(f"на устройстве {sc.device} нет ACL")
        acl = stand.acls.get(sc.device, ())
        action, entry = aclmod.first_match(acl, p["proto"], p["src"], p["dst"], p.get("port", 0))
        if entry is None:
            return action, [f"{device.acl_name}: неявный deny в конце списка"]
        seq = next(s for s, e in aclmod.numbered(acl) if e is entry)
        return action, [f"{device.acl_name}: строка {seq} «{aclmod.entry_text(entry)}»"]
    if sc.kind == "path":
        down = [tuple(x) if isinstance(x, list) else x for x in p.get("down", ())]
        for x in down:
            _require(stand, *([x] if isinstance(x, str) else x))
        trace = check_path(stand, _packet(p), down)
        return trace.outcome, describe(trace)
    if sc.kind == "failover":
        down = [tuple(x) if isinstance(x, list) else x for x in p.get("down", ())]
        _require(stand, p["src"], p["dst"], *[c for x in down for c in ([x] if isinstance(x, str) else x)])
        path = topology.shortest_path(stand.up_links(), p["src"], p["dst"], down)
        if path is None:
            return "unreachable", [f"нет пути {p['src']} → {p['dst']} при отказе: {_down_title(down)}"]
        details = ["путь: " + " → ".join(path)]
        if p.get("via") and p["via"] not in path:
            miss = f"путь не проходит через {p['via']}, как требует сценарий"
            return f"reachable, не через {p['via']}", details + [miss]
        return "reachable", details
    if sc.kind == "config":
        device = stand.devices[sc.device]
        text = config.render_config(device, stand)
        problems = config.check_config(text, device, stand.acls.get(sc.device, ()), p.get("must", ()),
                                       p.get("forbid", ()))
        return ("compliant", ["замечаний нет"]) if not problems else (f"замечаний: {len(problems)}", problems)
    raise ValueError(f"неизвестный вид сценария {sc.kind}")


def run_scenario(sc, stand):
    try:
        got, details = evaluate(sc, stand)
    except UnknownDevice as exc:
        return Outcome(sc.code, ERROR, sc.expect, "ошибка", (f"устройства {exc} нет на стенде",), sc.kind, sc.device)
    except ValueError as exc:
        return Outcome(sc.code, ERROR, sc.expect, "ошибка", (str(exc),), sc.kind, sc.device)
    status = PASS if got == sc.expect else FAIL
    return Outcome(sc.code, status, sc.expect, got, tuple(details), sc.kind, sc.device)


def run_scenarios(scenarios, stand):
    """Прогон набора: итог по каждому сценарию в порядке набора."""
    return [run_scenario(sc, stand) for sc in scenarios]


def summary(outcomes):
    total = len(outcomes)
    passed = sum(o.status == PASS for o in outcomes)
    failed = sum(o.status == FAIL for o in outcomes)
    return {"total": total, "passed": passed, "failed": failed, "errors": total - passed - failed}
