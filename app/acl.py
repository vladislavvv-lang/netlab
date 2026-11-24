"""Списки доступа (ACL). Функции acl_decision, render_acl и _wild - из заготовки преподавателя (t03_netlab).

Правила как в реальном оборудовании: строки просматриваются сверху вниз, срабатывает первая совпавшая,
в конце списка - неявный deny.
"""
import ipaddress

from .domain import DENY


def _net(cidr):
    return ipaddress.ip_network(cidr)


def matches(e, proto, src_ip, dst_ip, port=0):
    """Совпадает ли пакет со строкой ACL."""
    if e.proto not in ("ip", proto):
        return False
    if ipaddress.ip_address(src_ip) not in _net(e.src):
        return False
    if ipaddress.ip_address(dst_ip) not in _net(e.dst):
        return False
    if e.port and e.port != port:
        return False
    return True


def first_match(acl, proto, src_ip, dst_ip, port=0):
    """Первая совпавшая строка: (действие, строка) или (deny, None) - неявный deny."""
    for e in acl:
        if matches(e, proto, src_ip, dst_ip, port):
            return e.action, e
    return DENY, None


def acl_decision(acl, proto, src_ip, dst_ip, port=0):
    """Первое совпавшее правило; в конце неявный deny, как в реальном оборудовании."""
    return first_match(acl, proto, src_ip, dst_ip, port)[0]


def numbered(acl):
    """Номера строк: свой seq или 10, 20, 30 ... по порядку (как в заготовке)."""
    return [(e.seq or n * 10, e) for n, e in enumerate(acl, 1)]


def entry_text(e):
    port = " eq %s" % e.port if e.port else ""
    return "%s %s %s %s%s" % (e.action, e.proto, _wild(e.src), _wild(e.dst), port)


def render_acl(name, acl):
    """Генерация текста конфигурации из данных (в духе Cisco IOS / Eltex)."""
    lines = ["ip access-list extended %s" % name]
    for seq, e in numbered(acl):
        if e.remark:
            lines.append(" remark %s" % e.remark)
        lines.append(" %s %s" % (seq, entry_text(e)))
    return "\n".join(lines)


def _wild(cidr):
    net = ipaddress.ip_network(cidr)
    if net.prefixlen == 0:
        return "any"
    if net.prefixlen == 32:
        return "host %s" % net.network_address
    return "%s %s" % (net.network_address, net.hostmask)


def covers(first, later):
    """Строка first совпадает со всеми пакетами, с которыми совпадает later."""
    return (first.proto in ("ip", later.proto)
            and _net(later.src).subnet_of(_net(first.src))
            and _net(later.dst).subnet_of(_net(first.dst))
            and (first.port == 0 or first.port == later.port))


def lint(acl):
    """Замечания к ACL: строки, которые никогда не сработают, потому что их перекрывает строка выше.
    Если у перекрывающей строки другое действие - это ошибка (конфликт), если то же - лишняя строка."""
    rows = numbered(acl)
    problems = []
    for j, (seq_j, later) in enumerate(rows):
        for seq_i, first in rows[:j]:
            if covers(first, later):
                if first.action != later.action:
                    problems.append(f"строка {seq_j} «{entry_text(later)}» никогда не сработает: её перекрывает "
                                    f"строка {seq_i} «{entry_text(first)}» с противоположным действием")
                else:
                    problems.append(f"строка {seq_j} лишняя: её полностью перекрывает строка {seq_i}")
                break
    return problems
