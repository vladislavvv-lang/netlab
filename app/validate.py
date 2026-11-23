"""Проверка входных данных. Чистые функции: на входе словарь, на выходе объект или список ошибок.

Проверяется формат, а не смысл: «адрес не IPv4» - ошибка данных, а «пакет запрещён ACL» - результат стенда.
"""
import ipaddress
import re

from .domain import EXPECT, KINDS, PROTOCOLS, ROLES, AclEntry, Device, Packet, Scenario

CODE = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,19}$")
ROLE_BY_TITLE = {title: code for code, title in ROLES.items()}


def _text(raw, key):
    value = raw.get(key)
    return "" if value is None else str(value).strip()


def parse_ip(value, what):
    """IPv4-адрес в виде строки; возвращает (адрес, ошибка)."""
    text = (value or "").strip() if isinstance(value, str) else ("" if value is None else str(value))
    if not text:
        return None, f"{what}: не указан"
    try:
        return str(ipaddress.IPv4Address(text)), None
    except ValueError:
        return None, f"{what}: «{text}» – не IPv4-адрес"


def parse_cidr(value, what):
    """Сеть в виде 10.0.10.0/24, слово any или одиночный адрес (= /32)."""
    text = ("" if value is None else str(value)).strip().lower()
    if text == "any":
        return "0.0.0.0/0", None
    if not text:
        return None, f"{what}: не указана"
    try:
        return str(ipaddress.IPv4Network(text if "/" in text else text + "/32", strict=True)), None
    except ValueError:
        return None, f"{what}: «{text}» – не сеть IPv4 (адрес хоста вместо адреса сети?)"


def parse_port(value, proto):
    """Порт 1-65535 для tcp/udp; для ip и icmp порт не указывается (0)."""
    text = "" if value is None else str(value).strip()
    if proto in ("ip", "icmp"):
        if text not in ("", "0"):
            return None, f"порт: для протокола {proto} порт не указывается"
        return 0, None
    if not text:
        return None, f"порт: для {proto} нужен номер порта"
    if not text.isdigit():
        return None, f"порт: «{text}» – не число"
    port = int(text)
    if not 1 <= port <= 65535:
        return None, f"порт: {port} вне диапазона 1–65535"
    return port, None


def parse_proto(value):
    text = ("" if value is None else str(value)).strip().lower()
    if text not in PROTOCOLS:
        return None, f"протокол: «{text}» не из списка {', '.join(PROTOCOLS)}"
    return text, None


def check_packet(raw):
    """Пакет для проверки: протокол, адрес источника и назначения, порт."""
    errors = []
    proto, e = parse_proto(raw.get("proto"))
    errors += [e] if e else []
    src, e = parse_ip(raw.get("src"), "источник")
    errors += [e] if e else []
    dst, e = parse_ip(raw.get("dst"), "назначение")
    errors += [e] if e else []
    port = 0
    if proto:
        port, e = parse_port(raw.get("port"), proto)
        errors += [e] if e else []
    if errors:
        return None, errors
    return Packet(proto, src, dst, port), []


def check_acl_entry(raw):
    """Строка ACL из формы или API."""
    errors = []
    seq_text = _text(raw, "seq")
    seq = int(seq_text) if seq_text.isdigit() else None
    if seq is None or not 1 <= seq <= 9999:
        errors.append(f"номер строки: «{seq_text}» – нужно число от 1 до 9999")
    action = _text(raw, "action").lower()
    if action not in ("permit", "deny"):
        errors.append(f"действие: «{action}» – нужно permit или deny")
    proto, e = parse_proto(raw.get("proto"))
    errors += [e] if e else []
    src, e = parse_cidr(raw.get("src"), "источник")
    errors += [e] if e else []
    dst, e = parse_cidr(raw.get("dst"), "назначение")
    errors += [e] if e else []
    port = 0
    if proto:
        text = _text(raw, "port")
        if proto in ("tcp", "udp") and text in ("", "0"):
            port = 0                                    # в ACL порт можно не указывать - любой
        else:
            port, e = parse_port(text, proto)
            errors += [e] if e else []
    remark = _text(raw, "remark")
    if len(remark) > 100:
        errors.append("комментарий: не длиннее 100 символов")
    if errors:
        return None, errors
    return AclEntry(action, proto, src, dst, port, seq, remark), []


def _down_items(value, errors):
    """Отказы в сценарии: ["CORE-1"] - устройство, [["DIST-1", "DIST-2"]] - линк между устройствами."""
    if value in (None, ""):
        return ()
    if not isinstance(value, list):
        errors.append("down: нужен список устройств и линков")
        return ()
    items = []
    for item in value:
        if isinstance(item, str) and CODE.match(item.strip().upper()):
            items.append(item.strip().upper())
        elif (isinstance(item, list) and len(item) == 2 and all(isinstance(x, str) for x in item)
              and all(CODE.match(x.strip().upper()) for x in item)
              and item[0].strip().upper() != item[1].strip().upper()):
            items.append([x.strip().upper() for x in item])
        else:
            errors.append(f"down: «{item}» – нужен код устройства или пара кодов (линк)")
    return items


def check_scenario(raw):
    """Сценарий из файла набора или из API: код, название, вид, устройство, параметры, ожидание."""
    errors = []
    code = _text(raw, "code").upper()
    if not CODE.match(code):
        errors.append(f"код: «{code}» – латиница, цифры и дефис, до 20 символов")
    name = _text(raw, "name")
    if not 1 <= len(name) <= 150:
        errors.append("название: от 1 до 150 символов")
    kind = _text(raw, "kind").lower()
    if kind not in KINDS:
        errors.append(f"вид: «{kind}» не из списка {', '.join(KINDS)}")
    device = _text(raw, "device").upper()
    if not CODE.match(device):
        errors.append(f"устройство: «{device}» – не код устройства")
    expect = _text(raw, "expect")
    expect = expect.upper() if kind == "path" else expect.lower()
    if kind in KINDS and expect not in EXPECT[kind]:
        errors.append(f"ожидание: «{expect}» – для вида {kind} допустимо {', '.join(EXPECT[kind])}")
    params = {}
    if kind in ("acl", "path"):
        packet, errs = check_packet(raw)
        errors += errs
        if packet:
            params = {"proto": packet.proto, "src": packet.src, "dst": packet.dst, "port": packet.port}
    if kind in ("path", "failover"):
        params["down"] = _down_items(raw.get("down"), errors)
    if kind == "failover":
        for key in ("src", "dst"):
            value = _text(raw, key).upper()
            if not CODE.match(value):
                errors.append(f"{key}: «{value}» – нужен код устройства")
            params[key] = value
        via = _text(raw, "via").upper()
        if via:
            params["via"] = via
    if kind == "config":
        for key in ("must", "forbid"):
            value = raw.get(key) or []
            if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
                errors.append(f"{key}: нужен список строк конфигурации")
                value = []
            params[key] = [x.strip() for x in value]
    if errors:
        return None, errors
    return Scenario(code, name, kind, device, params, expect, _text(raw, "suite") or "basic",
                    raw.get("enabled", True) is not False), []


def check_device_row(row):
    """Строка справочника оборудования из 1С (ключи - заголовки CSV)."""
    errors = []
    code = _text(row, "Код").upper()
    if not CODE.match(code):
        errors.append(f"код: «{code}» – латиница, цифры и дефис, до 20 символов")
    name = _text(row, "Наименование")
    if not 1 <= len(name) <= 100:
        errors.append("наименование: от 1 до 100 символов")
    role_title = _text(row, "Роль").lower()
    role = ROLE_BY_TITLE.get(role_title)
    if not role:
        errors.append(f"роль: «{role_title}» не из списка: {', '.join(ROLE_BY_TITLE)}")
    model = _text(row, "Модель")
    if len(model) > 60:
        errors.append("модель: не длиннее 60 символов")
    ip, e = parse_ip(row.get("IPУправления"), "IP управления")
    errors += [e] if e else []
    inventory = _text(row, "ИнвентарныйНомер")
    if len(inventory) > 20:
        errors.append("инвентарный номер: не длиннее 20 символов")
    if errors:
        return None, errors
    return Device(code, name, role, model, ip, inventory), []
