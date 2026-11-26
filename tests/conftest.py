import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import validate
from app.domain import AclEntry, Device, Link, Network, Stand
from app.repository import InMemoryRepository

ROOT = Path(__file__).resolve().parent.parent
# «сейчас» во всех тестах фиксировано: 06.12.2026 12:00 по Калининграду (10:00 UTC)
NOW = datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc)

# тот же стенд, что заполняет db/init.sql (проверяется интеграционным тестом)
DEVICES = {d.code: d for d in [
    Device("CORE-1", "Коммутатор ядра", "core", "Eltex MES5324", "10.0.99.2", "ОС-000101"),
    Device("DIST-1", "Коммутатор распределения, корпус А", "distribution", "Eltex MES3324", "10.0.99.11", "ОС-000102",
           "GUEST-IN"),
    Device("DIST-2", "Коммутатор распределения, серверная", "distribution", "Eltex MES3324", "10.0.99.12",
           "ОС-000103", "SERVERS-IN"),
    Device("ACC-1", "Коммутатор доступа, отдел продаж", "access", "Eltex MES2324", "10.0.99.21", "ОС-000104"),
    Device("ACC-2", "Коммутатор доступа, серверная стойка", "access", "Eltex MES2324", "10.0.99.22", "ОС-000105"),
    Device("ACC-3", "Коммутатор доступа, гостевой Wi-Fi", "access", "Eltex MES2324", "10.0.99.23", "ОС-000106"),
    Device("FW-1", "Межсетевой экран, выход в Интернет", "firewall", "Eltex ESR-200", "10.0.99.3", "ОС-000107",
           "INTERNET-IN"),
]}
LINKS = (
    Link("CORE-1", "DIST-1", "te1/0/1", "te1/0/1", True, 1),
    Link("CORE-1", "DIST-2", "te1/0/2", "te1/0/1", True, 2),
    Link("DIST-1", "DIST-2", "te1/0/2", "te1/0/2", True, 3),
    Link("DIST-1", "ACC-1", "gi1/0/1", "gi1/0/25", True, 4),
    Link("DIST-2", "ACC-2", "gi1/0/1", "gi1/0/25", True, 5),
    Link("DIST-1", "ACC-3", "gi1/0/2", "gi1/0/25", True, 6),
    Link("CORE-1", "FW-1", "te1/0/3", "gi1/0/1", True, 7),
)
NETWORKS = (
    Network("10.0.10.0/24", "ACC-1", "Пользователи", 10),
    Network("10.0.20.0/24", "ACC-2", "Серверы", 20),
    Network("10.0.40.0/24", "ACC-3", "Гости", 40),
    Network("10.0.99.0/24", "CORE-1", "Управление", 99),
    Network("0.0.0.0/0", "FW-1", "Интернет"),
)
GUEST_IN = (
    AclEntry("permit", "ip", "10.0.40.0/24", "0.0.0.0/0", 0, 10, "гостям - Интернет"),
    AclEntry("deny", "ip", "10.0.40.0/24", "10.0.0.0/8", 0, 20, "гостям нельзя во внутреннюю сеть"),
    AclEntry("permit", "ip", "0.0.0.0/0", "0.0.0.0/0", 0, 30),
)
SERVERS_IN = (
    AclEntry("permit", "tcp", "10.0.10.0/24", "10.0.20.0/24", 443, 10, "пользователи - веб-приложения"),
    AclEntry("permit", "udp", "10.0.0.0/16", "10.0.20.53/32", 53, 20, "DNS"),
    AclEntry("permit", "tcp", "10.0.10.0/24", "10.0.20.15/32", 1541, 30, "сервер 1С"),
    AclEntry("permit", "tcp", "10.0.99.0/24", "10.0.20.0/24", 22, 40, "администрирование по SSH"),
    AclEntry("permit", "tcp", "0.0.0.0/0", "10.0.20.10/32", 443, 50, "опубликованный веб-сервер"),
    AclEntry("deny", "ip", "0.0.0.0/0", "10.0.20.0/24", 0, 60, "остальное к серверам запрещено"),
    AclEntry("permit", "ip", "0.0.0.0/0", "0.0.0.0/0", 0, 70),
)
INTERNET_IN = (
    AclEntry("deny", "ip", "10.0.99.0/24", "0.0.0.0/0", 0, 10, "сеть управления не выходит в Интернет"),
    AclEntry("permit", "tcp", "10.0.0.0/16", "0.0.0.0/0", 443, 20, "HTTPS"),
    AclEntry("permit", "tcp", "10.0.0.0/16", "0.0.0.0/0", 80, 30, "HTTP"),
    AclEntry("permit", "udp", "10.0.0.0/16", "0.0.0.0/0", 53, 40, "DNS"),
    AclEntry("permit", "tcp", "0.0.0.0/0", "10.0.20.10/32", 443, 50, "публикация веб-сервера"),
)
STAND = Stand(DEVICES, LINKS, NETWORKS, {"DIST-1": GUEST_IN, "DIST-2": SERVERS_IN, "FW-1": INTERNET_IN})
# тот же стенд после исправления ACL гостей: строка 10 удалена
FIXED = Stand(DEVICES, LINKS, NETWORKS, {"DIST-1": GUEST_IN[1:], "DIST-2": SERVERS_IN, "FW-1": INTERNET_IN})


def basic_scenarios():
    items = json.loads((ROOT / "scenarios" / "basic.json").read_text(encoding="utf-8"))
    return [validate.check_scenario(x)[0] for x in items]


@pytest.fixture
def repo():
    return InMemoryRepository(STAND, basic_scenarios())
