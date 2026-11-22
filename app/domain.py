"""Предметные объекты стенда. Не зависят ни от базы, ни от сети, ни от веб-фреймворка."""
import ipaddress
from dataclasses import dataclass, field

ROLES = {"core": "ядро", "distribution": "распределение", "access": "доступ", "firewall": "межсетевой экран"}
PROTOCOLS = ("ip", "tcp", "udp", "icmp")
PERMIT, DENY = "permit", "deny"

# итог прохождения пакета через стенд
DELIVERED, BLOCKED, UNREACHABLE = "DELIVERED", "BLOCKED", "UNREACHABLE"
# итог сценария
PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"

KINDS = {"acl": "Проверка ACL", "path": "Прохождение трафика", "failover": "Сценарий отказа",
         "config": "Сценарий конфигурации"}
EXPECT = {
    "acl": {PERMIT: "разрешено", DENY: "запрещено"},
    "path": {DELIVERED: "доставлен", BLOCKED: "заблокирован ACL", UNREACHABLE: "нет маршрута"},
    "failover": {"reachable": "связность есть", "unreachable": "связности нет"},
    "config": {"compliant": "соответствует"},
}


@dataclass(frozen=True)
class Device:
    code: str
    name: str
    role: str
    model: str = ""
    mgmt_ip: str = ""
    inventory: str = ""
    acl_name: str | None = None      # ACL, применённый к трафику, входящему в устройство


@dataclass(frozen=True)
class Link:
    a: str
    b: str
    a_port: str = ""
    b_port: str = ""
    enabled: bool = True
    id: int | None = None

    @property
    def key(self):
        return frozenset((self.a, self.b))

    @property
    def title(self):
        return f"{self.a} – {self.b}"


@dataclass(frozen=True)
class Network:
    cidr: str
    device: str
    name: str = ""
    vlan: int | None = None

    @property
    def net(self):
        return ipaddress.ip_network(self.cidr)


@dataclass(frozen=True)
class AclEntry:
    """Строка ACL. Порядок полей как в заготовке преподавателя: действие, протокол, откуда, куда, порт."""
    action: str          # permit | deny
    proto: str           # tcp | udp | icmp | ip
    src: str             # CIDR
    dst: str
    port: int = 0        # 0 = любой
    seq: int = 0         # номер строки (10, 20, ...); 0 - по порядку
    remark: str = ""


@dataclass(frozen=True)
class Packet:
    proto: str
    src: str
    dst: str
    port: int = 0


@dataclass(frozen=True)
class AclDecision:
    """Решение ACL одного устройства по пакету; seq=None - неявный deny в конце списка."""
    device: str
    acl_name: str
    action: str
    seq: int | None = None
    entry: str = ""


@dataclass(frozen=True)
class Trace:
    """Результат прохождения пакета: итог, путь по устройствам, решения ACL по пути."""
    outcome: str
    path: tuple = ()
    decisions: tuple = ()
    src_device: str | None = None
    dst_device: str | None = None
    reason: str = ""


@dataclass(frozen=True)
class Stand:
    """Состояние стенда: оборудование, рабочие линки, сети и ACL устройств."""
    devices: dict
    links: tuple
    networks: tuple = ()
    acls: dict = field(default_factory=dict)       # код устройства -> tuple[AclEntry]

    def up_links(self):
        return tuple(x for x in self.links if x.enabled)

    def device_of(self, ip):
        """Устройство, за которым находится адрес: самый длинный совпавший префикс, как в таблице маршрутов."""
        addr = ipaddress.ip_address(ip)
        best = None
        for n in self.networks:
            if addr in n.net and (best is None or n.net.prefixlen > best.net.prefixlen):
                best = n
        return best


@dataclass(frozen=True)
class Scenario:
    code: str
    name: str
    kind: str
    device: str                     # оборудование, к которому относится сценарий
    params: dict
    expect: str
    suite: str = "basic"
    enabled: bool = True


@dataclass(frozen=True)
class Outcome:
    """Итог сценария в прогоне."""
    code: str
    status: str
    expect: str
    got: str
    details: tuple = ()
    kind: str = ""
    device: str = ""


class UnknownDevice(Exception):
    """В сценарии или в данных указано устройство, которого нет на стенде."""
