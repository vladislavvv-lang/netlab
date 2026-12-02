"""Генератор тестового трафика с внедрением сбоев. С одним и тем же seed выдаёт один и тот же поток.

Сбои двух видов:
- отказ линка: время от времени случайный линк «падает» на 10-25 потоков, трафик ищет обходной путь;
- испорченные записи (около 8 %): неверный адрес, порт вне диапазона, неизвестный протокол, пустое назначение.
"""
import ipaddress
import random
from datetime import datetime, timedelta, timezone

SERVICES = [("tcp", 443, 30), ("tcp", 80, 8), ("udp", 53, 12), ("tcp", 22, 8), ("tcp", 1541, 8), ("tcp", 445, 8),
            ("tcp", 3389, 6), ("icmp", 0, 8), ("tcp", 25, 4)]
SERVERS = ["10.0.20.10", "10.0.20.15", "10.0.20.53", "10.0.20.16", "10.0.20.30"]
EXTERNAL = ["93.184.216.34", "8.8.8.8", "203.0.113.7", "198.51.100.20", "77.88.8.8"]


def _broken_ip(r, rnd):
    r["src"] = "10.0.300." + str(rnd.randint(1, 254))


def _broken_port(r, rnd):
    r["proto"], r["port"] = "tcp", 70000


def _broken_proto(r, rnd):
    r["proto"] = "tcpp"


def _broken_dst(r, rnd):
    r["dst"] = ""


def _broken_icmp(r, rnd):
    r["proto"], r["port"] = "icmp", 8


BROKEN = [_broken_ip, _broken_port, _broken_proto, _broken_dst, _broken_icmp]


def host_in(cidr, rnd):
    """Адрес хоста в сети: для серверной - известные серверы, для Интернета - внешние адреса."""
    net = ipaddress.ip_network(cidr)
    if net.prefixlen == 0:
        return rnd.choice(EXTERNAL)
    if cidr == "10.0.20.0/24":
        return rnd.choice(SERVERS)
    return str(net.network_address + rnd.randint(10, min(net.num_addresses - 2, 250)))


def generate(count, cidrs, links, seed=42, start=None, step_sec=3):
    """Выдаёт пары (поток, отказавшие линки). links - пары кодов устройств, cidrs - сети стенда."""
    rnd = random.Random(seed)
    start = start or datetime.now(timezone.utc) - timedelta(seconds=count * step_sec)
    services = [(p, port) for p, port, w in SERVICES for _ in range(w)]
    down, left = [], 0
    for i in range(count):
        if left == 0:
            down = []
            if links and rnd.random() < 0.015:
                down, left = [tuple(rnd.choice(links))], rnd.randint(10, 25)
        if left:
            left -= 1
        src_net, dst_net = rnd.sample(list(cidrs), 2)
        proto, port = rnd.choice(services)
        raw = {"ts": start + timedelta(seconds=i * step_sec), "src": host_in(src_net, rnd),
               "dst": host_in(dst_net, rnd), "proto": proto, "port": port}
        if rnd.random() < 0.08:
            rnd.choice(BROKEN)(raw, rnd)
        yield raw, list(down)
