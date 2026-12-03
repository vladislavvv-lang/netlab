"""Сценарии конфигурации: текст конфигурации устройства строится из данных стенда (шаблон в коде),
затем проверяется на соответствие политике и ожиданиям сценария («эталонным» строкам)."""
import ipaddress

from . import acl as aclmod

MGMT_VLAN = 99
NTP_SERVER = "10.0.99.1"
LOG_SERVER = "10.0.99.5"


def interfaces(device_code, links):
    """Интерфейсы устройства по линкам: (порт, сосед, порт соседа, линк работает)."""
    result = []
    for link in links:
        if link.a == device_code:
            result.append((link.a_port, link.b, link.b_port, link.enabled))
        elif link.b == device_code:
            result.append((link.b_port, link.a, link.a_port, link.enabled))
    return sorted(result)


def render_config(device, stand):
    """Конфигурация устройства в духе Cisco IOS / Eltex: имя, управление, сети, интерфейсы, ACL, доступ."""
    lines = [f"! {device.code}: {device.name}" + (f" ({device.model})" if device.model else ""),
             "! конфигурация сформирована стендом netlab", f"hostname {device.code}", "!",
             "ip ssh server", f"ntp server {NTP_SERVER}", f"logging host {LOG_SERVER}", "!"]
    if device.mgmt_ip:
        mgmt = stand.device_of(device.mgmt_ip)
        mask = mgmt.net.netmask if mgmt else ipaddress.ip_network("0.0.0.0/32").netmask
        lines += [f"interface vlan {MGMT_VLAN}", " description Управление", f" ip address {device.mgmt_ip} {mask}",
                  "!"]
    for n in sorted((x for x in stand.networks if x.device == device.code), key=lambda x: x.cidr):
        if n.vlan == MGMT_VLAN:          # сеть управления уже описана выше
            continue
        if n.net.prefixlen == 0:
            lines += ["interface gi1/0/24", f" description uplink: {n.name or 'внешняя сеть'}", " ip address dhcp"]
            lines += [f" ip access-group {device.acl_name} in"] if device.acl_name else []
            lines.append("!")
            continue
        gateway = next(n.net.hosts())
        lines += [f"vlan {n.vlan}", f" name {n.name}", "!", f"interface vlan {n.vlan}", f" description {n.name}",
                  f" ip address {gateway} {n.net.netmask}", "!"] if n.vlan else []
    acl = stand.acls.get(device.code, ())
    for port, peer, peer_port, enabled in interfaces(device.code, stand.links):
        lines += [f"interface {port}", f" description to {peer} {peer_port}".rstrip()]
        if device.acl_name:
            lines.append(f" ip access-group {device.acl_name} in")
        if not enabled:
            lines.append(" shutdown")
        lines.append("!")
    if device.acl_name:
        lines += aclmod.render_acl(device.acl_name, acl).split("\n") + ["!"]
    lines += ["line vty 0 4", " transport input ssh", " login local", "!", "end"]
    return "\n".join(lines) + "\n"


def check_config(text, device, acl=(), must=(), forbid=()):
    """Замечания к конфигурации: обязательные настройки политики, ACL без «мёртвых» строк,
    строки, которые сценарий требует (must) или запрещает (forbid). Пустой список - соответствует."""
    have = {line.strip() for line in text.splitlines()}
    problems = []
    for line, why in ((f"hostname {device.code}", "имя устройства должно совпадать с кодом"),
                      ("ip ssh server", "удалённое управление только по SSH"),
                      ("transport input ssh", "на линиях vty разрешён только SSH")):
        if line not in have:
            problems.append(f"нет строки «{line}»: {why}")
    if "transport input telnet" in have or "transport input all" in have:
        problems.append("разрешён Telnet: пароли передаются открытым текстом")
    if device.acl_name and f"ip access-group {device.acl_name} in" not in have:
        problems.append(f"ACL {device.acl_name} не применён ни к одному интерфейсу")
    problems += [f"ACL {device.acl_name}: {p}" for p in aclmod.lint(acl)]
    for line in must:
        if line.strip() not in have:
            problems.append(f"нет обязательной строки «{line.strip()}»")
    for line in forbid:
        if line.strip() in have:
            problems.append(f"есть запрещённая строка «{line.strip()}»")
    return problems
