"""Сценарии конфигурации: текст из данных стенда и проверка политики."""
from dataclasses import replace

from app.config import check_config, interfaces, render_config
from tests.conftest import FIXED, STAND


def test_config_has_hostname_management_and_acl():
    text = render_config(STAND.devices["DIST-2"], STAND)
    lines = text.splitlines()
    assert "hostname DIST-2" in lines and " ip address 10.0.99.12 255.255.255.0" in lines
    assert lines.count(" ip access-group SERVERS-IN in") == 3        # на всех трёх интерфейсах
    assert "ip access-list extended SERVERS-IN" in lines and text.endswith("end\n")


def test_interfaces_from_links_both_directions():
    assert interfaces("DIST-2", STAND.links) == [("gi1/0/1", "ACC-2", "gi1/0/25", True),
                                                 ("te1/0/1", "CORE-1", "te1/0/2", True),
                                                 ("te1/0/2", "DIST-1", "te1/0/2", True)]


def test_access_switch_gets_vlan_and_gateway():
    lines = render_config(STAND.devices["ACC-3"], STAND).splitlines()
    assert "vlan 40" in lines and " ip address 10.0.40.1 255.255.255.0" in lines


def test_firewall_filters_internet_uplink_too():
    text = render_config(STAND.devices["FW-1"], STAND)
    assert " description uplink: Интернет" in text and text.count(" ip access-group INTERNET-IN in") == 2


def test_disabled_link_is_shut_down():
    stand = replace(STAND, links=tuple(replace(x, enabled=x.id != 3) for x in STAND.links))
    text = render_config(stand.devices["DIST-1"], stand)
    assert "interface te1/0/2\n description to DIST-2 te1/0/2\n ip access-group GUEST-IN in\n shutdown" in text


def test_policy_ok_for_generated_config():
    device = FIXED.devices["CORE-1"]
    assert check_config(render_config(device, FIXED), device) == []


def test_policy_finds_telnet_and_missing_lines():
    device = STAND.devices["CORE-1"]
    text = render_config(device, STAND).replace("transport input ssh", "transport input telnet")
    problems = check_config(text, device, must=["logging host 10.0.99.99"], forbid=["ip ssh server"])
    assert len(problems) == 4
    assert any("Telnet" in p for p in problems) and any("10.0.99.99" in p for p in problems)


def test_policy_reports_dead_acl_line():
    device = STAND.devices["DIST-1"]
    problems = check_config(render_config(device, STAND), device, STAND.acls["DIST-1"])
    assert problems == [p for p in problems if p.startswith("ACL GUEST-IN: строка 20")] and len(problems) == 1


def test_acl_not_applied_is_reported():
    device = STAND.devices["DIST-2"]
    text = render_config(device, STAND).replace(" ip access-group SERVERS-IN in\n", "")
    assert check_config(text, device, STAND.acls["DIST-2"]) == ["ACL SERVERS-IN не применён ни к одному интерфейсу"]
