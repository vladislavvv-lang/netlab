"""Проверка входных данных: корректный, некорректный и граничный случай для каждого правила."""
import pytest

from app import validate


def packet(**kw):
    data = {"proto": "tcp", "src": "10.0.10.5", "dst": "10.0.20.10", "port": 443}
    data.update(kw)
    return data


def test_correct_packet_is_accepted():
    p, errors = validate.check_packet(packet())
    assert errors == [] and (p.proto, p.src, p.dst, p.port) == ("tcp", "10.0.10.5", "10.0.20.10", 443)


@pytest.mark.parametrize("port, ok", [
    (1, True),          # нижняя граница
    (65535, True),      # верхняя граница
    (0, False),         # для tcp порт обязателен
    (65536, False),     # на единицу выше
    ("abc", False),
    ("", False),
])
def test_tcp_port_bounds(port, ok):
    _, errors = validate.check_packet(packet(port=port))
    assert (errors == []) == ok


@pytest.mark.parametrize("value", ["10.0.300.5", "10.0.0", "", None, "10.0.0.1/24", "::1"])
def test_bad_addresses_are_rejected(value):
    _, errors = validate.check_packet(packet(src=value))
    assert errors and errors[0].startswith("источник")


def test_icmp_takes_no_port():
    assert validate.check_packet(packet(proto="icmp", port=""))[1] == []
    assert validate.check_packet(packet(proto="icmp", port=8))[1] == ["порт: для протокола icmp порт не указывается"]


def test_unknown_protocol_and_all_errors_at_once():
    _, errors = validate.check_packet({"proto": "tcpp", "src": "", "dst": "1.1.1.1.1"})
    assert len(errors) == 3


@pytest.mark.parametrize("value, result", [
    ("any", "0.0.0.0/0"),
    ("10.0.20.53", "10.0.20.53/32"),
    ("10.0.40.0/24", "10.0.40.0/24"),
    (" 10.0.0.0/8 ", "10.0.0.0/8"),
])
def test_cidr_forms(value, result):
    assert validate.parse_cidr(value, "x") == (result, None)


def test_host_address_with_mask_is_not_a_network():
    cidr, error = validate.parse_cidr("10.0.40.5/24", "источник")
    assert cidr is None and "не сеть" in error


def test_acl_entry_from_form():
    e, errors = validate.check_acl_entry({"seq": "25", "action": "deny", "proto": "tcp", "src": "10.0.40.0/24",
                                          "dst": "any", "port": "", "remark": "тест"})
    assert errors == [] and (e.seq, e.dst, e.port) == (25, "0.0.0.0/0", 0)


@pytest.mark.parametrize("seq, ok", [("1", True), ("9999", True), ("0", False), ("10000", False), ("", False)])
def test_acl_entry_seq_bounds(seq, ok):
    _, errors = validate.check_acl_entry({"seq": seq, "action": "permit", "proto": "ip", "src": "any", "dst": "any"})
    assert (errors == []) == ok


def test_acl_entry_bad_action_and_port_for_ip():
    _, errors = validate.check_acl_entry({"seq": "10", "action": "allow", "proto": "ip", "src": "any", "dst": "any",
                                          "port": "80"})
    assert len(errors) == 2


def scenario(**kw):
    data = {"code": "t-1", "name": "Тест", "kind": "acl", "device": "dist-2", "proto": "tcp", "src": "10.0.10.5",
            "dst": "10.0.20.10", "port": 443, "expect": "permit"}
    data.update(kw)
    return data


def test_scenario_codes_are_normalized():
    sc, errors = validate.check_scenario(scenario())
    assert errors == [] and (sc.code, sc.device, sc.suite, sc.enabled) == ("T-1", "DIST-2", "basic", True)


def test_scenario_expectation_depends_on_kind():
    assert validate.check_scenario(scenario(expect="DELIVERED"))[1]
    assert validate.check_scenario(scenario(kind="path", expect="delivered"))[1] == []


def test_failover_scenario_needs_device_codes_and_valid_down():
    sc, errors = validate.check_scenario({"code": "F", "name": "x", "kind": "failover", "device": "CORE-1",
                                          "src": "ACC-1", "dst": "acc-2", "down": ["CORE-1", ["DIST-1", "DIST-2"]],
                                          "expect": "reachable"})
    assert errors == [] and sc.params["down"] == ["CORE-1", ["DIST-1", "DIST-2"]] and sc.params["dst"] == "ACC-2"
    _, errors = validate.check_scenario({"code": "F", "name": "x", "kind": "failover", "device": "CORE-1",
                                         "src": "ACC-1", "dst": "ACC-2", "down": [["DIST-1", "DIST-1"], 5],
                                         "expect": "reachable"})
    assert len(errors) == 2


def test_config_scenario_lines_must_be_strings():
    assert validate.check_scenario({"code": "C", "name": "x", "kind": "config", "device": "FW-1",
                                    "must": ["hostname FW-1"], "expect": "compliant"})[1] == []
    assert validate.check_scenario({"code": "C", "name": "x", "kind": "config", "device": "FW-1",
                                    "must": "hostname FW-1", "expect": "compliant"})[1]


def test_unknown_kind_is_rejected():
    _, errors = validate.check_scenario(scenario(kind="ping", expect="ok"))
    assert any(e.startswith("вид") for e in errors)


def row(**kw):
    data = {"Код": "acc-4", "Наименование": "Коммутатор", "Роль": "Доступ", "Модель": "Eltex MES2324",
            "IPУправления": "10.0.99.24", "ИнвентарныйНомер": "ОС-1"}
    data.update(kw)
    return data


def test_device_row_from_1c():
    d, errors = validate.check_device_row(row())
    assert errors == [] and (d.code, d.role) == ("ACC-4", "access")


@pytest.mark.parametrize("key, value", [("Роль", ""), ("Роль", "маршрутизатор"), ("IPУправления", "10.0.99.256"),
                                        ("Наименование", ""), ("Код", "ACC 4"), ("Наименование", "x" * 101)])
def test_bad_device_rows(key, value):
    assert validate.check_device_row(row(**{key: value}))[1]
