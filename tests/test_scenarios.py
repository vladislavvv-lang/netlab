"""Движок сценариев: каждый вид, ошибки, полный набор на исходном и исправленном стенде."""
from dataclasses import replace

from app import scenarios as engine
from app.domain import BLOCKED, DELIVERED, UNREACHABLE, Packet, Scenario
from tests.conftest import FIXED, STAND, basic_scenarios


def sc(kind, expect, device="DIST-2", **params):
    return Scenario("T-1", "тест", kind, device, params, expect)


def test_all_builtin_scenarios_pass_after_acl_fix():
    assert all(o.status == "PASS" for o in engine.run_scenarios(basic_scenarios(), FIXED))


def test_original_stand_fails_exactly_on_guest_acl_defect():
    failed = [o.code for o in engine.run_scenarios(basic_scenarios(), STAND) if o.status != "PASS"]
    assert failed == ["ACL-07", "PATH-04", "CFG-01"]


def test_scenario_failure_is_reported():
    bad = sc("acl", "permit", proto="tcp", src="10.0.10.5", dst="10.0.20.7", port=22)
    o = engine.run_scenario(bad, STAND)
    assert (o.status, o.got) == ("FAIL", "deny") and "строка 60" in o.details[0]


def test_acl_scenario_reports_implicit_deny():
    o = engine.run_scenario(sc("acl", "deny", device="FW-1", proto="tcp", src="203.0.113.7", dst="10.0.20.15",
                               port=1541), STAND)
    assert o.status == "PASS" and o.details == ("INTERNET-IN: неявный deny в конце списка",)


def test_path_through_two_acls():
    trace = engine.check_path(STAND, Packet("tcp", "203.0.113.7", "10.0.20.10", 443))
    assert trace.outcome == DELIVERED and trace.path == ("FW-1", "CORE-1", "DIST-2", "ACC-2")
    assert [(d.device, d.seq) for d in trace.decisions] == [("FW-1", 50), ("DIST-2", 50)]


def test_path_blocked_names_device_and_line():
    trace = engine.check_path(STAND, Packet("tcp", "10.0.10.5", "10.0.20.10", 22))
    assert trace.outcome == BLOCKED and trace.reason == "SERVERS-IN на DIST-2: строка 60"


def test_path_uses_longest_prefix_for_internet():
    trace = engine.check_path(FIXED, Packet("tcp", "10.0.40.15", "93.184.216.34", 443))
    assert trace.outcome == DELIVERED and trace.dst_device == "FW-1"


def test_path_unreachable_on_failure_and_unknown_network():
    trace = engine.check_path(STAND, Packet("tcp", "10.0.10.5", "8.8.8.8", 443), [("CORE-1", "FW-1")])
    assert trace.outcome == UNREACHABLE and "при отказе: CORE-1 – FW-1" in trace.reason
    stand = replace(STAND, networks=STAND.networks[:-1])          # без маршрута по умолчанию
    assert "не принадлежит ни одной сети" in engine.check_path(stand, Packet("ip", "10.0.10.5", "8.8.8.8")).reason


def test_disabled_link_on_stand_works_as_failure():
    stand = replace(STAND, links=tuple(replace(x, enabled=x.id != 7) for x in STAND.links))
    assert engine.check_path(stand, Packet("tcp", "10.0.10.5", "8.8.8.8", 443)).outcome == UNREACHABLE


def test_failover_via():
    ok = sc("failover", "reachable", src="ACC-1", dst="ACC-2", down=[["DIST-1", "DIST-2"]], via="CORE-1")
    assert engine.run_scenario(ok, STAND).status == "PASS"
    wrong = sc("failover", "reachable", src="ACC-1", dst="ACC-2", down=[], via="CORE-1")
    o = engine.run_scenario(wrong, STAND)
    assert o.status == "FAIL" and o.got == "reachable, не через CORE-1"


def test_config_scenario_lists_problems():
    o = engine.run_scenario(sc("config", "compliant", device="DIST-1", must=["hostname DIST-9"]), FIXED)
    assert o.status == "FAIL" and o.got == "замечаний: 1" and "hostname DIST-9" in o.details[0]


def test_unknown_device_gives_error_not_fail():
    o = engine.run_scenario(sc("failover", "reachable", device="DIST-1", src="ACC-9", dst="ACC-2"), STAND)
    assert (o.status, o.details) == ("ERROR", ("устройства ACC-9 нет на стенде",))


def test_acl_scenario_on_device_without_acl_is_error():
    o = engine.run_scenario(sc("acl", "permit", device="CORE-1", proto="ip", src="10.0.10.5", dst="10.0.20.7"), STAND)
    assert o.status == "ERROR" and "нет ACL" in o.details[0]


def test_summary_counts():
    s = engine.summary(engine.run_scenarios(basic_scenarios(), STAND))
    assert s == {"total": 30, "passed": 27, "failed": 3, "errors": 0}
