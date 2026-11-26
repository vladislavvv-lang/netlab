"""Топология и отказы. Первые тесты повторяют заготовку преподавателя (t03_netlab) на стенде проекта."""
from hypothesis import given, settings
from hypothesis import strategies as st

from app import topology
from tests.conftest import LINKS

PAIRS = [(x.a, x.b) for x in LINKS]
DEVICES = sorted({c for p in PAIRS for c in p})


def test_reachability_survives_single_failure():
    assert topology.reachable(LINKS, "ACC-1", "ACC-2", [("DIST-1", "DIST-2")])
    assert topology.reachable(LINKS, "ACC-1", "ACC-2", [("CORE-1", "DIST-1")])


def test_access_switch_isolated_when_uplink_down():
    assert not topology.reachable(LINKS, "ACC-1", "CORE-1", [("DIST-1", "ACC-1")])


def test_plain_pairs_work_like_links():
    assert topology.reachable(PAIRS, "ACC-3", "FW-1")


def test_shortest_path_prefers_direct_link():
    assert topology.shortest_path(LINKS, "ACC-1", "ACC-2") == ["ACC-1", "DIST-1", "DIST-2", "ACC-2"]


def test_path_goes_around_failed_link():
    assert topology.shortest_path(LINKS, "ACC-1", "ACC-2", [("DIST-2", "DIST-1")]) == [
        "ACC-1", "DIST-1", "CORE-1", "DIST-2", "ACC-2"]


def test_device_failure_removes_all_its_links():
    assert topology.shortest_path(LINKS, "ACC-1", "ACC-2", ["CORE-1"]) == ["ACC-1", "DIST-1", "DIST-2", "ACC-2"]
    assert not topology.reachable(LINKS, "ACC-1", "FW-1", ["CORE-1"])


def test_failed_endpoint_is_unreachable_and_same_device_is_reachable():
    assert topology.shortest_path(LINKS, "CORE-1", "ACC-2", ["ACC-2"]) is None
    assert topology.shortest_path(LINKS, "ACC-2", "ACC-2") == ["ACC-2"]


def test_double_failure_cuts_server_room():
    assert not topology.reachable(LINKS, "CORE-1", "ACC-2", [("CORE-1", "DIST-2"), ("DIST-1", "DIST-2")])


def test_failure_impact_counts_lost_pairs():
    lost = topology.failure_impact(LINKS, DEVICES, [("DIST-1", "ACC-1")])
    assert len(lost) == 6 and all("ACC-1" in pair for pair in lost)


def test_failure_analysis_finds_single_points_of_failure():
    spof = {x["what"] for x in topology.failure_analysis(LINKS, DEVICES) if x["lost"]}
    # аплинки коммутаторов доступа и межсетевого экрана, сами DIST-1, DIST-2 и CORE-1
    assert spof == {"DIST-1 – ACC-1", "DIST-2 – ACC-2", "DIST-1 – ACC-3", "CORE-1 – FW-1",
                    "DIST-1", "DIST-2", "CORE-1"}


def test_redundant_links_are_not_points_of_failure():
    rows = {x["what"]: x["lost"] for x in topology.failure_analysis(LINKS, DEVICES)}
    assert rows["CORE-1 – DIST-1"] == [] and rows["DIST-1 – DIST-2"] == []


@settings(max_examples=60, deadline=None)
@given(st.lists(st.sampled_from(PAIRS), max_size=4), st.sampled_from(DEVICES), st.sampled_from(DEVICES))
def test_fewer_failures_never_break_connectivity(down, src, dst):
    """Свойство: если связь есть при отказах D, она есть и при любом меньшем наборе отказов."""
    if topology.reachable(LINKS, src, dst, down):
        for i in range(len(down)):
            assert topology.reachable(LINKS, src, dst, down[:i] + down[i + 1:])
