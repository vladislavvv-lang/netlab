from dataclasses import replace

from app.diagram import layout, topology_svg
from app.domain import Device
from tests.conftest import STAND


def test_rows_by_role():
    pos = layout(STAND.devices, STAND.links)
    assert pos["CORE-1"][1] < pos["DIST-1"][1] < pos["ACC-1"][1]
    assert pos["ACC-1"][0] < pos["ACC-2"][0]          # ACC-1 под DIST-1, ACC-2 под DIST-2


def test_path_and_failures_are_marked():
    svg = topology_svg(STAND.devices, STAND.links, path=("ACC-1", "DIST-1", "DIST-2"), down=[("CORE-1", "DIST-2")])
    assert svg.count('class="ln path"') == 2 and svg.count('class="ln down"') == 1 and ">отказ<" in svg


def test_unlinked_device_goes_to_bottom_row():
    devices = dict(STAND.devices, **{"ACC-4": Device("ACC-4", "Склад", "access")})
    svg = topology_svg(devices, STAND.links)
    assert "не подключены к стенду" in svg and ">ACC-4<" in svg
    assert "не подключены" not in topology_svg(STAND.devices, [replace(x) for x in STAND.links])
