"""Local-only topology, NAT classification and WAN diagnostics."""

from ipaddress import IPv4Address
from pathlib import Path

import pytest

from netgear import (
    DoubleNatAssessment,
    Interface,
    NetworkTopology,
    OperationMode,
    RouterError,
    Statistics,
    WanHealth,
    WanStatus,
)
from netgear.dhcp import DhcpSnapshot, parse_reservations, parse_settings
from netgear.inventory import parse_device_inventory

_ROLE = OperationMode(mode="router")
_WAN = WanStatus(
    enabled=True,
    connection_type="Routed",
    addressing="DHCP",
    address=IPv4Address("192.168.1.84"),
    subnet_mask=IPv4Address("255.255.255.0"),
    gateway=IPv4Address("192.168.1.254"),
    mtu=1500,
    dns_enabled=True,
    dns_servers=(IPv4Address("192.168.1.254"),),
)
_PORT = Interface(port="WAN", speed_mbps=1000, duplex="Full", uptime_seconds=100, counters=None)
_STATS = Statistics(uptime_seconds=200, poll_interval_seconds=5, interfaces=(_PORT,), lan_total=None)


@pytest.mark.parametrize(
    ("address", "result"),
    [
        ("192.168.1.2", "possible"),
        ("100.64.1.1", "possible"),
        ("0.0.0.0", "unknown"),
        ("8.8.8.8", "no_local_indication"),
        ("192.0.2.1", "unknown"),
    ],
)
def test_assessment(address: str, result: str) -> None:
    assert DoubleNatAssessment.assess(_ROLE, _WAN.model_copy(update={"address": IPv4Address(address)})).result == result
    role = OperationMode(mode="bridge")
    assert DoubleNatAssessment.assess(role, _WAN).result == "not_routing"
    assert WanHealth.assess(role, _WAN, _STATS).state == "not_routing"


def test_health() -> None:
    assert WanHealth.assess(_ROLE, _WAN, _STATS).state == "ready"
    bad = _WAN.model_copy(update={"gateway": IPv4Address(0), "dns_servers": (IPv4Address(0),)})
    half = _STATS.model_copy(update={"interfaces": (_PORT.model_copy(update={"duplex": "Half"}),)})
    degraded = WanHealth.assess(_ROLE, bad, half)
    assert degraded.state == "degraded" and degraded.issues == ("no_gateway", "no_resolvers", "half_duplex")
    offline = _WAN.model_copy(update={"enabled": False, "address": IPv4Address(0), "dns_enabled": False})
    down = _STATS.model_copy(update={"interfaces": (_PORT.model_copy(update={"speed_mbps": None, "duplex": None}),)})
    report = WanHealth.assess(_ROLE, offline, down)
    assert report.state == "down" and report.issues == ("wan_disabled", "link_down", "no_address", "dns_disabled")
    with pytest.raises(RouterError):
        WanHealth.assess(_ROLE, _WAN, _STATS.model_copy(update={"interfaces": ()}))


def test_topology_correlation() -> None:
    doc = (Path(__file__).parent / "fixtures/lan.html").read_bytes()
    dhcp = DhcpSnapshot(settings=parse_settings(doc), reservations=tuple(parse_reservations(doc)))
    inventory = parse_device_inventory(
        "3@1;192.0.2.8;new-name;00:11:22:33:44:55;wired;;;Allow"
        "@2;192.0.2.9;other;00:11:22:33:44:77;wireless;;;Allow"
        "@3;192.0.2.12;other;00:11:22:33:44:88;wired;;;Allow"
    )
    result = NetworkTopology.assemble(_ROLE, _WAN, dhcp, inventory, [])
    assert [c.reservation for c in result.clients] == ["matched", "conflict", "none"]
    assert result.dhcp == dhcp
    assert result == NetworkTopology.model_validate_json(result.model_dump_json())
