"""Local-only topology, NAT classification and WAN diagnostics."""

from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from netgear import (
    ConfigurationSnapshot,
    DoubleNatAssessment,
    Interface,
    NetworkTopology,
    OperationMode,
    RecoveryObservation,
    RouterError,
    RouterInfo,
    Statistics,
    UpnpMapping,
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
    address=IPv4Address("172.20.40.17"),
    subnet_mask=IPv4Address("255.255.255.0"),
    gateway=IPv4Address("172.20.40.1"),
    mtu=1500,
    dns_enabled=True,
    dns_servers=(IPv4Address("172.20.40.1"),),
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


def test_recovery_evidence() -> None:
    """Keep uptime evidence independent from the WAN condition and optional settings check."""
    before = RecoveryObservation(
        observed_at=datetime.now(UTC),
        address=IPv4Address("192.0.2.1"),
        identity=RouterInfo(model="R6900v2", firmware="V1.2.1.92"),
        uptime_seconds=300,
        wan=WanHealth.assess(_ROLE, _WAN, _STATS),
    )
    later = before.model_copy(update={"observed_at": before.observed_at + timedelta(seconds=60)})
    assert not later.compare(before).uptime_decreased
    assert later.compare(before).changed_sections is None
    snapshot = _snapshot()
    assert later.compare(before, expected=snapshot, actual=snapshot).changed_sections == ()
    with pytest.raises(ValueError, match="both"):
        later.compare(before, expected=snapshot)
    down = WanHealth.assess(_ROLE, _WAN.model_copy(update={"enabled": False}), _STATS)
    rebooted = later.model_copy(update={"uptime_seconds": 15, "wan": down})
    report = rebooted.compare(before)
    assert report.uptime_decreased and report.wan.state == "down"
    with pytest.raises(ValueError, match="later"):
        before.compare(later)
    with pytest.raises(ValueError, match="firmware"):
        later.model_copy(update={"identity": RouterInfo(model="R6900v2", firmware="V2")}).compare(before)
    with pytest.raises(ValueError, match="address"):
        later.model_copy(update={"address": IPv4Address("192.0.2.2")}).compare(before)


def _snapshot() -> ConfigurationSnapshot:
    """Build a complete validated baseline from synthetic settings."""
    radio = dict(
        enabled=True,
        fragmentation_threshold=2346,
        rts_threshold=2347,
        preamble="long",
        transmit_power_percent=100,
        schedule_enabled=False,
        off_periods=[],
    )
    guest = dict(enabled=False, broadcast=False, security_mode="open", allow_local_access=False)
    doc = (Path(__file__).parent / "fixtures/lan.html").read_bytes()
    return ConfigurationSnapshot.model_validate(
        dict(
            role=_ROLE,
            internet=dict(
                login_required=False,
                account_name_set=False,
                domain_name_set=False,
                address_mode="dhcp",
                static_address=None,
                static_subnet_mask=None,
                static_gateway=None,
                dns_mode="automatic",
                manual_dns_servers=[],
                mac_mode="default",
            ),
            ddns=dict(enabled=False, provider="netgear", available_providers=["netgear"]),
            dhcp=DhcpSnapshot(settings=parse_settings(doc), reservations=tuple(parse_reservations(doc))),
            routes=[],
            primary=dict(
                band_2_4=dict(broadcast=True, security_mode="wpa2_psk", channel=1, mode_max_mbps=600),
                band_5=dict(broadcast=True, security_mode="wpa2_psk", channel=36, mode_max_mbps=1300),
                coexistence_20_40_mhz=True,
            ),
            guest=dict(band_2_4=guest, band_5=guest),
            advanced=dict(
                band_2_4=radio, band_5=radio, implicit_beamforming=False, mu_mimo=False, airtime_fairness=False
            ),
            firewall=dict(
                wan=dict(
                    port_scan_and_dos_protection=True,
                    dmz_enabled=False,
                    respond_to_wan_ping=False,
                    nat_filtering="secured",
                    sip_alg_enabled=False,
                    igmp_proxy_enabled=False,
                    ipsec_passthrough=False,
                    pptp_passthrough=False,
                    l2tp_passthrough=False,
                ),
                forwards=[],
                triggering=dict(enabled=False, timeout_minutes=10, rules=[]),
                upnp=dict(enabled=True, advertisement_minutes=10, ttl_hops=4, mappings=[]),
                sites=dict(mode="never", keywords=[], trusted_ip=None),
                services=dict(mode="never", rules=[]),
                schedule=dict(
                    days=[],
                    all_day=True,
                    start_minute=0,
                    end_minute=1440,
                    time_zone_label="UTC",
                    adjust_for_daylight_saving=False,
                ),
            ),
        )
    )


def test_configuration_comparison() -> None:
    """Ignore transient leases and preserve real configuration differences."""
    before = _snapshot()
    rules = before.firewall
    upnp = rules.upnp
    mapping = UpnpMapping(
        active=True, protocol="UDP", internal_port=12345, external_port=12345, ip=IPv4Address("192.0.2.7")
    )
    active = rules.model_copy(update={"upnp": upnp.model_copy(update={"mappings": (mapping,)})})
    after = before.model_copy(update={"firewall": active})
    assert after.changed_sections(before) == ()
    disabled = rules.model_copy(update={"upnp": upnp.model_copy(update={"enabled": False})})
    changed = before.model_copy(update={"role": OperationMode(mode="bridge"), "firewall": disabled})
    assert changed.changed_sections(before) == ("role", "firewall")
