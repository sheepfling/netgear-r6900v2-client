"""Resolver input and WAN scope contracts."""

from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from netgear import DdnsStatus, DnsRequest, InternetSettings, OperationMode, WanStatus, dns_status


@pytest.mark.parametrize(
    "servers",
    [
        [],
        [1],
        [True],
        ["::1"],
        ["0.0.0.0"],
        ["127.0.0.1"],
        ["169.254.1.1"],
        ["10.0.0.1"],
        ["224.0.0.1"],
        ["255.255.255.255"],
        ["1.1.1.1"] * 2,
        ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    ],
)
def test_invalid_manual_targets(servers: list[object]) -> None:
    with pytest.raises(ValidationError):
        DnsRequest.model_validate({"mode": "manual", "servers": servers})


def test_automatic_rejects_overrides() -> None:
    with pytest.raises(ValidationError):
        DnsRequest(mode="automatic", servers=(IPv4Address("1.1.1.1"),))


@pytest.mark.parametrize(
    ("address", "scope"),
    [
        ("0.0.0.0", "unavailable"),
        ("10.0.0.20", "private"),
        ("172.31.255.254", "private"),
        ("192.168.1.2", "private"),
        ("100.64.0.1", "shared"),
        ("100.127.255.255", "shared"),
        ("192.0.2.10", "other"),
        ("224.0.0.1", "other"),
        ("8.8.8.8", "global"),
    ],
)
def test_wan_scope(address: str, scope: str) -> None:
    gateway = IPv4Address("192.168.1.1")
    wan = WanStatus(
        enabled=True,
        connection_type="Routed",
        addressing="DHCP",
        address=IPv4Address(address),
        subnet_mask=IPv4Address("255.255.255.0"),
        gateway=gateway,
        mtu=1500,
        dns_enabled=True,
        dns_servers=(gateway, IPv4Address("0.0.0.0")),
    )
    settings = InternetSettings(
        login_required=False,
        account_name_set=True,
        domain_name_set=False,
        address_mode="dhcp",
        static_address=None,
        static_subnet_mask=None,
        static_gateway=None,
        dns_mode="manual",
        manual_dns_servers=(gateway,),
        mac_mode="default",
    )
    ddns = DdnsStatus(enabled=False, provider="netgear", available_providers=("netgear", "no_ip"))
    result = dns_status(settings, wan, OperationMode(mode="router"), ddns)
    assert result.wan_scope == scope
    assert result.uses_gateway == (scope != "unavailable")
    assert result.comparison == ("unavailable" if scope == "unavailable" else "matched")
    assert dns_status(settings, wan, OperationMode(mode="access_point"), ddns).comparison == "unavailable"
    assert (
        dns_status(
            settings, wan.model_copy(update={"dns_enabled": False}), OperationMode(mode="router"), ddns
        ).comparison
        == "unavailable"
    )
