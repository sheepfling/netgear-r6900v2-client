"""Read the R6900v2 Connection Status display for a DHCP WAN."""

import re
from ipaddress import IPv4Address

from lxml import etree
from pydantic import NonNegativeInt

from ._model import Record
from .soap import RouterError

__all__ = ["WanLease", "parse_wan_lease"]


class WanLease(Record):
    """Router-reported IPv4 lease. Durations have minute resolution."""

    address: IPv4Address
    subnet_mask: IPv4Address
    gateway: IPv4Address
    dhcp_server: IPv4Address
    dns_servers: tuple[IPv4Address, ...]
    lease_duration_minutes: NonNegativeInt
    remaining_minutes: NonNegativeInt


def _minutes(text: str) -> int:
    match = re.fullmatch(r"(\d+) days?,\s*(\d+) hrs?,\s*(\d+) minutes?", text)
    if not match:
        raise ValueError
    days, hours, minutes = map(int, match.groups())
    if hours > 23 or minutes > 59:
        raise ValueError
    return (days * 24 + hours) * 60 + minutes


def parse_wan_lease(document: bytes) -> WanLease:
    """Read only known DHCP labels. Reject incomplete or ambiguous displays."""
    try:
        root = etree.fromstring(document, etree.HTMLParser(no_network=True))
        if root is None:
            raise ValueError
        values: dict[str, str] = {}
        for tr in root.iter("tr"):
            cells = tr.findall("td")
            if len(cells) != 2 or tr.find(".//tr") is not None:
                continue
            key, value = [" ".join(" ".join(str(s) for s in c.itertext()).split()) for c in cells]
            key = key.rstrip(" :")
            if key not in (
                "IP Address",
                "Subnet Mask",
                "Default Gateway",
                "DHCP Server",
                "DNS Server",
                "Lease Obtained",
                "Lease Expires",
            ):
                continue
            if key in values:
                raise ValueError
            values[key] = value
        return WanLease(
            address=IPv4Address(values["IP Address"]),
            subnet_mask=IPv4Address(values["Subnet Mask"]),
            gateway=IPv4Address(values["Default Gateway"]),
            dhcp_server=IPv4Address(values["DHCP Server"]),
            dns_servers=tuple(IPv4Address(ip) for ip in re.split(r"[,;\s]+", values["DNS Server"])),
            lease_duration_minutes=_minutes(values["Lease Obtained"]),
            remaining_minutes=_minutes(values["Lease Expires"]),
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Expected a complete WAN DHCP connection status page.") from None
