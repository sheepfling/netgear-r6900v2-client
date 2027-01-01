"""Read the R6900v2 LAN Setup display without executing scripts or submitting forms."""

import json
import re
from ipaddress import IPv4Address, IPv4Network
from typing import Final, Self

from lxml import etree
from pydantic import Field, SecretStr, model_validator

from ._model import Record
from .display import Display
from .home import fetch_document
from .soap import RouterError

__all__ = ["Dhcp", "DhcpReservation", "DhcpSettings", "DhcpSnapshot", "parse_reservations", "parse_settings"]


class DhcpSettings(Record):
    """LAN IPv4 settings. Disabled DHCP can still have a configured pool."""

    enabled: bool
    router_address: IPv4Address
    subnet_mask: IPv4Address
    pool_start: IPv4Address
    pool_end: IPv4Address

    @model_validator(mode="after")
    def validate_pool(self) -> Self:
        """Require a contiguous mask and an ordered pool of LAN host addresses."""
        network = IPv4Network((self.router_address, str(self.subnet_mask)), strict=False)
        if network.netmask != self.subnet_mask or self.pool_start > self.pool_end:
            raise ValueError("Invalid subnet or pool order.")
        for ip in (self.router_address, self.pool_start, self.pool_end):
            if not network.network_address < ip < network.broadcast_address:
                raise ValueError("Expected an address inside the LAN subnet.")
        return self


class DhcpReservation(Record):
    """Configured assignment, independent of whether the device is online."""

    ip: IPv4Address = Field(description="LAN IPv4 address assigned to this device.")
    mac: str = Field(description="Colon-separated hardware address.", pattern=r"^(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$")
    name: str = Field(description="Device label, possibly blank.", pattern=r"^[^\x00-\x1f\x7f]*$")


class DhcpSnapshot(Record):
    """Stored DHCP settings and reservations read from one LAN Setup response."""

    settings: DhcpSettings = Field(description="Server switch, subnet and pool bounds.")
    reservations: tuple[DhcpReservation, ...] = Field(description="Assignments in firmware display order.")

    def reservation_index(self, expected: DhcpReservation) -> int | None:
        """Return the zero-based display position only for one unambiguous complete match.

        A second row sharing the IP or MAC invalidates the selection. Never reuse a
        position across snapshots because the firmware can reorder the table.
        """
        position = None
        for index, row in enumerate(self.reservations):
            same_mac = row.mac.casefold() == expected.mac.casefold()
            same_ip = row.ip == expected.ip
            if not (same_ip or same_mac):
                continue
            if position is not None or not (same_ip and same_mac and row.name == expected.name):
                return None
            position = index
        return position


def parse_settings(document: bytes) -> DhcpSettings:
    """Read firmware-initialized fields, ignoring the empty visible octet boxes."""
    try:
        page = Display(document)
        return DhcpSettings(
            enabled=page.switch("dhcp_server"),
            router_address=IPv4Address(page.field("c4_sysLANIPAddr")),
            subnet_mask=IPv4Address(page.field("c4_sysLANSubnetMask")),
            pool_start=IPv4Address(page.field("c4_sysPoolStartingAddr")),
            pool_end=IPv4Address(page.field("c4_sysPoolFinishAddr")),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid LAN DHCP settings.") from None


_DECLARATION: Final[re.Pattern[str]] = re.compile(
    r'^\s*var\s+all_reserve\s*=\s*("(?:[^"\\\r\n]|\\.)*")\s*;\s*$', re.MULTILINE
)


def parse_reservations(document: bytes) -> list[DhcpReservation]:
    """Read the literal consumed by the reservation table. Reject ambiguous or partial rows."""
    try:
        root = etree.fromstring(document, etree.HTMLParser(no_network=True, encoding="utf-8"))
        if root is None:
            raise ValueError
        tables = root.findall(".//table[@id='AddressReserList']")
        if len(tables) != 1:
            raise ValueError
        table = tables[0]
        rows = table.findall(".//tr")
        if len(rows) != 1 or ["".join(str(t) for t in cell.itertext()).strip() for cell in rows[0].findall("td")][
            1:
        ] != ["#", "IP Address", "Device Name", "MAC Address"]:
            raise ValueError
        scripts = [str(s.text or "") for s in root.iter("script")]
        if not any((s.text or "").strip() == "print_all_reserve();" for s in table.iter("script")):
            raise ValueError
        source = "\n".join(scripts)
        if len(re.findall(r"\bvar\s+all_reserve\b", source)) != 1:
            raise ValueError
        (literal,) = _DECLARATION.findall(source)
        # Only translate the two firmware delimiters. No JavaScript is evaluated.
        literal = literal.replace(r"\x01", r"\u0001").replace(r"\x02", r"\u0002")
        payload = json.loads(literal, strict=False)
        if not isinstance(payload, str) or (payload and not payload.endswith("\x02")):
            raise ValueError
        records: list[DhcpReservation] = []
        for row in payload.split("\x02")[:-1]:
            ip, name, mac = row.split("\x01")
            records.append(DhcpReservation(ip=IPv4Address(ip), name=name, mac=mac))
        return records
    except (ValueError, etree.LxmlError):
        raise RouterError("Invalid DHCP reservation table.") from None


class Dhcp:
    """One read of the LAN Setup display per operation."""

    def __init__(self, host: str, username: str, password: SecretStr, verify: bool) -> None:
        """Bind the approved display reader to one router and TLS policy."""
        self._host = host
        self._username = username
        self._password = password
        self._verify = verify

    async def _display(self) -> bytes:
        return await fetch_document(
            self._host,
            self._username,
            self._password.get_secret_value(),
            "/LAN_lan.htm&todo=cfg_init",
            self._verify,
        )

    async def snapshot(self) -> DhcpSnapshot:
        """Parse the pool and assignments together to avoid inconsistent duplicate reads."""
        document = await self._display()
        return DhcpSnapshot(settings=parse_settings(document), reservations=tuple(parse_reservations(document)))

    async def get_settings(self) -> DhcpSettings:
        """Read the DHCP pool and local IPv4 settings."""
        return parse_settings(await self._display())

    async def list_reservations(self) -> list[DhcpReservation]:
        """Return reservations in display order, including private device identifiers."""
        return parse_reservations(await self._display())
