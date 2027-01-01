"""Read-only statistics and sanitized activity records for the R6900v2."""

import re
from contextlib import suppress
from datetime import datetime
from ipaddress import IPv4Address
from types import MappingProxyType
from typing import Final, Literal, Self

from lxml import etree
from pydantic import Field, NonNegativeInt, PositiveInt, SecretStr

from ._model import Record
from .home import fetch_document
from .lease import WanLease, parse_wan_lease
from .soap import RouterError

__all__ = [
    "Counters",
    "DhcpAssignment",
    "DhcpHistory",
    "Interface",
    "LogCategories",
    "LogEntries",
    "LogEntry",
    "Monitoring",
    "Statistics",
    "parse_dhcp_history",
    "parse_logs",
    "parse_statistics",
]


class Counters(Record):
    """Packet counts, collisions and current byte rates for a link or aggregate."""

    tx_packets: NonNegativeInt
    rx_packets: NonNegativeInt
    collisions: NonNegativeInt
    tx_bytes_per_second: NonNegativeInt
    rx_bytes_per_second: NonNegativeInt


class Interface(Record):
    """Negotiated link state and available counters for one port or radio."""

    port: Literal["WAN", "LAN1", "LAN2", "LAN3", "LAN4", "2.4G WLAN b/g/n", "5G WLAN a/n/ac"]
    speed_mbps: PositiveInt | None
    duplex: Literal["Full", "Half"] | None
    uptime_seconds: NonNegativeInt | None
    counters: Counters | None


class Statistics(Record):
    """One router sample with shared LAN counters kept separate."""

    uptime_seconds: NonNegativeInt
    poll_interval_seconds: PositiveInt
    interfaces: tuple[Interface, ...]
    lan_total: Counters | None

    def select(self, group: Literal["system", "interfaces", "ethernet", "wireless"]) -> Self:
        """Keep the summary and only the requested interface group."""
        prefixes = {
            "system": (),
            "interfaces": ("",),
            "ethernet": ("WAN", "LAN"),
            "wireless": ("2.4G", "5G"),
        }
        return self.model_copy(
            update={
                "interfaces": tuple(row for row in self.interfaces if row.port.startswith(prefixes[group])),
                "lan_total": self.lan_total if group in ("ethernet", "interfaces") else None,
            }
        )


def _seconds(value: str) -> int:
    match = re.fullmatch(r"(?:(\d+) days?,? )?(\d+):([0-5]\d):([0-5]\d)", value)
    if not match:
        raise ValueError
    days, hours, minutes, seconds = match.groups("0")
    return ((int(days) * 24 + int(hours)) * 60 + int(minutes)) * 60 + int(seconds)


def parse_statistics(table: bytes, interval: bytes) -> Statistics:
    """Read one snapshot. The five LAN counter columns span all four port rows."""
    try:
        root = etree.fromstring(table, etree.HTMLParser(no_network=True))
        controls = etree.fromstring(interval, etree.HTMLParser(no_network=True))
        if root is None or controls is None:
            raise ValueError
        times = controls.findall(".//input[@name='timeset']")
        if len(times) != 1:
            raise ValueError
        uptime = None
        rows: list[Interface] = []
        shared = None
        header = False
        ports = ("WAN", "LAN1", "LAN2", "LAN3", "LAN4", "2.4G WLAN b/g/n", "5G WLAN a/n/ac")
        for tr in root.iter("tr"):
            if tr.find(".//tr") is not None:
                continue
            cells = [c for c in tr if c.tag in ("td", "th")]
            values = [" ".join("".join(str(part) for part in c.itertext()).split()) for c in cells]
            if len(values) == 1 and values[0].startswith("System Up Time "):
                uptime = _seconds(values[0].removeprefix("System Up Time "))
            if values == [
                "Port",
                "Status",
                "TxPkts",
                "RxPkts",
                "Collisions",
                "Tx B/s",
                "Rx B/s",
                "Up Time",
            ]:
                header = True
            if not values or values[0] not in ports:
                continue
            port, status, *numbers, elapsed = values
            counters = None
            if numbers:
                if len(numbers) != 5:
                    raise ValueError
                spans = [c.get("rowspan", "1") for c in cells[2:-1]]
                if numbers != ["--"] * 5:
                    tx, rx, collisions, tx_rate, rx_rate = numbers
                    counters = Counters.model_validate(
                        {
                            "tx_packets": tx,
                            "rx_packets": rx,
                            "collisions": collisions,
                            "tx_bytes_per_second": tx_rate,
                            "rx_bytes_per_second": rx_rate,
                        }
                    )
                if port == "LAN1" and spans == ["4"] * 5 and counters is not None:
                    shared, counters = counters, None
                elif spans != ["1"] * 5 or (shared and port.startswith("LAN")):
                    raise ValueError
            elif shared is None or port not in ("LAN2", "LAN3", "LAN4"):
                raise ValueError
            speed = duplex = None
            if status != "Link down":
                match = re.fullmatch(r"(\d+)M(?:/(Full|Half))?", status)
                if not match:
                    raise ValueError
                speed, duplex = match.groups()
            rows.append(
                Interface.model_validate(
                    {
                        "port": port,
                        "speed_mbps": speed,
                        "duplex": duplex,
                        "uptime_seconds": None if elapsed == "--" else _seconds(elapsed),
                        "counters": counters,
                    }
                )
            )
        if uptime is None or not header or tuple(row.port for row in rows) != ports:
            raise ValueError
        return Statistics(
            uptime_seconds=uptime,
            poll_interval_seconds=int(times[0].get("value", "")),
            interfaces=tuple(rows),
            lan_total=shared,
        )
    except (ValueError, etree.LxmlError):
        raise RouterError("Unrecognized statistics page.") from None


type _Event = Literal[
    "admin_login",
    "dhcp",
    "dos_alert",
    "time_sync",
    "wan_connected",
    "wan_disconnected",
    "initialization",
    "other",
]


class LogEntry(Record):
    """Only a recognized event family and the router's local timestamp."""

    event: _Event
    local_time: datetime | None


class LogEntries(Record):
    """Sanitized events in original display order, preserving duplicates."""

    entries: tuple[LogEntry, ...]


class LogCategories(Record):
    """Stored category switches for the system log."""

    allowed_sites: bool
    blocked_sites: bool
    admin_connections: bool
    router_operations: bool
    security_alerts: bool
    port_forwarding_triggering: bool
    wireless_access: bool
    wireless_schedule: bool
    readyshare: bool
    readyshare_mobile: bool
    vpn: bool


_CATEGORIES: Final[tuple[str, ...]] = (
    "site",
    "block",
    "conn",
    "router",
    "dosport",
    "port",
    "wire",
    "wlan_sche_onoff",
    "usb",
    "3g",
    "vpn",
)
_EVENTS: Final[MappingProxyType[str, _Event]] = MappingProxyType(
    {
        "[admin login]": "admin_login",
        "[DHCP IP:": "dhcp",
        "[DoS attack": "dos_alert",
        "[Time synchronized": "time_sync",
        "[Internet connected": "wan_connected",
        "[Internet disconnected": "wan_disconnected",
        "[Initialized,": "initialization",
    }
)
_MONTHS: Final[tuple[str, ...]] = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)
_DATE: Final[re.Pattern[str]] = re.compile(
    r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday),? +"
    r"([A-Za-z]+) +(\d{1,2}), *(\d{4}) +(\d\d):(\d\d):(\d\d)$"
)


def _entry(line: str) -> LogEntry:
    event = next((name for prefix, name in _EVENTS.items() if line.startswith(prefix)), "other")
    stamp = None
    match = _DATE.search(line)
    if match:
        month, day, year, hour, minute, second = match.groups()
        with suppress(ValueError):
            stamp = datetime(int(year), _MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second))
    return LogEntry.model_validate({"event": event, "local_time": stamp})


def _read_log(document: bytes) -> tuple[list[str], LogCategories]:
    """Validate the display once and return transient lines and category flags."""
    try:
        root = etree.fromstring(document, etree.HTMLParser(no_network=True))
        if root is None:
            raise ValueError
        areas = root.findall(".//textarea[@name='log_detail']")
        if len(areas) != 1:
            raise ValueError
        flags: dict[str, bool] = {}
        for field, key in zip(LogCategories.model_fields, _CATEGORIES, strict=True):
            boxes = root.findall(f".//input[@name='log_{key}']")
            hidden = root.findall(f".//input[@name='h_log_{key}']")
            if (
                len(boxes) != 1
                or boxes[0].get("type") != "checkbox"
                or len(hidden) != 1
                or hidden[0].get("type") != "hidden"
            ):
                raise ValueError
            flags[field] = {"enable": True, "disable": False}[hidden[0].get("value", "")]
        lines = (areas[0].text or "").splitlines()
        return lines, LogCategories.model_validate(flags)
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Unrecognized activity log page.") from None


def parse_logs(document: bytes) -> tuple[LogEntries, LogCategories]:
    """Project log lines and category flags without retaining messages or addresses."""
    lines, categories = _read_log(document)
    return LogEntries(entries=tuple(_entry(line.strip()) for line in lines if line.strip())), categories


class DhcpAssignment(Record):
    """Observed assignment event. Expiry and current lease state are unavailable."""

    address: IPv4Address
    mac: str = Field(pattern=r"^(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}$")
    local_time: datetime


class DhcpHistory(Record):
    """Router log order, including repeated assignments and a count of unrecognized entries."""

    assignments: tuple[DhcpAssignment, ...]
    unparsed: NonNegativeInt


def parse_dhcp_history(document: bytes) -> DhcpHistory:
    """Extract strictly recognized DHCP events separately from the sanitized log API."""
    lines, _ = _read_log(document)
    entries: list[DhcpAssignment] = []
    invalid = 0
    for text in lines:
        line = text.strip()
        if not line.startswith("[DHCP IP:"):
            continue
        match = re.fullmatch(
            r"\[DHCP IP: \(([0-9.]+)\)\] to MAC address ((?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}),? +(.+)", line
        )
        if not match or not _DATE.fullmatch(match[3]):
            invalid += 1
            continue
        stamp = _entry(line).local_time
        if stamp is None:
            invalid += 1
            continue
        try:
            entries.append(DhcpAssignment(address=IPv4Address(match[1]), mac=match[2].upper(), local_time=stamp))
        except ValueError:
            invalid += 1
    return DhcpHistory(assignments=tuple(entries), unparsed=invalid)


class Monitoring:
    """Read only the reviewed display documents without a SOAP login."""

    def __init__(self, host: str, username: str, password: SecretStr, verify: bool) -> None:
        """Bind the approved display reader to one router and TLS policy."""
        self._host = host
        self._username = username
        self._password = password
        self._verify = verify

    async def _get(
        self,
        path: Literal[
            "/setup.cgi?next_file=RST_st_dhcp.htm",
            "/RST_stattbl.htm",
            "/RST_interval.htm",
            "/FW_log.htm&todo=cfg_init",
        ],
    ) -> bytes:
        if self._host != "10.0.0.1":
            raise RouterError("Monitoring is limited to the approved router.")
        return await fetch_document(self._host, self._username, self._password.get_secret_value(), path, self._verify)

    async def get_statistics(self) -> Statistics:
        """Read system uptime, port status, counters and displayed polling interval once."""
        return parse_statistics(await self._get("/RST_stattbl.htm"), await self._get("/RST_interval.htm"))

    async def get_dhcp_history(self) -> DhcpHistory:
        """Read private address assignment events without treating them as active leases."""
        return parse_dhcp_history(await self._get("/FW_log.htm&todo=cfg_init"))

    async def list_logs(self) -> LogEntries:
        """Read sanitized event families and timestamps in router order."""
        return parse_logs(await self._get("/FW_log.htm&todo=cfg_init"))[0]

    async def get_log_categories(self) -> LogCategories:
        """Read the eleven activity logging switches."""
        return parse_logs(await self._get("/FW_log.htm&todo=cfg_init"))[1]

    async def get_wan_lease(self) -> WanLease:
        """Read the DHCP Connection Status display without releasing or renewing."""
        return parse_wan_lease(await self._get("/setup.cgi?next_file=RST_st_dhcp.htm"))
