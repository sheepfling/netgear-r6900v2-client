"""Read the three reviewed R6900v2 port management displays."""

import re
from ipaddress import IPv4Address
from typing import Annotated, Literal, Self

from lxml import etree
from pydantic import Field, SecretStr, model_validator

from ._model import Record
from .display import Display
from .home import fetch_document
from .soap import RouterError

__all__ = [
    "Firewall",
    "ForwardPreset",
    "Label",
    "PortForward",
    "PortRange",
    "TriggerRule",
    "TriggerStatus",
    "UpnpMapping",
    "UpnpStatus",
    "parse_forward_presets",
    "parse_forwards",
    "parse_triggering",
    "parse_upnp",
]


type Port = Annotated[int, Field(ge=1, le=65535)]
type Label = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[^\x00-\x1f\x7f]+$")]


class PortRange(Record):
    """Inclusive endpoints. A single port has identical endpoints."""

    start: Port = Field(strict=True, description="First port, inclusive.")
    end: Port = Field(strict=True, description="Last port, inclusive.")

    @model_validator(mode="after")
    def ordered(self) -> Self:
        """Reject reversed port ranges."""
        if self.end < self.start:
            raise ValueError("Reversed port range.")
        return self


class ForwardPreset(Record):
    """A built-in service template without an assigned host or evidence of activation."""

    service: Label
    protocol: Literal["TCP", "UDP", "TCP/UDP"]
    external: PortRange
    internal: PortRange


class PortForward(Record):
    """Forwarding summary. The list does not identify the protocol."""

    service: Label
    external_ports: tuple[PortRange, ...]
    internal_ports: tuple[PortRange, ...]
    server_ip: IPv4Address


class TriggerRule(Record):
    """Service type, inbound connection and user retain the displayed labels."""

    enabled: bool
    service: Label
    service_type: Label
    inbound_connection: Label
    service_user: Label


class TriggerStatus(Record):
    """The global switch is independent of individual rules."""

    enabled: bool
    timeout_minutes: int = Field(ge=1, le=99)
    rules: tuple[TriggerRule, ...]


class UpnpMapping(Record):
    """Protocol and port translation for a single internal address."""

    active: bool
    protocol: Literal["TCP", "UDP"]
    internal_port: Port
    external_port: Port
    ip: IPv4Address


class UpnpStatus(Record):
    """Advertisement preferences and current automatic mappings."""

    enabled: bool
    advertisement_minutes: int = Field(gt=0)
    ttl_hops: int = Field(ge=1, le=255)
    mappings: tuple[UpnpMapping, ...]


def _ranges(text: str) -> tuple[PortRange, ...]:
    """Return inclusive ranges in source order, with equal endpoints for single ports."""
    result: list[PortRange] = []
    for item in text.split(","):
        match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", item.strip())
        if not match:
            raise ValueError
        start, end = match.groups()
        result.append(PortRange(start=int(start), end=int(end or start)))
    return tuple(result)


def _preset_values(source: str, name: str) -> tuple[int, ...]:
    """Read one literal firmware array in service dropdown order without running scripts."""
    if len(re.findall(rf"\bvar\s+{name}\b", source)) != 1:
        raise ValueError
    (body,) = re.findall(
        rf'^\s*var\s+{name}\s*=\s*new Array\(\s*("[0-9]{{1,5}}"(?:\s*,\s*"[0-9]{{1,5}}")*)\s*\);\s*$',
        source,
        re.MULTILINE,
    )
    return tuple(int(number) for number in re.findall(r'"([0-9]+)"', body))


def _preset_ranges(source: str, direction: Literal["ex", "in"]) -> tuple[PortRange, ...]:
    """Pair start and end columns in dropdown order for the external or internal range."""
    starts = _preset_values(source, f"{direction}_sport_array")
    ends = _preset_values(source, f"{direction}_eport_array")
    return tuple(PortRange(start=start, end=end) for start, end in zip(starts, ends, strict=True))


def parse_forward_presets(document: bytes) -> list[ForwardPreset]:
    """Pair each firmware service with its protocol and ranges. Reject incomplete or ambiguous data."""
    try:
        page = Display(document)
        options = page.options("svs_gm")
        if not options or len({code.casefold() for code, _ in options}) != len(options):
            raise ValueError
        source = "\n".join(str(script.text or "") for script in page.root.iter("script"))
        # The R6900v2 forwarding page declares these codes beside proto_array.
        if not re.search(r"/\*\s*0:\s*TCP/UDP\s+1:\s*TCP\s+2:\s*UDP\s*\*/", source):
            raise ValueError
        protocols: tuple[Literal["TCP/UDP", "TCP", "UDP"], ...] = ("TCP/UDP", "TCP", "UDP")
        presets: list[ForwardPreset] = []
        for (service, label), code, external, internal in zip(
            options,
            _preset_values(source, "proto_array"),
            _preset_ranges(source, "ex"),
            _preset_ranges(source, "in"),
            strict=True,
        ):
            if not service.strip() or service != label or code >= len(protocols):
                raise ValueError
            presets.append(
                ForwardPreset(
                    service=service,
                    protocol=protocols[code],
                    external=external,
                    internal=internal,
                )
            )
        return presets
    except (ValueError, etree.LxmlError):
        raise RouterError("Invalid port forwarding presets.") from None


def parse_forwards(document: bytes) -> list[PortForward]:
    """Parse the configured forwarding list without interpreting service names."""
    try:
        page = Display(document)
        rows = page.rows(
            ("", "#", "Service Name", "External Ports", "Internal Ports", "Server IP Address"),
            "PortForwarding",
        )
        entry_data = page.field("entryData")
        entries, separator, count = entry_data.rpartition("^")
        if not separator or count != str(len(rows)) or (not rows and entries):
            raise ValueError
        records: list[PortForward] = []
        for index, row in enumerate(rows, 1):
            _, number, name, external, internal, address = row
            if number != str(index):
                raise ValueError
            records.append(
                PortForward(
                    service=name,
                    external_ports=_ranges(external),
                    internal_ports=_ranges(internal),
                    server_ip=IPv4Address(address),
                )
            )
        if entries and entries != "".join(f"*{row.service};{row.server_ip}" for row in records):
            raise ValueError
        return records
    except (ValueError, etree.LxmlError):
        raise RouterError("Invalid port forwarding display.") from None


def parse_triggering(document: bytes) -> TriggerStatus:
    """Invert the firmware's Disable Port Triggering checkbox."""
    try:
        page = Display(document)
        rows = page.rows(
            (
                "",
                "#",
                "Enable",
                "Service Name",
                "Service Type",
                "Inbound Connection",
                "Service User",
            ),
            "PortTrigger",
        )
        flags = page.field("h_ptg_rule_en")
        rules: list[TriggerRule] = []
        for row, flag in zip(rows, flags, strict=True):
            _, number, _, name, kind, inbound, user = row
            if not number.isdecimal():
                raise ValueError
            rules.append(
                TriggerRule(
                    enabled={"1": True, "0": False}[flag],
                    service=name,
                    service_type=kind,
                    inbound_connection=inbound,
                    service_user=user,
                )
            )
        return TriggerStatus(
            enabled=not page.switch("fwpt_enable"),
            timeout_minutes=page.number("fwpt_timeout"),
            rules=tuple(rules),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid port triggering display.") from None


def parse_upnp(document: bytes) -> UpnpStatus:
    """Read UPnP advertisements and the mapping table in a single response."""
    try:
        page = Display(document)
        rows = page.rows(
            ("Active", "Protocol", "Int. Port", "Ext. Port", "IP Address"),
        )
        for key in ("AdverTime", "TimeToLive"):
            if page.field(key, "text") != page.field("hidden" + key):
                raise ValueError
        mappings: list[UpnpMapping] = []
        for active, protocol, internal, external, address in rows:
            mappings.append(
                UpnpMapping.model_validate(
                    {
                        "active": {"yes": True, "no": False}[active.lower()],
                        "protocol": protocol.upper(),
                        "internal_port": int(internal),
                        "external_port": int(external),
                        "ip": IPv4Address(address),
                    }
                )
            )
        return UpnpStatus(
            enabled=page.switch("UPnP"),
            advertisement_minutes=page.number("AdverTime"),
            ttl_hops=page.number("TimeToLive"),
            mappings=tuple(mappings),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid UPnP display.") from None


class Firewall:
    """Fetch only the reviewed summary pages without using form actions."""

    def __init__(self, host: str, username: str, password: SecretStr, verify: bool) -> None:
        """Bind the approved display reader to one router and TLS policy."""
        self._host = host
        self._username = username
        self._password = password
        self._verify = verify

    async def _read(
        self,
        path: Literal["/FW_forward.htm&todo=cfg_init", "/FW_pt.htm", "/UPNP_upnp.htm&todo=cfg_init"],
    ) -> bytes:
        return await fetch_document(self._host, self._username, self._password.get_secret_value(), path, self._verify)

    async def list_forward_presets(self) -> list[ForwardPreset]:
        """Read built-in templates independently of configured forwarding rules."""
        return parse_forward_presets(await self._read("/FW_forward.htm&todo=cfg_init"))

    async def list_port_forwards(self) -> list[PortForward]:
        """Return forwarding rules in display order with external and internal ranges."""
        return parse_forwards(await self._read("/FW_forward.htm&todo=cfg_init"))

    async def get_port_triggering(self) -> TriggerStatus:
        """Read the trigger switch, timeout and configured rules."""
        return parse_triggering(await self._read("/FW_pt.htm"))

    async def get_upnp_status(self) -> UpnpStatus:
        """Read advertisement settings and the current port map."""
        return parse_upnp(await self._read("/UPNP_upnp.htm&todo=cfg_init"))
