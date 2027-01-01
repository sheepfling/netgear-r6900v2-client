"""Project typed management settings without exporting account fields or wireless names."""

import re
from ipaddress import IPv4Address
from typing import Annotated, Literal

from lxml import etree
from pydantic import Field

from ._model import Record
from .display import Display
from .policies import Weekday
from .soap import RouterError

__all__ = [
    "AccessControl",
    "AccessDevice",
    "ConnectedDevice",
    "DdnsStatus",
    "EmailStatus",
    "LedStatus",
    "NtpStatus",
    "OperationMode",
    "VlanGroup",
    "VlanStatus",
    "WebManagement",
    "parse_access_control",
    "parse_ddns",
    "parse_email",
    "parse_led",
    "parse_ntp",
    "parse_operation_mode",
    "parse_vlan",
    "parse_web_management",
]


class NtpStatus(Record):
    """Time source and router-local clock preferences."""

    server_source: Literal["netgear", "custom"]
    time_zone_label: str = Field(min_length=1, max_length=256)
    adjust_for_daylight_saving: bool


type DdnsProvider = Literal["netgear", "dyndns", "no_ip"]


class DdnsStatus(Record):
    """Dynamic DNS provider and switch without account details."""

    enabled: bool
    provider: DdnsProvider
    available_providers: tuple[DdnsProvider, ...]


class EmailStatus(Record):
    """Notification schedule and delivery switches without recipients or credentials."""

    enabled: bool
    smtp_ssl: bool
    smtp_authentication: bool
    immediate_alerts: bool
    download_notifications: bool
    log_frequency: Literal["none", "when_full", "hourly", "daily", "weekly"]
    weekday: Weekday | None
    local_hour: int | None = Field(ge=0, le=23)


class LedStatus(Record):
    """Front-panel indicator behavior."""

    mode: Literal["blink_on_activity", "no_blink", "power_only"]


class VlanGroup(Record):
    """Displayed VLAN identifier and traffic priority."""

    vlan_id: int = Field(ge=0, le=4094)
    priority: int = Field(ge=0, le=7)


class VlanStatus(Record):
    """VLAN mode and groups in display order."""

    enabled: bool
    mode: Literal["bridge", "tagged"]
    displayed_groups: tuple[VlanGroup, ...]


type _Mac = Annotated[str, Field(pattern=r"^(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$")]
type _Connection = Literal["wired", "wireless", "unknown"]


class AccessDevice(Record):
    """Offline policy entry identified by MAC address and connection type."""

    mac: _Mac
    connection: _Connection


class ConnectedDevice(AccessDevice):
    """Access decision and observed IPv4 address for a connected device."""

    ip: IPv4Address
    status: Literal["allowed", "blocked"]


class AccessControl(Record):
    """Configured policy, connected devices and the two offline lists."""

    enabled: bool
    new_devices: Literal["allow", "block"]
    connected: tuple[ConnectedDevice, ...]
    offline_allowed: tuple[AccessDevice, ...]
    offline_blocked: tuple[AccessDevice, ...]


def parse_ntp(document: bytes) -> NtpStatus:
    """Read the time source, selected zone and daylight saving switch."""
    try:
        page = Display(document)
        source = page.radio("use_ntpserver", {"netgear", "other"})
        return NtpStatus(
            server_source="netgear" if source == "netgear" else "custom",
            time_zone_label=page.selected("time_zone")[1],
            adjust_for_daylight_saving=page.switch("adjust"),
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid NTP settings display.") from None


def parse_ddns(document: bytes) -> DdnsStatus:
    """Read provider selection without retaining account fields."""
    try:
        page = Display(document)
        provider = page.selected("sysDNSProviderlist")[0]
        providers = {"netgear": "netgear", "dyndns": "dyndns", "noipdns": "no_ip"}
        choices = tuple(providers[code] for code, _ in page.options("sysDNSProviderlist"))
        if len(set(choices)) != len(choices):
            raise ValueError
        return DdnsStatus.model_validate(
            {
                "enabled": page.switch("sysDNSActive"),
                "provider": providers[provider],
                "available_providers": choices,
            }
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid dynamic DNS display.") from None


def parse_email(document: bytes) -> EmailStatus:
    """Read the delivery schedule and notification flags."""
    try:
        page = Display(document)
        frequency = {"0": "none", "1": "when_full", "2": "hourly", "3": "daily", "4": "weekly"}[
            page.selected("cfAlert_Select")[0]
        ]
        weekday = None
        hour = None
        if frequency == "weekly":
            weekdays = {str(index): day for index, day in enumerate(Weekday)}
            weekday = weekdays[page.selected("cfAlert_Day")[0]]
        if frequency in ("daily", "weekly"):
            raw = page.selected("cfAlert_Hour")[0]
            if raw not in {str(i) for i in range(1, 13)}:
                raise ValueError
            hour = int(raw) % 12 + (12 if page.radio("cfAlert_am", {"am", "pm"}) == "pm" else 0)
        return EmailStatus.model_validate(
            {
                "enabled": page.switch("email_notify"),
                "smtp_ssl": page.switch("smtp_ssl"),
                "smtp_authentication": page.switch("smtp_auth"),
                "immediate_alerts": page.switch("block_site"),
                "download_notifications": page.switch("gd_mail_notify"),
                "log_frequency": frequency,
                "weekday": weekday,
                "local_hour": hour,
            }
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid email settings display.") from None


def parse_led(document: bytes) -> LedStatus:
    """Decode the selected LED behavior."""
    try:
        page = Display(document)
        modes = {"blink": "blink_on_activity", "noblink": "no_blink", "off": "power_only"}
        return LedStatus.model_validate({"mode": modes[page.radio("led_ctrl", set(modes))]})
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid LED settings display.") from None


def parse_vlan(document: bytes) -> VlanStatus:
    """Read VLAN mode and the displayed group identifiers and priorities."""
    try:
        page = Display(document)
        mode = page.radio("vlan_enable", {"enable", "disable"})
        groups: list[VlanGroup] = []
        for _, _, _, tag, priority, _, _ in page.rows(
            ("", "Enable", "Name", "VLAN ID", "Priority", "Wired Ports", "Wireless")
        ):
            if not tag.isdecimal() or not priority.isdecimal():
                raise ValueError
            groups.append(VlanGroup(vlan_id=int(tag), priority=int(priority)))
        return VlanStatus(
            enabled=page.switch("vlan_bridge_enable"),
            mode="tagged" if mode == "enable" else "bridge",
            displayed_groups=tuple(groups),
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid VLAN settings display.") from None


def _connection(label: str) -> _Connection:
    if label.lower() == "wired":
        return "wired"
    if re.fullmatch(r"wireless(?:\(.*\))?", label, re.IGNORECASE):
        return "wireless"
    return "unknown"


def _offline(page: Display, marker: str) -> tuple[AccessDevice, ...]:
    """Return offline devices in table order for the selected marker, or an empty tuple for a blank list."""
    rows = page.rows(("", "Device Name", "MAC Address", "Connection Type"), marker=marker)
    if rows == [[]]:
        return ()
    return tuple(AccessDevice(mac=mac, connection=_connection(link)) for _, _, mac, link in rows)


def parse_access_control(document: bytes) -> AccessControl:
    """Read the default policy, connected devices and offline access lists."""
    try:
        page = Display(document)
        mode = page.radio("acmode", {"AllowNew", "BlockNew"})
        rows = page.rows(
            ("", "Status", "Device Name", "IP Address", "MAC Address", "Connection Type"),
            marker="all_sel",
        )
        connected: list[ConnectedDevice] = []
        for _, status, _, ip, mac, link in rows:
            connected.append(
                ConnectedDevice.model_validate(
                    {
                        "status": status.lower(),
                        "ip": ip,
                        "mac": mac,
                        "connection": _connection(link),
                    }
                )
            )
        return AccessControl(
            enabled=page.switch("acswitch"),
            new_devices="allow" if mode == "AllowNew" else "block",
            connected=tuple(connected),
            offline_allowed=_offline(page, "all_sel_allow"),
            offline_blocked=_offline(page, "all_sel_block"),
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid access control display.") from None


class WebManagement(Record):
    """Stored web administration preferences, independent of WAN reachability."""

    require_https: bool
    remote_enabled: bool
    remote_scope: Literal["single_host", "address_range", "everyone"]
    remote_port: int = Field(ge=1, le=65535)


class OperationMode(Record):
    """Selected router role. The separate Device Mode menu is unrelated to this read."""

    mode: Literal["router", "access_point", "bridge"]


def parse_web_management(document: bytes) -> WebManagement:
    """Expose the access policy without publishing any addresses."""
    try:
        page = Display(document)
        scopes = {"ip_single": "single_host", "ip_range": "address_range", "all": "everyone"}
        return WebManagement.model_validate(
            {
                "require_https": page.switch("local_mg_enable"),
                "remote_enabled": page.switch("remote_mg_enable"),
                "remote_scope": scopes[page.radio("rm_access", set(scopes))],
                "remote_port": page.number("http_rmport"),
            }
        )
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid web management display.") from None


def parse_operation_mode(document: bytes) -> OperationMode:
    """Return the stored role without opening a setup wizard."""
    try:
        page = Display(document)
        modes = {"router": "router", "ap": "access_point", "bridge": "bridge"}
        return OperationMode.model_validate({"mode": modes[page.radio("operation_type", set(modes))]})
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid router operation mode display.") from None
