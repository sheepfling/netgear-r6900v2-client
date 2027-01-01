"""SOAP response contracts. The XML decoder projects only declared fields."""

import re
from enum import Enum
from ipaddress import IPv4Address
from typing import Annotated, ClassVar

from pydantic import BeforeValidator, Field

from ._model import Record
from ._network import Channel, Connection, DeviceAccess, Signal, parse_channel

__all__ = [
    "Access",
    "Action",
    "Attached",
    "Bandwidth",
    "Filter",
    "Guest",
    "Guest5",
    "Identity",
    "Lan",
    "Limit",
    "Link",
    "Meter",
    "Parental",
    "Qos",
    "Radio",
    "Radio5",
    "Resources",
    "Response",
    "SmartConnect",
    "Traffic",
    "Wan",
]


class Action(Enum):
    LOGIN = ("DeviceConfig", "SOAPLogin")
    INFO = ("DeviceInfo", "GetInfo")
    DEVICES = ("DeviceInfo", "GetAttachDevice")
    WAN = ("WANIPConnection", "GetInfo")
    LAN = ("LANConfigSecurity", "GetInfo")
    BANDWIDTH = ("AdvancedQoS", "GetBandwidthControlOptions")
    RADIO_24 = ("WLANConfiguration", "GetInfo")
    RADIO_5 = ("WLANConfiguration", "Get5GInfo")
    GUEST_24 = ("WLANConfiguration", "GetGuestAccessEnabled")
    GUEST_5 = ("WLANConfiguration", "Get5GGuestAccessEnabled")
    SMART_CONNECT = ("WLANConfiguration", "IsSmartConnectEnabled")
    RESOURCES = ("DeviceInfo", "GetSystemInfo")
    QOS = ("AdvancedQoS", "GetQoSEnableStatus")
    ACCESS_CONTROL = ("DeviceConfig", "GetBlockDeviceEnableStatus")
    PARENTAL = ("ParentalControl", "GetEnableStatus")
    METER = ("DeviceConfig", "GetTrafficMeterEnabled")
    LINKS = ("DeviceInfo", "GetAttachDevice2")
    FILTER = ("DeviceConfig", "GetInfo")
    LIMIT = ("DeviceConfig", "GetTrafficMeterOptions")
    TRAFFIC = ("DeviceConfig", "GetTrafficMeterStatistics")


def _flag(value: object) -> bool:
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "1"):
            return True
        if text in ("false", "0"):
            return False
    raise ValueError("Unrecognized firmware switch.")


def _unsigned(value: object) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value.strip()):
        raise ValueError("Expected unsigned decimal digits.")
    return int(value)


def _rate(value: object) -> float:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value.strip()):
        raise ValueError("Expected a nonnegative decimal rate.")
    return float(value)


def _blank(value: object) -> object:
    return None if isinstance(value, str) and not value.strip() else value


type _Switch = Annotated[bool, BeforeValidator(_flag)]
type _Number = Annotated[int, BeforeValidator(_unsigned)]
type _Rate = Annotated[float, Field(allow_inf_nan=False), BeforeValidator(_rate)]
type _OptionalNumber = Annotated[_Number | None, BeforeValidator(_blank)]


class Response(Record):
    """An action and its expected response schema travel together."""

    action: ClassVar[Action]

    @classmethod
    def field_names(cls, *, required_only: bool = False) -> tuple[str, ...]:
        """Return recognized XML names in declaration order, optionally omitting optional tags."""
        return tuple(
            str(field.validation_alias)
            for field in cls.model_fields.values()
            if not required_only or field.is_required()
        )


class Identity(Response):
    """Reported device identity without serial numbers."""

    action = Action.INFO
    model: str = Field(validation_alias="ModelName", repr=False)
    firmware: str = Field(validation_alias="Firmwareversion", repr=False)


class Attached(Response):
    """Counted attached-device payload."""

    action = Action.DEVICES
    payload: str = Field(validation_alias="NewAttachDevice", repr=False)


class Lan(Response):
    """Local IPv4 network and DHCP switch."""

    action = Action.LAN
    address: IPv4Address = Field(validation_alias="NewLANIP", repr=False)
    mask: IPv4Address = Field(validation_alias="NewLANSubnet", repr=False)
    dhcp: _Switch = Field(validation_alias="NewDHCPEnabled", repr=False)


class Wan(Response):
    """WAN configuration and ordered DNS text."""

    action = Action.WAN
    enabled: _Switch = Field(validation_alias="NewEnable", repr=False)
    connection_type: str = Field(validation_alias="NewConnectionType", repr=False)
    addressing: str = Field(validation_alias="NewAddressingType", repr=False)
    address: IPv4Address = Field(validation_alias="NewExternalIPAddress", repr=False)
    mask: IPv4Address = Field(validation_alias="NewSubnetMask", repr=False)
    gateway: IPv4Address = Field(validation_alias="NewDefaultGateway", repr=False)
    mtu: _Number = Field(validation_alias="NewMaxMTUSize", repr=False)
    dns_enabled: _Switch = Field(validation_alias="NewDNSEnabled", repr=False)
    dns_servers: str = Field(validation_alias="NewDNSServers", repr=False)
    mac_override: Annotated[_Switch | None, BeforeValidator(_blank)] = Field(
        default=None, validation_alias="NewMACAddressOverride", repr=False
    )


class Radio(Response):
    """Radio fields excluding network identifiers."""

    action = Action.RADIO_24
    enabled: _Switch = Field(validation_alias="NewEnable", repr=False)
    broadcast: _Switch = Field(validation_alias="NewSSIDBroadcast", repr=False)
    status: str = Field(validation_alias="NewStatus", repr=False)
    channel: Annotated[Channel, BeforeValidator(parse_channel)] = Field(validation_alias="NewChannel", repr=False)
    mode: str = Field(validation_alias="NewWirelessMode", repr=False)
    security: str = Field(validation_alias="NewBasicEncryptionModes", repr=False)
    wpa_mode: str = Field(default="", validation_alias="NewWPAEncryptionModes", repr=False)


class Radio5(Radio):
    """5 GHz variant of the same response."""

    action = Action.RADIO_5


class Guest(Response):
    """Per-band guest switch."""

    action = Action.GUEST_24
    enabled: _Switch = Field(validation_alias="NewGuestAccessEnabled", repr=False)


class Guest5(Guest):
    """5 GHz variant of the same response."""

    action = Action.GUEST_5


class SmartConnect(Response):
    """Band steering switch."""

    action = Action.SMART_CONNECT
    enabled: _Switch = Field(validation_alias="NewSmartConnectEnable", repr=False)


class Parental(Response):
    """Parental control switch."""

    action = Action.PARENTAL
    enabled: _Switch = Field(validation_alias="ParentalControl", repr=False)


class Access(Response):
    """Access control switch."""

    action = Action.ACCESS_CONTROL
    enabled: _Switch = Field(validation_alias="NewBlockDeviceEnable", repr=False)


class Resources(Response):
    """Utilization and optional capacity readings."""

    action = Action.RESOURCES
    physical_flash: _OptionalNumber = Field(default=None, validation_alias="NewPhysicalFlash", repr=False)
    available_flash: _OptionalNumber = Field(default=None, validation_alias="NewAvailableFlash", repr=False)
    physical_memory: _OptionalNumber = Field(default=None, validation_alias="NewPhysicalMemory", repr=False)
    cpu: _Number = Field(validation_alias="NewCPUUtilization", repr=False)
    memory: _Number = Field(validation_alias="NewMemoryUtilization", repr=False)


class Qos(Response):
    """QoS switch."""

    action = Action.QOS
    enabled: _Switch = Field(validation_alias="NewQoSEnableStatus", repr=False)


class Bandwidth(Response):
    """Reported bandwidth fields in firmware units."""

    action = Action.BANDWIDTH
    uplink: _Rate = Field(validation_alias="NewUplinkBandwidth", repr=False)
    downlink: _Rate = Field(validation_alias="NewDownlinkBandwidth", repr=False)
    method: _Number = Field(validation_alias="NewSettingMethod", repr=False)


class Meter(Response):
    """Traffic meter switch."""

    action = Action.METER
    enabled: _Switch = Field(validation_alias="NewTrafficMeterEnable", repr=False)


class Filter(Response):
    """Site blocking mode code."""

    action = Action.FILTER
    code: _Number = Field(validation_alias="NewBlockSiteEnable", repr=False)


class Limit(Response):
    """Traffic limit and restart schedule."""

    action = Action.LIMIT
    control: str = Field(validation_alias="NewControlOption", repr=False)
    limit: _Number = Field(validation_alias="NewMonthlyLimit", repr=False)
    hour: _Number = Field(validation_alias="RestartHour", repr=False)
    minute: _Number = Field(validation_alias="RestartMinute", repr=False)
    day: _Number = Field(validation_alias="RestartDay", repr=False)


class Traffic(Response):
    """Directional counters and connection times in each reporting period."""

    action = Action.TRAFFIC
    today_time: str = Field(validation_alias="NewTodayConnectionTime", repr=False)
    today_upload: str = Field(validation_alias="NewTodayUpload", repr=False)
    today_download: str = Field(validation_alias="NewTodayDownload", repr=False)
    yesterday_time: str = Field(validation_alias="NewYesterdayConnectionTime", repr=False)
    yesterday_upload: str = Field(validation_alias="NewYesterdayUpload", repr=False)
    yesterday_download: str = Field(validation_alias="NewYesterdayDownload", repr=False)
    week_time: str = Field(validation_alias="NewWeekConnectionTime", repr=False)
    week_upload: str = Field(validation_alias="NewWeekUpload", repr=False)
    week_download: str = Field(validation_alias="NewWeekDownload", repr=False)
    month_time: str = Field(validation_alias="NewMonthConnectionTime", repr=False)
    month_upload: str = Field(validation_alias="NewMonthUpload", repr=False)
    month_download: str = Field(validation_alias="NewMonthDownload", repr=False)
    last_month_time: str = Field(validation_alias="NewLastMonthConnectionTime", repr=False)
    last_month_upload: str = Field(validation_alias="NewLastMonthUpload", repr=False)
    last_month_download: str = Field(validation_alias="NewLastMonthDownload", repr=False)


class Link(Response):
    """One detailed link row without network names or hardware identifiers."""

    action = Action.LINKS
    ip: IPv4Address = Field(validation_alias="IP", repr=False)
    connection: Connection = Field(validation_alias="ConnectionType", repr=False)
    speed: _OptionalNumber = Field(validation_alias="Linkspeed", repr=False)
    signal: Annotated[Annotated[Signal, BeforeValidator(_unsigned)] | None, BeforeValidator(_blank)] = Field(
        validation_alias="SignalStrength", repr=False
    )
    access: DeviceAccess = Field(validation_alias="AllowOrBlock", repr=False)
