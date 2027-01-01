"""Typed read models and R6900v2 SOAP field conversions."""

import re
from ipaddress import IPv4Address
from typing import Annotated, Literal, Self

from pydantic import BeforeValidator, Field, NonNegativeInt, model_validator

from . import _responses as wire
from ._model import Record
from ._network import MAX_CHANNEL_24, MIN_CHANNEL_5, Channel, parse_channel
from .inventory import DeviceLink, parse_device_inventory
from .soap import InvalidXml, RouterError, Soap

__all__ = [
    "AccessStatus",
    "Bandwidth",
    "DeviceLink",
    "FilterStatus",
    "LanStatus",
    "LimitStatus",
    "LinksStatus",
    "Management",
    "MeterReading",
    "ParentalControls",
    "QosStatus",
    "Radio",
    "Resources",
    "TrafficPeriod",
    "TrafficStatus",
    "WanStatus",
    "WirelessStatus",
    "parse_meter_reading",
    "parse_traffic_period",
]


type _Rate = Annotated[float, Field(ge=0, allow_inf_nan=False)]
type _Label = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[ -~]+$")]


class LinksStatus(Record):
    """Current connections in router order, excluding names, SSIDs and MAC addresses."""

    source: Literal["detailed", "basic"] = Field(description="Basic records can lack the Wi-Fi band.")
    devices: tuple[DeviceLink, ...]


class FilterStatus(Record):
    """Site blocking setting without any filtering rules."""

    site_blocking_code: NonNegativeInt


class LimitStatus(Record):
    """Traffic control and counter reset schedule in router time."""

    control: _Label
    monthly_limit: NonNegativeInt
    restart_hour: int = Field(ge=0, le=23)
    restart_minute: int = Field(ge=0, le=59)
    restart_day: int = Field(ge=1, le=31)


class LanStatus(Record):
    """Router IPv4 settings on the local network."""

    address: IPv4Address
    subnet_mask: IPv4Address
    dhcp_enabled: bool


class WanStatus(Record):
    """Upstream IPv4 settings. An upstream address can itself be private."""

    enabled: bool
    connection_type: _Label
    addressing: _Label
    address: IPv4Address
    subnet_mask: IPv4Address
    gateway: IPv4Address
    mtu: int = Field(gt=0, le=65535, description="Maximum transmission unit in bytes.")
    mac_override_enabled: bool | None = None
    dns_enabled: bool
    dns_servers: tuple[IPv4Address, ...] = Field(description="Router-reported DNS servers in order.")


class Radio(Record):
    """Per-band radio settings without network names, hardware addresses or keys."""

    enabled: bool
    status: _Label
    broadcast: bool
    channel: Annotated[Channel, BeforeValidator(parse_channel)] = Field(
        description="Automatic selection or the radio channel number."
    )
    mode: _Label = Field(description="Advertised wireless mode, not measured link speed.")
    security: _Label = Field(description="Router-reported basic encryption mode.")
    wpa_mode: _Label | None = None
    guest_enabled: bool


class WirelessStatus(Record):
    """Settings for the two radios and band steering."""

    band_2_4: Radio = Field(description="Primary and guest radio settings for 2.4 GHz.")
    band_5: Radio = Field(description="Primary and guest radio settings for 5 GHz.")
    smart_connect: bool = Field(description="Whether the router steers devices between bands.")

    @model_validator(mode="after")
    def _check_bands(self) -> Self:
        """Reject a channel assigned to the other radio."""
        if isinstance(self.band_2_4.channel, int) and self.band_2_4.channel > MAX_CHANNEL_24:
            raise ValueError("Invalid channel for 2.4 GHz.")
        if isinstance(self.band_5.channel, int) and self.band_5.channel < MIN_CHANNEL_5:
            raise ValueError("Invalid channel for 5 GHz.")
        return self


class ParentalControls(Record):
    """Local parental control switch, without provider account information."""

    enabled: bool


class AccessStatus(Record):
    """Feature switches, independent of individual rules or enforcement."""

    access_control_enabled: bool
    parental_controls_enabled: bool


class Resources(Record):
    """Point-in-time device utilization as reported by the firmware."""

    cpu_percent: int = Field(ge=0, le=100)
    memory_percent: int = Field(ge=0, le=100)
    physical_memory: NonNegativeInt | None = Field(default=None, description="Physical memory in firmware units.")
    physical_flash: NonNegativeInt | None = Field(default=None, description="Total flash in firmware units.")
    available_flash: NonNegativeInt | None = Field(default=None, description="Available flash in firmware units.")


class Bandwidth(Record):
    """QoS configuration values in firmware units, without a speed test."""

    uplink: _Rate
    downlink: _Rate
    method_code: NonNegativeInt


class QosStatus(Record):
    """QoS switch and bandwidth configuration."""

    enabled: bool
    bandwidth: Bandwidth


class MeterReading(Record):
    """One firmware traffic counter and optional average in reported units."""

    total: _Rate | None
    average: _Rate | None


class TrafficPeriod(Record):
    """One traffic-meter interval. Missing counters remain null."""

    connection_minutes: NonNegativeInt | None
    upload: MeterReading
    download: MeterReading


class TrafficStatus(Record):
    """Meter switch and historical counters, which can be stale when disabled."""

    enabled: bool
    today: TrafficPeriod
    yesterday: TrafficPeriod
    week: TrafficPeriod
    month: TrafficPeriod
    last_month: TrafficPeriod


def parse_meter_reading(raw: str) -> MeterReading:
    """Parse a total and optional average, preserving unavailable values."""

    def amount(text: str) -> float | None:
        if text == "--":
            return None
        if not re.fullmatch(r"(?:\d+|\d{1,3}(?:,\d{3})+)(?:\.\d+)?", text):
            raise ValueError("Invalid counter")
        return float(text.replace(",", ""))

    total, separator, average = raw.strip().partition("/")
    return MeterReading(total=amount(total), average=amount(average) if separator else None)


def parse_traffic_period(duration: str, upload: str, download: str) -> TrafficPeriod:
    """Read one period's elapsed time and two counters without exporting the raw response."""
    elapsed = duration.strip()
    minutes = None
    if elapsed not in ("--", "--:--"):
        if not re.fullmatch(r"\d+:[0-5]\d", elapsed):
            raise ValueError("Invalid duration")
        hours, minute = elapsed.split(":")
        minutes = int(hours) * 60 + int(minute)
    return TrafficPeriod(
        connection_minutes=minutes,
        upload=parse_meter_reading(upload),
        download=parse_meter_reading(download),
    )


class Management:
    """R6900v2 reads on an authenticated SDK session."""

    def __init__(self, soap: Soap) -> None:
        """Bind the authenticated SOAP transport."""
        self._soap = soap

    async def get_lan_status(self) -> LanStatus:
        """Return the local router address, mask and DHCP server switch."""
        d = await self._soap.read(wire.Lan)
        try:
            return LanStatus(
                address=d.address,
                subnet_mask=d.mask,
                dhcp_enabled=d.dhcp,
            )
        except ValueError:
            raise RouterError("Invalid LAN settings.") from None

    async def get_wan_status(self) -> WanStatus:
        """Return upstream IPv4 and DNS settings without MAC addresses."""
        d = await self._soap.read(wire.Wan)
        try:
            servers = tuple(IPv4Address(s) for s in re.split(r"[,;\s]+", d.dns_servers.strip()) if s)
            return WanStatus(
                enabled=d.enabled,
                connection_type=d.connection_type,
                addressing=d.addressing,
                address=d.address,
                subnet_mask=d.mask,
                gateway=d.gateway,
                mtu=d.mtu,
                mac_override_enabled=d.mac_override,
                dns_enabled=d.dns_enabled,
                dns_servers=servers,
            )
        except ValueError:
            raise RouterError("Invalid WAN settings.") from None

    async def _radio(self, band: type[wire.Radio], guest: type[wire.Guest]) -> Radio:
        """Return the radio and guest switch for one band."""
        d = await self._soap.read(band)
        guest_info = await self._soap.read(guest)
        return Radio(
            enabled=d.enabled,
            status=d.status,
            broadcast=d.broadcast,
            channel=d.channel,
            mode=d.mode,
            security=d.security,
            wpa_mode=d.wpa_mode or None,
            guest_enabled=guest_info.enabled,
        )

    async def get_wireless_status(self) -> WirelessStatus:
        """Return both bands, guest switches and Smart Connect."""
        try:
            return WirelessStatus(
                band_2_4=await self._radio(wire.Radio, wire.Guest),
                band_5=await self._radio(wire.Radio5, wire.Guest5),
                smart_connect=(await self._soap.read(wire.SmartConnect)).enabled,
            )
        except ValueError:
            raise RouterError("Invalid wireless settings.") from None

    async def get_parental_controls(self) -> ParentalControls:
        """Read the local SOAP switch without visiting the provider website."""
        fields = await self._soap.read(wire.Parental)
        try:
            return ParentalControls(enabled=fields.enabled)
        except ValueError:
            raise RouterError("Invalid parental controls status.") from None

    async def get_access_status(self) -> AccessStatus:
        """Read the device blocking and parental control switches."""
        try:
            return AccessStatus(
                access_control_enabled=(await self._soap.read(wire.Access)).enabled,
                parental_controls_enabled=(await self.get_parental_controls()).enabled,
            )
        except ValueError:
            raise RouterError("Invalid access control status.") from None

    async def get_resources(self) -> Resources:
        """Return utilization and firmware-reported memory and flash capacities."""
        d = await self._soap.read(wire.Resources)
        try:
            flash = d.physical_flash
            available = d.available_flash
            if available is not None and flash is not None and available > flash:
                raise ValueError
            return Resources(
                physical_memory=d.physical_memory,
                physical_flash=flash,
                available_flash=available,
                cpu_percent=d.cpu,
                memory_percent=d.memory,
            )
        except ValueError:
            raise RouterError("Invalid resource utilization.") from None

    async def get_qos_status(self) -> QosStatus:
        """Return QoS and configured bandwidth without initiating a speed test."""
        try:
            enabled = (await self._soap.read(wire.Qos)).enabled
            d = await self._soap.read(wire.Bandwidth)
            return QosStatus(
                enabled=enabled,
                bandwidth=Bandwidth(
                    uplink=d.uplink,
                    downlink=d.downlink,
                    method_code=d.method,
                ),
            )
        except ValueError:
            raise RouterError("Invalid QoS settings.") from None

    async def get_traffic_status(self) -> TrafficStatus:
        """Read the meter switch and all five time windows without enabling collection."""
        try:
            enabled = (await self._soap.read(wire.Meter)).enabled
            d = await self._soap.read(wire.Traffic)
            return TrafficStatus(
                enabled=enabled,
                today=parse_traffic_period(d.today_time, d.today_upload, d.today_download),
                yesterday=parse_traffic_period(d.yesterday_time, d.yesterday_upload, d.yesterday_download),
                week=parse_traffic_period(d.week_time, d.week_upload, d.week_download),
                month=parse_traffic_period(d.month_time, d.month_upload, d.month_download),
                last_month=parse_traffic_period(d.last_month_time, d.last_month_upload, d.last_month_download),
            )
        except ValueError:
            raise RouterError("Invalid traffic meter response.") from None

    async def get_links_status(self) -> LinksStatus:
        """Read per-device connections and link metrics."""
        try:
            rows = await self._soap.links()
        except InvalidXml:
            pass
        else:
            return self._parse_links(rows)

        # Discard the complete malformed document. Never join two device snapshots.
        fields = await self._soap.read(wire.Attached)
        inventory = parse_device_inventory(fields.payload)
        return LinksStatus(source="basic", devices=tuple(row.link() for row in inventory.devices))

    @staticmethod
    def _parse_links(rows: tuple[wire.Link, ...]) -> LinksStatus:
        """Validate each row by field name before publishing the entire snapshot."""
        try:
            return LinksStatus(
                source="detailed",
                devices=tuple(
                    DeviceLink(
                        ip=row.ip, connection=row.connection, link_speed=row.speed, signal=row.signal, access=row.access
                    )
                    for row in rows
                ),
            )
        except ValueError:
            raise RouterError("Invalid device link record.") from None

    async def get_filter_status(self) -> FilterStatus:
        """Return the firmware site blocking code without assuming a mode mapping."""
        fields = await self._soap.read(wire.Filter)
        try:
            return FilterStatus(site_blocking_code=fields.code)
        except ValueError:
            raise RouterError("Invalid site blocking code.") from None

    async def get_limit_status(self) -> LimitStatus:
        """Read the configured traffic limit and reset schedule."""
        fields = await self._soap.read(wire.Limit)
        try:
            return LimitStatus(
                control=fields.control,
                monthly_limit=fields.limit,
                restart_hour=fields.hour,
                restart_minute=fields.minute,
                restart_day=fields.day,
            )
        except ValueError:
            raise RouterError("Invalid traffic limit settings.") from None
