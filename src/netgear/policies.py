"""Read configured filtering policies and per-band radio preferences."""

from enum import StrEnum
from ipaddress import IPv4Address
from typing import Annotated, Literal

from lxml import etree
from pydantic import Field

from ._model import Record
from .display import Display
from .soap import RouterError

__all__ = [
    "AdvancedRadio",
    "AdvancedWireless",
    "BlockingMode",
    "BlockingSchedule",
    "RadioPeriod",
    "ServiceBlocking",
    "ServiceRule",
    "SiteBlocking",
    "Weekday",
    "parse_advanced_wireless",
    "parse_schedule",
    "parse_services",
    "parse_sites",
]


type _Text = Annotated[str, Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")]


class BlockingMode(StrEnum):
    """When the router applies the corresponding blocking policy."""

    NEVER = "never"
    SCHEDULED = "scheduled"
    ALWAYS = "always"


class SiteBlocking(Record):
    """Configured list and optional exempt device. Keywords are untrusted text."""

    mode: BlockingMode
    keywords: tuple[_Text, ...]
    trusted_ip: IPv4Address | None


class ServiceRule(Record):
    """Preserve firmware labels, including ranges and non-numeric selections."""

    service_type: _Text
    port: _Text
    ip_scope: _Text


class ServiceBlocking(Record):
    """Service blocking mode and its ordered policy rules."""

    mode: BlockingMode
    rules: tuple[ServiceRule, ...]


class Weekday(StrEnum):
    """Router-local schedule day."""

    SUNDAY = "sunday"
    MONDAY = "monday"
    TUESDAY = "tuesday"
    WEDNESDAY = "wednesday"
    THURSDAY = "thursday"
    FRIDAY = "friday"
    SATURDAY = "saturday"


class BlockingSchedule(Record):
    """Shared router-local schedule, independent of either policy's selected mode."""

    days: tuple[Weekday, ...]
    all_day: bool
    start_minute: int = Field(ge=0, le=1439, description="Minutes from local midnight.")
    end_minute: int = Field(ge=0, le=1440, description="1440 denotes end of day.")
    time_zone_label: _Text
    adjust_for_daylight_saving: bool


class RadioPeriod(Record):
    """One scheduled radio-off period as displayed by the firmware."""

    start: _Text
    end: _Text
    recurrence: _Text


class AdvancedRadio(Record):
    """Per-band thresholds, transmit power and scheduled off periods."""

    enabled: bool
    fragmentation_threshold: int = Field(ge=256, le=2346)
    rts_threshold: int = Field(ge=1, le=2347)
    preamble: Literal["short", "long"] | None
    transmit_power_percent: int = Field(ge=1, le=100)
    schedule_enabled: bool
    off_periods: tuple[RadioPeriod, ...]


class AdvancedWireless(Record):
    """Both radio preferences and shared performance switches."""

    band_2_4: AdvancedRadio
    band_5: AdvancedRadio
    implicit_beamforming: bool
    mu_mimo: bool
    airtime_fairness: bool


def _mode(page: Display) -> BlockingMode:
    modes = {
        "never": BlockingMode.NEVER,
        "perschedule": BlockingMode.SCHEDULED,
        "always": BlockingMode.ALWAYS,
    }
    return modes[page.radio("skeyword", set(modes))]


def parse_sites(document: bytes) -> SiteBlocking:
    """Read the blocking mode, configured keywords and optional trusted address."""
    try:
        page = Display(document)
        keywords = tuple(label for _, label in page.options("cfKeyWord_DomainList"))
        if not keywords and page.field("h_KeyWordList").strip():
            raise ValueError
        trusted = IPv4Address(page.field("c4_cfTrusted_IPAddress")) if page.switch("trustipenble") else None
        return SiteBlocking(mode=_mode(page), keywords=keywords, trusted_ip=trusted)
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid site blocking display.") from None


def parse_services(document: bytes) -> ServiceBlocking:
    """Read service rules and their shared blocking mode."""
    try:
        page = Display(document)
        rules: list[ServiceRule] = []
        for _, number, kind, port, scope in page.rows(("", "#", "Service Type", "Port", "IP Address")):
            if not number.isdecimal():
                raise ValueError
            rules.append(ServiceRule(service_type=kind, port=port, ip_scope=scope))
        return ServiceBlocking(mode=_mode(page), rules=tuple(rules))
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid service blocking display.") from None


def _minute(page: Display, prefix: str) -> int:
    hour = page.number(prefix + "hour")
    minute = page.number(prefix + "minute")
    if minute > 59:
        raise ValueError
    return hour * 60 + minute


def parse_schedule(document: bytes) -> BlockingSchedule:
    """Read router-local periods shared by both blocking policies."""
    try:
        page = Display(document)
        days = (
            tuple(Weekday)
            if page.switch("checkboxNameAll")
            else tuple(day for day in Weekday if page.switch("checkboxName" + day.value[:3].title()))
        )
        all_day = page.switch("checkboxNamehours")
        return BlockingSchedule(
            days=days,
            all_day=all_day,
            start_minute=0 if all_day else _minute(page, "start"),
            end_minute=1440 if all_day else _minute(page, "end"),
            time_zone_label=page.selected("time_zone")[1],
            adjust_for_daylight_saving=page.switch("adjust"),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid blocking schedule display.") from None


def _band(page: Display, *, five: bool) -> AdvancedRadio:
    suffix = "_an" if five else ""
    preamble = page.selected("enable_shortpreamble" + suffix, allow_blank=True)[0]
    power = page.selected("wifi_power_percent1" if five else "wifi_power_percent")[0]
    rows = page.rows(
        ("Period", "Start", "End", "Recurrence Pattern"),
        "WirelessOnOff5G" if five else "WirelessOnOff",
    )
    return AdvancedRadio.model_validate(
        {
            "enabled": page.switch("enable_ap" + suffix),
            "fragmentation_threshold": page.number("frag" + suffix),
            "rts_threshold": page.number("rts" + suffix),
            "preamble": {"1": "long", "2": "short", "": None}[preamble],
            "transmit_power_percent": int(power),
            "schedule_enabled": page.switch("wireless_schedule" + suffix),
            "off_periods": tuple(
                RadioPeriod(start=start, end=end, recurrence=pattern) for _, start, end, pattern in rows
            ),
        }
    )


def parse_advanced_wireless(document: bytes) -> AdvancedWireless:
    """Read radio preferences and schedules without pairing clients."""
    try:
        page = Display(document)
        return AdvancedWireless(
            band_2_4=_band(page, five=False),
            band_5=_band(page, five=True),
            implicit_beamforming=page.switch("beamfromaing_enable"),
            mu_mimo=page.switch("mumimo_enable"),
            airtime_fairness=page.switch("airtimefairness_enable"),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid advanced wireless display.") from None
