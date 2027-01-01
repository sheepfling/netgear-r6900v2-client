"""Read stored primary and guest preferences without retaining names or keys."""

from enum import StrEnum
from types import MappingProxyType
from typing import Final, Self

from lxml import etree
from pydantic import Field, model_validator

from ._model import Record
from ._network import MAX_CHANNEL_24, MIN_CHANNEL_5, Channel, parse_channel
from .display import Display
from .soap import RouterError

__all__ = [
    "GuestBand",
    "GuestSettings",
    "PrimaryBand",
    "PrimarySettings",
    "SecurityMode",
    "parse_guest",
    "parse_primary",
]


class SecurityMode(StrEnum):
    """Normalized primary or guest wireless security selection."""

    OPEN = "open"
    WEP = "wep"
    WPA_PSK = "wpa_psk"
    WPA2_PSK = "wpa2_psk"
    MIXED_PSK = "wpa_wpa2_psk"
    ENTERPRISE = "enterprise"


_MODES: Final[MappingProxyType[str, SecurityMode]] = MappingProxyType(
    {
        "Disable": SecurityMode.OPEN,
        "WEP": SecurityMode.WEP,
        "WPA-PSK": SecurityMode.WPA_PSK,
        "WPA2-PSK": SecurityMode.WPA2_PSK,
        "AUTO-PSK": SecurityMode.MIXED_PSK,
        "WPA-ENTER": SecurityMode.ENTERPRISE,
    }
)


class _Band(Record):
    """Broadcast and security preferences for one primary network."""

    broadcast: bool
    security_mode: SecurityMode


class PrimaryBand(_Band):
    """Stored channel and advertised mode ceiling, independent of current link rates."""

    channel: Channel
    mode_max_mbps: int = Field(strict=True, gt=0)


class GuestBand(_Band):
    """Guest network settings including the combined local access switch."""

    enabled: bool
    allow_local_access: bool = Field(description="Combined permission for guests to see each other and access the LAN.")


class GuestSettings(Record):
    """Stored guest preferences for both radios."""

    band_2_4: GuestBand
    band_5: GuestBand


class PrimarySettings(Record):
    """Primary radio preferences and the 2.4 GHz coexistence switch."""

    band_2_4: PrimaryBand
    band_5: PrimaryBand
    coexistence_20_40_mhz: bool = Field(description="2.4 GHz bandwidth coexistence setting.")

    @model_validator(mode="after")
    def _validate_bands(self) -> Self:
        """Reject settings and mode labels belonging to the other frame."""
        low, high = self.band_2_4, self.band_5
        if (low.channel != "Auto" and low.channel > MAX_CHANNEL_24) or low.mode_max_mbps not in (54, 289, 600):
            raise ValueError("Invalid primary 2.4 GHz settings.")
        if (high.channel != "Auto" and high.channel < MIN_CHANNEL_5) or high.mode_max_mbps not in (289, 600, 1300):
            raise ValueError("Invalid primary 5 GHz settings.")
        return self


def _security(page: Display, suffix: str, selection: str) -> SecurityMode:
    if page.field("h_ssidSelect" + suffix) != selection:
        raise ValueError
    return _MODES[page.radio("security_type" + suffix, set(_MODES))]


def parse_guest(low: bytes, high: bytes) -> GuestSettings:
    """Read the two guest frames. A disabled network can retain preferences."""

    def band(document: bytes, suffix: str) -> GuestBand:
        page = Display(document)
        return GuestBand(
            security_mode=_security(page, suffix, "2"),
            broadcast=page.switch("enable_ssid_bc" + suffix),
            enabled=page.switch("enable_bssid" + suffix),
            allow_local_access=page.switch("allow_access" + suffix),
        )

    try:
        return GuestSettings(band_2_4=band(low, ""), band_5=band(high, "_an"))
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid guest wireless display.") from None


def parse_primary(low: bytes, high: bytes) -> PrimarySettings:
    """Read stored primary preferences from the matching band displays."""

    def band(page: Display, suffix: str) -> PrimaryBand:
        (selector,) = page.root.findall(f".//select[@name='w_channel{suffix}']")
        if selector.get("multiple") is not None:
            raise ValueError
        code = page.field("h_w_channel" + suffix)
        mode, label = page.selected("opmode" + suffix)
        speed = {"54": 54, "145": 289, "300": 600, "450": 1300}[mode]
        if label != f"Up to {speed} Mbps":
            raise ValueError
        return PrimaryBand(
            security_mode=_security(page, suffix, "1"),
            broadcast=page.switch("ssid_bc" + suffix),
            channel="Auto" if code == "0" else parse_channel(code),
            mode_max_mbps=speed,
        )

    try:
        page = Display(low)
        return PrimarySettings(
            band_2_4=band(page, ""),
            band_5=band(Display(high), "_an"),
            coexistence_20_40_mhz=page.switch("enable_bss_coexist"),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid primary wireless display.") from None
