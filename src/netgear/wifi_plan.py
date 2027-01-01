"""Preview and verify Wi-Fi preferences without handling SSIDs or keys."""

from typing import Literal

from pydantic import Field, StrictBool

from ._model import Record
from ._network import Channel, Channel5, Channel24
from .management import Radio, WirelessStatus
from .policies import AdvancedRadio, AdvancedWireless
from .wireless import PrimarySettings

__all__ = ["BandPlan", "BandVerification", "WifiPlan", "WifiRequest", "WifiVerification", "plan_wifi", "verify_wifi"]


class WifiRequest(Record):
    """An omitted preference keeps the current setting. No credentials are accepted."""

    radio_2_4: StrictBool | None = Field(default=None, description="Requested 2.4 GHz radio state.")
    radio_5: StrictBool | None = Field(default=None, description="Requested 5 GHz radio state.")
    channel_2_4: Channel24 | None = Field(default=None, description="Automatic or numbered 2.4 GHz channel.")
    channel_5: Channel5 | None = Field(default=None, description="Automatic or numbered 5 GHz channel.")
    smart_connect: StrictBool | None = Field(default=None, description="Requested band steering state.")
    rotate_password: Literal["2.4", "5", "both"] | None = Field(
        default=None, description="Bands requiring a new password. Never send a password here."
    )


class BandPlan(Record):
    """Current and proposed radio settings, without SSIDs or keys."""

    enabled: bool
    proposed_enabled: bool
    channel: Channel
    proposed_channel: Channel
    rotate_password: bool
    guest_enabled: bool


class WifiPlan(Record):
    """Preview only. Warnings identify dependencies before any manual changes."""

    band_2_4: BandPlan
    band_5: BandPlan
    smart_connect: bool
    proposed_smart_connect: bool
    warnings: tuple[str, ...]


def plan_wifi(current: WirelessStatus, request: WifiRequest) -> WifiPlan:
    """Compare two bands locally. Never submit changes or infer client connectivity."""
    warnings: list[str] = []

    def band(label: Literal["2.4", "5"], radio: Radio, enabled: bool | None, channel: Channel | None) -> BandPlan:
        target = radio.enabled if enabled is None else enabled
        selected = radio.channel if channel is None else channel
        rotate = request.rotate_password in ("both", label)
        if radio.enabled and not target:
            warnings.append(f"Turning off {label} GHz disconnects its clients.")
            if radio.guest_enabled:
                warnings.append(f"The {label} GHz guest network also depends on this radio.")
        if selected != radio.channel:
            warnings.append(
                f"Verify the {label} GHz channel against the router's regional choices. Changing channels can "
                "interrupt connections."
            )
        if rotate:
            warnings.append(f"Devices using the {label} GHz primary network will need the new password.")
        return BandPlan(
            enabled=radio.enabled,
            proposed_enabled=target,
            channel=radio.channel,
            proposed_channel=selected,
            rotate_password=rotate,
            guest_enabled=radio.guest_enabled,
        )

    low = band("2.4", current.band_2_4, request.radio_2_4, request.channel_2_4)
    high = band("5", current.band_5, request.radio_5, request.channel_5)
    smart = current.smart_connect if request.smart_connect is None else request.smart_connect
    if not low.proposed_enabled and not high.proposed_enabled:
        warnings.append("Both radios would be off. Confirm wired management access first.")
    if smart != current.smart_connect:
        warnings.append("Changing Smart Connect may affect both bands and disconnect clients.")
    if smart and not (low.proposed_enabled and high.proposed_enabled):
        warnings.append("Review Smart Connect before using only one radio.")
    if smart and low.rotate_password != high.rotate_password:
        warnings.append("Review shared credentials before changing one band with Smart Connect enabled.")
    return WifiPlan(
        band_2_4=low,
        band_5=high,
        smart_connect=current.smart_connect,
        proposed_smart_connect=smart,
        warnings=tuple(warnings),
    )


type _Match = Literal["matched", "different"]


class BandVerification(Record):
    """SOAP and stored radio observations, with comparisons only for requested values."""

    soap_enabled: bool
    stored_enabled: bool
    schedule_enabled: bool
    radio: Literal["matched", "different", "inconsistent"] | None
    channel: Literal["matched", "different", "inconsistent"] | None
    soap_channel: Channel
    stored_channel: Channel | None
    password_rotation: Literal["unverified"] | None


class WifiVerification(Record):
    """Per-setting readback results without credentials or network identifiers."""

    band_2_4: BandVerification
    band_5: BandVerification
    smart_connect: _Match | None
    warnings: tuple[str, ...]


def verify_wifi(
    current: WirelessStatus, stored: AdvancedWireless, request: WifiRequest, *, primary: PrimarySettings | None = None
) -> WifiVerification:
    """Compare requested preferences to sequential observations, without claiming a write occurred."""
    warnings: list[str] = []

    def match(actual: bool | Channel, desired: bool | Channel | None) -> _Match | None:
        if desired is None:
            return None
        return "matched" if actual == desired else "different"

    def band(
        label: Literal["2.4", "5"], radio: Radio, settings: AdvancedRadio, enabled: bool | None, channel: Channel | None
    ) -> BandVerification:
        result = match(radio.enabled, enabled)
        if radio.enabled != settings.enabled:
            result = "inconsistent"
            warnings.append(f"{label} GHz SOAP and stored radio switches disagree. Refresh before making changes.")
        if settings.schedule_enabled:
            warnings.append(f"The {label} GHz radio schedule may affect availability.")
        observed = None if primary is None else (primary.band_2_4 if label == "2.4" else primary.band_5).channel
        disagreement = channel is not None and observed is not None and radio.channel != observed
        if disagreement:
            warnings.append(f"{label} GHz SOAP and stored channels disagree. Refresh before making changes.")
        return BandVerification(
            soap_enabled=radio.enabled,
            stored_enabled=settings.enabled,
            schedule_enabled=settings.schedule_enabled,
            radio=result,
            channel="inconsistent" if disagreement else match(radio.channel, channel),
            soap_channel=radio.channel,
            stored_channel=observed,
            password_rotation="unverified" if request.rotate_password in ("both", label) else None,
        )

    low = band("2.4", current.band_2_4, stored.band_2_4, request.radio_2_4, request.channel_2_4)
    high = band("5", current.band_5, stored.band_5, request.radio_5, request.channel_5)
    if request.rotate_password:
        warnings.append("Password rotation cannot be verified from these reads.")
    return WifiVerification(
        band_2_4=low,
        band_5=high,
        smart_connect=match(current.smart_connect, request.smart_connect),
        warnings=tuple(warnings),
    )
