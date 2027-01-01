"""Local validation for a proposed primary WPA2-Personal key."""

import re
from typing import Literal

from pydantic import SecretStr

from .management import WirelessStatus
from .wifi_plan import WifiPlan, WifiRequest, plan_wifi
from .wireless import PrimarySettings, SecurityMode

__all__ = ["plan_password_rotation"]


def validate_wifi_key(password: object) -> None:
    """Require a wrapped secret even when called from untyped Python."""
    if not isinstance(password, SecretStr):
        raise TypeError("Wrap the proposed Wi-Fi key in SecretStr.")
    if not re.fullmatch(r"[ -~]{8,63}|[a-fA-F0-9]{64}", password.get_secret_value()):
        raise ValueError("Use 8 to 63 printable ASCII characters or exactly 64 hexadecimal digits.")


def plan_password_rotation(
    current: WirelessStatus,
    primary: PrimarySettings,
    *,
    band: Literal["2.4", "5", "both"],
    password: SecretStr,
) -> WifiPlan:
    """Validate a proposed shared key locally and return a credential-free preview.

    Selecting both bands means the same candidate for each. A successful preview
    checks input format and observed configuration, never the current password.
    """
    request = WifiRequest(rotate_password=band)
    if request.rotate_password is None:
        raise ValueError("Select a primary band or both bands.")
    if current.smart_connect and band != "both":
        raise ValueError("Select both bands when Smart Connect is enabled.")
    for label, radio, settings in (
        ("2.4", current.band_2_4, primary.band_2_4),
        ("5", current.band_5, primary.band_5),
    ):
        if band not in ("both", label):
            continue
        if settings.security_mode != SecurityMode.WPA2_PSK:
            raise ValueError(f"Expected WPA2-Personal on {label} GHz.")
        if radio.channel != settings.channel or radio.broadcast != settings.broadcast:
            raise ValueError(f"Conflicting {label} GHz settings. Refresh both observations.")
    validate_wifi_key(password)
    return plan_wifi(current, request)
