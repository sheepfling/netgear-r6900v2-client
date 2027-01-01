"""Network values shared by router responses, domain models and previews."""

from typing import Annotated, Final, Literal

from pydantic import Field

__all__ = [
    "MAX_CHANNEL_24",
    "MIN_CHANNEL_5",
    "Channel",
    "Channel5",
    "Channel24",
    "Connection",
    "DeviceAccess",
    "Signal",
    "parse_channel",
]

MAX_CHANNEL_24: Final[int] = 14
MIN_CHANNEL_5: Final[int] = 32

type DeviceAccess = Literal["Allow", "Block"]
type Connection = Literal["wired", "wireless", "2.4GHz", "5GHz"]
type Signal = Annotated[int, Field(ge=0, le=100)]
type Channel24 = Literal["Auto"] | Annotated[int, Field(strict=True, ge=1, le=MAX_CHANNEL_24)]
type Channel5 = Literal["Auto"] | Annotated[int, Field(strict=True, ge=MIN_CHANNEL_5, le=196)]
type Channel = Channel24 | Channel5


def parse_channel(value: object) -> Channel:
    """Normalize automatic selection or a decimal channel before band validation."""
    if isinstance(value, str):
        if value.lower() == "auto":
            return "Auto"
        if value.isascii() and value.isdecimal():
            return int(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise ValueError("Expected Auto or a whole channel number.")
