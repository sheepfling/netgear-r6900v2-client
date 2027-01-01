"""Read stored Traffic Meter preferences and displayed volume counters."""

import re
from typing import Final, Literal, NamedTuple

from lxml import etree
from pydantic import Field, NonNegativeInt, TypeAdapter

from ._model import Record
from .display import Display
from .management import MeterReading, parse_meter_reading
from .soap import RouterError

__all__ = ["TrafficMeter", "VolumePeriod", "parse_meter"]


class VolumePeriod(Record):
    """Displayed MBytes. Combined totals are supplied by the router."""

    upload: MeterReading
    download: MeterReading
    combined: MeterReading


class TrafficMeter(Record):
    """Stored preferences and historical MBytes, possibly stale while disabled."""

    enabled: bool
    control: Literal["unlimited", "download", "both", "connection_time"]
    monthly_limit_mb: NonNegativeInt | None
    rounding_mb: NonNegativeInt | None
    monthly_limit_hours: NonNegativeInt | None
    warning_mb: NonNegativeInt | None
    warning_minutes: NonNegativeInt | None
    flash_led: bool
    disconnect: bool
    restart_day: int = Field(ge=1, le=31, description="1 through 28 or 31 for the last day of the month.")
    restart_hour: int = Field(ge=0, le=23)
    restart_minute: int = Field(ge=0, le=59)
    today: VolumePeriod
    yesterday: VolumePeriod
    week: VolumePeriod
    month: VolumePeriod
    last_month: VolumePeriod


class _Row(NamedTuple):
    duration: str
    upload: str
    download: str
    combined: str


type _Report = tuple[_Row, _Row, _Row, _Row, _Row, tuple[str, str, int]]
_REPORT: Final[TypeAdapter[_Report]] = TypeAdapter(_Report)


def _period(row: _Row, daily: bool) -> VolumePeriod:
    def reading(raw: str) -> MeterReading:
        value = parse_meter_reading(raw)
        return MeterReading(total=value.total, average=None) if daily else value

    return VolumePeriod(upload=reading(row.upload), download=reading(row.download), combined=reading(row.combined))


def _number(page: Display, name: str, maximum: int) -> int:
    value = page.number(name)
    if value > maximum:
        raise ValueError
    return value


def parse_meter(document: bytes) -> TrafficMeter:
    """Read only recognized controls and a literal data array. Never run the scripts."""
    try:
        page = Display(document)
        scripts = "\n".join(node.text or "" for node in page.root.iter("script"))
        (raw,) = re.findall(r"^[ \t]*var\s+report\s*=\s*(\[.*?\]);[ \t\r]*$", scripts, re.MULTILINE)
        (titles,) = re.findall(r"^[ \t]*var\s+report_title\s*=\s*(.*)", scripts, re.MULTILINE)
        if (
            re.findall(r">([^<>]+)</span>", titles) != ["Today", "Yesterday", "This week", "This month", "Last month"]
            or "Traffic Volume(MBytes)" not in scripts
        ):
            raise ValueError
        today, yesterday, week, month, last, _ = _REPORT.validate_json(raw, strict=True)
        control = page.radio("tm_type", {"tvolume", "conntime"})
        direction = page.selected("traff_dir")[0]
        mode = {"0": "unlimited", "1": "download", "2": "both"}[direction]
        timed = control == "conntime"
        volume = not timed and mode != "unlimited"
        clock = page.field("h_ampm").lower()
        if page.options("ampm") != [("0", "am"), ("1", "pm")] or clock not in ("am", "pm"):
            raise ValueError
        hour = page.number("hour")
        day, label = page.selected("day")
        if hour > 12 or not (1 <= int(day) <= 28 or (day == "31" and label == "Last")):
            raise ValueError
        warning = _number(page, "waterMark", 999999) if volume or timed else None
        return TrafficMeter.model_validate(
            {
                "enabled": page.switch("checkTraffic"),
                "control": "connection_time" if timed else mode,
                "monthly_limit_mb": _number(page, "volume_monthly_limit", 4095000000) if volume else None,
                "rounding_mb": _number(page, "round_up_volume", 100) if volume else None,
                "monthly_limit_hours": _number(page, "conntime_monthly_limit", 744) if timed else None,
                "warning_mb": warning if volume else None,
                "warning_minutes": warning if timed else None,
                "flash_led": page.switch("checkLed"),
                "disconnect": page.switch("checkBlock"),
                "restart_hour": hour % 12 + (12 if clock == "pm" else 0),
                "restart_minute": page.number("minute"),
                "restart_day": int(day),
                "today": _period(today, True),
                "yesterday": _period(yesterday, True),
                "week": _period(week, False),
                "month": _period(month, False),
                "last_month": _period(last, False),
            }
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid Traffic Meter display.") from None
