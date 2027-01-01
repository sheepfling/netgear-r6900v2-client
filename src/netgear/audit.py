"""Measure public read coverage without exporting router values."""

from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Literal, cast, get_args, get_origin, get_type_hints

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from ._model import Record
from .administration import AccessControl, NtpStatus
from .dhcp import DhcpSettings
from .internet import InternetSettings
from .inventory import DeviceInventory
from .lease import WanLease
from .management import (
    AccessStatus,
    LanStatus,
    LimitStatus,
    LinksStatus,
    ParentalControls,
    QosStatus,
    TrafficStatus,
    WanStatus,
    WirelessStatus,
)
from .meter import TrafficMeter
from .policies import BlockingSchedule
from .qos import QosSettings
from .services import RouterService, read_operations
from .soap import RouterError
from .storage import ReadyShareStatus
from .wireless import GuestSettings, PrimarySettings

__all__ = ["ReadAudit", "audit"]


class Observation(BaseModel):
    """Paths can be both populated and blank across different rows."""

    model_config = ConfigDict(
        extra="forbid", validate_default=True, validate_assignment=True, hide_input_in_errors=True
    )
    state: Literal["ok", "failed", "basic links"] = "ok"
    populated: set[str] = Field(default_factory=set[str])
    blank: set[str] = Field(default_factory=set[str])
    empty: set[str] = Field(default_factory=set[str])
    unseen: set[str] = Field(default_factory=set[str])

    @field_serializer("populated", "blank", "empty", "unseen", when_used="json")
    def sorted_paths(self, paths: set[str]) -> list[str]:
        """Keep JSON diffs stable across interpreter hash seeds."""
        return sorted(paths)


def _paths(annotation: object, prefix: str = "") -> set[str]:
    """Collect expected leaf paths, including fields below empty tables."""
    if type(None) in get_args(annotation):
        return {path for arg in get_args(annotation) if arg is not type(None) for path in _paths(arg, prefix)}
    if get_origin(annotation) in (list, tuple):
        return _paths(get_args(annotation)[0], (prefix or "items") + "[]")
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return {
            path
            for name, field in annotation.model_fields.items()
            for path in _paths(field.annotation, f"{prefix}.{name}" if prefix else name)
        }
    return {prefix}


def _record(row: Observation, value: object, path: str = "") -> None:
    """Inspect only declared field names, never arbitrary keys or text."""
    if isinstance(value, BaseModel):
        for name in type(value).model_fields:
            _record(row, getattr(value, name), f"{path}.{name}" if path else name)
    elif isinstance(value, (list, tuple)):
        items = cast(Sequence[object], value)
        key = (path or "items") + "[]"
        if not items:
            row.empty.add(key)
        for item in items:
            _record(row, item, key)
    elif value is None or (isinstance(value, str) and not value.strip()):
        row.blank.add(path)
    else:
        row.populated.add(path)


type _Outcome = Literal["match", "different", "unavailable"]


def _find[T: Record](sources: Sequence[Record], model: type[T]) -> T | None:
    """Look up a successful read by its unique result type."""
    return next((item for item in sources if isinstance(item, model)), None)


def _compare[L: Record, R: Record, V](
    sources: Sequence[Record],
    left: type[L],
    right: type[R],
    first: Callable[[L], V | None],
    second: Callable[[R], V | None],
) -> _Outcome:
    """Compare typed selectors without storing the values in the report."""
    a = _find(sources, left)
    b = _find(sources, right)
    if a is None or b is None:
        return "unavailable"
    x = first(a)
    y = second(b)
    if x is None or y is None:
        return "unavailable"
    return "match" if x == y else "different"


def _comparisons(sources: Sequence[Record]) -> dict[str, _Outcome]:
    """Map each documented pair of field paths to its comparison result."""
    return {
        "qos_status.enabled / qos_settings.enabled": _compare(
            sources, QosStatus, QosSettings, lambda x: x.enabled, lambda y: y.enabled
        ),
        "traffic_status.enabled / traffic_meter.enabled": _compare(
            sources, TrafficStatus, TrafficMeter, lambda x: x.enabled, lambda y: y.enabled
        ),
        "limit_status.restart_day / traffic_meter.restart_day": _compare(
            sources, LimitStatus, TrafficMeter, lambda x: x.restart_day, lambda y: y.restart_day
        ),
        "limit_status.restart_hour / traffic_meter.restart_hour": _compare(
            sources, LimitStatus, TrafficMeter, lambda x: x.restart_hour, lambda y: y.restart_hour
        ),
        "limit_status.restart_minute / traffic_meter.restart_minute": _compare(
            sources, LimitStatus, TrafficMeter, lambda x: x.restart_minute, lambda y: y.restart_minute
        ),
        "wan_status.mac_override_enabled / internet_settings.mac_override_enabled": _compare(
            sources, WanStatus, InternetSettings, lambda x: x.mac_override_enabled, lambda y: y.mac_override_enabled
        ),
        "wireless_status.band_2_4.guest_enabled / guest_wireless.band_2_4.enabled": _compare(
            sources, WirelessStatus, GuestSettings, lambda x: x.band_2_4.guest_enabled, lambda y: y.band_2_4.enabled
        ),
        "wireless_status.band_5.guest_enabled / guest_wireless.band_5.enabled": _compare(
            sources, WirelessStatus, GuestSettings, lambda x: x.band_5.guest_enabled, lambda y: y.band_5.enabled
        ),
        "wireless_status.band_2_4.channel / primary_wireless.band_2_4.channel": _compare(
            sources, WirelessStatus, PrimarySettings, lambda x: x.band_2_4.channel, lambda y: y.band_2_4.channel
        ),
        "wireless_status.band_5.channel / primary_wireless.band_5.channel": _compare(
            sources, WirelessStatus, PrimarySettings, lambda x: x.band_5.channel, lambda y: y.band_5.channel
        ),
        "wireless_status.band_2_4.broadcast / primary_wireless.band_2_4.broadcast": _compare(
            sources, WirelessStatus, PrimarySettings, lambda x: x.band_2_4.broadcast, lambda y: y.band_2_4.broadcast
        ),
        "wireless_status.band_5.broadcast / primary_wireless.band_5.broadcast": _compare(
            sources, WirelessStatus, PrimarySettings, lambda x: x.band_5.broadcast, lambda y: y.band_5.broadcast
        ),
        "lan_status.address / dhcp_settings.router_address": _compare(
            sources, LanStatus, DhcpSettings, lambda x: x.address, lambda y: y.router_address
        ),
        "lan_status.subnet_mask / dhcp_settings.subnet_mask": _compare(
            sources, LanStatus, DhcpSettings, lambda x: x.subnet_mask, lambda y: y.subnet_mask
        ),
        "lan_status.dhcp_enabled / dhcp_settings.enabled": _compare(
            sources, LanStatus, DhcpSettings, lambda x: x.dhcp_enabled, lambda y: y.enabled
        ),
        "wan_status.address / wan_lease.address": _compare(
            sources, WanStatus, WanLease, lambda x: x.address, lambda y: y.address
        ),
        "wan_status.subnet_mask / wan_lease.subnet_mask": _compare(
            sources, WanStatus, WanLease, lambda x: x.subnet_mask, lambda y: y.subnet_mask
        ),
        "wan_status.dns_servers / wan_lease.dns_servers": _compare(
            sources, WanStatus, WanLease, lambda x: x.dns_servers, lambda y: y.dns_servers
        ),
        "wan_status.gateway / wan_lease.gateway": _compare(
            sources, WanStatus, WanLease, lambda x: x.gateway, lambda y: y.gateway
        ),
        "access_status.parental_controls_enabled / parental_controls.enabled": _compare(
            sources, AccessStatus, ParentalControls, lambda x: x.parental_controls_enabled, lambda y: y.enabled
        ),
        "access_status.access_control_enabled / access_control.enabled": _compare(
            sources, AccessStatus, AccessControl, lambda x: x.access_control_enabled, lambda y: y.enabled
        ),
        "blocking_schedule.time_zone_label / ntp_status.time_zone_label": _compare(
            sources, BlockingSchedule, NtpStatus, lambda x: x.time_zone_label, lambda y: y.time_zone_label
        ),
        "blocking_schedule.adjust_for_daylight_saving / ntp_status.adjust_for_daylight_saving": _compare(
            sources,
            BlockingSchedule,
            NtpStatus,
            lambda x: x.adjust_for_daylight_saving,
            lambda y: y.adjust_for_daylight_saving,
        ),
        "device_inventory / access_control connected IP and MAC pairs": _compare(
            sources,
            DeviceInventory,
            AccessControl,
            lambda x: Counter((d.ip, d.mac.lower()) for d in x.devices),
            lambda y: Counter((d.ip, d.mac.lower()) for d in y.connected),
        ),
    }


class ReadAudit(Record):
    """Read names, field paths and outcomes only."""

    started: datetime
    reads: dict[str, Observation]
    comparisons: dict[str, _Outcome]

    @property
    def ok(self) -> bool:
        """Indicate that every read succeeded and each comparison matched."""
        return all(row.state != "failed" for row in self.reads.values()) and all(
            x == "match" for x in self.comparisons.values()
        )

    def summary(self) -> str:
        """Summarize successful reads and matching comparisons."""
        successes = sum(row.state != "failed" for row in self.reads.values())
        matches = list(self.comparisons.values()).count("match")
        return f"{successes}/{len(self.reads)} reads succeeded. {matches}/{len(self.comparisons)} comparisons matched."

    def markdown(self) -> str:
        """Render the audit without exporting field values."""
        lines = [
            "# Read contract audit",
            "",
            self.started.isoformat(),
            "",
            self.summary(),
            "",
            "Fields describe SDK output only. Blank means null or whitespace. A field can vary across rows. "
            "Empty tables leave their child fields unseen. Sequential reads may differ if settings change.",
            "",
            "| Read | Result | Populated | Blank | Empty collections | Unseen |",
            "|---|---|---|---|---|---|",
        ]
        for name, row in self.reads.items():
            cells = [", ".join(sorted(group)) or "—" for group in (row.populated, row.blank, row.empty, row.unseen)]
            lines.append("| " + " | ".join([name, row.state, *cells]) + " |")
        lines.extend(["", "## Overlapping fields", ""])
        lines.extend(f"- {key} — {state}" for key, state in self.comparisons.items())
        return "\n".join(lines) + "\n"


async def audit(service: RouterService) -> ReadAudit:
    """Run reviewed reads serially. Stop if the initial router read fails."""
    started = datetime.now(UTC)
    reads: dict[str, Observation] = {}
    sources: list[Record] = []
    for read in read_operations(service):
        name = read.__name__
        row = Observation()
        expected = _paths(get_type_hints(read)["return"])
        try:
            result = await read()
        except RouterError:
            if not reads:
                raise
            row.state = "failed"
        else:
            if isinstance(result, LinksStatus) and result.source == "basic":
                row.state = "basic links"
            if isinstance(result, ReadyShareStatus) and result.state in (
                "unexpected",
                "unreachable",
            ):
                row.state = "failed"
            if isinstance(result, Record):
                sources.append(result)
            _record(row, result)
        row.unseen = expected - row.populated - row.blank - row.empty
        reads[name] = row
    return ReadAudit(started=started, reads=reads, comparisons=_comparisons(sources))
