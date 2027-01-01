"""DHCP assignment evidence for firmware without an authoritative lease table."""

from collections.abc import Sequence
from ipaddress import IPv4Address
from typing import Literal, Self

from pydantic import NonNegativeInt

from ._model import Record
from .inventory import Device
from .monitoring import DhcpAssignment, DhcpHistory

__all__ = ["DhcpLeaseObservation", "DhcpLeaseReport"]


class DhcpLeaseObservation(Record):
    """Most recent logged assignment for an address and its observed attachment state."""

    assignment: DhcpAssignment
    attachment: Literal["matched", "conflict", "not_seen", "ambiguous"]
    lease_state: Literal["unknown"] = "unknown"
    expires_at: None = None


class DhcpLeaseReport(Record):
    """Historical evidence only. The event log cannot establish current leases or expiry."""

    source: Literal["assignment_log_and_attached_clients"] = "assignment_log_and_attached_clients"
    authoritative: Literal[False] = False
    observations: tuple[DhcpLeaseObservation, ...]
    unparsed_events: NonNegativeInt

    @classmethod
    def correlate(cls, history: DhcpHistory, devices: Sequence[Device]) -> Self:
        """Group events by IP, retaining all distinct identities tied at its latest local timestamp."""
        latest: dict[IPv4Address, list[DhcpAssignment]] = {}
        for event in history.assignments:
            rows = latest.get(event.address)
            if not rows or event.local_time > rows[0].local_time:
                latest[event.address] = [event]
            elif event.local_time == rows[0].local_time and all(
                row.mac.casefold() != event.mac.casefold() for row in rows
            ):
                rows.append(event)

        observations: list[DhcpLeaseObservation] = []
        for address, rows in sorted(latest.items()):
            for event in rows:
                related = [d for d in devices if d.ip == address or d.mac.casefold() == event.mac.casefold()]
                state: Literal["matched", "conflict", "not_seen", "ambiguous"]
                if len(rows) > 1 or len(related) > 1:
                    state = "ambiguous"
                elif not related:
                    state = "not_seen"
                elif related[0].ip == address and related[0].mac.casefold() == event.mac.casefold():
                    state = "matched"
                else:
                    state = "conflict"
                observations.append(DhcpLeaseObservation(assignment=event, attachment=state))
        return cls(observations=tuple(observations), unparsed_events=history.unparsed)
