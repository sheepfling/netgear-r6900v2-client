"""Read-only previews and verification for a reservation and a static NAT rule targeting one LAN host."""

from collections import Counter
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network
from itertools import pairwise
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from ._model import Record
from .dhcp import DhcpReservation, DhcpSnapshot
from .firewall import ForwardPreset, PortForward, PortRange

__all__ = [
    "ForwardRequest",
    "NetworkPlan",
    "NetworkRequest",
    "NetworkVerification",
    "PortMapping",
    "plan_network",
    "verify_dhcp_change",
    "verify_forward_change",
    "verify_network",
]


class PortMapping(Record):
    """One incoming range paired with a destination range of the same size."""

    external: PortRange = Field(description="Inclusive incoming port range.")
    internal: PortRange = Field(description="Inclusive destination range of equal size.")

    @model_validator(mode="after")
    def validate_mapping(self) -> Self:
        """Apply the custom editor's port ceiling without narrowing generic port reads."""
        if max(self.external.end, self.internal.end) > 65534:
            raise ValueError("The custom service editor accepts ports 1 through 65534.")
        if self.external.end - self.external.start != self.internal.end - self.internal.start:
            raise ValueError("External and internal ranges must have equal lengths.")
        return self


def _port_text(ports: PortRange) -> str:
    """Use the short single-port form when measuring the editor's input length."""
    return str(ports.start) if ports.start == ports.end else f"{ports.start}-{ports.end}"


class ForwardRequest(Record):
    """A custom service with one required mapping and optional additional pairs in display order."""

    service: str = Field(min_length=1, max_length=30, pattern=r"^[ -~]+$", description="Printable service name.")
    protocol: Literal["TCP", "UDP", "TCP/UDP"] = Field(description="Requested transport protocol or both.")
    server_ip: IPv4Address = Field(description="LAN host receiving the translated traffic.")
    external: PortRange = Field(description="First incoming range, inclusive.")
    internal: PortRange = Field(description="First destination range, inclusive.")
    additional: tuple[PortMapping, ...] = Field(default=(), max_length=127, description="Further ordered port pairs.")

    @field_validator("service", mode="before")
    @classmethod
    def normalize_service(cls, value: object) -> object:
        """Mirror the editor's conversion of nonbreaking spaces to ordinary spaces."""
        return value.replace("\xa0", " ") if isinstance(value, str) else value

    @property
    def mappings(self) -> tuple[PortMapping, ...]:
        """Return all pairs in the original order, including the required first pair."""
        return (PortMapping(external=self.external, internal=self.internal), *self.additional)

    def summary(self) -> PortForward:
        """Project the request onto the fields visible in the forwarding table."""
        pairs = self.mappings
        return PortForward(
            service=self.service,
            server_ip=self.server_ip,
            external_ports=tuple(pair.external for pair in pairs),
            internal_ports=tuple(pair.internal for pair in pairs),
        )

    @classmethod
    def from_preset(cls, preset: ForwardPreset, server_ip: IPv4Address) -> Self:
        """Bind a firmware template to a destination for offline planning."""
        return cls(
            service=preset.service,
            protocol=preset.protocol,
            server_ip=server_ip,
            external=preset.external,
            internal=preset.internal,
        )

    @model_validator(mode="after")
    def validate_service(self) -> Self:
        """Reject ambiguous incoming assignments and overlong editor inputs."""
        if not self.service.strip():
            raise ValueError("A service label is required.")
        pairs = self.mappings
        external = ",".join(_port_text(pair.external) for pair in pairs)
        internal = ",".join(_port_text(pair.internal) for pair in pairs)
        if max(len(external), len(internal)) > 256:
            raise ValueError("Each port list must fit the editor's 256-character limit.")
        ordered = sorted((pair.external for pair in pairs), key=lambda ports: ports.start)
        if any(left.end >= right.start for left, right in pairwise(ordered)):
            raise ValueError("Incoming port ranges cannot overlap within a proposal.")
        return self


class NetworkRequest(Record):
    """Preview one operation against one or both tables, with expected rows for edits and deletions."""

    operation: Literal["create", "edit", "delete"] = Field(
        default="create", description="Preview only. No router writes."
    )
    expected_reservation: DhcpReservation | None = Field(
        default=None, description="Complete reservation before an edit or deletion."
    )
    expected_forward: PortForward | None = Field(
        default=None, description="Complete static forwarding summary before an edit or deletion."
    )

    reservation: DhcpReservation | None = Field(default=None, description="Requested DHCP assignment, if any.")
    forward: ForwardRequest | None = Field(default=None, description="Requested static NAT mapping, if any.")

    @model_validator(mode="after")
    def validate_target(self) -> Self:
        """Require one host and a nonzero unicast MAC for DHCP."""
        before = (self.expected_reservation is not None, self.expected_forward is not None)
        after = (self.reservation is not None, self.forward is not None)
        if self.operation == "create":
            if any(before) or not any(after):
                raise ValueError("Creation needs proposed values only.")
        elif self.operation == "edit":
            if not any(before) or before != after:
                raise ValueError("Each edit needs both the expected row and its replacement.")
        elif not any(before) or any(after):
            raise ValueError("Deletion needs expected rows only.")
        if self.expected_forward:
            if not self.expected_forward.external_ports or not self.expected_forward.internal_ports:
                raise ValueError("Supply both port lists from the existing rule.")
            if self.expected_reservation and self.expected_reservation.ip != self.expected_forward.server_ip:
                raise ValueError("Existing entries must refer to the same LAN host.")
        if self.reservation:
            mac = bytes.fromhex(self.reservation.mac.replace(":", ""))
            if not any(mac) or mac[0] & 1:
                raise ValueError("Expected a nonzero unicast MAC address.")
            if self.forward and self.reservation.ip != self.forward.server_ip:
                raise ValueError("Both requests must target the same LAN address.")
        return self

    @property
    def needs_forwards(self) -> bool:
        """Read static rules for proposed forwards or changes to existing assignments."""
        return self.forward is not None or self.operation != "create"


type _Assignment = Literal["create", "edit", "delete", "unchanged", "conflict"]
type _Mapping = Literal["create", "edit", "delete", "review", "conflict"]


class NetworkPlan(Record):
    """Review findings without device identifiers or an executable change payload."""

    reservation: _Assignment | None = Field(description="DHCP result, null if omitted.")
    forward: _Mapping | None = Field(description="Forward result. Review means the current protocol is unknown.")
    warnings: tuple[str, ...] = Field(description="Review findings in address, reservation and forwarding order.")


def _same_reservation(left: DhcpReservation, right: DhcpReservation) -> bool:
    """Compare all stored fields without treating MAC letter case as a change."""
    return _identity(left) == _identity(right)


def _conflict(request: NetworkRequest, reason: str) -> NetworkPlan:
    """Reject the whole linked proposal without exposing input values."""
    return NetworkPlan(
        reservation="conflict" if request.reservation or request.expected_reservation else None,
        forward="conflict" if request.forward or request.expected_forward else None,
        warnings=(reason,),
    )


def plan_network(lan: DhcpSnapshot, forwards: Sequence[PortForward], request: NetworkRequest) -> NetworkPlan:
    """Match complete prior rows, check dependent forwards, then compare the proposed state."""
    if request.operation == "create":
        return _propose(lan, forwards, request)

    old = request.expected_reservation
    rule = request.expected_forward
    if old and lan.reservation_index(old) is None:
        return _conflict(request, "The expected reservation is missing, changed or ambiguous. Refresh the list.")
    if rule and forwards.count(rule) != 1:
        return _conflict(request, "The expected forwarding summary is missing, changed or ambiguous. Refresh the list.")

    remaining = [row for row in forwards if row != rule]
    replacement = request.reservation
    if (
        old is not None
        and any(row.server_ip == old.ip for row in remaining)
        and (replacement is None or old.ip != replacement.ip or old.mac.casefold() != replacement.mac.casefold())
    ):
        return _conflict(
            request, "Another static forward still targets this address. Review it before changing the assignment."
        )

    warnings: list[str] = []
    if rule:
        warnings.append("The summary omits protocol. Confirm TCP or UDP separately before changing the rule.")
    if request.operation == "delete":
        if old:
            warnings.append("Removing the reservation does not immediately release an active lease.")
        return NetworkPlan(
            reservation="delete" if old else None, forward="delete" if rule else None, warnings=tuple(warnings)
        )

    if (
        rule
        and request.forward
        and not request.forward.additional
        and (len(rule.external_ports) > 1 or len(rule.internal_ports) > 1)
    ):
        warnings.append("The proposed single range replaces all ranges in the existing forwarding rule.")
    return _propose(lan, remaining, request, prior_warnings=warnings)


def _propose(
    lan: DhcpSnapshot, forwards: Sequence[PortForward], request: NetworkRequest, *, prior_warnings: Sequence[str] = ()
) -> NetworkPlan:
    """Evaluate new rows against entries remaining after the expected rows are removed."""
    settings = lan.settings
    reservation = request.reservation
    forward = request.forward
    if reservation:
        target = reservation.ip
    elif forward:
        target = forward.server_ip
    else:
        raise ValueError("Missing target.")
    subnet = IPv4Network((settings.router_address, str(settings.subnet_mask)), strict=False)
    if target == settings.router_address or not subnet.network_address < target < subnet.broadcast_address:
        return _conflict(request, "Target must be a usable LAN host other than the router.")
    if forward and target.packed[-1] in (0, 255):
        return _conflict(request, "The custom service editor requires a final address octet from 1 to 254.")
    warnings = list(prior_warnings)
    old = request.expected_reservation
    assignment: _Assignment | None = None
    mapping: _Mapping | None = None
    if reservation:
        matches = [
            row
            for row in lan.reservations
            if (old is None or not _same_reservation(row, old))
            and (row.ip == target or row.mac.casefold() == reservation.mac.casefold())
        ]
        if not matches and old is None:
            assignment = "create"
        elif not matches and old is not None:
            assignment = "unchanged" if _same_reservation(old, reservation) else "edit"
        elif old is None and len(matches) == 1 and _same_reservation(matches[0], reservation):
            assignment = "unchanged"
        else:
            assignment = "conflict"
            warnings.append("The address or MAC already belongs to a different reservation. Review the existing entry.")
        if not settings.enabled:
            warnings.append("The router DHCP server is disabled.")
        if not settings.pool_start <= target <= settings.pool_end:
            warnings.append("The address is outside the configured DHCP pool. Check firmware support.")
    if forward:
        mapping = "edit" if request.expected_forward else "create"
        if assignment == "conflict":
            mapping = "conflict"
            warnings.append("Resolve the reservation conflict before forwarding traffic.")
        elif not reservation and not any(row.ip == target for row in lan.reservations):
            warnings.append("No reservation was found for this host. Confirm it has a stable address.")
        overlap = any(
            port.start <= proposed.end and proposed.start <= port.end
            for proposed in forward.summary().external_ports
            for row in forwards
            for port in row.external_ports
        )
        duplicate = any(row.service.strip().casefold() == forward.service.strip().casefold() for row in forwards)
        if overlap or duplicate:
            if mapping != "conflict":
                mapping = "review"
            if overlap:
                warnings.append("External ports overlap a static rule. The summary does not identify its protocol.")
            if duplicate:
                warnings.append("The service label is already in use.")
        warnings.append(
            "Verify the intended exposure and upstream NAT separately. Active UPnP mappings were not checked."
        )
    return NetworkPlan(reservation=assignment, forward=mapping, warnings=tuple(warnings))


type _ReservationResult = Literal["matched", "absent", "missing", "different", "ambiguous", "still_present"]
type _ForwardResult = Literal["summary_match", "absent", "missing", "different", "ambiguous", "still_present"]


class NetworkVerification(Record):
    """Current display evidence only. No change execution or connectivity is implied."""

    reservation: _ReservationResult | None = Field(
        description="DHCP comparison result, or null for a forward-only check."
    )
    forward: _ForwardResult | None = Field(
        description="Static summary comparison, excluding protocol. Null for a DHCP-only check."
    )
    warnings: tuple[str, ...] = Field(description="Protocol and dependency limits without network identifiers.")


def _check_reservation(lan: DhcpSnapshot, request: NetworkRequest) -> _ReservationResult | None:
    """Compare the old and requested assignment identities to catch leftover rows after moves."""
    candidates = [r for r in (request.reservation, request.expected_reservation) if r is not None]
    if not candidates:
        return None
    rows = [
        row
        for row in lan.reservations
        if any(row.ip == r.ip or row.mac.casefold() == r.mac.casefold() for r in candidates)
    ]
    if len(rows) > 1:
        return "ambiguous"
    if not rows:
        return "absent" if request.operation == "delete" else "missing"
    if not _same_reservation(rows[0], candidates[0]):
        return "different"
    return "still_present" if request.operation == "delete" else "matched"


def _check_forward(forwards: Sequence[PortForward], request: NetworkRequest) -> _ForwardResult | None:
    """Check labels and inclusive port overlaps against both summaries, then require exact visible fields."""
    desired = request.forward
    expected = request.expected_forward
    target = desired.summary() if desired else expected
    if target is None:
        return None
    candidates = (target, expected) if desired and expected else (target,)
    rows = [
        row
        for row in forwards
        if any(
            row.service.strip().casefold() == r.service.strip().casefold()
            or any(a.start <= b.end and b.start <= a.end for a in row.external_ports for b in r.external_ports)
            for r in candidates
        )
    ]
    if len(rows) > 1:
        return "ambiguous"
    if not rows:
        return "absent" if request.operation == "delete" else "missing"
    if rows[0] != target:
        return "different"
    return "still_present" if request.operation == "delete" else "summary_match"


def verify_network(lan: DhcpSnapshot, forwards: Sequence[PortForward], request: NetworkRequest) -> NetworkVerification:
    """Compare current display rows to requested outcomes, without inferring how the state arose."""
    warnings: list[str] = []
    forward = _check_forward(forwards, request)
    if forward is not None:
        warnings.append("The forwarding summary does not expose protocol or verify external reachability.")
    old = request.expected_reservation
    replacement = request.reservation
    if (
        old
        and (replacement is None or old.ip != replacement.ip or old.mac.casefold() != replacement.mac.casefold())
        and any(row.server_ip == old.ip for row in forwards)
    ):
        warnings.append("A static rule still targets the previous reservation address. Review its destination.")
    if request.reservation and not lan.settings.enabled:
        warnings.append("The router DHCP server is disabled.")
    return NetworkVerification(reservation=_check_reservation(lan, request), forward=forward, warnings=tuple(warnings))


def _identity(row: DhcpReservation) -> tuple[IPv4Address, str, str]:
    """Keep every stored field, normalizing only MAC letter case."""
    return row.ip, row.mac.casefold(), row.name


def verify_dhcp_change(
    before: DhcpSnapshot, after: DhcpSnapshot, request: NetworkRequest
) -> Literal["matched", "invalid_baseline", "settings_changed", "reservations_differ"]:
    """Check the entire DHCP transition offline, ignoring row order but preserving duplicates.

    Only DHCP-only requests are accepted. No forwarding dependencies or leases are checked.
    """
    if request.forward or request.expected_forward:
        raise ValueError("Supply a DHCP-only request.")
    if plan_network(before, (), request).reservation != request.operation:
        return "invalid_baseline"
    if after.settings != before.settings:
        return "settings_changed"
    expected = Counter(map(_identity, before.reservations))
    if request.expected_reservation:
        del expected[_identity(request.expected_reservation)]
    if request.reservation:
        expected[_identity(request.reservation)] += 1
    return "matched" if expected == Counter(map(_identity, after.reservations)) else "reservations_differ"


def verify_forward_change(
    before: Sequence[PortForward], after: Sequence[PortForward], request: NetworkRequest
) -> Literal["summary_match", "invalid_baseline", "no_visible_change", "rules_differ"]:
    """Compare the full multiset of visible static NAT rows for a forward-only operation.

    Range order within a row matters. Neither protocol nor external reachability
    can be established from these displays.
    """
    if request.reservation or request.expected_reservation:
        raise ValueError("Supply a forwarding-only request.")
    expected = Counter(before)
    old = request.expected_forward
    if old:
        if expected[old] != 1:
            return "invalid_baseline"
        del expected[old]
    if request.forward:
        replacement = request.forward.summary()
        if replacement == old:
            return "no_visible_change" if Counter(after) == Counter(before) else "rules_differ"
        if _check_forward(tuple(expected), NetworkRequest(forward=request.forward)) != "missing":
            return "invalid_baseline"
        expected[replacement] += 1
    return "summary_match" if expected == Counter(after) else "rules_differ"
