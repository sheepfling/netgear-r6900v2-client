"""DHCP history correlation must not imply lease validity."""

from datetime import datetime
from ipaddress import IPv4Address

from netgear import Device, DhcpAssignment, DhcpHistory, DhcpLeaseReport


def _event(host: int, mac: int, day: int = 2) -> DhcpAssignment:
    return DhcpAssignment(
        address=IPv4Address(f"192.0.2.{host}"), mac=f"02:00:00:00:AA:{mac:02X}", local_time=datetime(2026, 1, day)
    )


def test_assignments_correlate_addresses_and_times() -> None:
    history = DhcpHistory(
        assignments=(
            _event(1, 1),
            _event(1, 2, 1),
            _event(1, 1),
            _event(2, 2),
            _event(3, 3),
            _event(4, 4),
            _event(4, 5),
            _event(5, 5, 1),
            _event(5, 6),
        ),
        unparsed=2,
    )
    attached = [
        Device(ip=e.address, mac=e.mac.lower(), name="untrusted") for e in (_event(1, 1), _event(2, 7), _event(5, 6))
    ]
    report = DhcpLeaseReport.correlate(history, attached)
    assert report.authoritative is False and report.unparsed_events == 2
    assert [o.attachment for o in report.observations] == [
        "matched",
        "conflict",
        "not_seen",
        "ambiguous",
        "ambiguous",
        "matched",
    ]
    assert all(o.lease_state == "unknown" and o.expires_at is None for o in report.observations)
    assert "untrusted" not in report.model_dump_json()
    assert report == DhcpLeaseReport.model_validate_json(report.model_dump_json())


def test_attached_client_alone_is_not_dhcp_evidence() -> None:
    device = Device(ip=IPv4Address("192.0.2.1"), mac="02:00:00:00:00:01", name="static")
    result = DhcpLeaseReport.correlate(DhcpHistory(assignments=(), unparsed=0), [device])
    assert not result.observations and not result.authoritative
