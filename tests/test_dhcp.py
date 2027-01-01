"""Check the LAN Setup parsers against synthetic data only."""

from pathlib import Path

import pytest

from netgear import RouterError
from netgear.dhcp import parse_reservations, parse_settings

_PAGE = (Path(__file__).parent / "fixtures/lan.html").read_bytes()


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b"AddressReserList", b"missing"),
        (b"MAC Address", b"Device Name"),
        (b"print_all_reserve();", b""),
        (b"var all_reserve", b"var other"),
        (b"var all_reserve", b'var all_reserve = "";\nvar all_reserve'),
        (b'";', b'" + other;'),
        (b"192.0.2.9", b"private"),
        (b"00:11:22:33:44:66", b"private"),
        (rb'\x02";', b'";'),
        (b"printer", rb"private\x01extra"),
    ],
)
def test_invalid_reservation_table(before: bytes, after: bytes) -> None:
    """Missing, ambiguous and partial records must never turn into an empty list."""
    assert before in _PAGE
    with pytest.raises(RouterError, match=r"^Invalid DHCP reservation table"):
        parse_reservations(_PAGE.replace(before, after))


def test_literal_delimiters() -> None:
    raw = _PAGE.replace(rb"\x01", b"\x01").replace(rb"\x02", b"\x02")
    assert len(parse_reservations(raw)) == 2
    assert parse_reservations(raw) == parse_reservations(_PAGE)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (b"enable", b"other"),
        (b"192.0.2.200", b"192.0.2.1"),
        (b"192.0.2.200", b"198.51.100.20"),
        (b"192.0.2.200", b"192.0.2.255"),
        (b"255.255.255.0", b"255.255.0.255"),
        (b"c4_sysPoolFinishAddr", b"c4_sysPoolStartingAddr"),
    ],
)
def test_invalid_settings(before: bytes, after: bytes) -> None:
    with pytest.raises(RouterError, match=r"^Invalid LAN DHCP settings"):
        parse_settings(_PAGE.replace(before, after))


def test_disabled_pool() -> None:
    assert parse_settings(_PAGE.replace(b"enable", b"disable")).enabled is False
