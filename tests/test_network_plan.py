"""Exercise linked DHCP and NAT previews with synthetic displays only."""

import asyncio
import json
from ipaddress import IPv4Address
from pathlib import Path

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr, ValidationError
from typer.testing import CliRunner

from netgear import (
    AsyncNetgearClient,
    DhcpReservation,
    DhcpSnapshot,
    ForwardPreset,
    ForwardRequest,
    NetworkRequest,
    PortMapping,
    PortRange,
    RouterError,
    RouterService,
    plan_network,
    verify_dhcp_change,
    verify_forward_change,
    verify_network,
)
from netgear.api import create_api
from netgear.cli import app
from netgear.dhcp import parse_reservations, parse_settings
from netgear.firewall import parse_forwards
from netgear.mcp import create_mcp

_LAN = (Path(__file__).parent / "fixtures/lan.html").read_bytes()
_NAT = b"""<html><input type="hidden" name="entryData" value="^1">
<table id="PortForwarding"><tr><td></td><td>#</td><td>Service Name</td><td>External Ports</td>
<td>Internal Ports</td><td>Server IP Address</td><td style="display:none">1</td></tr>
<tr><td></td><td>1</td><td>Sample</td><td>8000-8002, 8080</td><td>9000-9002, 9080</td><td>192.0.2.20</td></tr>
</table></html>"""
_TOKEN = "sample" * 8


def _snapshot(body: bytes = _LAN) -> DhcpSnapshot:
    return DhcpSnapshot(settings=parse_settings(body), reservations=tuple(parse_reservations(body)))


def _request(ip: str = "192.0.2.11", port: int = 8443, mac: str = "02:00:00:00:00:ab") -> NetworkRequest:
    target = IPv4Address(ip)
    return NetworkRequest(
        reservation=DhcpReservation(ip=target, name="private-host", mac=mac),
        forward=ForwardRequest(
            service="Example",
            protocol="TCP",
            server_ip=target,
            external=PortRange(start=port, end=port + 1),
            internal=PortRange(start=443, end=444),
        ),
    )


def _single(port: int) -> PortRange:
    return PortRange(start=port, end=port)


def _custom(*extra: PortMapping, service: str = "Sample") -> ForwardRequest:
    return ForwardRequest(
        service=service,
        protocol="TCP/UDP",
        server_ip=IPv4Address("192.0.2.20"),
        external=PortRange(start=8000, end=8002),
        internal=PortRange(start=9000, end=9002),
        additional=extra,
    )


_SECOND = PortMapping(external=_single(8080), internal=_single(9080))


@pytest.mark.parametrize("ip", ["192.0.2.0", "192.0.2.1", "192.0.2.255", "198.51.100.7", "192.0.2.8"])
def test_invalid_or_occupied_address_blocks_both(ip: str) -> None:
    result = plan_network(_snapshot(), [], _request(ip))
    assert result.reservation == result.forward == "conflict"


def test_reservation_identity_and_pool_risks() -> None:
    snapshot = _snapshot()
    assert plan_network(snapshot, [], NetworkRequest(reservation=snapshot.reservations[0])).reservation == "unchanged"
    assert plan_network(snapshot, [], _request(mac="00:11:22:33:44:55")).forward == "conflict"
    plan = plan_network(_snapshot(_LAN.replace(b"enable", b"disable")), [], _request(ip="192.0.2.201"))
    assert "disabled" in plan.warnings[0] and "outside" in plan.warnings[1]
    assert plan_network(snapshot, [], NetworkRequest(forward=_request().forward)).reservation is None


@pytest.mark.parametrize(("start", "overlap"), [(7998, False), (7999, True), (8002, True), (8003, False), (8080, True)])
def test_overlap_inclusive_and_no_protocol_guess(start: int, overlap: bool) -> None:
    plan = plan_network(_snapshot(), parse_forwards(_NAT), _request(port=start))
    assert plan.forward == ("review" if overlap else "create")
    assert any("protocol" in warning for warning in plan.warnings) == overlap


@pytest.mark.parametrize("bad", [_NAT.replace(b"^1", b"^0"), _NAT.replace(b"<td>1</td>", b"<td>2</td>")])
def test_inconsistent_forwarding_rows(bad: bytes) -> None:
    with pytest.raises(RouterError):
        parse_forwards(bad)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"TCP"', '"SCTP"'),
        ("02:00:00:00:00:ab", "ff:ff:ff:ff:ff:ff"),
        ("02:00:00:00:00:ab", "00:00:00:00:00:00"),
        ('"server_ip":"192.0.2.11"', '"server_ip":"192.0.2.10"'),
        ("8443", "true"),
        ("8443", "0"),
        ("8444", "65536"),
        ("8444", "8445"),
    ],
)
def test_invalid_plan(old: str, new: str) -> None:
    payload = _request().model_dump_json()
    assert old in payload
    with pytest.raises(ValidationError):
        NetworkRequest.model_validate_json(payload.replace(old, new))


def test_dhcp_only_does_not_fetch_firewall() -> None:
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(200, content=_LAN)
        service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
        result = asyncio.run(service.plan_network(NetworkRequest(reservation=_request().reservation)))
        assert result.reservation == "create" and result.forward is None
        assert len(mock.calls) == 1


@pytest.mark.parametrize(
    "request_body",
    [
        _request(port=8002),
        NetworkRequest(forward=_custom(_SECOND)),
        NetworkRequest(operation="edit", expected_forward=parse_forwards(_NAT)[0], forward=_request(port=8002).forward),
        NetworkRequest(operation="delete", expected_reservation=_snapshot().reservations[0]),
        NetworkRequest(operation="delete", expected_forward=parse_forwards(_NAT)[0]),
    ],
)
@pytest.mark.parametrize("action", ["plan", "verify"])
def test_plan_parity_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request_body: NetworkRequest, action: str
) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    request = request_body
    Path("request.json").write_text(request.model_dump_json())
    check_network = plan_network if action == "plan" else verify_network
    expected = check_network(_snapshot(), parse_forwards(_NAT), request).model_dump(mode="json")
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))

    async def check() -> None:
        transport = httpx.ASGITransport(app=create_api(service, SecretStr(_TOKEN)))
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            path = f"/api/v1/network/{action}"
            assert (await client.post(path, json=request.model_dump(mode="json"))).status_code == 401
            client.headers["Authorization"] = f"Bearer {_TOKEN}"
            invalid = await client.post(path, json={"password": "private-canary"})
            assert invalid.status_code == 422 and "private-canary" not in invalid.text
            response = await client.post(path, json=request.model_dump(mode="json"))
            assert response.status_code == 200 and response.json() == expected
            assert response.headers["cache-control"] == "no-store"
        async with create_connected_server_and_client_session(create_mcp(service)) as session:
            result = await session.call_tool(f"{action}_network", {"request": request.model_dump(mode="json")})
            assert not result.isError and result.structuredContent == expected

    with respx.mock() as mock:
        lan = mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(200, content=_LAN)
        nat = mock.get("https://10.0.0.1/FW_forward.htm&todo=cfg_init").respond(200, content=_NAT)
        cli = CliRunner().invoke(app, [f"network-{action}", "request.json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        assert not any(secret in cli.output for secret in ("private-host", "192.0.2.", "02:00", "Sample"))
        asyncio.run(check())
        assert lan.call_count == nat.call_count == 3 and len(mock.calls) == 6
        Path("request.json").write_text('{"password":"private-canary"}')
        bad = CliRunner().invoke(app, [f"network-{action}", "request.json"])
        assert bad.exit_code == 2 and "private-canary" not in bad.output and len(mock.calls) == 6


def test_linked_edit_and_delete_check_other_forwards() -> None:
    lan = _snapshot()
    original = lan.reservations[0]
    rule = parse_forwards(_NAT.replace(b"192.0.2.20", b"192.0.2.8"))[0]
    another = rule.model_copy(update={"service": "Second"})
    proposal = _request(port=8002, mac=original.mac)
    edit = NetworkRequest(
        operation="edit",
        expected_reservation=original,
        expected_forward=rule,
        reservation=proposal.reservation,
        forward=proposal.forward,
    )
    delete = NetworkRequest(operation="delete", expected_reservation=original, expected_forward=rule)
    for change in (edit, delete):
        result = plan_network(lan, [rule], change)
        assert result.reservation == result.forward == change.operation
        assert any("protocol" in warning for warning in result.warnings)
        if change.operation == "edit":
            assert any("all ranges" in warning for warning in result.warnings)
        for rows in ([], [rule, rule], [rule, another], [another]):
            conflict = plan_network(lan, rows, change)
            assert conflict.reservation == conflict.forward == "conflict"
            assert original.mac not in conflict.model_dump_json()
    independent = NetworkRequest(operation="delete", expected_reservation=original)
    assert plan_network(lan, [rule], independent).reservation == "conflict"


def test_edit_reservation_requires_exact_unambiguous_before_image() -> None:
    lan = _snapshot()
    current, other = lan.reservations
    renamed = current.model_copy(update={"name": "new name"})
    edit = NetworkRequest(operation="edit", expected_reservation=current, reservation=renamed)
    assert plan_network(lan, [], edit).reservation == "edit"
    assert plan_network(lan, [], edit.model_copy(update={"reservation": current})).reservation == "unchanged"
    assert plan_network(lan, [], edit.model_copy(update={"reservation": other})).reservation == "conflict"
    for rows in ((current, current), (renamed,), (), (current, current.model_copy(update={"ip": other.ip}))):
        changed = DhcpSnapshot(settings=lan.settings, reservations=rows)
        assert plan_network(changed, [], edit).reservation == "conflict"


def test_edit_rechecks_remaining_ports_and_service_names() -> None:
    rule = parse_forwards(_NAT)[0]
    proposal = _request(port=8002)
    edit = NetworkRequest(operation="edit", expected_forward=rule, forward=proposal.forward)
    assert plan_network(_snapshot(), [rule], edit).forward == "edit"
    other = rule.model_copy(update={"service": "Example"})
    result = plan_network(_snapshot(), [rule, other], edit)
    assert result.forward == "review"
    assert any("overlap" in warning for warning in result.warnings)
    assert any("label" in warning for warning in result.warnings)


@pytest.mark.parametrize("operation", ["edit", "delete"])
def test_request_contracts(operation: str) -> None:
    reservation = _snapshot().reservations[0]
    rule = parse_forwards(_NAT)[0]
    for payload in (
        {"operation": operation},
        {"operation": operation, "reservation": reservation},
        {"operation": operation, "expected_reservation": reservation, "expected_forward": rule},
        {"operation": operation, "expected_reservation": reservation, "forward": _request().forward},
        {"operation": "delete", "expected_forward": rule, "forward": _request().forward},
        {"operation": "create", "expected_reservation": reservation, "reservation": reservation},
        {"operation": "delete", "expected_forward": rule.model_copy(update={"internal_ports": ()})},
    ):
        with pytest.raises(ValidationError):
            NetworkRequest.model_validate(payload)


def test_verify_linked_request_checks_both_versions_independently() -> None:
    original = _snapshot()
    old = original.reservations[0]
    rule = parse_forwards(_NAT.replace(b"192.0.2.20", b"192.0.2.8"))[0]
    new = _request()
    assert new.reservation and new.forward
    request = NetworkRequest(
        operation="edit",
        expected_reservation=old,
        expected_forward=rule,
        reservation=new.reservation,
        forward=new.forward,
    )
    replacement = rule.model_copy(
        update={
            "server_ip": new.forward.server_ip,
            "service": new.forward.service,
            "external_ports": (new.forward.external,),
            "internal_ports": (new.forward.internal,),
        }
    )
    observed = DhcpSnapshot(
        settings=original.settings,
        reservations=(new.reservation.model_copy(update={"mac": new.reservation.mac.upper()}),),
    )
    result = verify_network(observed, [replacement], request)
    assert result.reservation == "matched" and result.forward == "summary_match"
    assert any("protocol" in warning for warning in result.warnings)
    assert "private-host" not in result.model_dump_json()
    partial = verify_network(observed, [rule], request)
    assert partial.reservation == "matched" and partial.forward == "different"
    assert any("previous" in warning for warning in partial.warnings)
    both = DhcpSnapshot(settings=original.settings, reservations=(old, new.reservation))
    stale = verify_network(both, [rule, replacement], request)
    assert stale.reservation == stale.forward == "ambiguous"
    missing = verify_network(DhcpSnapshot(settings=original.settings, reservations=()), [], request)
    assert missing.reservation == missing.forward == "missing"


def test_verify_delete_distinguishes_absent_from_reuse() -> None:
    lan = _snapshot()
    old = lan.reservations[0]
    rule = parse_forwards(_NAT.replace(b"192.0.2.20", b"192.0.2.8"))[0]
    request = NetworkRequest(operation="delete", expected_reservation=old, expected_forward=rule)
    still = verify_network(lan, [rule], request)
    assert still.reservation == still.forward == "still_present"
    empty = DhcpSnapshot(settings=lan.settings, reservations=())
    absent = verify_network(empty, [], request)
    assert absent.reservation == absent.forward == "absent"
    changed = DhcpSnapshot(settings=lan.settings, reservations=(old.model_copy(update={"name": "other"}),))
    replaced = verify_network(changed, [rule.model_copy(update={"service": "other"})], request)
    assert replaced.reservation == replaced.forward == "different"


def test_verification_rejects_unreadable_tables() -> None:
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(200, content=_LAN)
        mock.get("https://10.0.0.1/FW_forward.htm&todo=cfg_init").respond(200, content=b"<html>login</html>")
        with pytest.raises(RouterError):
            asyncio.run(
                service.verify_network(NetworkRequest(operation="delete", expected_forward=parse_forwards(_NAT)[0]))
            )
        assert len(mock.calls) == 2


def test_verify_reservation_only_create_reads_lan_once() -> None:
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(200, content=_LAN.replace(b"enable", b"disable"))
        result = asyncio.run(service.verify_network(NetworkRequest(reservation=_snapshot().reservations[0])))
        assert result.reservation == "matched" and result.forward is None
        assert "disabled" in result.warnings[0] and len(mock.calls) == 1


def test_dhcp_round_trip_from_displays() -> None:
    prefix, rest = _LAN.split(b'var all_reserve = "')
    suffix = rest.split(b'";', 1)[1]
    empty = _snapshot(prefix + b'var all_reserve = "";' + suffix)
    one = _snapshot(prefix + rb'var all_reserve = "192.0.2.11\x01SDKTEST\x0102:00:00:00:00:AB\x02";' + suffix)
    row = DhcpReservation(ip=IPv4Address("192.0.2.11"), name="SDKTEST", mac="02:00:00:00:00:ab")
    create = NetworkRequest(reservation=row)
    delete = NetworkRequest(operation="delete", expected_reservation=row)
    assert verify_dhcp_change(empty, one, create) == "matched"
    assert verify_dhcp_change(one, empty, delete) == "matched"
    assert verify_dhcp_change(one, one, create) == "invalid_baseline"
    assert verify_dhcp_change(empty, empty, delete) == "invalid_baseline"
    assert verify_dhcp_change(one, one, delete) == "reservations_differ"


def test_dhcp_change_preserves_other_rows_and_settings() -> None:
    before = _snapshot()
    old, other = before.reservations
    new = _request().reservation
    assert new
    edit = NetworkRequest(operation="edit", expected_reservation=old, reservation=new)
    after = DhcpSnapshot(settings=before.settings, reservations=(other, new))
    assert verify_dhcp_change(before, after, edit) == "matched"
    for rows in ((new,), (new, other, other), (new, old, other)):
        assert (
            verify_dhcp_change(before, DhcpSnapshot(settings=before.settings, reservations=rows), edit)
            == "reservations_differ"
        )
    changed = _snapshot(_LAN.replace(b"enable", b"disable"))
    assert verify_dhcp_change(before, changed, edit) == "settings_changed"
    with pytest.raises(ValueError, match="DHCP-only"):
        verify_dhcp_change(before, after, _request())


def test_preset_preview_and_whole_forward_table() -> None:
    preset = ForwardPreset(
        service="Media",
        protocol="TCP/UDP",
        external=PortRange(start=9200, end=9201),
        internal=PortRange(start=8200, end=8201),
    )
    proposal = ForwardRequest.from_preset(preset, IPv4Address("192.0.2.25"))
    rule = proposal.summary()
    other = parse_forwards(_NAT)[0]
    create = NetworkRequest(forward=proposal)
    assert proposal.protocol == "TCP/UDP" and rule.external_ports == (preset.external,)
    assert plan_network(_snapshot(), [other], create).forward == "create"
    assert verify_forward_change([other], [rule, other], create) == "summary_match"
    assert verify_forward_change([other], [rule], create) == "rules_differ"
    assert verify_forward_change([other], [rule, other, other], create) == "rules_differ"
    assert verify_forward_change([rule], [rule], create) == "invalid_baseline"
    edit = NetworkRequest(operation="edit", expected_forward=other, forward=proposal)
    assert verify_forward_change([other], [rule], edit) == "summary_match"
    assert verify_forward_change([other], [other, rule], edit) == "rules_differ"
    assert verify_forward_change([other, other], [rule], edit) == "invalid_baseline"
    delete = NetworkRequest(operation="delete", expected_forward=rule)
    assert verify_forward_change([other, rule], [other], delete) == "summary_match"
    assert verify_forward_change([other], [other], delete) == "invalid_baseline"
    assert verify_forward_change([other, rule], [], delete) == "rules_differ"
    with pytest.raises(ValueError, match="forwarding-only"):
        verify_forward_change([], [], _request())


def test_protocol_only_edit_cannot_be_verified_from_summary() -> None:
    desired = _request().forward
    assert desired
    row = desired.summary()
    edit = NetworkRequest(operation="edit", expected_forward=row, forward=desired)
    assert verify_forward_change([row], [row], edit) == "no_visible_change"
    assert verify_forward_change([row], [], edit) == "rules_differ"


def test_multi_range_create_edit_and_readback() -> None:
    rows = parse_forwards(_NAT)
    request = NetworkRequest(forward=_custom(_SECOND))
    assert _custom(_SECOND).summary() == rows[0]
    assert verify_network(_snapshot(), rows, request).forward == "summary_match"
    assert verify_forward_change([], rows, request) == "summary_match"
    replacement = _custom(PortMapping(external=_single(8081), internal=_single(9081)))
    edit = NetworkRequest(operation="edit", expected_forward=rows[0], forward=replacement)
    preview = plan_network(_snapshot(), rows, edit)
    assert preview.forward == "edit"
    assert not any("single range" in warning for warning in preview.warnings)
    assert verify_network(_snapshot(), rows, edit).forward == "different"
    assert verify_forward_change(rows, [replacement.summary()], edit) == "summary_match"
    assert verify_forward_change(rows, rows, edit) == "rules_differ"
    reversed_row = rows[0].model_copy(update={"external_ports": tuple(reversed(rows[0].external_ports))})
    assert verify_forward_change([], [reversed_row], request) == "rules_differ"


def test_later_incoming_port_triggers_review() -> None:
    existing = _request(port=8080).forward
    assert existing
    request = NetworkRequest(forward=_custom(_SECOND))
    rows = [existing.summary()]
    assert plan_network(_snapshot(), rows, request).forward == "review"
    assert verify_forward_change(rows, [*rows, _custom(_SECOND).summary()], request) == "invalid_baseline"
    assert plan_network(_snapshot(), rows, NetworkRequest(forward=_custom())).forward == "create"


@pytest.mark.parametrize("port", [8000, 8001, 8002, 8080])
def test_custom_request_rejects_overlapping_pairs(port: int) -> None:
    with pytest.raises(ValidationError, match="overlap"):
        _custom(_SECOND, PortMapping(external=_single(port), internal=_single(1000)))


def test_editor_limits_do_not_restrict_generic_port_reads() -> None:
    assert _single(65535).end == 65535
    assert _custom(PortMapping(external=_single(65534), internal=_single(65534)), service="a" * 30)
    assert _custom(service="Two\xa0words").service == "Two words"
    for name in ("a" * 31, " ", "é", "bad\tname"):
        with pytest.raises(ValidationError):
            _custom(service=name)
    for external, internal in [
        (_single(65535), _single(1)),
        (_single(1), _single(65535)),
        (_single(1), PortRange(start=3, end=4)),
    ]:
        with pytest.raises(ValidationError):
            PortMapping(external=external, internal=internal)
    with pytest.raises(ValidationError, match="65534"):
        _request(port=65534)


@pytest.mark.parametrize("external_long", [True, False])
def test_each_editor_column_has_independent_length_limit(external_long: bool) -> None:
    pairs = tuple(
        PortMapping(
            external=_single(10000 + i if external_long else i), internal=_single(i if external_long else 10000 + i)
        )
        for i in range(1, 43)
    )
    assert _custom(*pairs[:-1])
    with pytest.raises(ValidationError, match="256-character"):
        _custom(*pairs)


@pytest.mark.parametrize("target", ["192.0.2.255", "192.0.3.0"])
def test_custom_service_final_octet_in_larger_subnet(target: str) -> None:
    lan = _snapshot(_LAN.replace(b"255.255.255.0", b"255.255.254.0"))
    req = _request(ip=target)
    assert plan_network(lan, [], req).forward == "conflict"
    assert plan_network(lan, [], NetworkRequest(reservation=req.reservation)).reservation == "create"
