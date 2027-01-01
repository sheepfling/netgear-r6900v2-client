"""Offline contracts for explicit single-row changes. No hardware access."""

import asyncio
from contextlib import aclosing, closing
from ipaddress import IPv4Address
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from respx.models import Call

from netgear import (
    AsyncNetgearClient,
    DhcpReservation,
    DhcpSnapshot,
    NetgearClient,
    NetworkRequest,
    PoolChange,
    RouterError,
)
from netgear.dhcp import parse_settings

_HOST = "10.0.0.1"
_LAN = f"https://{_HOST}/LAN_lan.htm&todo=cfg_init"
_POST = f"https://{_HOST}/setup.cgi?id=ExampleToken1234"
_FORWARD = f"https://{_HOST}/FW_forward.htm&todo=cfg_init"
_NAT = """<html><input type=hidden name=entryData value="^0">
<table id=PortForwarding><tr><td></td><td>#</td><td>Service Name</td><td>External Ports</td>
<td>Internal Ports</td><td>Server IP Address</td></tr></table></html>"""
_TEMPLATE = (Path(__file__).parent / "fixtures/lan.html").read_text()
_ROW = DhcpReservation(ip=IPv4Address("192.0.2.10"), mac="02:00:00:00:00:ab", name="Example")
_CREATE = NetworkRequest(reservation=_ROW)
_DELETE = NetworkRequest(operation="delete", expected_reservation=_ROW)
_EMPTY = DhcpSnapshot(settings=parse_settings(_TEMPLATE.encode()), reservations=())
_ONE = DhcpSnapshot(settings=_EMPTY.settings, reservations=(_ROW,))


def _form(source: str) -> str:
    return f"""<form action="setup.cgi?id=ExampleToken1234" method="post">
    <input type=hidden name=this_file value="{source}">
    <input type=hidden name=next_file value=LAN_lan.htm>
    <input type=hidden name=SID value="private-{source}">"""


def _lan(populated: bool) -> str:
    return _display(_ONE if populated else _EMPTY)


def _display(snapshot: DhcpSnapshot) -> str:
    prefix, tail = _TEMPLATE.split('var all_reserve = "')
    payload = "".join(rf"{row.ip}\x01{row.name}\x01{row.mac}\x02" for row in snapshot.reservations)
    page = prefix + 'var all_reserve = "' + payload + '";' + tail.split('";', 1)[1]
    page = page.replace("<body>", "<body>" + _form("LAN_lan.htm")).replace(
        'type="checkbox"', 'type="checkbox" value="dhcp_server"'
    )
    return page.replace(
        "</body>",
        """<input name=device_name type=text value=router>
    <input type=hidden name=h_rip_direction value=both><input type=hidden name=h_sysRIPVersion value=0>
    <input type=hidden name=h_wds value=disable><input type=hidden name=h_apmode value=1>
    <input type=hidden name=h_ruleSelect><select name=rip_direction><option value=Both>Both</option></select>
    <select name=sysRIPVersion><option value=Disable>Disabled</option></select></form></body>""",
    )


_EDITOR = (
    "<html><body>"
    + _form("LAN_reserv_add.htm")
    + """
<input type=hidden name=todo value=save><input type=hidden name=c4_rsv_ip><input name=Add type=submit>
<input type=text name=dv_name><input type=text name=rsv_mac>
<input type=text name=rsv_ip1><input type=text name=rsv_ip2><input type=text name=rsv_ip3><input type=text name=rsv_ip4>
</form></body></html>"""
)


@pytest.mark.parametrize("lost_response", [False, True])
def test_create_once_with_fresh_editor_session(lost_response: bool) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        lan = mock.get(_LAN).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="LAN"'}),
                httpx.Response(200, text=_lan(False)),
                httpx.Response(200, text=_lan(True)),
            ]
        )
        navigation = mock.post(_POST).respond(200, text=_EDITOR.replace("ExampleToken1234", "ExampleToken5678"))
        submission = mock.post(_POST.replace("1234", "5678")).mock(
            side_effect=[httpx.ReadTimeout("lost") if lost_response else httpx.Response(200)]
        )
        assert client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True) == _ONE
        assert "authorization" not in cast(Call, lan.calls[0]).request.headers
        assert "authorization" in cast(Call, lan.calls[1]).request.headers
        assert "authorization" in cast(Call, navigation.calls[0]).request.headers
        assert "authorization" in cast(Call, submission.calls[0]).request.headers
        assert navigation.call_count == submission.call_count == 1
        nav = parse_qs(cast(Call, navigation.calls[0]).request.content.decode())
        save = parse_qs(cast(Call, submission.calls[0]).request.content.decode())
        assert nav["todo"] == ["nbtscan"] and nav["next_file"] == ["LAN_reserv_add.htm"]
        assert save["todo"] == ["save"] and save["SID"] == ["private-LAN_reserv_add.htm"]
        assert save["rsv_mac"] == [_ROW.mac.upper()] and save["dv_name"] == [_ROW.name]
        assert save["c4_rsv_ip"] == [".".join(save[f"rsv_ip{i}"][0] for i in range(1, 5))] == [str(_ROW.ip)]


def test_async_delete_checks_forwarding_and_readback() -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            assert await client.apply_reservation(_DELETE, expected=_ONE, confirm=True) == _EMPTY

    with respx.mock as mock:
        mock.get(_FORWARD).respond(200, text=_NAT)
        lan = mock.get(_LAN).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="LAN"'}),
                httpx.Response(200, text=_lan(True)),
                httpx.Response(200, text=_lan(False)),
            ]
        )
        post = mock.post(_POST).respond(200)
        asyncio.run(run())
        assert "authorization" not in cast(Call, lan.calls[0]).request.headers
        assert "authorization" in cast(Call, lan.calls[1]).request.headers
        assert "authorization" in cast(Call, post.calls[0]).request.headers
        assert post.call_count == 1
        data = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert data["todo"] == ["delete"] and data["ruleSelect"] == ["0"] and "Apply" not in data


def test_refuse_unsupported_changes_before_io() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        with pytest.raises(RouterError, match="confirmation"):
            client.apply_reservation(_CREATE, expected=_EMPTY)
        with pytest.raises(RouterError, match="conflicts with the baseline"):
            client.apply_reservation(_CREATE, expected=_ONE, confirm=True)
        with pytest.raises(RouterError, match="conflicts with the baseline"):
            client.apply_reservation(
                NetworkRequest(operation="edit", expected_reservation=_ROW, reservation=_ROW),
                expected=_ONE,
                confirm=True,
            )
        assert not mock.calls


@pytest.mark.parametrize(
    "page",
    [
        _lan(True),
        _lan(False).replace("setup.cgi", "setup.cgi?other=value&"),
        _lan(False).replace("setup.cgi", "https://example.org/"),
        _lan(False).replace("value=both", "value=other"),
    ],
)
def test_stale_or_unknown_form_blocks_submission(page: str) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).respond(200, text=page)
        with pytest.raises(RouterError):
            client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True)
        assert len(mock.calls) == 1


def test_response_alone_never_proves_success() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).respond(200, text=_lan(False))
        post = mock.post(_POST).mock(side_effect=[httpx.Response(200, text=_EDITOR), httpx.Response(200)])
        with pytest.raises(RouterError, match="readback failed"):
            client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True)
        assert post.call_count == 2


def test_forward_dependency_blocks_delete_before_lan_submission() -> None:
    forward = _NAT.replace("^0", "^1").replace(
        "</table>",
        """<tr><td></td><td>1</td><td>Example</td>
        <td>80</td><td>80</td><td>192.0.2.10</td></tr></table>""",
    )
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=forward)
        with pytest.raises(RouterError, match="static forward"):
            client.apply_reservation(_DELETE, expected=_ONE, confirm=True)
        assert len(mock.calls) == 1


def test_unrecognized_editor_stops_before_save() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).respond(200, text=_lan(False))
        post = mock.post(_POST).respond(200, text=_EDITOR.replace("value=save", "value=other"))
        with pytest.raises(RouterError, match="No change submitted"):
            client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True)
        assert post.call_count == 1


def test_failed_readback_never_replays_delete() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=_NAT)
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_lan(True)), httpx.Response(503)])
        post = mock.post(_POST).mock(side_effect=httpx.ReadTimeout("lost"))
        with pytest.raises(RouterError, match="outcome unknown"):
            client.apply_reservation(_DELETE, expected=_ONE, confirm=True)
        assert post.call_count == 1


@pytest.mark.parametrize(("challenge", "reads"), [('Basic realm="LAN"', 2), ("Digest", 1), ("", 1)])
def test_refused_lan_login_stops_before_editor(challenge: str, reads: int) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        lan = mock.get(_LAN).respond(401, headers={"WWW-Authenticate": challenge})
        with pytest.raises(RouterError, match="No change submitted"):
            client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True)
        assert lan.call_count == reads
        assert "authorization" not in cast(Call, lan.calls[0]).request.headers


def test_save_challenge_does_not_replay_submission() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        lan = mock.get(_LAN).respond(200, text=_lan(False))
        post = mock.post(_POST).mock(
            side_effect=[
                httpx.Response(200, text=_EDITOR),
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="LAN"'}),
            ]
        )
        with pytest.raises(RouterError, match="readback failed"):
            client.apply_reservation(_CREATE, expected=_EMPTY, confirm=True)
        assert lan.call_count == 2
        assert post.call_count == 2


def _snapshot(*rows: DhcpReservation) -> DhcpSnapshot:
    return DhcpSnapshot(settings=_EMPTY.settings, reservations=rows)


_LEFT = DhcpReservation(ip=IPv4Address("192.0.2.11"), mac="02:00:00:00:00:11", name="Example")
_RIGHT = DhcpReservation(ip=IPv4Address("192.0.2.12"), mac="02:00:00:00:00:12", name="")


@pytest.mark.parametrize("index", [0, 1, 2])
def test_delete_by_identity_at_each_position(index: int) -> None:
    rows = [_LEFT, _RIGHT]
    rows.insert(index, DhcpReservation(ip=_ROW.ip, mac=_ROW.mac.upper(), name=_ROW.name))
    before = _snapshot(*rows)
    after = _snapshot(_RIGHT, _LEFT)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=_NAT)
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(s)) for s in (before, after)])
        post = mock.post(_POST).respond(200)
        assert client.apply_reservation(_DELETE, expected=before, confirm=True) == after
        assert post.call_count == 1
        fields = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert fields["ruleSelect"] == fields["h_ruleSelect"] == [str(index)]
        assert fields["todo"] == ["delete"]


def test_async_add_preserves_existing_assignments_in_any_order() -> None:
    before = _snapshot(_LEFT, _RIGHT)
    after = _snapshot(_RIGHT, _ROW, _LEFT)

    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            assert await client.apply_reservation(_CREATE, expected=before, confirm=True) == after

    with respx.mock as mock:
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(s)) for s in (before, after)])
        post = mock.post(_POST).mock(side_effect=[httpx.Response(200, text=_EDITOR), httpx.Response(200)])
        asyncio.run(run())
        assert post.call_count == 2
        fields = parse_qs(cast(Call, post.calls[0]).request.content.decode(), keep_blank_values=True)
        assert fields["todo"] == ["nbtscan"] and "ruleSelect" not in fields and fields["h_ruleSelect"] == [""]


@pytest.mark.parametrize(
    "duplicate",
    [
        DhcpReservation(ip=_ROW.ip, mac=_LEFT.mac, name="different"),
        DhcpReservation(ip=_LEFT.ip, mac=_ROW.mac.upper(), name="different"),
        _ROW,
    ],
)
def test_ambiguous_table_refuses_writes_before_io(duplicate: DhcpReservation) -> None:
    baseline = _snapshot(_ROW, duplicate)
    assert baseline.reservation_index(_ROW) is None
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        for request in (_DELETE, NetworkRequest(reservation=_RIGHT)):
            with pytest.raises(RouterError, match="Duplicate"):
                client.apply_reservation(request, expected=baseline, confirm=True)
        assert not mock.calls


def test_reordered_baseline_never_submits_stale_position() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=_NAT)
        mock.get(_LAN).respond(200, text=_display(_snapshot(_ROW, _LEFT)))
        with pytest.raises(RouterError, match="Refresh the snapshot"):
            client.apply_reservation(_DELETE, expected=_snapshot(_LEFT, _ROW), confirm=True)
        assert len(mock.calls) == 2


@pytest.mark.parametrize("after", [_snapshot(_LEFT), _snapshot(_RIGHT, _RIGHT), _snapshot(_ROW, _LEFT)])
def test_delete_detects_collateral_changes_without_retry(after: DhcpSnapshot) -> None:
    before = _snapshot(_LEFT, _ROW, _RIGHT)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=_NAT)
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(s)) for s in (before, after)])
        post = mock.post(_POST).respond(200)
        with pytest.raises(RouterError, match="reservations_differ"):
            client.apply_reservation(_DELETE, expected=before, confirm=True)
        assert post.call_count == 1


def test_blocking_two_reservation_round_trip() -> None:
    """Replay the hardware sequence with synthetic identities and verify index changes."""
    both = _snapshot(_ROW, _LEFT)
    steps = (
        (_CREATE, _ONE),
        (NetworkRequest(reservation=_LEFT), both),
        (NetworkRequest(operation="delete", expected_reservation=_LEFT), _ONE),
        (_DELETE, _EMPTY),
    )
    displays = (_EMPTY, _ONE, _ONE, both, both, _ONE, _ONE, _EMPTY)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(state)) for state in displays])
        forwards = mock.get(_FORWARD).respond(200, text=_NAT)
        posts = mock.post(_POST).mock(
            side_effect=[httpx.Response(200, text=body) for body in (_EDITOR, "", _EDITOR, "", "", "")]
        )
        current = _EMPTY
        for request, expected in steps:
            current = client.apply_reservation(request, expected=current, confirm=True)
            assert current == expected
        assert forwards.call_count == 2
        assert posts.call_count == 6
        forms = [parse_qs(cast(Call, posts.calls[i]).request.content.decode()) for i in range(posts.call_count)]
        assert [form["todo"][0] for form in forms] == ["nbtscan", "save", "nbtscan", "save", "delete", "delete"]
        assert [forms[i]["c4_rsv_ip"][0] for i in (1, 3)] == [str(_ROW.ip), str(_LEFT.ip)]
        assert [form.get("ruleSelect") for form in forms] == [None, None, None, None, ["1"], ["0"]]


_RENAMED = DhcpReservation(ip=_ROW.ip, mac=_ROW.mac.upper(), name="Renamed")
_RENAME = NetworkRequest(operation="edit", expected_reservation=_ROW, reservation=_RENAMED)
_EDIT_FORM = (
    "<html><body>"
    + _form("LAN_reserv_edit.htm")
    + """
<input type=submit name=apply><input type=hidden name=todo value=save>
<input type=hidden name=h_ruleSelect value=0><input type=hidden name=edit value=1>
<input type=hidden name=c4_rsv_ip value="192.0.2.10">
<input type=text name=dv_name value="Example"><input type=text name=rsv_mac value="02:00:00:00:00:ab">
<input type=text name=rsv_ip1><input type=text name=rsv_ip2><input type=text name=rsv_ip3><input type=text name=rsv_ip4>
</form></body></html>"""
)


@pytest.mark.parametrize("index", [0, 1])
def test_rename_preserves_identity_and_selection(index: int) -> None:
    before = _snapshot(_LEFT, _ROW) if index else _ONE
    after = _snapshot(_LEFT, _RENAMED) if index else _snapshot(_RENAMED)
    editor = _EDIT_FORM.replace("h_ruleSelect value=0", f"h_ruleSelect value={index}")
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(s)) for s in (before, after)])
        posts = mock.post(_POST).mock(side_effect=[httpx.Response(200, text=editor), httpx.Response(200)])
        assert client.apply_reservation(_RENAME, expected=before, confirm=True) == after
        assert posts.call_count == 2
        nav, save = [parse_qs(cast(Call, posts.calls[i]).request.content.decode()) for i in range(2)]
        assert nav["todo"] == ["edit"] and nav["next_file"] == ["LAN_lan.htm"]
        assert nav["ruleSelect"] == nav["h_ruleSelect"] == save["h_ruleSelect"] == [str(index)]
        assert save["todo"] == ["save"] and save["edit"] == ["1"]
        assert save["this_file"] == ["LAN_reserv_edit.htm"] and save["SID"] == ["private-LAN_reserv_edit.htm"]
        assert save["rsv_mac"] == [_ROW.mac] and save["c4_rsv_ip"] == [str(_ROW.ip)]
        assert save["dv_name"] == [_RENAMED.name]


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ("h_ruleSelect value=0", "h_ruleSelect value=1"),
        ("name=edit value=1", "name=edit value=0"),
        ("192.0.2.10", "192.0.2.12"),
        ("00:ab", "00:cd"),
        ('value="Example"', 'value="Changed"'),
        ("LAN_reserv_edit.htm", "LAN_reserv_add.htm"),
        ("name=apply", "name=Add"),
    ],
)
def test_async_rename_refuses_unexpected_editor(original: str, replacement: str) -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            with pytest.raises(RouterError, match="No change submitted"):
                await client.apply_reservation(_RENAME, expected=_ONE, confirm=True)

    assert original in _EDIT_FORM
    with respx.mock as mock:
        mock.get(_LAN).respond(200, text=_display(_ONE))
        posts = mock.post(_POST).respond(200, text=_EDIT_FORM.replace(original, replacement))
        asyncio.run(run())
        assert posts.call_count == 1


@pytest.mark.parametrize(
    "replacement",
    [
        DhcpReservation(ip=_LEFT.ip, mac=_ROW.mac, name="Renamed"),
        DhcpReservation(ip=_ROW.ip, mac=_LEFT.mac, name="Renamed"),
    ],
)
def test_rename_rejects_address_changes_before_io(replacement: DhcpReservation) -> None:
    request = NetworkRequest(operation="edit", expected_reservation=_ROW, reservation=replacement)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        with pytest.raises(RouterError, match="name changes"):
            client.apply_reservation(request, expected=_ONE, confirm=True)
        assert not mock.calls


@pytest.mark.parametrize(
    "replacement",
    [
        DhcpReservation(ip=_LEFT.ip, mac=_ROW.mac, name=_ROW.name),
        DhcpReservation(ip=_ROW.ip, mac=_LEFT.mac, name=_ROW.name),
        _LEFT,
    ],
)
def test_reassign(replacement: DhcpReservation) -> None:
    before = _snapshot(_RIGHT, _ROW)
    after = _snapshot(_RIGHT, replacement)
    request = NetworkRequest(operation="edit", expected_reservation=_ROW, reservation=replacement)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=_NAT)
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=_display(s)) for s in (before, after)])
        editor = _EDIT_FORM.replace("h_ruleSelect value=0", "h_ruleSelect value=1")
        posts = mock.post(_POST).mock(side_effect=[httpx.Response(200, text=editor), httpx.Response(200)])
        assert client.apply_reservation(request, expected=before, confirm=True, reassign=True) == after
        save = parse_qs(cast(Call, posts.calls[1]).request.content.decode())
        assert save["h_ruleSelect"] == ["1"]
        assert save["rsv_mac"][0].lower() == replacement.mac.lower()
        assert save["c4_rsv_ip"] == [str(replacement.ip)]
        assert save["rsv_ip4"] == [str(replacement.ip.packed[-1])]


def test_pool_change_preserves_reservations() -> None:
    change = PoolChange(start=IPv4Address("192.0.2.5"), end=IPv4Address("192.0.2.199"))
    before = (
        _display(_ONE)
        .replace('name="Apply"', 'name="Apply" value="Apply"')
        .replace(
            "</form>",
            """
    <input type=hidden name=todo value=save><input type=text name=sysPoolStartingAddr4>
    <input type=text name=sysPoolFinishAddr4></form>""",
        )
    )
    after = before.replace('value="192.0.2.2"', 'value="192.0.2.5"').replace(
        'value="192.0.2.200"', 'value="192.0.2.199"'
    )
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_LAN).mock(side_effect=[httpx.Response(200, text=s) for s in (before, after)])
        post = mock.post(_POST).respond(200)
        with pytest.raises(RouterError, match="wired"):
            client.apply_pool(change, expected=_ONE, confirm=True)
        assert client.apply_pool(change, expected=_ONE, confirm=True, wired=True) == change.target(_ONE)
        assert post.call_count == 1
        fields = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert fields["todo"] == ["save"] and fields["sysPoolStartingAddr4"] == ["5"]
        assert fields["c4_sysPoolFinishAddr"] == ["192.0.2.199"] and "ruleSelect" not in fields


@pytest.mark.parametrize("start", [1, 11])
def test_pool_rejects_router_or_lost_reservation(start: int) -> None:
    with pytest.raises(RouterError):
        PoolChange(start=IPv4Address(f"192.0.2.{start}"), end=IPv4Address("192.0.2.100")).target(_ONE)


@pytest.mark.parametrize("ip", [_ROW.ip, _LEFT.ip])
def test_reassignment_refuses_forwarding_at_either_address(ip: IPv4Address) -> None:
    request = NetworkRequest(operation="edit", expected_reservation=_ROW, reservation=_LEFT)
    listed = _NAT.replace("^0", f"*Other;{ip}^1").replace(
        "</table>",
        f"""
    <tr><td></td><td>1</td><td>Other</td><td>443</td><td>443</td><td>{ip}</td></tr></table>""",
    )
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_FORWARD).respond(200, text=listed)
        with pytest.raises(RouterError, match="static forward"):
            client.apply_reservation(request, expected=_ONE, confirm=True, reassign=True)
        assert len(mock.calls) == 1
