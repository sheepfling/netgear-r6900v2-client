"""Synthetic single-rule form and readback contracts. No router connections."""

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

from netgear import AsyncNetgearClient, ForwardRequest, NetgearClient, NetworkRequest, PortRange, RouterError
from netgear.firewall import parse_forwards

_HOST = "10.0.0.1"
_BASE = f"https://{_HOST}"
_LIST = _BASE + "/FW_forward.htm&todo=cfg_init"
_ADD = _BASE + "/setup.cgi?todo=nbtscan&next_file=FW_forward_service.htm"
_POST = _BASE + "/setup.cgi?id=ExampleToken1234"
_LAN = (Path(__file__).parent / "fixtures/lan.html").read_bytes().replace(b"192.0.2.", b"10.0.0.")
_PORT = PortRange(start=54321, end=54321)


def _proposal(name: str) -> ForwardRequest:
    return ForwardRequest(
        service=name, protocol="TCP", server_ip=IPv4Address("10.0.0.25"), external=_PORT, internal=_PORT
    )


_FIRST = _proposal("First")
_NEXT = _proposal("Second")
_CREATE = NetworkRequest(forward=_FIRST)
_RENAME = NetworkRequest(operation="edit", expected_forward=_FIRST.summary(), forward=_NEXT)
_DELETE = NetworkRequest(operation="delete", expected_forward=_NEXT.summary())


def _form(name: str, source: str) -> str:
    data = f"*{name};10.0.0.25^1" if name else "^0"
    return f"""<html><form method=POST action="setup.cgi?id=ExampleToken1234">
    <input type=hidden name=this_file value="{source}">
    <input type=hidden name=next_file value=FW_forward.htm>
    <input type=hidden name=todo value=pfw_add><input type=hidden name=SID value=private>
    <input type=hidden name=entryData disabled value="{data}">
    <input type=hidden name=lanIP value=10.0.0.1><input type=hidden name=ruleSelect>"""


def _listing(name: str = "") -> str:
    row = (
        f"""<tr><td><input type=RADIO name=RouteSelect value=1></td><td>1</td><td>{name}</td>
    <td>54321-54321</td><td>54321-54321</td><td>10.0.0.25</td><td style="display:none">25</td></tr>"""
        if name
        else ""
    )
    return (
        _form(name, "FW_forward.htm")
        + f"""
    <select name=svs_gm><option value=FTP>FTP</option></select>
    <input type=hidden name=h_pfw_name><input type=hidden name=c4_pfw_ip><input type=hidden name=h_pfw_proto>
    <input type=hidden name=h_pfw_ex_range><input type=hidden name=h_pfw_in_range>
    <table id=PortForwarding><tr><td></td><td>#</td><td>Service Name</td><td>External Ports</td>
    <td>Internal Ports</td><td>Server IP Address</td><td style="display:none">0</td></tr>{row}</table></form></html>"""
    )


def _editor(name: str = "") -> str:
    span = "54321-54321" if name else ""
    return (
        _form(name, "FW_forward_service.htm")
        + f"""
    <input type=hidden name=edit value=0><input type=hidden name=h_ruleSelect value="{int(bool(name))}">
    <input type=checkbox name=same_range value=use_same_port>
    <input type=hidden name=c4_server_ip value="{"10.0.0.25" if name else ""}">
    <input type=hidden name=h_srvtype value="{"1" if name else ""}">
    <select name=srvtype><option value=BOTH>TCP/UDP</option>
    <option value=TCP>TCP</option><option value=UDP>UDP</option></select>
    <input type=text name=portname value="{name}">
    <input type=text name=ex_port_range value="{span}"><input type=text name=in_port_range value="{span}">
    <input type=text name=server_ip1><input type=text name=server_ip2>
    <input type=text name=server_ip3><input type=text name=server_ip4></form></html>"""
    )


def _lan(mock: respx.MockRouter) -> None:
    mock.get(_BASE + "/LAN_lan.htm&todo=cfg_init").respond(200, content=_LAN)


def test_blocking_single_forward_cycle() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'}),
                *(
                    httpx.Response(200, text=_listing(n))
                    for n in ("", "First", "First", "Second", "Second", "Second", "")
                ),
            ]
        )
        mock.get(_ADD).respond(200, text=_editor())
        route = mock.post(_POST).mock(
            side_effect=[
                httpx.Response(200),
                httpx.Response(200, text=_editor("First")),
                httpx.Response(200),
                httpx.Response(200, text=_editor("Second")),
                httpx.ReadTimeout("lost"),
            ]
        )
        first = client.apply_forward(_CREATE, expected=[], confirm=True)
        assert first == [_FIRST.summary()]
        second = client.apply_forward(_RENAME, expected=first, confirm=True)
        assert second == [_NEXT.summary()]
        assert client.apply_forward(_DELETE, expected=second, confirm=True) == []
        assert route.call_count == 5
        add, select, rename, check, delete = [
            parse_qs(cast(Call, route.calls[i]).request.content.decode(), keep_blank_values=True) for i in range(5)
        ]
        assert [d["todo"][0] for d in (add, select, rename, delete)] == ["pfw_add", "edit", "pfw_add", "delete"]
        assert check["todo"] == ["edit"]
        assert add["edit"] == ["0"] and add["ruleSelect"] == [""] and "same_range" not in add
        for fields in (select, check, delete):
            assert fields["RouteSelect"] == fields["h_ruleSelect"] == fields["ruleSelect"] == ["1"]
        assert rename["same_range"] == ["use_same_port"] and rename["edit"] == ["1"]
        for body, name in ((add, "First"), (rename, "Second")):
            assert body["portname"] == body["h_pfw_name"] == [name]
            assert body["h_pfw_ex_range"] == body["h_pfw_in_range"] == ["54321-54321"]
            assert body["srvtype"] == ["TCP"] and body["h_pfw_proto"] == ["1"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (">25</td>", ">42</td>"),
        ("display:none", "display:block"),
        ("*First;", "*Other;"),
        ("^1", "^2"),
        ("<td>1</td>", "<td>2</td>"),
    ],
)
def test_inconsistent_hidden_sort_key_or_index(old: str, new: str) -> None:
    with pytest.raises(RouterError, match="Invalid port forwarding display"):
        parse_forwards(_listing("First").replace(old, new).encode())


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('name=h_srvtype value="1"', 'name=h_srvtype value="2"'),
        ('name=portname value="First"', 'name=portname value="Other"'),
        ('value="54321-54321"', 'value="12345-12345"'),
        ('value="10.0.0.25"', 'value="10.0.0.26"'),
        ("setup.cgi", "https://example.org/setup.cgi"),
    ],
)
def test_async_rename_refuses_editor_drift(old: str, new: str) -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            with pytest.raises(RouterError, match="No rule change submitted"):
                await client.apply_forward(_RENAME, expected=[_FIRST.summary()], confirm=True)

    with respx.mock as mock:
        _lan(mock)
        mock.get(_LIST).respond(200, text=_listing("First"))
        post = mock.post(_POST).respond(200, text=_editor("First").replace(old, new))
        asyncio.run(run())
        assert post.call_count == 1


def test_fail_closed_before_io() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        with pytest.raises(RouterError, match="confirmation"):
            client.apply_forward(_CREATE, expected=[])
        with pytest.raises(RouterError, match="unique matching"):
            client.apply_forward(_DELETE, expected=[_FIRST.summary()], confirm=True)
        with pytest.raises(RouterError, match="protocol"):
            client.apply_forward(
                NetworkRequest(forward=_FIRST.model_copy(update={"protocol": "unknown"})), expected=[], confirm=True
            )
        with pytest.raises(RouterError, match="rename"):
            client.apply_forward(
                NetworkRequest(
                    operation="edit",
                    expected_forward=_FIRST.summary(),
                    forward=_NEXT.model_copy(update={"server_ip": IPv4Address("10.0.0.26")}),
                ),
                expected=[_FIRST.summary()],
                confirm=True,
            )
        assert not mock.calls


def test_stale_table_blocks_delete() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).respond(200, text=_listing("First"))
        with pytest.raises(RouterError, match="table changed"):
            client.apply_forward(_DELETE, expected=[_NEXT.summary()], confirm=True)


def test_failed_readback_never_retries() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).respond(200, text=_listing())
        mock.get(_ADD).respond(200, text=_editor())
        post = mock.post(_POST).respond(200)
        with pytest.raises(RouterError, match="readback differs"):
            client.apply_forward(_CREATE, expected=[], confirm=True)
        assert post.call_count == 1


@pytest.mark.parametrize("drift", ["protocol", "selection", "replacement"])
def test_delete_validates_protocol_then_rechecks_selection(drift: str) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        editor = _editor("Second")
        refreshed = _listing("Second")
        if drift == "protocol":
            editor = editor.replace('name=h_srvtype value="1"', 'name=h_srvtype value="0"')
        elif drift == "selection":
            refreshed = refreshed.replace("name=RouteSelect value=1", "name=RouteSelect value=0")
        else:
            refreshed = _listing("First")
        mock.get(_LIST).mock(
            side_effect=[httpx.Response(200, text=_listing("Second")), httpx.Response(200, text=refreshed)]
        )
        posts = mock.post(_POST).respond(200, text=editor)
        with pytest.raises(RouterError, match="No rule change submitted"):
            client.apply_forward(_DELETE, expected=[_NEXT.summary()], confirm=True)
        assert posts.call_count == 1
        assert parse_qs(cast(Call, posts.calls[0]).request.content.decode())["todo"] == ["edit"]


def test_async_forward_cycle_uses_fresh_form_actions_and_session_fields() -> None:
    """Exercise each transition with a distinct synthetic session for every form."""

    def document(html: str, token: str) -> str:
        return html.replace("ExampleToken1234", f"ExampleToken{token}").replace("value=private", f"value=sid{token}")

    async def cycle() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            original = await client.apply_forward(_CREATE, expected=[], confirm=True)
            assert original == [_FIRST.summary()]
            renamed = await client.apply_forward(_RENAME, expected=original, confirm=True)
            assert renamed == [_NEXT.summary()]
            assert await client.apply_forward(_DELETE, expected=renamed, confirm=True) == []

    with respx.mock as mock:
        _lan(mock)
        displays = [
            ("", "1000"),  # Initial empty table
            ("First", "1002"),  # Readback after creation
            ("First", "1003"),  # Select for rename
            ("Second", "1005"),  # Readback after rename
            ("Second", "1006"),  # Check protocol before removal
            ("Second", "1008"),  # Reacquire the selector after checking the editor
            ("", "1009"),  # Final readback
        ]
        mock.get(_LIST).mock(
            side_effect=[httpx.Response(200, text=document(_listing(name), token)) for name, token in displays]
        )
        mock.get(_ADD).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'}),
                httpx.Response(200, text=document(_editor(), "1001")),
            ]
        )
        stages = [
            ("1001", "pfw_add", ""),
            ("1003", "edit", document(_editor("First"), "1004")),
            ("1004", "pfw_add", ""),
            ("1006", "edit", document(_editor("Second"), "1007")),
            ("1008", "delete", ""),
        ]
        routes = [mock.post(_POST.replace("1234", token)).respond(200, text=response) for token, _, response in stages]
        asyncio.run(cycle())
        for route, (token, action, _) in zip(routes, stages, strict=True):
            assert route.call_count == 1
            fields = parse_qs(cast(Call, route.calls[0]).request.content.decode())
            assert fields["SID"] == [f"sid{token}"]
            assert fields["todo"] == [action]


@pytest.mark.parametrize(("protocol", "value", "code"), [("UDP", "UDP", "2"), ("TCP/UDP", "BOTH", "0")])
def test_protocol_create_and_guarded_delete(protocol: str, value: str, code: str) -> None:
    row = _FIRST.model_copy(update={"protocol": protocol})
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).mock(
            side_effect=[httpx.Response(200, text=_listing(n)) for n in ("", "First", "First", "First", "First", "")]
        )
        mock.get(_ADD).respond(200, text=_editor())
        editor = _editor("First").replace('name=h_srvtype value="1"', f'name=h_srvtype value="{code}"')
        posts = mock.post(_POST).respond(200, text=editor)
        result = client.apply_forward(NetworkRequest(forward=row), expected=[], confirm=True)
        fields = parse_qs(cast(Call, posts.calls[0]).request.content.decode())
        assert fields["srvtype"] == [value] and fields["h_pfw_proto"] == [code]
        delete = NetworkRequest(operation="delete", expected_forward=row.summary())
        with pytest.raises(RouterError, match="No rule change"):
            client.apply_forward(delete, expected=result, confirm=True)
        assert posts.call_count == 2
        assert client.apply_forward(delete, expected=result, expected_protocol=row.protocol, confirm=True) == []
        assert posts.call_count == 4


def test_contiguous_forward_range() -> None:
    span = PortRange(start=54321, end=54323)
    row = _FIRST.model_copy(update={"external": span, "internal": span})
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).mock(
            side_effect=[
                httpx.Response(200, text=_listing()),
                httpx.Response(200, text=_listing("First").replace("54321-54321", "54321-54323")),
            ]
        )
        mock.get(_ADD).respond(200, text=_editor())
        post = mock.post(_POST).respond(200)
        assert client.apply_forward(NetworkRequest(forward=row), expected=[], confirm=True) == [row.summary()]
        fields = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert fields["h_pfw_ex_range"] == fields["h_pfw_in_range"] == ["54321-54323"]


def _pair_listing(port: int = 54322, octet: int = 26) -> str:
    first = _listing("First")
    extra = (
        _listing("Other")
        .split("</tr>")[1]
        .replace("value=1", "value=2")
        .replace("<td>1</td>", "<td>2</td>")
        .replace("54321", str(port))
        .replace("25", str(octet))
    )
    return first.replace("^1", f"*Other;10.0.0.{octet}^2").replace("</table>", extra + "</tr></table>")


def _pair_editor() -> str:
    return (
        _editor("Other")
        .replace("10.0.0.25", "10.0.0.26")
        .replace("54321", "54322")
        .replace("*Other;", "*First;10.0.0.25*Other;")
        .replace("^1", "^2")
        .replace('h_ruleSelect value="1"', 'h_ruleSelect value="2"')
    )


def test_remap_second_rule_and_remove_it() -> None:
    before = parse_forwards(_pair_listing().encode())
    span = PortRange(start=54323, end=54323)
    new = ForwardRequest(
        service="Other", protocol="TCP", server_ip=IPv4Address("10.0.0.27"), external=span, internal=span
    )
    edit = NetworkRequest(operation="edit", expected_forward=before[1], forward=new)
    changed = _pair_listing(54323, 27)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).mock(
            side_effect=[
                httpx.Response(200, text=s) for s in (_pair_listing(), changed, changed, changed, _listing("First"))
            ]
        )
        editor = _pair_editor()
        posts = mock.post(_POST).mock(
            side_effect=[
                httpx.Response(200, text=s)
                for s in (editor, "", editor.replace("54322", "54323").replace("10.0.0.26", "10.0.0.27"), "")
            ]
        )
        result = client.apply_forward(edit, expected=before, confirm=True, remap=True)
        assert result == [before[0], new.summary()]
        delete = NetworkRequest(operation="delete", expected_forward=new.summary())
        assert client.apply_forward(delete, expected=result, confirm=True) == before[:1]
        bodies = [parse_qs(cast(Call, posts.calls[i]).request.content.decode()) for i in range(4)]
        assert all(body["ruleSelect"] == body["h_ruleSelect"] == ["2"] for body in bodies)
        assert bodies[1]["edit"] == ["1"] and bodies[1]["c4_pfw_ip"] == ["10.0.0.27"]
        assert bodies[1]["h_pfw_ex_range"] == ["54323-54323"]


def test_second_rule_refuses_duplicate_radio() -> None:
    before = parse_forwards(_pair_listing().encode())
    request = NetworkRequest(operation="delete", expected_forward=before[1])
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).respond(200, text=_pair_listing().replace("RouteSelect value=2", "RouteSelect value=1"))
        with pytest.raises(RouterError, match="No rule change"):
            client.apply_forward(request, expected=before, confirm=True)


def test_create_alongside_existing_rule() -> None:
    before = [_FIRST.summary()]
    span = PortRange(start=54322, end=54322)
    new = ForwardRequest(
        service="Other", protocol="TCP", server_ip=IPv4Address("10.0.0.26"), external=span, internal=span
    )
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        mock.get(_LIST).mock(side_effect=[httpx.Response(200, text=s) for s in (_listing("First"), _pair_listing())])
        mock.get(_ADD).respond(200, text=_editor().replace("^0", "*First;10.0.0.25^1"))
        post = mock.post(_POST).respond(200)
        result = client.apply_forward(NetworkRequest(forward=new), expected=before, confirm=True)
        assert result == [*before, new.summary()]
        assert post.call_count == 1


def test_remap_rejects_unrelated_rule_conflict() -> None:
    before = parse_forwards(_pair_listing().encode())
    request = NetworkRequest(operation="edit", expected_forward=before[1], forward=_proposal("Other"))
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        _lan(mock)
        with pytest.raises(RouterError, match="conflicts"):
            client.apply_forward(request, expected=before, confirm=True, remap=True)
        assert len(mock.calls) == 1
