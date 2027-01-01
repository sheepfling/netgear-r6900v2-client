"""Synthetic connected-device controls and management-device protections."""

from contextlib import closing
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from respx.models import Call

from netgear import AccessChange, NetgearClient, RouterError
from netgear.administration import parse_access_control

_BASE = "https://10.0.0.1"
_MAC = "02:00:00:00:00:02"
_MANAGER = "02:00:00:00:00:01"


def _access(status: str = "Allowed") -> bytes:
    hidden = {
        "todo": "save",
        "this_file": "AccessControl.htm",
        "next_file": "AccessControl.htm",
        "cur_dev_flag": "0",
        "h_acswitch": "enable",
        "h_acmode": "AllowNew",
    }
    for name in (
        "edit_dev_info",
        "edit_devmac",
        "allow_or_block",
        "block_devmac",
        "allow_devmac",
        "del_allowmac",
        "del_blockmac",
        "Text",
        "SID",
    ):
        hidden[name] = ""
    controls = "".join(f'<input type=hidden name="{k}" value="{v}">' for k, v in hidden.items())
    tables = ""
    for marker in ("all_sel", "all_sel_allow", "all_sel_block"):
        connected = marker == "all_sel"
        header = (
            ("<td>Status</td>" if connected else "")
            + "<td>Device Name</td>"
            + ("<td>IP Address</td>" if connected else "")
            + "<td>MAC Address</td><td>Connection Type</td>"
        )
        tables += f"<table><tr><td><input name={marker} type=checkbox></td>{header}</tr>"
        if connected:
            for i, mac in enumerate((_MANAGER, _MAC), 1):
                tables += f"""<tr><td><input type=checkbox name=device_sel value="{mac}"></td>
                <td>{"Allowed" if i == 1 else status}</td><td>test</td><td>192.0.2.{i}</td>
                <td>{mac}</td><td>Wired</td></tr>"""
        tables += "</table>"
    return f"""<html><script>var man_mac = "{_MANAGER}";</script>
    <form action="setup.cgi?id=ExampleToken1234" method=post>{controls}
    <input type=checkbox name=acswitch value=acswitch>
    <input type=radio name=acmode value=AllowNew><input type=radio name=acmode value=BlockNew>
    {tables}</form></html>""".encode()


@pytest.mark.parametrize("blocking", [True, False])
def test_device_access(blocking: bool) -> None:
    before, after = (_access(), _access("Blocked")) if blocking else (_access("Blocked"), _access())
    state = parse_access_control(before)
    change = AccessChange(device=state.connected[1], status="blocked" if blocking else "allowed")
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        mock.get(_BASE + "/AccessControl.htm&todo=cfg_init").mock(
            side_effect=[httpx.Response(200, content=d) for d in (before, after)]
        )
        post = mock.post(_BASE + "/setup.cgi?id=ExampleToken1234").respond(200)
        result = router.apply_access(change, expected=state, confirm=True, wired=True)
        assert result == change.target(state)
        body = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert body["block_devmac" if blocking else "allow_devmac"] == [_MAC + "\x01"]
        assert body["device_sel"] == [_MAC] and post.call_count == 1


def test_protect_manager_and_disabled_policy() -> None:
    before = parse_access_control(_access())
    change = AccessChange(device=before.connected[0], status="blocked")
    with pytest.raises(RouterError, match="enabled policy"):
        change.target(before.model_copy(update={"enabled": False}))
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        mock.get(_BASE + "/AccessControl.htm&todo=cfg_init").respond(200, content=_access())
        with pytest.raises(RouterError, match="management device"):
            router.apply_access(change, expected=before, confirm=True, wired=True)
        assert len(mock.calls) == 1
