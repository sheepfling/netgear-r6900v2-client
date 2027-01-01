"""Exercise the radio save workflow with synthetic forms only."""

import asyncio
import re
from contextlib import aclosing, closing
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from respx.models import Call

from netgear import AsyncNetgearClient, NetgearClient, RouterError, WifiRequest
from netgear.policies import parse_advanced_wireless

_HOST = "10.0.0.1"
_URL = f"https://{_HOST}/WLG_dualband_adv.htm&todo=cfg_init"
_POST = f"https://{_HOST}/setup.cgi?id=ExampleToken1234"


def _form() -> bytes:
    """Extend the synthetic read fixture with the controls used on save."""
    html = (
        (Path(__file__).parent / "fixtures/wireless-advanced.html")
        .read_text()
        .split('<input type="hidden" name="pin"')[0]
    )
    html = html.replace(
        "<form>",
        """<form action="setup.cgi?id=ExampleToken1234" method="POST" onsubmit="buttonToDisabled(document.forms[0])">
    <input type="submit" name="Apply" onclick="return checkData(0);">
    <input name="bridge_page"><input type="radio" name="enable_bridge_mode" value="1">""",
    )
    html = re.sub(r"<tr><td>1</td>.*?</tr>", "", html).replace(
        'name="h_wireless_schedule" value="enable"', 'name="h_wireless_schedule" value="disable"'
    )
    html = re.sub(r'type="checkbox" name="(\w+)" value="1"', r'type="checkbox" name="\1" value="\1"', html)
    for key in (
        "pin_enable",
        "wps_auto_lockdown",
        "wsc_config",
        "wsc_config_an",
        "enable_other_mode",
        "bridge_Assign",
        "bridge_DNSAssign",
    ):
        flag = "disable" if key in ("enable_other_mode", "bridge_DNSAssign") else "enable"
        value = "enable" if key.startswith("bridge_") else key
        html += (
            f'<input type="checkbox" name="{key}" value="{value}"><input type="hidden" name="h_{key}" value="{flag}">'
        )
    for key in ("bridge_ether", "bridge_Mask", "bridge_Gateway", "bridge_DAddr", "bridge_PDAddr"):
        html += f'<input type="hidden" name="c4_{key}">'
        for i in range(1, 5):
            html += f'<input type="text" name="{key}{i}">'
    html += (
        '<input type="text" name="max_pin_failed" value="3"><input type="text" name="device_name" value="A &amp; B">'
    )
    for key in (
        "h_wl0_type",
        "h_authAlgm",
        "h_idx_num",
        "h_enable_bridge_mode",
        "ruleSelect",
        "ruleSelect_an",
        "h_ruleSelect",
        "h_ruleSelect_an",
        "nBand",
    ):
        html += f'<input type="hidden" name="{key}">'
    return (
        html
        + """<input type="hidden" name="h_wl0_on" value="1"><input type="hidden" name="h_wl1_on" value="1">
    <input type="hidden" name="wifi_btn_on" value="1"><input type="hidden" name="show_wps_alert" value="0">
    <input type="hidden" name="save_only" value="sss"><input type="hidden" name="todo" value="save">
    <input type="hidden" name="this_file" value="WLG_dualband_adv.htm">
    <input type="hidden" name="next_file" value="WLG_dualband_adv.htm"></form></html>"""
    ).encode()


_PAGE = _form()
_BEFORE = parse_advanced_wireless(_PAGE)
_LONG = _PAGE.replace(b'h_enable_shortpreamble_an" value=""', b'h_enable_shortpreamble_an" value="1"')
_OFF = _LONG.replace(b'h_enable_ap_an" value="enable"', b'h_enable_ap_an" value="disable"').replace(
    b'h_wl1_on" value="1"', b'h_wl1_on" value="0"'
)
_DISABLE = WifiRequest(radio_5=False)


@pytest.mark.parametrize("five", [True, False])
def test_disable(five: bool) -> None:
    after = _OFF if five else _LONG.replace(b'h_enable_ap" value="enable"', b'h_enable_ap" value="disable"')
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_URL).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'}),
                httpx.Response(200, content=_PAGE),
                httpx.Response(200, content=after),
            ]
        )
        post = mock.post(_POST).mock(side_effect=httpx.ReadTimeout)
        result = client.apply_radio(
            _DISABLE if five else WifiRequest(radio_2_4=False),
            expected=_BEFORE,
            confirm=True,
            wired=True,
            accept_long_preamble=True,
        )
        assert result == parse_advanced_wireless(after)
        assert post.call_count == 1
        fields = parse_qs(cast(Call, post.calls[0]).request.content.decode(), keep_blank_values=True)
        key, other = ("enable_ap_an", "enable_ap") if five else ("enable_ap", "enable_ap_an")
        assert key not in fields and fields["h_" + key] == ["disable"]
        assert fields[other] == [other] and fields["h_" + other] == ["enable"]
        assert fields["device_name"] == ["A & B"] and fields["SID"] == ["private-session"]
        assert fields["h_enable_shortpreamble_an"] == fields["enable_shortpreamble_an"] == ["1"]
        assert fields["save_only"] == ["0"] and fields["todo"] == ["save"]
        assert "Apply" not in fields and "mumimo_enable" not in fields


def test_enable_async() -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as client:
            result = await client.apply_radio(
                WifiRequest(radio_5=True), expected=parse_advanced_wireless(_OFF), confirm=True
            )
            assert result.band_5.enabled

    with respx.mock as mock:
        mock.get(_URL).mock(side_effect=[httpx.Response(200, content=_OFF), httpx.Response(200, content=_LONG)])
        post = mock.post(_POST).respond(200)
        asyncio.run(run())
        assert parse_qs(cast(Call, post.calls[0]).request.content.decode())["enable_ap_an"] == ["enable_ap_an"]


def test_preconditions() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        with pytest.raises(RouterError, match="confirmation"):
            client.apply_radio(_DISABLE, expected=_BEFORE)
        with pytest.raises(RouterError, match="wired"):
            client.apply_radio(_DISABLE, expected=_BEFORE, confirm=True)
        with pytest.raises(RouterError, match="preamble"):
            client.apply_radio(_DISABLE, expected=_BEFORE, confirm=True, wired=True)
        with pytest.raises(RouterError, match="last"):
            client.apply_radio(
                WifiRequest(radio_2_4=False), expected=parse_advanced_wireless(_OFF), confirm=True, wired=True
            )
        for request in (
            WifiRequest(),
            WifiRequest(radio_5=True),
            WifiRequest(radio_5=False, radio_2_4=True),
            WifiRequest(radio_5=False, smart_connect=False),
            WifiRequest(radio_5=False, rotate_password="both"),
        ):
            with pytest.raises(RouterError, match=r"already|exactly"):
                client.apply_radio(request, expected=_BEFORE, confirm=True, wired=True, accept_long_preamble=True)
        assert not mock.calls


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"setup.cgi", b"https://example.org/setup.cgi"),
        (b'btn_on" value="1"', b'btn_on" value="0"'),
        (b"2346", b"2345"),
        (b"</form>", b'<input name="SID"></form>'),
        (b"</form>", b'<input name="unknown"></form>'),
        (b'h_wireless_schedule" value="disable"', b'h_wireless_schedule" value="enable"'),
    ],
)
def test_reject_changed_form(old: bytes, new: bytes) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_URL).respond(200, content=_PAGE.replace(old, new))
        with pytest.raises(RouterError):
            client.apply_radio(_DISABLE, expected=_BEFORE, confirm=True, wired=True, accept_long_preamble=True)
        assert len(mock.calls) == 1


@pytest.mark.parametrize("after", [_OFF.replace(b"2346", b"2345"), _PAGE, b"invalid"])
def test_uncertain_outcome(after: bytes) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        mock.get(_URL).mock(side_effect=[httpx.Response(200, content=_PAGE), httpx.Response(200, content=after)])
        post = mock.post(_POST).respond(302, headers={"Location": "https://example.org"})
        with pytest.raises(RouterError, match="Inspect the router"):
            client.apply_radio(_DISABLE, expected=_BEFORE, confirm=True, wired=True, accept_long_preamble=True)
        assert post.call_count == 1


def test_schedule_and_unvalidated_copy_fail_before_io() -> None:
    scheduled = parse_advanced_wireless((Path(__file__).parent / "fixtures/wireless-advanced.html").read_bytes())
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as client:
        with pytest.raises(RouterError, match="schedules"):
            client.apply_radio(_DISABLE, expected=scheduled, confirm=True, wired=True)
        invalid = _DISABLE.model_copy(update={"radio_5": ""})
        with pytest.raises(RouterError, match="boolean"):
            client.apply_radio(invalid, expected=_BEFORE, confirm=True, accept_long_preamble=True)
        assert not mock.calls
