"""Two private guest frames with synthetic settings and no live writes."""

import asyncio
from contextlib import aclosing, closing
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from pydantic import SecretStr, ValidationError
from respx.models import Call

from netgear import AsyncNetgearClient, GuestChange, NetgearClient, RouterError
from netgear.guest import GUEST_HIGH, GUEST_LOW, GUEST_PAGE, guest_form

_BASE = "https://10.0.0.1"
_KEY = "synthetic+key"


def _hidden(fields: dict[str, str]) -> str:
    """Encode each synthetic control name and stored value."""
    return "".join(f'<input name="{k}" type=hidden value="{v}">' for k, v in fields.items())


def _guest(active: bool = False) -> tuple[bytes, ...]:
    parent = {
        "h_ssid_class": "guest",
        "tempRegion": "11",
        "setRegion": "11",
        "todo": "save",
        "this_file": "WLG_dualband_guest_idx.htm",
        "next_file": "WLG_dualband_guest_idx.htm",
        "load_2g_frame": "",
        "load_5g_frame": "",
        "SID": "session",
        "h_wds_enable": "disable",
        "h_wds_enable_an": "disable",
    }
    for flag in (
        "only_mode",
        "tempSetting",
        "show_wps_alert",
        "warn_wpawpa2",
        "warn_none_security",
        "warn_wep_conflict_wps",
        "warn_8021x_conflict_wps",
    ):
        parent[flag] = "0"
    frames: list[bytes] = []
    for suffix in ("", "_an"):
        enabled = active and suffix == "_an"
        name = "test" + suffix
        key = _KEY if enabled else ""
        mode = "WPA2-PSK" if enabled else "Disable"
        switch = "enable" if enabled else "disable"
        fields = {
            "h_ssidSelect": "2",
            "h_allow_access": "disable",
            "h_w_channel": "0",
            "h_opmode": "450",
            "h_security_type": mode,
        }
        for k, v in (
            fields
            | {
                "ssid": name,
                "passphrase": key,
                "h_ssid_bc": "enable",
                "h_enable_ap": switch,
                "h_authAlgm": "3",
                "h_wepenc": "0",
                "h_wep_key_no": "1",
                "h_wpae_mode": "0",
            }
        ).items():
            parent[k + suffix] = v
        for k in (
            "KEY1",
            "KEY2",
            "KEY3",
            "KEY4",
            "radiusServer",
            "radius_rekey_secs",
            "textWpaeRadiusPort",
            "textWpaeRadiusSecret",
        ):
            parent[k + suffix] = ""
        fields.update(h_enable_bssid=switch, h_enable_ssid_bc="enable")
        body = _hidden({k + suffix: v for k, v in fields.items()})
        for flag in ("enable_bssid", "enable_ssid_bc", "allow_access"):
            body += f'<input name="{flag}{suffix}" type=checkbox>'
        for option in ("Disable", "WEP", "WPA-PSK", "WPA2-PSK", "AUTO-PSK", "WPA-ENTER"):
            body += f'<input name="security_type{suffix}" type=radio value="{option}">'
        frames.append(
            f'<html>{body}<input name="ssid{suffix}" type=text value="{name}">'
            f'<input name="passphrase{suffix}" type=text value="{key}"></html>'.encode()
        )
    doc = f"""<html><form method=post action="setup.cgi?id=ExampleToken1234">{_hidden(parent)}
    <iframe name=wl2gsetting src="{GUEST_LOW[1:]}"></iframe><iframe name=wl5gsetting src="{GUEST_HIGH[1:]}"></iframe>
    <input type=submit name=Apply value=Apply><input type=submit name=Cancel></form></html>"""
    return (doc.encode(), *frames)


def test_guest_change_and_verification() -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient("10.0.0.1", "admin", "test")) as router:
            snapshot = await router.get_guest_snapshot()
            change = GuestChange(band="5", enabled=True, password=SecretStr(_KEY))
            after = await router.apply_guest(change, expected=snapshot, confirm=True, wired=True)
            assert after.settings.band_5.enabled and after.settings.band_2_4 == snapshot.settings.band_2_4
            assert _KEY not in after.model_dump_json() + change.model_dump_json() + repr(change)

    with respx.mock as mock:
        for i, path in enumerate((GUEST_PAGE, GUEST_LOW, GUEST_HIGH)):
            mock.get(_BASE + path).mock(
                side_effect=[httpx.Response(200, content=s[i]) for s in (_guest(), _guest(), _guest(True))]
            )
        post = mock.post(_BASE + "/setup.cgi?id=ExampleToken1234").respond(200)
        asyncio.run(run())
        body = parse_qs(cast(Call, post.calls[0]).request.content.decode())
        assert body["passphrase_an"] == [_KEY] and body["h_security_type_an"] == ["WPA2-PSK"]
        assert body["h_enable_ap"] == ["disable"] and post.call_count == 1


def test_guest_refuses_open_network_or_stale_state() -> None:
    before = guest_form(*_guest()).snapshot
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        for i, path in enumerate((GUEST_PAGE, GUEST_LOW, GUEST_HIGH)):
            mock.get(_BASE + path).respond(200, content=_guest()[i])
        for expected, reason in ((before, "WPA2"), (guest_form(*_guest(True)).snapshot, "changed")):
            with pytest.raises(RouterError, match=reason):
                router.apply_guest(GuestChange(band="5", enabled=True), expected=expected, confirm=True, wired=True)
        assert len(mock.calls) == 6


@pytest.mark.parametrize("value", ["", " leading", "x" * 33, "newline\n"])
def test_invalid_ssid(value: str) -> None:
    with pytest.raises(ValidationError):
        GuestChange(band="5", ssid=SecretStr(value))
