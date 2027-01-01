"""Synthetic contracts for the dual-band form. No physical router writes."""

import asyncio
from contextlib import aclosing, closing
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from pydantic import SecretStr
from respx.models import Call

from netgear import AsyncNetgearClient, NetgearClient, RouterError, SsidChange, WifiRequest
from netgear.primary import primary_form

_HOST = "10.0.0.1"
_BASE = f"https://{_HOST}/"
_URLS = (
    "WLG_dualband_idx.htm&todo=cfg_init",
    "WLG_2g_wireless2.htm&todo=wifi_primary_init",
    "WLG_5g_wireless2.htm&todo=wifi_primary_init",
)
_POST = _BASE + "setup.cgi?id=ExampleToken1234"
_ROOT = Path(__file__).parent / "fixtures"
_DOCS = tuple((_ROOT / name).read_bytes() for name in ("primary.html", "primary-2.html", "primary-5.html"))
_FORM = primary_form(*_DOCS)
_BEFORE = _FORM.snapshot
_PASSWORD = SecretStr("Synthetic+A & B%!")
_CHANNEL = WifiRequest(channel_5=36)


def _reads(mock: respx.MockRouter, *states: tuple[bytes, ...]) -> None:
    for i, path in enumerate(_URLS):
        mock.get(_BASE + path).mock(side_effect=[httpx.Response(200, content=state[i]) for state in states])


def _replace(old: bytes, new: bytes) -> tuple[bytes, ...]:
    return tuple(doc.replace(old, new) for doc in _DOCS)


@pytest.mark.parametrize(
    ("request_data", "name", "old", "new"),
    [
        (WifiRequest(channel_2_4=6), "h_w_channel", "0", "6"),
        (_CHANNEL, "h_w_channel_an", "153", "36"),
        (WifiRequest(channel_5="Auto"), "h_w_channel_an", "153", "0"),
        (WifiRequest(rotate_password="2.4"), "passphrase", "TestOnlyLow", _PASSWORD.get_secret_value()),
        (WifiRequest(rotate_password="5"), "passphrase_an", "TestOnlyHigh", _PASSWORD.get_secret_value()),
    ],
)
def test_primary_save(request_data: WifiRequest, name: str, old: str, new: str) -> None:
    after = _replace(f'name="{name}" value="{old}"'.encode(), f'name="{name}" value="{new}"'.encode())
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        _reads(mock, _DOCS, _replace(b"TestSession", b"NewSession"), after)
        post = mock.post(_POST).mock(side_effect=httpx.ReadTimeout)
        before = router.get_primary_snapshot()
        assert before == _BEFORE
        result = router.apply_primary(
            request_data,
            expected=before,
            new_password=_PASSWORD if request_data.rotate_password else None,
            confirm=True,
            wired=True,
        )
        assert result == primary_form(*after).snapshot and result != before
        assert post.call_count == 1
        sent = cast(Call, post.calls[0]).request
        assert sent.headers["Referer"] == _BASE + _URLS[0]
        fields = parse_qs(sent.content.decode(), keep_blank_values=True)
        baseline = parse_qs(_FORM.body.get_secret_value().decode(), keep_blank_values=True)
        assert len(fields) == 66
        assert fields == baseline | {name: [new], "SID": ["NewSession"]}
        assert fields["load_2g_frame"] == ["WLG_2g_wireless2.htm"]
        assert fields["load_5g_frame"] == ["WLG_5g_wireless2.htm"]
        for secret in ("TestOnly", "ExampleLow", "Synthetic", "NewSession", "ExampleToken", "revision"):
            assert secret not in repr(result) + result.model_dump_json() + repr(_FORM) + _FORM.model_dump_json()


def test_async_rotation_with_challenge() -> None:
    async def run() -> None:
        async with aclosing(AsyncNetgearClient(_HOST, "admin", "test")) as router:
            before = await router.get_primary_snapshot()
            result = await router.apply_primary(
                WifiRequest(rotate_password="5"), expected=before, new_password=_PASSWORD, confirm=True, wired=True
            )
            assert result.settings == before.settings and result != before

    after = _replace(b"TestOnlyHigh", _PASSWORD.get_secret_value().encode())
    with respx.mock as mock:
        for i, path in enumerate(_URLS):
            mock.get(_BASE + path).mock(
                side_effect=[
                    httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'}),
                    httpx.Response(200, content=_DOCS[i]),
                    httpx.Response(200, content=_DOCS[i]),
                    httpx.Response(200, content=after[i]),
                ]
            )
        post = mock.post(_POST).respond(200)
        asyncio.run(run())
        assert post.call_count == 1


def test_strict_input_before_read() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        for confirm, wired in ((False, True), (True, False)):
            with pytest.raises(RouterError, match="wired"):
                router.apply_primary(_CHANNEL, expected=_BEFORE, confirm=confirm, wired=wired)
        for req in (
            WifiRequest(),
            WifiRequest(channel_2_4=12),
            WifiRequest(channel_5=52),
            WifiRequest(channel_5=165),
            WifiRequest(channel_2_4=1, channel_5=44),
            WifiRequest(channel_5=36, radio_5=True),
            WifiRequest(rotate_password="5"),
        ):
            with pytest.raises(RouterError):
                router.apply_primary(req, expected=_BEFORE, confirm=True, wired=True)
        for req in (_CHANNEL, WifiRequest(rotate_password="both")):
            with pytest.raises(RouterError):
                router.apply_primary(req, expected=_BEFORE, confirm=True, wired=True, new_password=_PASSWORD)
        with pytest.raises(ValueError, match="printable"):
            router.apply_primary(
                WifiRequest(rotate_password="5"),
                expected=_BEFORE,
                confirm=True,
                wired=True,
                new_password=SecretStr("short"),
            )
        assert not mock.calls


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"TestOnlyLow", b"ConflictingKey"),
        (b"ExampleHigh", b"ChangedName"),
        (b"United States", b"Canada"),
        (b"setup.cgi", b"https://example.org/setup.cgi"),
        (b"</form>", b'<input type="hidden" name="extra"></form>'),
        (b"</form>", b'<input type="hidden" name="passphrase"></form>'),
        (b'checkbox" name="enable_smart_connect"', b'checkbox" checked name="enable_smart_connect"'),
        (b'dfs_ch_enable" value="1"', b'dfs_ch_enable" value="0"'),
        (b"WPA2-PSK", b"WEP"),
        (b"WLG_5g_wireless2.htm", b"wrong.htm"),
    ],
)
def test_stale_or_unreviewed_form(old: bytes, new: bytes) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        _reads(mock, _replace(old, new))
        with pytest.raises(RouterError) as error:
            router.apply_primary(_CHANNEL, expected=_BEFORE, confirm=True, wired=True)
        assert len(mock.calls) == 3 and "ConflictingKey" not in str(error.value)


def test_frame_mismatch_and_noop() -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        _reads(mock, (_DOCS[0], _DOCS[1], _DOCS[2].replace(b"TestOnlyHigh", b"OtherSecret")), _DOCS)
        with pytest.raises(RouterError, match="inconsistent"):
            router.get_primary_snapshot()
        with pytest.raises(RouterError, match="already"):
            router.apply_primary(WifiRequest(channel_5=153), expected=_BEFORE, confirm=True, wired=True)
        assert len(mock.calls) == 6


@pytest.mark.parametrize("after", [_DOCS, _replace(b"TestOnlyHigh", b"Unexpected"), (b"invalid", *_DOCS[1:])])
def test_uncertain_save_never_replayed(after: tuple[bytes, ...]) -> None:
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        _reads(mock, _DOCS, after)
        post = mock.post(_POST).respond(302, headers={"Location": "https://example.org"})
        with pytest.raises(RouterError, match="Inspect the router"):
            router.apply_primary(
                WifiRequest(rotate_password="5"), expected=_BEFORE, new_password=_PASSWORD, confirm=True, wired=True
            )
        assert post.call_count == 1


@pytest.mark.parametrize(("band", "name", "old"), [("2.4", "ssid", b"ExampleLow"), ("5", "ssid_an", b"ExampleHigh")])
def test_ssid_change(band: str, name: str, old: bytes) -> None:
    request = SsidChange.model_validate({"band": band, "ssid": "Guest & Garden"})
    assert "Garden" not in request.model_dump_json() + repr(request)
    with respx.mock as mock, closing(NetgearClient(_HOST, "admin", "test")) as router:
        _reads(mock, _DOCS, _replace(old, b"Guest &amp; Garden"))
        post = mock.post(_POST).respond(200)
        result = router.apply_primary(request, expected=_BEFORE, confirm=True, wired=True)
        assert result.revision != _BEFORE.revision
        assert parse_qs(cast(Call, post.calls[0]).request.content.decode())[name] == ["Guest & Garden"]
