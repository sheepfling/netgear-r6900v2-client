"""Synthetic contracts for disruptive operations. No hardware changes."""

import asyncio
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from pydantic import ValidationError
from respx.models import Call

from netgear import AsyncNetgearClient, DdnsAccount, DdnsChange, NetgearClient, RouterError
from netgear.backup import BACKUP_PAGE, write_backup
from netgear.maintenance import DDNS_PAGE, REBOOT_PAGE, parse_ddns, read_archive

_HOST = "10.0.0.1"
_BASE = "https://" + _HOST
_ACTION = "setup.cgi?id=ExampleToken1234"
_REBOOT = f"""<html><form method=POST action="{_ACTION}">
<input type=submit name=Reboot value=Reboot><input type=hidden name=todo value=reboot>
<input type=hidden name=this_file value=RST_status.htm></form></html>"""
_RESTORE = f"""<html><form method=POST action="{_ACTION}"></form>
<form method=POST name=restorefile enctype=multipart/form-data action="restore_config.cgi?id=ExampleToken1234">
<input type=file name=mtenRestoreCfg><input type=submit name=Restore value=" Restore "></form>
<form action="factory.cgi"></form></html>"""
_DATA = b"canary\x00" * 250


def _login(mock: respx.MockRouter, firmware: str = "V1.2.1.92") -> None:
    info = (Path(__file__).parent / "fixtures/info.xml").read_text().replace("V1.2.1.92", firmware)
    mock.post(_BASE + "/soap/server_sa/").mock(
        side_effect=[
            httpx.Response(
                200, headers={"Set-Cookie": "sid=example"}, text="<Body><ResponseCode>0</ResponseCode></Body>"
            ),
            httpx.Response(200, text=info),
        ]
    )


def test_reboot() -> None:
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + REBOOT_PAGE).mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": "Basic realm=test"}),
                httpx.Response(200, text=_REBOOT),
            ]
        )
        route = mock.post(_BASE + "/" + _ACTION).respond(302, headers={"Location": "https://example.org"})
        with NetgearClient(_HOST, "admin", "test") as router:
            with pytest.raises(RouterError, match="confirmation"):
                router.reboot()
            assert router.reboot(confirm=True).verification == "pending"
        assert route.call_count == 1
        assert cast(Call, route.calls[0]).request.content == b"Reboot=Reboot&todo=reboot&this_file=RST_status.htm"


def test_firmware_guard() -> None:
    with respx.mock as mock:
        _login(mock, "V2")
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="firmware"):
            router.reboot(confirm=True)


@pytest.mark.parametrize("bad", ["https://example.org/setup.cgi", "factory.cgi", "setup.cgi/.."])
def test_reject_unknown_actions(bad: str) -> None:
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + REBOOT_PAGE).respond(200, text=_REBOOT.replace("setup.cgi", bad))
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="Nothing submitted"):
            router.reboot(confirm=True)


def test_restore(tmp_path: Path) -> None:
    path = tmp_path / "private.cfg"
    receipt = write_backup(path, _DATA)

    async def run() -> None:
        async with AsyncNetgearClient(_HOST, "admin", "test") as router:
            result = await router.restore_router_config(path, receipt, confirm=True)
            assert result.operation == "restore" and result.verification == "pending"
            assert "canary" not in result.model_dump_json()

    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + BACKUP_PAGE).respond(200, text=_RESTORE)
        route = mock.post(_BASE + "/restore_config.cgi?id=ExampleToken1234").respond(200)
        asyncio.run(run())
        request = cast(Call, route.calls[0]).request
        assert b'name="mtenRestoreCfg"; filename="NETGEAR_R6900v2.cfg"' in request.content
        assert _DATA in request.content and b"private.cfg" not in request.content
        assert route.call_count == 1


def test_archive_permissions_and_integrity(tmp_path: Path) -> None:
    path = tmp_path / "backup.cfg"
    receipt = write_backup(path, _DATA)
    link = tmp_path / "link.cfg"
    link.symlink_to(path)
    with pytest.raises(RouterError):
        read_archive(link, receipt)
    path.chmod(0o644)
    with pytest.raises(RouterError):
        read_archive(path, receipt)
    path.chmod(0o600)
    path.write_bytes(_DATA[::-1])
    with pytest.raises(RouterError):
        read_archive(path, receipt)


def _ddns(active: str, provider: str) -> str:
    inputs = "".join(
        f'<input type="{kind}" name="{prefix}{suffix}">'
        for prefix in ("sysDNS", "sysNOIPDNS", "sysDNS3322", "sysDNSPeanuthull")
        for suffix, kind in (("Host", "text"), ("User", "text"), ("Password", "password"))
    )
    return f"""<html><form method=post action="{_ACTION}">{inputs}
    <input type=hidden name=this_file value=DNS_ddns.htm><input type=hidden name=next_file value=DNS_ddns.htm>
    <input type=hidden name=todo value=save><input type=submit name=Apply value=Apply>
    <input type=hidden name=SID><input type=checkbox name=sysDNSActive>
    <input type=hidden name=h_sysDNSWildCard value=disable><input type=hidden name=h_sysDNS3322WildCard value=disable>
    <input type=hidden name=h_sysDNSActive value="{active}">
    <input type=hidden name=h_sysDNSProviderlist value="{provider}">
    <select name=sysDNSProviderlist><option value=netgear>NETGEAR</option><option value=dyndns>DynDNS</option>
    <option value=noipdns>No-IP</option></select></form></html>"""


def _change() -> DdnsChange:
    account = DdnsAccount.model_validate(
        {"hostname": "router.example.org", "username": "test", "password": "hidden&canary"}
    )
    return DdnsChange(provider="no_ip", enabled=True, account=account)


@pytest.mark.parametrize("enable", [True, False])
def test_ddns(enable: bool) -> None:
    change = _change() if enable else DdnsChange(provider="no_ip", enabled=False)
    assert "canary" not in repr(change) + change.model_dump_json()
    before = _ddns("disable", "netgear") if enable else _ddns("enable", "noipdns")
    after = _ddns("enable" if enable else "disable", "noipdns")
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + DDNS_PAGE).mock(side_effect=[httpx.Response(200, text=s) for s in (before, after)])
        route = mock.post(_BASE + "/" + _ACTION).respond(200)
        with NetgearClient(_HOST, "admin", "test") as router:
            assert router.apply_ddns(change, expected=parse_ddns(before.encode()), confirm=True).enabled == enable
        fields = parse_qs(cast(Call, route.calls[0]).request.content.decode())
        assert fields["h_sysDNSProviderlist"] == ["noipdns"]
        assert fields.get("sysNOIPDNSPassword") == (["hidden&canary"] if enable else None)


def test_ddns_rejects_missing_account_and_stale_state() -> None:
    with pytest.raises(ValidationError):
        DdnsChange(provider="no_ip", enabled=True)
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + DDNS_PAGE).respond(200, text=_ddns("enable", "dyndns"))
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="status changed"):
            router.apply_ddns(_change(), expected=parse_ddns(_ddns("disable", "netgear").encode()), confirm=True)


def test_reboot_timeout_never_retries() -> None:
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + REBOOT_PAGE).respond(200, text=_REBOOT)
        route = mock.post(_BASE + "/" + _ACTION).mock(side_effect=httpx.ReadTimeout("private"))
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="Unknown submission"):
            router.reboot(confirm=True)
        assert route.call_count == 1


@pytest.mark.parametrize("control", ["factory.cgi", "setup.cgi", "https://example.org/restore_config.cgi"])
def test_restore_refuses_wrong_form(tmp_path: Path, control: str) -> None:
    path = tmp_path / "backup.cfg"
    receipt = write_backup(path, _DATA)
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + BACKUP_PAGE).respond(200, text=_RESTORE.replace("restore_config.cgi", control))
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="Nothing submitted"):
            router.restore_router_config(path, receipt, confirm=True)


def test_ddns_readback_mismatch() -> None:
    before = _ddns("disable", "netgear")
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + DDNS_PAGE).respond(200, text=before)
        post = mock.post(_BASE + "/" + _ACTION).respond(200)
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="readback differs"):
            router.apply_ddns(_change(), expected=parse_ddns(before.encode()), confirm=True)
        assert post.call_count == 1


@pytest.mark.parametrize("use_async", [False, True])
def test_restore_check_does_not_upload(tmp_path: Path, use_async: bool) -> None:
    path = tmp_path / "private.cfg"
    receipt = write_backup(path, _DATA)

    async def run() -> None:
        async with AsyncNetgearClient(_HOST, "admin", "test") as router:
            result = await router.check_restore(path, receipt)
            assert result.archive_size_bytes == len(_DATA)
            assert result.compatibility == "unverified"

    with respx.mock as mock:
        _login(mock)
        page = mock.get(_BASE + BACKUP_PAGE).respond(200, text=_RESTORE)
        if use_async:
            asyncio.run(run())
        else:
            with NetgearClient(_HOST, "admin", "test") as router:
                result = router.check_restore(path, receipt)
                assert result.target.model == "R6900v2"
                assert "private.cfg" not in result.model_dump_json()
        assert page.call_count == 1
        assert len(mock.calls) == 3
        assert all(_DATA not in call.request.content for call in cast(list[Call], mock.calls))


def test_check_restore_rejects_wrong_target(tmp_path: Path) -> None:
    path = tmp_path / "private.cfg"
    receipt = write_backup(path, _DATA)
    with respx.mock as mock:
        _login(mock)
        mock.get(_BASE + BACKUP_PAGE).respond(200, text=_RESTORE.replace("restore_config.cgi", "factory.cgi"))
        with NetgearClient(_HOST, "admin", "test") as router, pytest.raises(RouterError, match="No upload"):
            router.check_restore(path, receipt)
        assert len(mock.calls) == 3
