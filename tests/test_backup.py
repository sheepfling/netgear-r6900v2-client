"""Synthetic binary downloads, local file safety and redirect handling."""

import asyncio
import hashlib
from contextlib import aclosing, closing
from pathlib import Path
from typing import cast

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from respx.models import Call

from netgear import AsyncNetgearClient, NetgearClient, RouterError, RouterService
from netgear.mcp import create_mcp

_BASE = "https://10.0.0.1/"
_PAGE = _BASE + "BAK_backup.htm&todo=cfg_init"
_FILE = "NETGEAR_R6900v2.cfg"
_ACTION = "setup.cgi?next_file=NETGEAR_R6900v2.cfg&todo=backup_config"
_HTML = f"""<html><input name="Backup" type="BUTTON" onclick="window.location.href = '{_ACTION}';">
<form method="POST" action="restore_config.cgi"></form></html>"""
_DATA = b"private-canary\x00" * 110


def _setup(mock: respx.MockRouter) -> None:
    mock.get(_PAGE).mock(
        side_effect=[
            httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="test"'}),
            httpx.Response(200, text=_HTML),
        ]
    )
    mock.get(_BASE + _ACTION).respond(302, headers={"Location": _FILE})


@pytest.mark.parametrize("use_async", [True, False])
def test_backup(use_async: bool, tmp_path: Path) -> None:
    path = tmp_path / "private.cfg"

    async def run() -> None:
        async with aclosing(AsyncNetgearClient("10.0.0.1", "admin", "test")) as router:
            receipt = await router.backup_router_config(path)
            assert receipt.size_bytes == len(_DATA)
            assert "private" not in receipt.model_dump_json()

    with respx.mock as mock:
        _setup(mock)
        file = mock.get(_BASE + _FILE).respond(200, headers={"Content-Type": "application/"}, content=_DATA)
        if use_async:
            asyncio.run(run())
        else:
            with closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
                receipt = router.backup_router_config(path)
                assert receipt.sha256 == hashlib.sha256(_DATA).hexdigest()
        assert file.call_count == 1
        assert cast(Call, file.calls[0]).request.headers["Referer"] == _PAGE
        assert path.read_bytes() == _DATA and path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "location", ["https://example.org/config", "//example.org/file", "../restore_config.cgi", "NETGEAR_R6900v2.cfg?x"]
)
def test_reject_redirect(location: str, tmp_path: Path) -> None:
    path = tmp_path / "test.cfg"
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        mock.get(_PAGE).respond(200, text=_HTML)
        mock.get(_BASE + _ACTION).respond(302, headers={"Location": location})
        with pytest.raises(RouterError):
            router.backup_router_config(path)
        assert len(mock.calls) == 2 and not path.exists()


@pytest.mark.parametrize(
    ("body", "kind", "length"),
    [
        (_DATA, "text/html", len(_DATA)),
        (_DATA, "application/", len(_DATA) + 1),
        (_DATA, "application/", len(_DATA) - 1),
        (_DATA, "application/", 5000000),
        (b"<html>" + _DATA, "application/", len(_DATA) + 6),
        (b"X" * 2048, "application/", 2048),
    ],
)
def test_invalid_download(tmp_path: Path, body: bytes, kind: str, length: int) -> None:
    path = tmp_path / "test.cfg"
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        _setup(mock)
        mock.get(_BASE + _FILE).respond(
            200, content=body, headers={"Content-Type": kind, "Content-Length": str(length)}
        )
        with pytest.raises(RouterError):
            router.backup_router_config(path)
        assert not path.exists()


def test_refuse_unsafe_targets(tmp_path: Path) -> None:
    path = tmp_path / "exists.cfg"
    path.write_bytes(b"keep")
    link = tmp_path / "link.cfg"
    link.symlink_to(tmp_path / "missing")
    with respx.mock as mock, closing(NetgearClient("10.0.0.1", "admin", "test")) as router:
        for destination in (path, link, tmp_path / "other.txt"):
            with pytest.raises(RouterError):
                router.backup_router_config(destination)
        assert not mock.calls
        assert path.read_bytes() == b"keep"
        mock.get(_PAGE).respond(200, text=_HTML.replace("backup_config", "restore"))
        with pytest.raises(RouterError):
            router.backup_router_config(tmp_path / "new.cfg")
        assert len(mock.calls) == 1


def test_preauthorized_mcp_backup(tmp_path: Path) -> None:
    folder = tmp_path.resolve()
    folder.chmod(0o700)
    path = folder / "fixed.cfg"
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
    server = create_mcp(service, target_only=True, backup_file=path)

    async def run() -> None:
        async with create_connected_server_and_client_session(server) as session:
            tools = (await session.list_tools()).tools
            (backup,) = [tool for tool in tools if tool.name == "backup_router_config"]
            assert backup.annotations and not backup.annotations.readOnlyHint
            assert not backup.inputSchema.get("properties")
            assert len(tools) == 12
            result = await session.call_tool(backup.name, {})
            assert result.structuredContent == {"size_bytes": len(_DATA), "sha256": hashlib.sha256(_DATA).hexdigest()}
            assert path.read_bytes() == _DATA
            path.unlink()
            assert (await session.call_tool(backup.name, {})).isError
            assert not path.exists()

    with respx.mock as mock:
        _setup(mock)
        download = mock.get(_BASE + _FILE).respond(200, headers={"Content-Type": "application/"}, content=_DATA)
        asyncio.run(run())
        assert download.call_count == 1


def test_unsafe_mcp_backup_destinations(tmp_path: Path) -> None:
    folder = tmp_path.resolve()
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
    existing = folder / "existing.cfg"
    existing.write_bytes(b"keep")
    link = folder / "link"
    link.symlink_to(folder, target_is_directory=True)
    for dest in (existing, Path("relative.cfg"), folder / "new.txt", link / "new.cfg"):
        with pytest.raises(RouterError):
            create_mcp(service, backup_file=dest)
    folder.chmod(0o755)
    with pytest.raises(RouterError):
        create_mcp(service, backup_file=folder / "new.cfg")
    assert existing.read_bytes() == b"keep"
