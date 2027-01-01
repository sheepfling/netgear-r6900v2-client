"""Offline MCP authorization and fixed-template Semaphore transport contracts."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Never, cast
from uuid import UUID, uuid4

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr
from respx.models import Call

from netgear import RouterError, RouterService
from netgear.jobs import JobDispatcher
from netgear.mcp import create_mcp

_TOOLS = ("apply_dhcp_reservation", "configure_ip_passthrough", "change_firewall_rules", "restore_router_config")
_URL = "https://jobs.example.test/api/project/7/tasks"
_TOKEN = SecretStr("private-api-token")


def _unused() -> Never:
    raise AssertionError("A protected tool must never use the router client.")


def _policy(tmp_path: Path, *, expired: bool = False) -> tuple[Path, tuple[UUID, ...]]:
    """Return a private synthetic policy path and one ID per operation in tool order."""
    folder = tmp_path.resolve()
    folder.chmod(0o700)
    path = folder / "policy.json"
    ids = tuple(uuid4() for _ in _TOOLS)
    expiry = datetime.now(UTC) + timedelta(minutes=-1 if expired else 5)
    grants = [
        {
            "operation": op,
            "authorization": "scoped" if i == 0 else "explicit",
            "template_id": i + 10,
            "approval_id": str(ids[i]),
            "expires_at": expiry.isoformat(),
        }
        for i, op in enumerate(_TOOLS)
    ]
    path.write_text(json.dumps({"origin": "https://jobs.example.test", "project_id": 7, "grants": grants}))
    path.chmod(0o600)
    return path, ids


def test_full_mcp_contract(tmp_path: Path) -> None:
    path, ids = _policy(tmp_path)
    server = create_mcp(
        RouterService(_unused),
        target_only=True,
        backup_file=path.parent / "backup.cfg",
        jobs=JobDispatcher(path, _TOKEN),
    )

    async def run() -> None:
        async with create_connected_server_and_client_session(server) as session:
            tools = (await session.list_tools()).tools
            assert len(tools) == 16
            assert sum(bool(t.annotations and t.annotations.readOnlyHint) for t in tools) == 11
            assert "private-api-token" not in str(tools)
            for i, name in enumerate(_TOOLS):
                (tool,) = [t for t in tools if t.name == name]
                assert tool.annotations and tool.annotations.destructiveHint and not tool.annotations.readOnlyHint
                assert list(tool.inputSchema["properties"]) == ["approval_id"]
                assert (await session.call_tool(name, {"approval_id": str(ids[i - 1])})).isError
                result = await session.call_tool(name, {"approval_id": str(ids[i])})
                assert not result.isError
                assert result.structuredContent == {"operation": name, "task_id": i + 100, "status": "submitted"}
                assert (await session.call_tool(name, {"approval_id": str(ids[i])})).isError

    with respx.mock as mock:
        route = mock.post(_URL).mock(
            side_effect=[
                httpx.Response(
                    201, json={"id": 100 + i, "template_id": 10 + i, "project_id": 7, "output": "private-result"}
                )
                for i in range(4)
            ]
        )
        asyncio.run(run())
        assert route.call_count == 4
        for i in range(4):
            request = cast(Call, route.calls[i]).request
            assert request.headers["Authorization"] == "Bearer private-api-token"
            assert json.loads(request.content) == {"template_id": 10 + i}
        with pytest.raises(RouterError, match="consumed"):
            asyncio.run(JobDispatcher(path, _TOKEN).restore_router_config(ids[3]))


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(307, headers={"Location": "https://other.example.test"}),
        httpx.Response(401, text="private-result"),
        httpx.Response(201, json={"id": 4, "template_id": 11, "project_id": 7}),
        httpx.Response(200, json={"id": 4, "template_id": 10, "project_id": 8}),
        httpx.Response(201, text="invalid"),
        httpx.ReadTimeout("private-result"),
    ],
)
def test_no_replay_on_ambiguous_submission(tmp_path: Path, response: httpx.Response | httpx.ReadTimeout) -> None:
    path, ids = _policy(tmp_path)
    with respx.mock as mock:
        route = mock.post(_URL).mock(side_effect=[response])
        for _ in range(2):
            jobs = JobDispatcher(path, _TOKEN)
            with pytest.raises(RouterError, match="consumed") as exc:
                asyncio.run(jobs.apply_dhcp_reservation(ids[0]))
            assert "private" not in str(exc.value)
        assert route.call_count == 1


def test_expired_or_revoked_policy(tmp_path: Path) -> None:
    path, ids = _policy(tmp_path, expired=True)
    with respx.mock as mock:
        jobs = JobDispatcher(path, _TOKEN)
        with pytest.raises(RouterError, match="current approval"):
            asyncio.run(jobs.change_firewall_rules(ids[2]))
        _policy(tmp_path)
        with pytest.raises(RouterError, match="changed"):
            asyncio.run(jobs.change_firewall_rules(ids[2]))
        path.unlink()
        with pytest.raises(RouterError, match="unavailable"):
            asyncio.run(jobs.change_firewall_rules(ids[2]))
        assert not mock.calls


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("https://jobs.example.test", "http://jobs.example.test"),
        ("https://jobs.example.test", "https://user:pw@jobs.example.test"),
        ('"explicit"', '"scoped"'),
        ('"template_id": 11', '"template_id": 10'),
        ('"project_id": 7', '"project_id": 7,"args": "arbitrary"'),
        ("restore_router_config", "run_shell"),
    ],
)
def test_bad_policy(tmp_path: Path, old: str, new: str) -> None:
    path, _ = _policy(tmp_path)
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(RouterError, match="policy"):
        JobDispatcher(path, _TOKEN)


def test_server_credentials_and_permissions(tmp_path: Path) -> None:
    path, _ = _policy(tmp_path)
    with pytest.raises(RouterError, match="TOKEN"):
        JobDispatcher(path, SecretStr(""))
    path.chmod(0o644)
    with pytest.raises(RouterError, match="policy"):
        JobDispatcher(path, _TOKEN)
