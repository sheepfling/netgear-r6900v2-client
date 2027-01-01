"""Offline tests of the read-only audit and its operation allowlist."""

import asyncio
import inspect
from pathlib import Path
from typing import Never
from unittest.mock import Mock

import pytest
from pydantic import BaseModel, SecretStr
from typer.testing import CliRunner

from netgear import AccessControl, DeviceInventory, RouterError, RouterService
from netgear.api import create_api
from netgear.audit import ReadAudit, audit
from netgear.cli import app
from netgear.inventory import parse_device_inventory
from netgear.management import AccessStatus, ParentalControls
from netgear.services import read_operations


def _unused() -> Never:
    raise AssertionError("Unexpected network access")


class Sample(BaseModel):
    flag: bool
    number: int
    label: str | None


async def rows() -> list[Sample]:
    return [Sample(flag=False, number=0, label=label) for label in (None, " ", "private-canary")]


async def empty() -> list[Sample]:
    return []


async def broken() -> Sample:
    raise RouterError("private-canary")


def test_audit_fields(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("netgear.audit.read_operations", Mock(return_value=(rows, empty, broken)))
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=private-canary\n")
    result = CliRunner().invoke(app, ["discover", "audit", "--read-only"])
    assert result.exit_code == 1

    raw = Path("research/read-audit.json").read_text()
    assert "private-canary" not in raw + Path("research/read-audit.md").read_text() + result.output
    report = ReadAudit.model_validate_json(raw)
    assert report.reads["broken"].state == "failed"
    fields = {"items[].flag", "items[].number", "items[].label"}
    assert report.reads["rows"].populated == fields
    assert report.reads["rows"].blank == {"items[].label"}
    assert report.reads["empty"].unseen == fields
    assert report.reads["empty"].empty == {"items[]"}
    assert set(report.comparisons.values()) == {"unavailable"}


def test_first_error_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("netgear.audit.read_operations", Mock(return_value=(broken, rows)))
    with pytest.raises(RouterError):
        asyncio.run(audit(RouterService(_unused)))


def test_audit_guards() -> None:
    for args in ([], ["--read-only", "--host", "10.0.0.2"]):
        assert CliRunner().invoke(app, ["discover", "audit", *args]).exit_code == 2


def test_audit_contracts() -> None:
    service = RouterService(_unused)
    reads = [op.__name__ for op in read_operations(service)]
    public = {name for name, _ in inspect.getmembers(service, inspect.iscoroutinefunction) if not name.startswith("_")}
    assert reads[0] == "get_system_info"
    assert len(reads) == len(set(reads))
    assert "backup_router_config" not in reads
    public.remove("backup_router_config")
    assert set(reads) == public - {"plan_network", "verify_network", "plan_wifi", "verify_wifi"}
    paths = create_api(service, SecretStr("test" * 10)).openapi()["paths"]
    doc = (Path(__file__).resolve().parents[1] / "docs/interfaces.md").read_text()
    documented: set[str] = set()
    for line in doc.splitlines():
        if line.startswith("| ") and "/api/v1/" in line:
            method, cli, path, tool = [part.strip() for part in line.strip("|").split("|")]
            verb = "get" if tool in reads else "post"
            assert method == tool + ("()" if verb == "get" else "(request)")
            assert paths[path][verb]["operationId"].startswith(tool + "_")
            assert cli.startswith("netgear ")
            assert CliRunner().invoke(app, [*cli.split()[1:], "--help"]).exit_code == 0
            documented.add(tool)
    assert documented == public
    assert paths["/api/v1/wifi/plan"]["post"]["operationId"].startswith("plan_wifi_")
    assert paths["/api/v1/wifi/verify"]["post"]["operationId"].startswith("verify_wifi_")
    assert paths["/api/v1/network/verify"]["post"]["operationId"].startswith("verify_network_")
    assert paths["/api/v1/network/plan"]["post"]["operationId"].startswith("plan_network_")


class Nested(BaseModel):
    counters: Sample | None


async def nested() -> Nested:
    return Nested(counters=Sample(flag=False, number=0, label=None))


def test_optional_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("netgear.audit.read_operations", Mock(return_value=(nested,)))
    report = asyncio.run(audit(RouterService(_unused)))
    assert report.reads["nested"].populated == {"counters.flag", "counters.number"}
    assert report.reads["nested"].blank == {"counters.label"}
    assert not report.reads["nested"].unseen


async def get_access_status() -> AccessStatus:
    return AccessStatus(access_control_enabled=False, parental_controls_enabled=False)


async def get_parental_controls() -> ParentalControls:
    return ParentalControls(enabled=True)


def test_comparison_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "netgear.audit.read_operations",
        Mock(return_value=(get_access_status, get_parental_controls)),
    )
    report = asyncio.run(audit(RouterService(_unused)))
    assert report.comparisons["access_status.parental_controls_enabled / parental_controls.enabled"] == "different"
    assert not report.ok


@pytest.mark.parametrize("changed", [False, True])
def test_inventory_comparison(changed: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check identity pairs without leaking identifiers or depending on row order."""

    async def get_device_inventory() -> DeviceInventory:
        return parse_device_inventory(
            "2@1;192.0.2.1;private-canary;00:11:22:33:44:aa;wired;;;Allow"
            "@2;192.0.2.2;second;00:11:22:33:44:bb;wireless;150;0;Block"
        )

    async def get_access_control() -> AccessControl:
        return AccessControl.model_validate(
            {
                "enabled": True,
                "new_devices": "allow",
                "offline_allowed": [],
                "offline_blocked": [],
                "connected": [
                    {
                        "ip": "192.0.2.2",
                        "mac": "00:11:22:33:44:BB",
                        "connection": "wireless",
                        "status": "blocked",
                    },
                    {
                        "ip": "192.0.2.3" if changed else "192.0.2.1",
                        "mac": "00:11:22:33:44:AA",
                        "connection": "wired",
                        "status": "allowed",
                    },
                ],
            }
        )

    monkeypatch.setattr(
        "netgear.audit.read_operations",
        Mock(return_value=(get_device_inventory, get_access_control)),
    )
    report = asyncio.run(audit(RouterService(_unused)))
    assert report.comparisons["device_inventory / access_control connected IP and MAC pairs"] == (
        "different" if changed else "match"
    )
    for token in ("private-canary", "192.0.2", "00:11:22"):
        assert token not in report.model_dump_json() + report.markdown()
