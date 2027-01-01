"""Synthetic traffic displays for a router that need not have metering enabled."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr
from typer.testing import CliRunner

from netgear import AsyncNetgearClient, RouterError, RouterService
from netgear.api import create_api
from netgear.cli import app
from netgear.mcp import create_mcp
from netgear.meter import parse_meter


def meter_page(**changes: str) -> bytes:
    """Make the five displayed periods distinct and retain inactive fields."""
    inputs = {
        "volume_monthly_limit": "500",
        "round_up_volume": "0",
        "conntime_monthly_limit": "12",
        "hour": "12",
        "minute": "07",
        "waterMark": "5",
    }
    hidden = {
        "h_tm_type": "tvolume",
        "h_traff_dir": "2",
        "h_ampm": "pm",
        "h_day": "31",
        "h_checkTraffic": "enable",
        "h_checkLed": "enable",
        "h_checkBlock": "disable",
    }
    for name, value in changes.items():
        (hidden if name.startswith("h_") else inputs)[name] = value
    fields = "".join(
        f'<input type="{kind}" name="{name}" value="{value}">'
        for kind, values in [("text", inputs), ("hidden", hidden)]
        for name, value in values.items()
    )
    titles = json.dumps([f"<span>{t}</span>" for t in ["Today", "Yesterday", "This week", "This month", "Last month"]])
    rows: list[list[str | int]] = [["00:00", f"{i}.00/0.20", "--/--", "1,234.5/4.50"] for i in range(5)]
    rows.append(["private-start", "private-now", 0])
    return f"""<html><script>
var report={json.dumps(rows)};
//var report=invalid;
var report_title={titles};
document.write('Traffic Volume(MBytes)');
</script><form>{fields}
<input type="checkbox" name="checkTraffic">
<input type="checkbox" name="checkLed">
<input type="checkbox" name="checkBlock">
<input type="radio" name="tm_type" value="tvolume">
<input type="radio" name="tm_type" value="conntime">
<select name="traff_dir"><option value="0">No limit</option><option value="1">Download only</option>
<option value="2">Both directions</option></select>
<select name="day"><option value="1">1st</option><option value="31">Last</option></select>
<select name="ampm"><option value="0">am</option><option value="1">pm</option></select>
</form></html>""".encode()


def test_volume() -> None:
    result = parse_meter(meter_page())
    assert result.enabled and result.flash_led and not result.disconnect
    assert result.control == "both" and result.monthly_limit_mb == 500 and result.rounding_mb == 0
    assert result.warning_mb == 5 and result.warning_minutes is None
    assert result.monthly_limit_hours is None
    assert (result.restart_day, result.restart_hour, result.restart_minute) == (31, 12, 7)
    assert result.today.upload.total == 0 and result.today.upload.average is None
    assert result.yesterday.combined.average is None
    assert result.week.upload.total == 2 and result.week.upload.average == 0.2
    assert result.month.download.total is None
    assert result.last_month.combined.total == 1234.5 and result.last_month.combined.average == 4.5
    assert "private" not in result.model_dump_json()
    assert parse_meter(meter_page(h_traff_dir="1")).control == "download"


def test_timed_and_unlimited() -> None:
    timed = parse_meter(meter_page(h_tm_type="conntime", h_ampm="am", volume_monthly_limit=""))
    assert timed.control == "connection_time" and timed.monthly_limit_hours == 12
    assert timed.warning_minutes == 5 and timed.warning_mb is None and timed.restart_hour == 0
    assert timed.monthly_limit_mb is None and timed.rounding_mb is None
    off = parse_meter(meter_page(h_traff_dir="0", h_checkTraffic="disable", hour="0", h_ampm="am", h_day="1"))
    assert not off.enabled and off.control == "unlimited" and off.restart_hour == 0
    assert off.monthly_limit_mb is None and off.warning_mb is None


@pytest.mark.parametrize(
    "fields",
    [
        {"hour": "13"},
        {"minute": "60"},
        {"h_traff_dir": "3"},
        {"h_ampm": "invalid"},
        {"h_day": "29"},
        {"volume_monthly_limit": ""},
        {"round_up_volume": "101"},
        {"h_tm_type": "conntime", "conntime_monthly_limit": "745"},
    ],
)
def test_bad_settings(fields: dict[str, str]) -> None:
    with pytest.raises(RouterError):
        parse_meter(meter_page(**fields))


@pytest.mark.parametrize("marker", [b"Today", b"1,234.5", b"var report=", b"Traffic Volume(MBytes)", b"</html>"])
def test_bad_statistics(marker: bytes) -> None:
    with pytest.raises(RouterError):
        parse_meter(meter_page().replace(marker, b"private"))


def test_meter_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    body = meter_page()
    expected = parse_meter(body).model_dump(mode="json")
    token = "test" * 10
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))

    async def check() -> None:
        assert (await service.get_traffic_meter()).model_dump(mode="json") == expected
        api = create_api(service, SecretStr(token))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="http://localhost") as client:
            response = await client.get("/api/v1/traffic/meter", headers={"Authorization": f"Bearer {token}"})
            assert response.json() == expected
        async with create_connected_server_and_client_session(create_mcp(service)) as session:
            result = await session.call_tool("get_traffic_meter", {})
            assert not result.isError and result.structuredContent == expected

    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/traffic_meter.htm&todo=cfg_init").respond(200, content=body)
        cli = CliRunner().invoke(app, ["traffic-meter", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        asyncio.run(check())
        assert route.call_count == len(mock.calls) == 4
