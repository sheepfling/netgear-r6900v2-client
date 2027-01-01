"""Static QoS Setup fixtures, with private device and label canaries."""

import asyncio
import json
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr
from typer.testing import CliRunner

from netgear import AsyncNetgearClient, RouterError, RouterService
from netgear.api import create_api
from netgear.audit import audit
from netgear.cli import app
from netgear.mcp import create_mcp
from netgear.qos import parse_qos

_COLUMN = "\x02"
_MAC = "00:11:22:33:44:55"
_DEVICE = _COLUMN.join(["2", "untrusted", _MAC, "private-device", "2"])
_SERVICE = _COLUMN.join(["0", "private-label", "+", "443+", "0"])
_GAME = _COLUMN.join(["1", "game", "+", "+9000", "3"])


def _page(rules: str = _SERVICE + "\x01" + _GAME, table: str = _DEVICE) -> bytes:
    switches = "".join(
        f'<input type="checkbox" name="{name}"><input type="hidden" name="h_{name}" value="{value}">'
        for name, value in [
            ("qosEnable", "disable"),
            ("wmm_enable_24G", "enable"),
            ("wmm_enable_5G", "disable"),
        ]
    )
    rate = "".join(
        f'<input type="text" name="tcbw_value" id="{key}" value="12.5">'
        '<select name="tcbw_unit"><option value="Kbps">Kbps</option><option value="Mbps">Mbps</option></select>'
        for key in ["bw_url", "bw_btn"]
    )
    return f"""<html><script>
var apply_qos_rules = "{rules}";
var apply_qos_adv_rules = "{table}" /* device rows */
var str_priorty = new Array("Highest", "High", "Normal", "Low");
</script><form>{switches}{rate}<input type="hidden" name="h_tcbw_unit" value="Mbps">
<input name="checkbandwidth" type="button"></form></html>""".encode()


def test_priority_order_and_scope() -> None:
    settings = parse_qos(_page())
    assert not settings.enabled and settings.wmm_2_4_ghz and not settings.wmm_5_ghz
    assert (settings.uplink_value, settings.uplink_unit) == (12.5, "Mbps")
    assert [(r.category, r.priority) for r in settings.service_rules] == [
        ("application", "highest"),
        ("game", "low"),
    ]
    assert not settings.device_rules
    assert settings.device_table[0].mac == _MAC
    assert settings.device_table[0].priority == "normal"
    assert "private-device" not in settings.model_dump_json()
    explicit = parse_qos(_page(_DEVICE[:-1] + "1", ""))
    assert explicit.device_rules[0].priority == "high"
    assert not explicit.device_table and not explicit.service_rules


@pytest.mark.parametrize(
    "bad",
    [
        _page(_SERVICE[:-1] + "4"),
        _page(_GAME[:-2]),
        _page().replace(b"var apply_qos_rules", b"var wrong"),
        _page(table=_DEVICE + "\x01" + _DEVICE),
        _page(table=_DEVICE.replace(_MAC, "bad")),
        _page().replace(b"12.5", b"1", 1),
        _page().replace(b"Highest", b"Lowest"),
        _page().replace(b"Mbps", b"unknown"),
        _page().replace(b"</html>", b""),
    ],
)
def test_reject_bad_display(bad: bytes) -> None:
    with pytest.raises(RouterError, match=r"^Invalid QoS Setup display\.$"):
        parse_qos(bad)


def test_qos_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    body = _page()
    expected = parse_qos(body).model_dump(mode="json")
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))

    async def check() -> None:
        token = "test" * 10
        assert (await service.get_qos_settings()).model_dump(mode="json") == expected
        api = create_api(service, SecretStr(token))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="http://localhost") as client:
            response = await client.get("/api/v1/qos/settings", headers={"Authorization": f"Bearer {token}"})
            assert response.json() == expected
        async with create_connected_server_and_client_session(create_mcp(service)) as session:
            result = await session.call_tool("get_qos_settings", {})
            assert not result.isError and result.structuredContent == expected
        monkeypatch.setattr("netgear.audit.read_operations", Mock(return_value=(service.get_qos_settings,)))
        report = await audit(service)
        for private in (_MAC, "private-label", "private-device"):
            assert private not in report.markdown() + report.model_dump_json()

    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/QOS_main.htm").respond(200, content=body)
        cli = CliRunner().invoke(app, ["qos-settings", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        asyncio.run(check())
        assert route.call_count == len(mock.calls) == 5
