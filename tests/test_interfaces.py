"""Contract checks using the same router responses for every public interface."""

import asyncio
import json
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr, ValidationError
from respx.models import Call
from typer.testing import CliRunner

from netgear import (
    AsyncNetgearClient,
    DnsRequest,
    NetgearClient,
    RouterConfig,
    RouterError,
    RouterService,
    WifiRequest,
    WirelessStatus,
    plan_password_rotation,
    plan_wifi,
)
from netgear.api import create_api
from netgear.cli import app
from netgear.discovery import Registry
from netgear.firewall import parse_forward_presets, parse_forwards, parse_triggering, parse_upnp
from netgear.internet import parse_internet
from netgear.inventory import parse_device_inventory
from netgear.mcp import create_mcp
from netgear.monitoring import parse_logs, parse_statistics
from netgear.soap import Action
from netgear.wireless import parse_guest, parse_primary

_TOKEN = "synthetic-token-" * 3
_URL = "https://10.0.0.1/soap/server_sa/"
_INFO = {"model": "R6900v2", "firmware": "V1.2.1.92"}
_DEVICES = [{"ip": "192.0.2.1", "mac": "00:11:22:33:44:55", "name": "example"}]


_RADIO = {
    "NewEnable": "1",
    "NewStatus": "Up",
    "NewSSIDBroadcast": "true",
    "NewWirelessMode": "ac",
    "NewBasicEncryptionModes": "AES",
    "NewWPAEncryptionModes": "WPA2-PSK",
    "NewSSID": "private",
}
_PERIOD = {
    "connection_minutes": 1515,
    "upload": {"total": 1234.56, "average": 1.5},
    "download": {"total": None, "average": None},
}
_BAND = {
    "enabled": True,
    "status": "Up",
    "broadcast": True,
    "mode": "ac",
    "security": "AES",
    "wpa_mode": "WPA2-PSK",
}
_FIELDS: dict[Action, dict[str, str]] = {
    Action.LINKS: {
        "NewAttachDevice": """<Device><IP>192.0.2.1</IP><ConnectionType>wired</ConnectionType>
    <Linkspeed/><SignalStrength>100</SignalStrength><AllowOrBlock>Allow</AllowOrBlock>
    <Name>private</Name></Device><Device><IP>192.0.2.2</IP><ConnectionType>5GHz</ConnectionType>
    <Linkspeed>150</Linkspeed><SignalStrength>0</SignalStrength><AllowOrBlock>Block</AllowOrBlock>
<SSID>private</SSID></Device>"""
    },
    Action.FILTER: {"NewBlockSiteEnable": "0", "NewBlockSiteName": "private"},
    Action.LIMIT: {
        "NewControlOption": "No Limit",
        "NewMonthlyLimit": "0",
        "RestartHour": "0",
        "RestartMinute": "00",
        "RestartDay": "1",
    },
    Action.WAN: {
        "NewEnable": "1",
        "NewConnectionType": "Routed",
        "NewAddressingType": "DHCP",
        "NewExternalIPAddress": "192.0.2.2",
        "NewSubnetMask": "255.255.255.0",
        "NewDefaultGateway": "192.0.2.1",
        "NewMaxMTUSize": "1500",
        "NewDNSEnabled": "1",
        "NewMACAddressOverride": "0",
        "NewDNSServers": "192.0.2.3, 192.0.2.4",
    },
    Action.LAN: {
        "NewLANIP": "198.51.100.1",
        "NewLANSubnet": "255.255.255.0",
        "NewDHCPEnabled": "0",
    },
    Action.RADIO_24: dict(_RADIO, NewChannel="auto"),
    Action.RADIO_5: dict(_RADIO, NewChannel="153"),
    Action.GUEST_24: {"NewGuestAccessEnabled": "0"},
    Action.GUEST_5: {"NewGuestAccessEnabled": "1"},
    Action.SMART_CONNECT: {"NewSmartConnectEnable": "false"},
    Action.ACCESS_CONTROL: {"NewBlockDeviceEnable": "true"},
    Action.PARENTAL: {"ParentalControl": "0"},
    Action.RESOURCES: {
        "NewCPUUtilization": "100",
        "NewMemoryUtilization": "42",
        "NewPhysicalMemory": "512",
        "NewPhysicalFlash": "256",
        "NewAvailableFlash": "0",
    },
    Action.QOS: {"NewQoSEnableStatus": "0"},
    Action.BANDWIDTH: {
        "NewUplinkBandwidth": "12.5",
        "NewDownlinkBandwidth": "42",
        "NewSettingMethod": "1",
    },
    Action.METER: {"NewTrafficMeterEnable": "0"},
    Action.TRAFFIC: {
        f"New{period}{field}": value
        for period in ("Today", "Yesterday", "Week", "Month", "LastMonth")
        for field, value in (
            ("Upload", "1,234.56/1.5"),
            ("Download", "--"),
            ("ConnectionTime", "--:--" if period == "Today" else "25:15"),
        )
    },
}
_EXPECTED: dict[str, object] = {
    "links": {
        "source": "detailed",
        "devices": [
            {
                "ip": "192.0.2.1",
                "connection": "wired",
                "link_speed": None,
                "signal": 100,
                "access": "Allow",
            },
            {
                "ip": "192.0.2.2",
                "connection": "5GHz",
                "link_speed": 150,
                "signal": 0,
                "access": "Block",
            },
        ],
    },
    "filter": {"site_blocking_code": 0},
    "limit": {
        "control": "No Limit",
        "monthly_limit": 0,
        "restart_hour": 0,
        "restart_minute": 0,
        "restart_day": 1,
    },
    "wan": {
        "enabled": True,
        "connection_type": "Routed",
        "addressing": "DHCP",
        "address": "192.0.2.2",
        "subnet_mask": "255.255.255.0",
        "gateway": "192.0.2.1",
        "mtu": 1500,
        "dns_enabled": True,
        "mac_override_enabled": False,
        "dns_servers": ["192.0.2.3", "192.0.2.4"],
    },
    "lan": {"address": "198.51.100.1", "subnet_mask": "255.255.255.0", "dhcp_enabled": False},
    "wireless": {
        "band_2_4": dict(_BAND, channel="Auto", guest_enabled=False),
        "band_5": dict(_BAND, channel=153, guest_enabled=True),
        "smart_connect": False,
    },
    "access": {"access_control_enabled": True, "parental_controls_enabled": False},
    "resources": {
        "cpu_percent": 100,
        "memory_percent": 42,
        "physical_memory": 512,
        "physical_flash": 256,
        "available_flash": 0,
    },
    "qos": {"enabled": False, "bandwidth": {"uplink": 12.5, "downlink": 42, "method_code": 1}},
    "traffic": {
        "enabled": False,
        "today": dict(_PERIOD, connection_minutes=None),
        "yesterday": _PERIOD,
        "week": _PERIOD,
        "month": _PERIOD,
        "last_month": _PERIOD,
    },
}


def _service() -> RouterService:
    """Return an application service bound to the synthetic fixture address."""
    return RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))


def _reply(request: httpx.Request) -> httpx.Response:
    """Return a synthetic SOAP response for each of the approved actions."""
    action = request.headers["SOAPAction"].split("#")[-1]
    if action == "SOAPLogin":
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sid=example; Path=/"},
            text="<Body><ResponseCode>0</ResponseCode></Body>",
        )
    service = request.headers["SOAPAction"].split("#")[0].split(":")[-2]
    operation = Action((service, action))
    if operation in _FIELDS:
        fields = "".join(f"<{k}>{v}</{k}>" for k, v in _FIELDS[operation].items())
        return httpx.Response(
            200,
            text=f"<Body><{action}Response>{fields}</{action}Response><ResponseCode>0</ResponseCode></Body>",
        )
    if action == "GetInfo":
        return httpx.Response(200, content=(Path(__file__).parent / "fixtures/info.xml").read_bytes())
    assert action == "GetAttachDevice"
    return httpx.Response(
        200,
        text="""<Body><GetAttachDeviceResponse>
<NewAttachDevice>1@1;192.0.2.1;example;00:11:22:33:44:55</NewAttachDevice></GetAttachDeviceResponse><ResponseCode>0</ResponseCode></Body>""",
    )


async def _mcp_check(name: str, expected: object) -> None:
    """Verify the protocol tool list and the declared structured result."""
    async with create_connected_server_and_client_session(create_mcp(_service())) as session:
        tools = (await session.list_tools()).tools
        assert {tool.name for tool in tools} == {
            "router_info",
            "list_connected_clients",
            "get_dns_settings",
            "get_wifi_status",
            "plan_network_changes",
            "get_device_inventory",
            "list_devices",
            "get_system_info",
            "network_topology",
            "detect_double_nat",
            "check_wan_health",
            "get_firewall_rules",
            "list_dhcp_leases",
            "get_dhcp_history",
            "get_statistics",
            "list_logs",
            "get_log_categories",
            "get_status",
            "get_firewall_status",
            "get_wps_status",
            "get_ipv6_status",
            "get_vpn_status",
            "get_site_blocking",
            "get_service_blocking",
            "get_blocking_schedule",
            "get_guest_wireless",
            "get_qos_settings",
            "get_traffic_meter",
            "get_internet_settings",
            "get_primary_wireless",
            "get_advanced_wireless",
            "get_ntp_status",
            "get_dns_status",
            "get_ddns_status",
            "get_email_status",
            "get_vlan_status",
            "get_led_status",
            "get_access_control",
            "get_operation_mode",
            "get_web_management",
            "get_parental_controls",
            "get_wan_status",
            "get_wan_lease",
            "get_lan_status",
            "get_dhcp_settings",
            "list_dhcp_reservations",
            "list_static_routes",
            "list_forward_presets",
            "list_port_forwards",
            "get_port_triggering",
            "get_upnp_status",
            "get_wireless_status",
            "get_access_status",
            "get_links_status",
            "get_filter_status",
            "get_limit_status",
            "get_resources",
            "get_qos_status",
            "get_traffic_status",
            "get_readyshare_status",
            "plan_network",
            "verify_network",
            "plan_wifi",
            "verify_wifi",
        }
        assert all(tool.annotations and tool.annotations.readOnlyHint for tool in tools)
        result = await session.call_tool(name, {})
        assert not result.isError
        assert result.structuredContent == (
            {"result": expected}
            if name
            in (
                "list_devices",
                "list_dhcp_reservations",
                "list_static_routes",
                "list_forward_presets",
                "list_port_forwards",
            )
            else expected
        )


@pytest.mark.parametrize(
    ("args", "path", "name", "expected"),
    [
        *[
            ([cmd], cmd, "get_resources" if cmd == "resources" else f"get_{cmd}_status", expected)
            for cmd, expected in _EXPECTED.items()
        ],
        (["parental-controls"], "parental-controls", "get_parental_controls", {"enabled": False}),
        (["devices", "list"], "devices", "list_devices", _DEVICES),
        (["info"], "system/info", "get_system_info", _INFO),
        (["status"], "status", "get_status", {"router": _INFO, "attached_devices": 1}),
    ],
)
def test_parity(
    args: list[str],
    path: str,
    name: str,
    expected: object,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compare CLI, REST and MCP serialization of the same Python service results."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=_reply)
        cli = CliRunner().invoke(app, [*args, "--json"])
        assert cli.exit_code == 0, cli.output
        assert json.loads(cli.output) == expected
        response = asyncio.run(_request(f"/api/v1/{path}", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == expected
        asyncio.run(_mcp_check(name, expected))


def test_api_access() -> None:
    """Unauthorized requests, host overrides and writes do not reach the router."""
    with pytest.raises(ValueError):
        create_api(_service(), SecretStr(""))
    with respx.mock() as mock:
        assert asyncio.run(_request()).status_code == 401
        assert asyncio.run(_request(headers={"Authorization": "Bearer bad"})).status_code == 401
        assert asyncio.run(_request(headers={"Host": "other.invalid"})).status_code == 400
        assert asyncio.run(_request(method="POST")).status_code == 405
        assert len(mock.calls) == 0
        mock.post(_URL).respond(401, text="private")
        response = asyncio.run(_request("/api/v1/status", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502
        assert "private" not in response.text


async def _request(
    path: str = "/api/v1/devices", *, method: str = "GET", headers: dict[str, str] | None = None
) -> httpx.Response:
    """Return the in-process REST response for a request to the local API."""
    transport = httpx.ASGITransport(app=create_api(_service(), SecretStr(_TOKEN)))
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        return await client.request(method, path, headers=headers)


def test_readyshare_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure all four clients check the index without sending secrets or listing files."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=private\n")
    expected = {"state": "no_shares", "http_status": 503}
    with respx.mock() as mock:
        route = mock.get("http://10.0.0.1/shares/").respond(503, text="<h1>503 No Shares Available</h1>")
        assert asyncio.run(_service().get_readyshare_status()).model_dump() == expected
        cli = CliRunner().invoke(app, ["readyshare", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request("/api/v1/storage/readyshare", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check("get_readyshare_status", expected))
        assert route.call_count == len(mock.calls) == 4
        request = route.calls.last.request
        assert "authorization" not in request.headers and "cookie" not in request.headers
        assert request.headers["host"] == "readyshare.routerlogin.net"


@pytest.mark.parametrize(
    ("code", "body", "state"),
    [
        (503, "<title>503 The Share Is Not Available</title>", "share_unavailable"),
        (503, "<h1>Maintenance</h1>", "unexpected"),
        (401, "", "access_restricted"),
        (403, "", "access_restricted"),
        (302, "", "unexpected"),
        (200, "<title>Index of /shares/</title><a href='/private'>private</a>", "index_available"),
        (200, "<title>Router login</title>", "unexpected"),
        (200, "", "unexpected"),
        (200, "<title>Index of /shares/</title>" + "x" * 262144, "unexpected"),
    ],
)
def test_share_responses(code: int, body: str, state: str) -> None:
    """Reject unrelated responses without redirecting or retrieving linked files."""
    with respx.mock() as mock:
        mock.get("http://10.0.0.1/shares/").respond(code, text=body, headers={"Location": "http://example.invalid"})
        result = asyncio.run(_service().get_readyshare_status())
        assert result.state == state and result.http_status == code
        assert "private" not in result.model_dump_json()
        assert len(mock.calls) == 1


def test_share_timeout() -> None:
    """Distinguish a network timeout from a router reporting no shares."""
    with respx.mock() as mock:
        mock.get("http://10.0.0.1/shares/").mock(side_effect=httpx.ReadTimeout("private"))
        status = asyncio.run(_service().get_readyshare_status())
        assert status.state == "unreachable" and status.http_status is None


@pytest.mark.parametrize(
    ("path", "action", "field", "bad"),
    [
        ("lan", Action.LAN, "NewLANIP", "private"),
        ("links", Action.LINKS, "NewAttachDevice", "<Device><IP>private</IP></Device>"),
        ("links", Action.LINKS, "NewAttachDevice", "<Other/>"),
        ("links", Action.LINKS, "NewAttachDevice", "private"),
        ("filter", Action.FILTER, "NewBlockSiteEnable", "-1"),
        ("limit", Action.LIMIT, "RestartMinute", "60"),
        ("limit", Action.LIMIT, "RestartDay", "32"),
        ("wan", Action.WAN, "NewEnable", "2"),
        ("wan", Action.WAN, "NewMACAddressOverride", "unknown"),
        ("resources", Action.RESOURCES, "NewAvailableFlash", "257"),
        ("resources", Action.RESOURCES, "NewPhysicalMemory", "-3"),
        ("wireless", Action.RADIO_5, "NewChannel", "197"),
        ("wireless", Action.RADIO_5, "NewChannel", "6"),
        ("wireless", Action.RADIO_24, "NewChannel", "153"),
        ("wireless", Action.RADIO_24, "NewChannel", "1.0"),
        ("resources", Action.RESOURCES, "NewCPUUtilization", "101"),
        ("traffic", Action.TRAFFIC, "NewTodayConnectionTime", "00:60"),
        ("traffic", Action.TRAFFIC, "NewWeekUpload", "private"),
        ("qos", Action.BANDWIDTH, "NewDownlinkBandwidth", "inf"),
        ("qos", Action.BANDWIDTH, "NewUplinkBandwidth", "1_000"),
        ("qos", Action.BANDWIDTH, "NewDownlinkBandwidth", "-1"),
        ("qos", Action.BANDWIDTH, "NewSettingMethod", "1_2"),
        ("qos", Action.QOS, "NewQoSEnableStatus", "unknown"),
    ],
)
def test_bad_management_data(path: str, action: Action, field: str, bad: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """An invalid field fails the whole read without echoing raw values."""
    monkeypatch.setitem(_FIELDS[action], field, bad)
    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=_reply)
        response = asyncio.run(_request(f"/api/v1/{path}", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502
        assert "private" not in response.text


def test_management_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Compare each recorded service and method with the actual wire order."""
    reference = Path(__file__).resolve().parents[1] / "docs/verified-soap.json"
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    with respx.mock() as mock:
        sent: list[str] = []

        def record(request: httpx.Request) -> httpx.Response:
            sent.append(request.headers["SOAPAction"])
            return _reply(request)

        mock.post(_URL).mock(side_effect=record)
        result = CliRunner().invoke(app, ["discover", "soap", "--read-only", "--output", str(tmp_path)])
        assert result.exit_code == 0, result.output
        report = Registry.model_validate_json((tmp_path / "endpoints.json").read_text())
        assert report == Registry.model_validate_json(reference.read_text())
        assert [f"urn:NETGEAR-ROUTER:service:{op.service}#{op.action}" for op in report.operations] == sent
        assert len(report.operations) == len(Action)


def _table() -> str:
    """Synthetic display with shared counters and a down port."""
    ports = ("WAN", "LAN1", "LAN2", "LAN3", "LAN4", "2.4G WLAN b/g/n", "5G WLAN a/n/ac")
    header = "".join(
        f"<td>{name}</td>"
        for name in (
            "Port",
            "Status",
            "TxPkts",
            "RxPkts",
            "Collisions",
            "Tx B/s",
            "Rx B/s",
            "Up Time",
        )
    )
    rows = [f"<tr><td>System Up Time 25:02:03</td></tr><tr>{header}</tr>"]
    for i, port in enumerate(ports):
        span = ' rowspan="4"' if i == 1 else ""
        numbers = "".join(f"<td{span}>{j}</td>" for j in range(5)) if i in (0, 1, 5, 6) else ""
        status = "Link down" if i == 2 else "1000M/Full" if i < 5 else "600M"
        elapsed = "--" if i == 2 else "00:04:05"
        rows.append(f"<tr><td>{port}</td><td>{status}</td>{numbers}<td>{elapsed}</td></tr>")
    return "<table>" + "".join(rows) + "</table>"


_INTERVAL = '<input name="timeset" value="5">'
_LOGS = """<textarea name="log_detail">
[admin login] private 192.0.2.1 Friday, January 01,2027 01:02:03
[DHCP IP: 192.0.2.3] private Friday, January 01,2027 01:03:05
[something private] 00:11:22:33:44:55
</textarea>""" + "".join(
    f'<input name="log_{key}" type="checkbox">'
    f'<input name="h_log_{key}" type="hidden" value="{"disable" if key == "vpn" else "enable"}">'
    for key in [
        "site",
        "block",
        "conn",
        "router",
        "dosport",
        "port",
        "wire",
        "wlan_sche_onoff",
        "usb",
        "3g",
        "vpn",
    ]
)


@pytest.mark.parametrize(
    ("args", "path", "method"),
    [
        (["stats", "interfaces"], "stats/interfaces", "get_statistics"),
        (["logs", "list"], "logs", "list_logs"),
        (["logs", "categories"], "logs/categories", "get_log_categories"),
    ],
)
def test_monitoring(args: list[str], path: str, method: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Compare web-backed reads across interfaces and ensure safe log exports."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    with respx.mock() as mock:
        if args[0] == "stats":
            mock.get("https://10.0.0.1/RST_stattbl.htm").respond(200, text=_table())
            mock.get("https://10.0.0.1/RST_interval.htm").respond(200, text=_INTERVAL)
        else:
            mock.get("https://10.0.0.1/FW_log.htm&todo=cfg_init").respond(200, text=_LOGS)
        runner = CliRunner()
        cli = runner.invoke(app, [*args, "--json"])
        assert cli.exit_code == 0, cli.output
        assert all(marker not in cli.output for marker in ("private", "192.0.2.", "00:11:22"))
        expected = json.loads(cli.output)
        if method == "get_statistics":
            assert expected["uptime_seconds"] == 90123
            assert expected["poll_interval_seconds"] == 5
            assert expected["lan_total"]["rx_bytes_per_second"] == 4
            assert all(row["counters"] is None for row in expected["interfaces"][1:5])
            assert expected["interfaces"][2]["speed_mbps"] is None
            for group, n in (("system", 0), ("ethernet", 5), ("wireless", 2)):
                report = json.loads(runner.invoke(app, ["stats", group]).output)
                assert len(report["interfaces"]) == n
                assert (report["lan_total"] is not None) == (group == "ethernet")
        elif method == "list_logs":
            assert expected["entries"] == [
                {"event": "admin_login", "local_time": "2027-01-01T01:02:03"},
                {"event": "dhcp", "local_time": "2027-01-01T01:03:05"},
                {"event": "other", "local_time": None},
            ]
            export = ["logs", "export", "--output", "events.json"]
            assert runner.invoke(app, export).exit_code == 0
            assert json.loads(Path("events.json").read_text()) == expected
            assert Path("events.json").stat().st_mode & 0o077 == 0
            assert runner.invoke(app, export).exit_code != 0
        else:
            assert len(expected) == 11 and expected["vpn"] is False and expected["wireless_access"] is True
        response = asyncio.run(_request(f"/api/v1/{path}", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 200 and response.json() == expected
        asyncio.run(_mcp_check(method, expected))


def test_reject_malformed_monitoring() -> None:
    """Incomplete pages cannot silently create zero statistics or disabled categories."""

    for table in (
        _table().replace("LAN2", "LAN1"),
        _table().replace('rowspan="4"', 'rowspan="2"'),
        "login",
        _table().replace("25:02", "25:78"),
    ):
        with pytest.raises(RouterError):
            parse_statistics(table.encode(), _INTERVAL.encode())
    for logs in (
        _LOGS.replace("enable", "private"),
        "login",
        _LOGS.replace("log_detail", "missing"),
    ):
        with pytest.raises(RouterError):
            parse_logs(logs.encode())


_LEASE_URL = "https://10.0.0.1/setup.cgi?next_file=RST_st_dhcp.htm"
_LEASE = """<table>
<tr><td>IP Address</td><td>192.0.2.8</td></tr>
<tr><td>Subnet Mask</td><td>255.255.255.0</td></tr>
<tr><td>Default Gateway</td><td>192.0.2.1</td></tr>
<tr><td>DHCP Server :</td><td>192.0.2.2</td></tr>
<tr><td>DNS Server :</td><td>192.0.2.3<br>192.0.2.4</td></tr>
<tr><td>Lease Obtained</td><td>1 days,0 hrs,0 minutes</td></tr>
<tr><td>Lease Expires</td><td>0 days,1 hr,1 minute</td></tr>
</table><form><input type="button" name="Release"><input type="hidden" value="private"></form>"""


def test_lease_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the reviewed display is fetched. No button actions or form fields are sent."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    expected = {
        "address": "192.0.2.8",
        "subnet_mask": "255.255.255.0",
        "gateway": "192.0.2.1",
        "dhcp_server": "192.0.2.2",
        "dns_servers": ["192.0.2.3", "192.0.2.4"],
        "lease_duration_minutes": 1440,
        "remaining_minutes": 61,
    }
    with respx.mock() as mock:
        route = mock.get(_LEASE_URL).respond(200, text=_LEASE)
        assert asyncio.run(_service().get_wan_lease()).model_dump(mode="json") == expected
        result = CliRunner().invoke(app, ["wan-lease", "--json"])
        assert result.exit_code == 0 and json.loads(result.output) == expected
        assert (
            asyncio.run(_request("/api/v1/wan/lease", headers={"Authorization": f"Bearer {_TOKEN}"})).json() == expected
        )
        asyncio.run(_mcp_check("get_wan_lease", expected))
        assert route.call_count == len(mock.calls) == 4


@pytest.mark.parametrize(
    "bad",
    [
        "login",
        _LEASE.replace("192.0.2.1", "private"),
        _LEASE.replace("1 minute", "60 minutes"),
        _LEASE.replace("Lease Expires", "Lease Obtained"),
    ],
)
def test_invalid_lease(bad: str) -> None:
    with respx.mock() as mock:
        mock.get(_LEASE_URL).respond(200, text=bad)
        response = asyncio.run(_request("/api/v1/wan/lease", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502 and "private" not in response.text


_BASIC = "1@1;192.0.2.1;private;00:11:22:33:44:55;wireless;150;0;Allow"


def _truncated(request: httpx.Request, basic: str = _BASIC) -> httpx.Response:
    """Simulate truncation mid-field followed by a fresh independent inventory."""
    action = request.headers["SOAPAction"].split("#")[-1]
    if action == "GetAttachDevice2":
        return httpx.Response(
            200,
            text="<Body><GetAttachDevice2Response><NewAttachDevice><Device><Linkspeed>10</L</NewAttachDevice></Body>",
        )
    if action == "GetAttachDevice":
        return httpx.Response(
            200,
            text="<Body><GetAttachDeviceResponse>"
            f"<NewAttachDevice>{basic}</NewAttachDevice></GetAttachDeviceResponse>"
            "<ResponseCode>0</ResponseCode></Body>",
        )
    return _reply(request)


def test_basic_link_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No recovered partial XML, guessed bands or false detailed SOAP verification."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    expected = {
        "source": "basic",
        "devices": [
            {
                "ip": "192.0.2.1",
                "connection": "wireless",
                "link_speed": 150,
                "signal": 0,
                "access": "Allow",
            }
        ],
    }
    with respx.mock() as mock:
        route = mock.post(_URL).mock(side_effect=_truncated)
        cli = CliRunner().invoke(app, ["links", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        assert route.call_count == 3
        assert asyncio.run(_request("/api/v1/links", headers={"Authorization": f"Bearer {_TOKEN}"})).json() == expected
        asyncio.run(_mcp_check("get_links_status", expected))
        checked = CliRunner().invoke(app, ["discover", "soap", "--read-only"])
        assert checked.exit_code == 0
        raw = Path("research/endpoints.json").read_text()
        registry = Registry.model_validate_json(raw)
        assert registry.unavailable == ("DeviceInfo:1 / GetAttachDevice2",)
        assert len(registry.operations) == len(Action) - 1
        assert all(o.action != "GetAttachDevice2" for o in registry.operations)
        assert "private" not in raw and "192.0.2.1" not in raw


@pytest.mark.parametrize(
    "bad",
    [
        _BASIC.replace("1@", "2@"),
        _BASIC.split(";wireless")[0],
        _BASIC.replace("150", "-1"),
        _BASIC + ";extra",
    ],
)
def test_bad_fallback(bad: str) -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        return _truncated(request, bad)

    with respx.mock() as mock:
        route = mock.post(_URL).mock(side_effect=reply)
        response = asyncio.run(_request("/api/v1/links", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502 and "private" not in response.text
        assert route.call_count == 3


@pytest.mark.parametrize("action", ["settings", "reservations"])
@pytest.mark.parametrize("empty", [True, False])
def test_dhcp_interfaces(action: str, empty: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every client reads only LAN Setup, with no action submissions or SOAP traffic."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    page = (Path(__file__).parent / "fixtures/lan.html").read_text()
    expected: object
    if empty:
        page = page.replace(page.split('all_reserve = "')[1].split('"')[0], "")
    if action == "settings":
        method = "get_dhcp_settings"
        expected = {
            "enabled": True,
            "router_address": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "pool_start": "192.0.2.2",
            "pool_end": "192.0.2.200",
        }
    else:
        method = "list_dhcp_reservations"
        expected = (
            []
            if empty
            else [
                {"ip": "192.0.2.8", "mac": "00:11:22:33:44:55", "name": "printer"},
                {"ip": "192.0.2.9", "mac": "00:11:22:33:44:66", "name": ""},
            ]
        )
    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(200, text=page)
        result = CliRunner().invoke(app, ["dhcp", action, "--json"])
        assert result.exit_code == 0 and json.loads(result.output) == expected
        response = asyncio.run(_request(f"/api/v1/dhcp/{action}", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected and response.headers["cache-control"] == "no-store"
        asyncio.run(_mcp_check(method, expected))
        assert route.call_count == len(mock.calls) == 3


_ROUTE_URL = "https://10.0.0.1/STR_routes.htm&todo=cfg_init"
_ROUTES = """<html><body><table><tr><td></td><td>#</td><td>Active</td><td>Name</td><td>Destination</td>
<td>Gateway</td></tr>
{rows}</table><input type="button" name="Add"><input type="button" name="Edit">
<input type="button" name="Delete"></body></html>"""
_ROUTE_ROW = """<tr><td><input type="radio"></td><td>1</td><td>Yes</td><td>Example</td>
<td>198.51.100.0</td><td>192.0.2.3</td></tr>"""


@pytest.mark.parametrize("empty", [True, False])
def test_route_clients(empty: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    expected = (
        []
        if empty
        else [
            {
                "active": True,
                "name": "Example",
                "destination": "198.51.100.0",
                "gateway": "192.0.2.3",
            }
        ]
    )
    with respx.mock() as mock:
        route = mock.get(_ROUTE_URL).respond(200, text=_ROUTES.format(rows="" if empty else _ROUTE_ROW))
        result = CliRunner().invoke(app, ["routes", "--json"])
        assert result.exit_code == 0 and json.loads(result.output) == expected
        response = asyncio.run(_request("/api/v1/routing/static", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected and response.headers["cache-control"] == "no-store"
        asyncio.run(_mcp_check("list_static_routes", expected))
        assert route.call_count == len(mock.calls) == 3


@pytest.mark.parametrize(
    "page",
    [
        "login",
        _ROUTES.format(rows="").replace("</html>", ""),
        _ROUTES.format(rows="<script>private</script>"),
        _ROUTES.format(rows=_ROUTE_ROW.replace("Yes", "private")),
        _ROUTES.format(rows=_ROUTE_ROW + "<tr><td>private</td></tr>"),
    ],
)
def test_reject_incomplete_routes(page: str) -> None:
    with respx.mock() as mock:
        mock.get(_ROUTE_URL).respond(200, text=page)
        response = asyncio.run(_request("/api/v1/routing/static", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502 and "private" not in response.text


_FORWARD_HTML = """<html><input type="hidden" name="entryData" value="^{count}">
<table id="PortForwarding"><tr><td></td><td>#</td><td>Service Name</td><td>External Ports</td>
<td>Internal Ports</td><td>Server IP Address</td><td style="display:none">{count}</td></tr>{row}</table></html>"""
_FORWARD_ROW = (
    """<tr><td></td><td>1</td><td>Sample</td><td>8000-8002, 8080</td><td>9000-9002, 9080</td><td>192.0.2.20</td></tr>"""
)
_TRIGGER_HTML = """<html><input type="checkbox" name="fwpt_enable">
<input type="hidden" name="h_fwpt_enable" value="disable">
<input type="text" name="fwpt_timeout" value="20"><input type="hidden" name="h_ptg_rule_en" value="{flags}">
<table id="PortTrigger"><tr><td></td><td>#</td><td>Enable</td><td>Service Name</td><td>Service Type</td>
<td>Inbound Connection</td><td>Service User</td></tr>{row}</table></html>"""
_TRIGGER_ROW = """<tr><td></td><td>1</td><td><input type="checkbox"></td><td>Test</td><td>TCP</td>
<td>UDP 1000</td><td>Any</td></tr>"""
_UPNP_HTML = """<html><input type="checkbox" name="UPnP"><input type="hidden" name="h_UPnP" value="enable">
<input type="text" name="AdverTime" value="30"><input type="hidden" name="hiddenAdverTime" value="30">
<input type="text" name="TimeToLive" value="4"><input type="hidden" name="hiddenTimeToLive" value="4">
<table><tr><td>Active</td><td>Protocol</td><td>Int. Port</td><td>Ext. Port</td><td>IP Address</td>
</tr>{row}</table></html>"""
_UPNP_ROW = """<tr><td>Yes</td><td>UDP</td><td>2000</td><td>3000</td><td>192.0.2.4</td></tr>"""


@pytest.mark.parametrize(
    ("command", "path", "tool", "page", "empty", "populated", "empty_result", "result"),
    [
        (
            "port-forwards",
            "firewall/port-forwards",
            "list_port_forwards",
            "FW_forward.htm&todo=cfg_init",
            _FORWARD_HTML.format(count=0, row=""),
            _FORWARD_HTML.format(count=1, row=_FORWARD_ROW),
            [],
            [
                {
                    "service": "Sample",
                    "external_ports": [{"start": 8000, "end": 8002}, {"start": 8080, "end": 8080}],
                    "internal_ports": [{"start": 9000, "end": 9002}, {"start": 9080, "end": 9080}],
                    "server_ip": "192.0.2.20",
                }
            ],
        ),
        (
            "port-triggering",
            "firewall/port-triggering",
            "get_port_triggering",
            "FW_pt.htm",
            _TRIGGER_HTML.format(flags="", row=""),
            _TRIGGER_HTML.format(flags="0", row=_TRIGGER_ROW).replace('value="disable"', 'value="enable"'),
            {"enabled": True, "timeout_minutes": 20, "rules": []},
            {
                "enabled": False,
                "timeout_minutes": 20,
                "rules": [
                    {
                        "enabled": False,
                        "service": "Test",
                        "service_type": "TCP",
                        "inbound_connection": "UDP 1000",
                        "service_user": "Any",
                    }
                ],
            },
        ),
        (
            "upnp",
            "upnp",
            "get_upnp_status",
            "UPNP_upnp.htm&todo=cfg_init",
            _UPNP_HTML.format(row="").replace('value="enable"', 'value="disable"'),
            _UPNP_HTML.format(row=_UPNP_ROW),
            {"enabled": False, "advertisement_minutes": 30, "ttl_hops": 4, "mappings": []},
            {
                "enabled": True,
                "advertisement_minutes": 30,
                "ttl_hops": 4,
                "mappings": [
                    {
                        "active": True,
                        "protocol": "UDP",
                        "internal_port": 2000,
                        "external_port": 3000,
                        "ip": "192.0.2.4",
                    }
                ],
            },
        ),
    ],
)
def test_port_clients(
    command: str,
    path: str,
    tool: str,
    page: str,
    empty: str,
    populated: str,
    empty_result: object,
    result: object,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The three clients must read the same known display without issuing actions."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    for document, expected in [(empty, empty_result), (populated, result)]:
        with respx.mock() as mock:
            route = mock.get(f"https://10.0.0.1/{page}").respond(200, text=document)
            cli = CliRunner().invoke(app, [command, "--json"])
            assert cli.exit_code == 0 and json.loads(cli.output) == expected
            response = asyncio.run(_request(f"/api/v1/{path}", headers={"Authorization": f"Bearer {_TOKEN}"}))
            assert response.json() == expected and response.headers["cache-control"] == "no-store"
            asyncio.run(_mcp_check(tool, expected))
            assert route.call_count == len(mock.calls) == 3


@pytest.mark.parametrize(
    ("key", "body"),
    [
        ("forward", _FORWARD_HTML.format(count=1, row="")),
        ("forward", _FORWARD_HTML.format(count=1, row=_FORWARD_ROW.replace("8000-8002", "8000-1"))),
        ("forward", _FORWARD_HTML.format(count=1, row=_FORWARD_ROW.replace("8080", "65536"))),
        (
            "forward",
            _FORWARD_HTML.format(count=1, row=_FORWARD_ROW.replace("192.0.2.20", "private")),
        ),
        ("trigger", _TRIGGER_HTML.format(flags="1", row="")),
        ("trigger", _TRIGGER_HTML.format(flags="", row=_TRIGGER_ROW)),
        ("trigger", _TRIGGER_HTML.format(flags="", row="").replace("disable", "invalid")),
        ("trigger", _TRIGGER_HTML.format(flags="", row="").replace("20", "0")),
        ("upnp", _UPNP_HTML.format(row=_UPNP_ROW.replace("2000", "0"))),
        ("upnp", _UPNP_HTML.format(row=_UPNP_ROW.replace("UDP", "unknown"))),
        ("upnp", _UPNP_HTML.format(row=_UPNP_ROW + "<tr><td>private</td></tr>")),
        ("upnp", _UPNP_HTML.format(row="").replace('value="30"', 'value="12"', 1)),
        ("upnp", _UPNP_HTML.format(row="<script>private</script>")),
        ("upnp", _UPNP_HTML.format(row="").replace("</html>", "")),
        ("upnp", "login"),
    ],
)
def test_invalid_port_display(key: str, body: str) -> None:

    parse = {"forward": parse_forwards, "trigger": parse_triggering, "upnp": parse_upnp}[key]
    with pytest.raises(RouterError) as error:
        parse(body.encode())
    assert "private" not in str(error.value)


def test_parental_switch_independent(monkeypatch: pytest.MonkeyPatch) -> None:
    """The standalone service needs exactly login and the local parental switch read."""
    monkeypatch.setitem(_FIELDS[Action.PARENTAL], "ParentalControl", "1")
    with respx.mock() as mock:
        route = mock.post(_URL).mock(side_effect=_reply)
        assert asyncio.run(_service().get_parental_controls()).enabled
        assert len(mock.calls) == route.call_count == 2
        assert route.calls.last.request.headers["SOAPAction"].endswith("ParentalControl:1#GetEnableStatus")


def test_optional_soap_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Omitted firmware fields must not be reported as verified or default to zero."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    monkeypatch.delitem(_FIELDS[Action.WAN], "NewMACAddressOverride")
    monkeypatch.delitem(_FIELDS[Action.RADIO_5], "NewWPAEncryptionModes")
    monkeypatch.delitem(_FIELDS[Action.RESOURCES], "NewPhysicalFlash")
    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=_reply)
        assert asyncio.run(_service().get_wan_status()).mac_override_enabled is None
        radios = asyncio.run(_service().get_wireless_status())
        assert radios.band_5.wpa_mode is None
        assert radios.band_2_4.wpa_mode == "WPA2-PSK"
        resources = asyncio.run(_service().get_resources())
        assert resources.physical_flash is None
        assert resources.available_flash == 0
        result = CliRunner().invoke(app, ["discover", "soap", "--read-only"])
        assert result.exit_code == 0, result.output
        evidence = Path("research/endpoints.json").read_text()
        assert "NewMACAddressOverride" not in evidence
        assert "NewPhysicalFlash" not in evidence
        assert evidence.count("NewWPAEncryptionModes") == 1
        assert "NewAvailableFlash" in evidence


def _wireless_frame(guest: bool, suffix: str) -> str:
    """Synthetic frame with intentionally opposite primary and guest broadcast flags."""
    switches = {
        "enable_bssid": True,
        "ssid_bc": False,
        "enable_ssid_bc": True,
        "enable_bss_coexist": True,
    }
    if guest:
        switches["allow_access"] = bool(suffix)
    controls = "".join(
        f'<input type="checkbox" name="{key}{suffix}">'
        f'<input type="hidden" name="h_{key}{suffix}" value="{"enable" if flag else "disable"}">'
        for key, flag in switches.items()
    )
    choices = "".join(
        f'<input type="radio" name="security_type{suffix}" value="{mode}">'
        for mode in ("Disable", "WEP", "WPA-PSK", "WPA2-PSK", "AUTO-PSK", "WPA-ENTER")
    )
    return f"""<html><form>{controls}{choices}
    <input type="hidden" name="h_ssidSelect{suffix}" value="{2 if guest else 1}">
    <input type="hidden" name="h_security_type{suffix}" value="{"Disable" if guest else "WPA2-PSK"}">
    <select name="w_channel{suffix}"></select>
    <input type="hidden" name="h_w_channel{suffix}" value="{153 if suffix else 0}">
    <select name="opmode{suffix}">
    <option value="{450 if suffix else 300}">Up to {1300 if suffix else 600} Mbps</option></select>
    <input type="hidden" name="h_opmode{suffix}" value="{450 if suffix else 300}">
    <input type="hidden" name="passphrase{suffix}" value="private-canary">
    <input type="text" name="ssid{suffix}" value="private-canary"></form></html>"""


@pytest.mark.parametrize("guest", [True, False])
def test_wireless_frames(guest: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    kind = "guest" if guest else "primary"
    key = f"wireless-{kind}"
    primary = {"broadcast": False, "security_mode": "wpa2_psk"}
    shared = {"enabled": True, "broadcast": True, "security_mode": "open"}
    expected = (
        {
            "band_2_4": dict(shared, allow_local_access=False),
            "band_5": dict(shared, allow_local_access=True),
        }
        if guest
        else {
            "band_2_4": dict(primary, channel="Auto", mode_max_mbps=600),
            "band_5": dict(primary, channel=153, mode_max_mbps=1300),
            "coexistence_20_40_mhz": True,
        }
    )
    with respx.mock() as mock:
        for band, suffix in [(2, ""), (5, "_an")]:
            mock.get(f"https://10.0.0.1/WLG_{band}g_wireless{3 if guest else 2}.htm&todo=wifi_{kind}_init").respond(
                200, text=_wireless_frame(guest, suffix)
            )
        service = _service()
        result = asyncio.run(service.get_guest_wireless()) if guest else asyncio.run(service.get_primary_wireless())
        assert result.model_dump(mode="json") == expected
        cli = CliRunner().invoke(app, [key, "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request(f"/api/v1/{key}", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check(f"get_{kind}_wireless", expected))
        assert len(mock.calls) == 8


@pytest.mark.parametrize("guest", [True, False])
def test_invalid_wireless_frames(guest: bool) -> None:

    parse = parse_guest if guest else parse_primary
    low = _wireless_frame(guest, "").encode()
    high = _wireless_frame(guest, "_an").encode()
    for bad in (
        low,
        high.replace(b"</html>", b""),
        high.replace(b"WPA-ENTER", b"UNKNOWN"),
        high.replace(b'value="enable"', b'value="invalid"').replace(b'value="disable"', b'value="invalid"'),
        _wireless_frame(not guest, "_an").encode(),
    ):
        with pytest.raises(RouterError, match=r"Invalid .* wireless display"):
            parse(low, bad)


_INTERNET_MENU = """<html><script>
/* var typestr = "pppoe"; */
var typestr = "dhcp"; var wantraffictype = "";
setupfile = "./BAS_ATM_ether.htm"+"&wan_index="+wan_index;
</script></html>"""


def _internet_page(**overrides: str) -> str:
    """Build a no-login Ethernet form with inactive values still populated."""
    groups = {
        "loginreq": ("yes", "no"),
        "WANAssign": ("Dynamic", "Fixed"),
        "DNSAssign": ("0", "1"),
        "MACAssign": ("0", "1", "2"),
    }
    fields = {
        "h_loginreq": "no",
        "h_WANAssign": "Dynamic",
        "h_DNSAssign": "0",
        "h_MACAssign": "0",
        "c4_WPethr": "192.0.2.10",
        "c4_WMask": "255.255.255.0",
        "c4_WGateway": "192.0.2.1",
        "c4_DAddr": "192.0.2.2",
        "c4_PDAddr": "192.0.2.3",
        "current_wan_mac": "private-canary",
    }
    fields.update(overrides)
    radios = "".join(
        f'<input type="radio" name="{name}" value="{value}">' for name, values in groups.items() for value in values
    )
    hidden = "".join(f'<input type="hidden" name="{name}" value="{value}">' for name, value in fields.items())
    return f"""<html><form>{radios}{hidden}
    <input type="text" name="system_name" value="private-canary">
    <input type="text" name="domain_name" value="">
    </form></html>"""


def test_internet_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    expected: dict[str, object] = {
        "login_required": False,
        "account_name_set": True,
        "domain_name_set": False,
        "address_mode": "dhcp",
        "static_address": None,
        "static_subnet_mask": None,
        "static_gateway": None,
        "dns_mode": "automatic",
        "manual_dns_servers": [],
        "mac_mode": "default",
    }
    with respx.mock() as mock:
        menu = mock.get("https://10.0.0.1/BAS_basic.htm&todo=cfg_init").respond(200, text=_INTERNET_MENU)
        display = mock.get("https://10.0.0.1/BAS_ATM_ether.htm&wan_index=null").respond(200, text=_internet_page())
        result = asyncio.run(_service().get_internet_settings())
        assert result.model_dump(mode="json") == expected
        cli = CliRunner().invoke(app, ["internet", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request("/api/v1/internet", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check("get_internet_settings", expected))
        assert menu.call_count == display.call_count == 4
        assert len(mock.calls) == 8


@pytest.mark.parametrize("mode", ["pppoe", "pptp", "bridge", "l2tp"])
def test_unsupported_internet_mode(mode: str) -> None:

    with respx.mock() as mock:
        mock.get("https://10.0.0.1/BAS_basic.htm&todo=cfg_init").respond(200, text=_INTERNET_MENU.replace("dhcp", mode))
        with pytest.raises(RouterError, match="Unsupported Internet"):
            asyncio.run(_service().get_internet_settings())
        assert len(mock.calls) == 1


def test_manual_internet_settings() -> None:

    profile = parse_internet(_internet_page(h_WANAssign="Fixed", h_DNSAssign="1", h_MACAssign="2").encode())
    assert profile.address_mode == "static"
    assert str(profile.static_address) == "192.0.2.10"
    assert str(profile.static_gateway) == "192.0.2.1"
    assert str(profile.static_subnet_mask) == "255.255.255.0"
    assert profile.mac_mode == "custom" and profile.mac_override_enabled
    assert profile.dns_mode == "manual"
    assert list(map(str, profile.manual_dns_servers)) == ["192.0.2.2", "192.0.2.3"]
    for blank in ("", "0.0.0.0"):
        dynamic = parse_internet(_internet_page(h_DNSAssign="1", h_MACAssign="1", c4_PDAddr=blank).encode())
        assert dynamic.mac_mode == "computer" and dynamic.static_address is None
        assert list(map(str, dynamic.manual_dns_servers)) == ["192.0.2.2"]


@pytest.mark.parametrize(
    "fields",
    [
        {"h_loginreq": "yes"},
        {"h_MACAssign": "3"},
        {"h_WANAssign": "unknown"},
        {"h_DNSAssign": "2"},
        {"h_DNSAssign": "1", "c4_DAddr": "0.0.0.0"},
        {"h_DNSAssign": "1", "c4_PDAddr": "private-canary"},
        {"h_WANAssign": "Fixed", "c4_WMask": "255.0.255.0"},
        {"h_WANAssign": "Fixed", "c4_WGateway": "private-canary"},
    ],
)
def test_invalid_internet_display(fields: dict[str, str]) -> None:

    with pytest.raises(RouterError, match=r"^Invalid Internet Setup display\.$"):
        parse_internet(_internet_page(**fields).encode())


def test_device_inventory_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every interface uses exactly one counted inventory, never detailed XML."""
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    payload = _BASIC.replace("1@", "2@") + "@2;192.0.2.2;;00:11:22:33:44:56;wired;;;Block"
    expected = {
        "devices": [
            {
                "ip": "192.0.2.1",
                "name": "private",
                "mac": "00:11:22:33:44:55",
                "connection": "wireless",
                "link_speed": 150,
                "signal": 0,
                "access": "Allow",
            },
            {
                "ip": "192.0.2.2",
                "name": "",
                "mac": "00:11:22:33:44:56",
                "connection": "wired",
                "link_speed": None,
                "signal": None,
                "access": "Block",
            },
        ]
    }
    actions: list[str] = []

    def reply(request: httpx.Request) -> httpx.Response:
        actions.append(request.headers["SOAPAction"].split("#")[-1])
        return _truncated(request, payload)

    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=reply)
        inventory = asyncio.run(_service().get_device_inventory())
        assert inventory.model_dump(mode="json") == expected
        cli = CliRunner().invoke(app, ["devices", "inventory", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request("/api/v1/devices/inventory", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check("get_device_inventory", expected))
        assert actions == ["SOAPLogin", "GetAttachDevice"] * 4


@pytest.mark.parametrize(
    "payload",
    [
        _BASIC.replace("1@1", "1@2"),
        _BASIC.replace("1@", "2@") + "@2" + _BASIC.split("@1")[1],
        _BASIC.replace("1@", "2@") + "@2;192.0.2.2;private;00:11:22:33:44:56;wired;150",
        _BASIC.replace(";0;", ";101;"),
        _BASIC + "</NewAttachDevice><NewAttachDevice>0",
        _BASIC + "<extra/>",
    ],
)
def test_inventory_rejects_partial_results(payload: str) -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        return _truncated(request, payload)

    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=reply)
        response = asyncio.run(_request("/api/v1/devices/inventory", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502
        assert "private" not in response.text and "192.0.2" not in response.text


def test_inventory_empty() -> None:

    assert parse_device_inventory("0").devices == ()


def test_reject_duplicate_link_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    fields = _FIELDS[Action.LINKS]
    monkeypatch.setitem(fields, "NewAttachDevice", fields["NewAttachDevice"].replace("<IP>", "<IP>private</IP><IP>"))
    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=_reply)
        response = asyncio.run(_request("/api/v1/links", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.status_code == 502 and "private" not in response.text


def test_wifi_preview_reads_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=secret-canary\n")
    actions: list[str] = []

    def reply(request: httpx.Request) -> httpx.Response:
        actions.append(request.headers["SOAPAction"].split("#")[-1])
        return _reply(request)

    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=reply)
        result = CliRunner().invoke(
            app,
            ["wifi-plan", "--radio-2-4", "off", "--radio-5", "off", "--rotate-password", "both"],
        )
        assert result.exit_code == 0, result.output
        assert actions == [
            a.value[1]
            for a in (
                Action.LOGIN,
                Action.RADIO_24,
                Action.GUEST_24,
                Action.RADIO_5,
                Action.GUEST_5,
                Action.SMART_CONNECT,
            )
        ]
    assert "private" not in result.output and "secret-canary" not in result.output
    plan = json.loads(result.output)
    for band in ("band_2_4", "band_5"):
        assert plan[band]["enabled"] and not plan[band]["proposed_enabled"]
        assert plan[band]["rotate_password"]
    assert any("wired management" in w for w in plan["warnings"])
    assert any("guest network" in w for w in plan["warnings"])


def test_wifi_preview_local() -> None:

    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=_reply)
        current: WirelessStatus = asyncio.run(_service().get_wireless_status())
    assert not plan_wifi(current, WifiRequest()).warnings
    plan = plan_wifi(
        current,
        WifiRequest(smart_connect=True, rotate_password="5", channel_5="Auto", channel_2_4=6),
    )
    assert plan.band_2_4.proposed_channel == 6 and plan.band_5.proposed_channel == "Auto"
    assert not plan.band_2_4.rotate_password and plan.band_5.rotate_password
    assert any("shared credentials" in w for w in plan.warnings)
    assert not current.smart_connect and current.band_2_4.channel == "Auto"
    with pytest.raises(ValidationError):
        WifiRequest.model_validate({"password": "forbidden"})


@pytest.mark.parametrize(
    "args",
    [["--channel-2-4", "153"], ["--channel-5", "6"], ["--channel-5", "-2"], ["--channel-5", "abc"]],
)
def test_wifi_preview_rejects_bad_channels(args: list[str]) -> None:
    with respx.mock() as mock:
        assert CliRunner().invoke(app, ["wifi-plan", *args]).exit_code == 2
        assert not mock.calls


def test_native_clients_reuse_one_session_per_context() -> None:
    """Blocking I/O works inside a running loop and never starts a nested event loop."""
    config = RouterConfig.model_validate({"address": "10.0.0.1", "username": "admin", "password": "synthetic"})
    actions: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        action = request.headers["SOAPAction"].split("#")[-1]
        actions.append(action)
        if action == "SOAPLogin":
            assert "cookie" not in request.headers
        else:
            assert request.headers["cookie"] == "sid=example"
        return _reply(request)

    async def run() -> None:
        client = NetgearClient(config)
        with client as router:
            info = router.system.get_info()
            devices = router.devices.list()
            wireless = router.management.get_wireless_status()
        with pytest.raises(RouterError, match="single-use"), client:
            pytest.fail("re-entered closed session")
        split = len(actions)
        other = AsyncNetgearClient(config)
        async with other as session:
            assert info == await session.system.get_info()
            assert devices == await session.devices.list()
            assert wireless == await session.management.get_wireless_status()
        with pytest.raises(RouterError, match="single-use"):
            async with other:
                pytest.fail("re-entered closed session")
        assert actions[:split] == actions[split:]
        assert actions.count("SOAPLogin") == 2

    with respx.mock() as mock:
        mock.post(_URL).mock(side_effect=respond)
        asyncio.run(run())


def test_sync_login_failure_closes_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []
    close = httpx.Client.close

    def observe(client: httpx.Client) -> None:
        close(client)
        closed.append(client.is_closed)

    monkeypatch.setattr(httpx.Client, "close", observe)
    with respx.mock() as mock:
        mock.post(_URL).respond(401)
        with pytest.raises(RouterError), NetgearClient("10.0.0.1", "admin", "synthetic"):
            pytest.fail("failed login entered session")
    assert closed == [True]


_PRESETS = """<html><script>
/* 0: TCP/UDP 1: TCP 2: UDP */
var proto_array = new Array("1", "0", "2");
var ex_sport_array = new Array("20", "5000", "53");
var ex_eport_array = new Array("21", "5000", "53");
var in_sport_array = new Array("30", "5001", "53");
var in_eport_array = new Array("31", "5001", "53");
</script><select name="svs_gm"><option value="Pair">Pair</option>
<option value="Both">Both</option><option value="Single">Single</option></select></html>"""


def test_forward_preset_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    with respx.mock as mock:
        route = mock.get("https://10.0.0.1/FW_forward.htm&todo=cfg_init").respond(200, text=_PRESETS)
        cli = CliRunner().invoke(app, ["forward-presets", "--json"])
        assert cli.exit_code == 0
        expected = json.loads(cli.output)
        assert [p["protocol"] for p in expected] == ["TCP", "TCP/UDP", "UDP"]
        assert expected[0] == {
            "service": "Pair",
            "protocol": "TCP",
            "external": {"start": 20, "end": 21},
            "internal": {"start": 30, "end": 31},
        }
        response = asyncio.run(
            _request("/api/v1/firewall/forward-presets", headers={"Authorization": f"Bearer {_TOKEN}"})
        )
        assert response.json() == expected and response.headers["cache-control"] == "no-store"
        asyncio.run(_mcp_check("list_forward_presets", expected))
        assert route.call_count == len(mock.calls) == 3


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"1", "0", "2"', '"1", "0"'),
        ('"1", "0", "2"', '"1", "3", "2"'),
        ('"20", "5000"', '"20", "65536"'),
        ('"21", "5000"', '"19", "5000"'),
        ('"30", "5001"', '"30", dynamic()'),
        ("var proto_array", 'var proto_array = new Array("1");\nvar proto_array'),
        ("1: TCP", "1: UDP"),
        ('value="Pair"', 'value="Other"'),
        ("Single", "Both"),
        ("</html>", ""),
    ],
)
def test_invalid_forward_presets(old: str, new: str) -> None:
    assert old in _PRESETS
    with pytest.raises(RouterError, match=r"^Invalid port forwarding presets"):
        parse_forward_presets(_PRESETS.replace(old, new).encode())


_ADVANCED_WIFI = (Path(__file__).parent / "fixtures/wireless-advanced.html").read_text()
_ADVANCED_URL = "https://10.0.0.1/WLG_dualband_adv.htm&todo=cfg_init"


@pytest.mark.parametrize("action", ["plan", "verify"])
def test_wifi_interface_parity(action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=private\n")
    request = WifiRequest(
        radio_2_4=False, radio_5=True, channel_2_4="Auto", channel_5=36, smart_connect=True, rotate_password="5"
    )
    args = [
        f"wifi-{action}",
        "--radio-2-4",
        "off",
        "--radio-5",
        "on",
        "--channel-2-4",
        "auto",
        "--channel-5",
        "36",
        "--smart-connect",
        "on",
        "--rotate-password",
        "5",
    ]
    service = _service()

    async def check(expected: object) -> None:
        app_api = create_api(service, SecretStr(_TOKEN))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_api), base_url="http://localhost") as client:
            route = f"/api/v1/wifi/{action}"
            assert (await client.post(route, json={})).status_code == 401
            client.headers["Authorization"] = f"Bearer {_TOKEN}"
            invalid = await client.post(route, json={"password": "private-canary"})
            assert invalid.status_code == 422 and "private" not in invalid.text
            response = await client.post(route, json=request.model_dump(mode="json"))
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            assert response.json() == expected
        async with create_connected_server_and_client_session(create_mcp(service)) as session:
            result = await session.call_tool(f"{action}_wifi", {"request": request.model_dump(mode="json")})
            assert not result.isError and result.structuredContent == expected

    with respx.mock as mock:
        soap = mock.post(_URL).mock(side_effect=_reply)
        if action == "verify":
            mock.get(_ADVANCED_URL).respond(200, text=_ADVANCED_WIFI)
            for band, suffix in [(2, ""), (5, "_an")]:
                mock.get(f"https://10.0.0.1/WLG_{band}g_wireless2.htm&todo=wifi_primary_init").respond(
                    200, text=_wireless_frame(False, suffix)
                )
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0 and "private" not in result.output
        expected = json.loads(result.output)
        asyncio.run(check(expected))
        assert soap.call_count == 18
        if action == "verify":
            assert len(mock.calls) == soap.call_count + 9
            assert expected["band_5"]["stored_channel"] == expected["band_5"]["soap_channel"] == 153
            assert expected["band_2_4"]["radio"] == "different"
            assert expected["band_2_4"]["channel"] == "matched"
            assert expected["band_2_4"]["schedule_enabled"] is True
            assert expected["band_5"]["radio"] == "matched"
            assert expected["band_5"]["channel"] == "different"
            assert expected["band_5"]["password_rotation"] == "unverified"
            assert expected["smart_connect"] == "different"


@pytest.mark.parametrize("preference", [None, True, False])
def test_wifi_verification_distinguishes_conflicting_observations(preference: bool | None) -> None:
    changed = _ADVANCED_WIFI.replace('name="h_enable_ap_an" value="enable"', 'name="h_enable_ap_an" value="disable"')
    with respx.mock as mock:
        mock.post(_URL).mock(side_effect=_reply)
        mock.get(_ADVANCED_URL).respond(200, text=changed)
        result = asyncio.run(_service().verify_wifi(WifiRequest(radio_5=preference)))
    assert result.band_5.radio == "inconsistent" and result.band_5.soap_enabled and not result.band_5.stored_enabled
    assert result.band_2_4.radio is result.band_2_4.channel is result.smart_connect is None
    assert any("disagree" in warning for warning in result.warnings)
    assert any("schedule" in warning for warning in result.warnings)
    assert "private" not in result.model_dump_json()


def test_disagreeing_channel_reads() -> None:
    with respx.mock as mock:
        mock.post(_URL).mock(side_effect=_reply)
        mock.get(_ADVANCED_URL).respond(200, text=_ADVANCED_WIFI)
        for band, suffix in ((2, ""), (5, "_an")):
            mock.get(f"https://10.0.0.1/WLG_{band}g_wireless2.htm&todo=wifi_primary_init").respond(
                200, text=_wireless_frame(False, suffix).replace('value="153"', 'value="149"')
            )
        result = asyncio.run(_service().verify_wifi(WifiRequest(channel_5=153)))
    assert result.band_5.channel == "inconsistent"
    assert result.band_5.soap_channel == 153 and result.band_5.stored_channel == 149
    assert result.band_2_4.channel is None
    assert any("channels disagree" in warning for warning in result.warnings)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('value="153"', 'value="6"'),
        ('value="153"', 'value="1.5"'),
        ('value="153"', 'value="153"><input type="hidden" name="h_w_channel_an" value="36"'),
        ("Up to 1300 Mbps", "private-canary"),
        ('name="w_channel_an"', 'name="missing"'),
    ],
)
def test_reject_malformed_primary_channel_or_mode(old: str, new: str) -> None:
    with pytest.raises(RouterError, match="Invalid primary") as error:
        parse_primary(_wireless_frame(False, "").encode(), _wireless_frame(False, "_an").replace(old, new).encode())
    assert "private-canary" not in str(error.value)


def test_local_password_preview() -> None:
    with respx.mock as mock:
        mock.post(_URL).mock(side_effect=_reply)
        current = asyncio.run(_service().get_wireless_status())
    low = _wireless_frame(False, "").replace('name="h_ssid_bc" value="disable"', 'name="h_ssid_bc" value="enable"')
    high = _wireless_frame(False, "_an").replace(
        'name="h_ssid_bc_an" value="disable"', 'name="h_ssid_bc_an" value="enable"'
    )
    primary = parse_primary(low.encode(), high.encode())
    with respx.mock as offline:
        for key in (" test ! ", "a" * 63, "AB12" * 16):
            plan = plan_password_rotation(current, primary, band="both", password=SecretStr(key))
            assert plan.band_2_4.rotate_password and plan.band_5.rotate_password
            assert key not in plan.model_dump_json() + repr(plan)
        for key in ("short", "bad\nprivate", "non-ascii-é", "Z" * 64, "0" * 65):
            with pytest.raises(ValueError, match="printable") as error:
                plan_password_rotation(current, primary, band="5", password=SecretStr(key))
            assert key not in str(error.value)
        candidate = SecretStr("synthetic-private")
        with pytest.raises(ValueError, match="Smart Connect"):
            plan_password_rotation(
                current.model_copy(update={"smart_connect": True}), primary, band="5", password=candidate
            )
        opened = parse_primary(
            low.encode(),
            high.replace(
                'name="h_security_type_an" value="WPA2-PSK"', 'name="h_security_type_an" value="Disable"'
            ).encode(),
        )
        with pytest.raises(ValueError, match="WPA2"):
            plan_password_rotation(current, opened, band="both", password=candidate)
        assert plan_password_rotation(current, opened, band="2.4", password=candidate).band_2_4.rotate_password
        stale = parse_primary(low.encode(), high.replace('value="153"', 'value="149"').encode())
        with pytest.raises(ValueError, match="Conflicting"):
            plan_password_rotation(current, stale, band="5", password=candidate)
        assert not offline.calls


def _dns_ethernet(manual: bool = False) -> str:
    """Synthetic Internet Setup with the full set of successful and disabled controls."""
    html = _internet_page(h_DNSAssign="1" if manual else "0", c4_DAddr="192.0.2.3", c4_PDAddr="192.0.2.4")
    html = html.replace(
        "<form>",
        """<form method="POST" action="setup.cgi?id=ExampleToken1234" onsubmit="buttonToDisabled(document.forms[0])">
    <input type="submit" name="Apply" onclick="return checkData()">
    <input type="button" name="Test"><input type="reset" name="Cancel">
    <input type="hidden" name="default_wan_mac" value="private-canary">
    <input type="hidden" name="computer_mac" value="private-other">
    <input type="hidden" name="todo" value="save"><input type="hidden" name="runtest" value="">
    <input type="hidden" name="this_file" value="BAS_ATM_ether.htm">
    <input type="hidden" name="next_file" value="BAS_basic.htm">
    <input type="hidden" name="SID" value="private-session"><input type="text" name="Spoofmac">""",
    )
    inputs = "".join(
        f'<input type="text" name="{prefix}{i}">'
        for prefix in ("WPethr", "WMask", "WGateway", "DAddr", "PDAddr")
        for i in range(1, 5)
    )
    return html.replace("</form>", inputs + "</form>")


def _dns_routes(mock: respx.MockRouter, *pages: str) -> None:
    mock.post(_URL).mock(side_effect=_reply)
    mock.get("https://10.0.0.1/BAS_basic.htm&todo=cfg_init").respond(200, text=_INTERNET_MENU)
    mock.get("https://10.0.0.1/BAS_ATM_ether.htm&wan_index=null").mock(
        side_effect=[httpx.Response(200, text=page) for page in pages]
    )
    mock.get("https://10.0.0.1/WLG_opmode_main.htm&todo=cfg_init").respond(
        200,
        text="""<html>
    <input name="h_operation_type" type="hidden" value="router">
    <input name="operation_type" type="radio" value="router">
    <input name="operation_type" type="radio" value="ap">
    <input name="operation_type" type="radio" value="bridge"></html>""",
    )
    mock.get("https://10.0.0.1/DNS_ddns.htm&todo=cfg_init").respond(
        200,
        text="""<html>
    <input type="checkbox" name="sysDNSActive"><input type="hidden" name="h_sysDNSActive" value="disable">
    <input type="hidden" name="h_sysDNSProviderlist" value="netgear">
    <select name="sysDNSProviderlist"><option value="netgear">NETGEAR</option>
    <option value="dyndns">DynDNS</option><option value="noipdns">No-IP</option></select>
    <input type="password" name="sysDNSPassword" value="private-credential"></html>""",
    )


def test_dns_interfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    with respx.mock as mock:
        _dns_routes(mock, *[_dns_ethernet()] * 4)
        status = asyncio.run(_service().get_dns_status())
        assert status.comparison == "automatic" and status.ddns.available_providers == ("netgear", "dyndns", "no_ip")
        assert "private-" not in status.model_dump_json()
        expected = status.model_dump(mode="json")
        cli = CliRunner().invoke(app, ["dns", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request("/api/v1/dns", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check("get_dns_status", expected))


_DNS_POST = "https://10.0.0.1/setup.cgi?id=ExampleToken1234"
_MANUAL = DnsRequest.model_validate({"mode": "manual", "servers": ["192.0.2.3", "192.0.2.4"]})


@pytest.mark.parametrize("manual", [True, False])
def test_dns_save(manual: bool) -> None:
    with respx.mock as mock:
        before = _dns_ethernet(not manual)
        _dns_routes(mock, before, before, before, _dns_ethernet(manual))
        post = mock.post(_DNS_POST).mock(side_effect=httpx.ReadTimeout)
        with NetgearClient("10.0.0.1", "admin", "test") as router:
            req = _MANUAL if manual else DnsRequest(mode="automatic")
            status = router.apply_dns(req, expected=router.get_dns_status(), confirm=True)
            assert status.comparison == ("matched" if manual else "automatic")
            assert status.internet.manual_dns_servers == req.servers
        assert post.call_count == 1
        sent = cast(Call, post.calls[0]).request
        fields = parse_qs(sent.content.decode(), keep_blank_values=True)
        assert fields["h_DNSAssign"] == fields["DNSAssign"] == ["1" if manual else "0"]
        assert fields["WANAssign"] == ["Dynamic"] and fields["MACAssign"] == ["0"]
        assert fields["system_name"] == ["private-canary"] and fields["SID"] == ["private-session"]
        assert fields["runtest"] == [""] and fields["todo"] == ["save"]
        assert len(fields) == (31 if manual else 23)
        if manual:
            assert fields["DAddr4"] == ["3"] and fields["PDAddr4"] == ["4"]
        else:
            assert "DAddr1" not in fields and "PDAddr1" not in fields


@pytest.mark.parametrize(
    "changed",
    [
        _dns_ethernet(True),
        _dns_ethernet().replace("setup.cgi", "https://example.org/setup.cgi"),
        _dns_ethernet().replace('name="runtest" value=""', 'name="runtest" value="1"'),
        _dns_ethernet().replace("</form>", '<input name="unknown"></form>'),
        _dns_ethernet().replace(
            'name="default_wan_mac" value="private-canary"', 'name="default_wan_mac" value="changed"'
        ),
    ],
)
def test_dns_fail_closed(changed: str) -> None:
    with respx.mock as mock:
        _dns_routes(mock, _dns_ethernet(), _dns_ethernet(), changed)
        with NetgearClient("10.0.0.1", "admin", "test") as router:
            expected = router.get_dns_status()
            with pytest.raises(RouterError, match="confirmation"):
                router.apply_dns(_MANUAL, expected=expected)
            with pytest.raises(RouterError, match="already"):
                router.apply_dns(DnsRequest(mode="automatic"), expected=expected, confirm=True)
            with pytest.raises(RouterError, match=r"form|changed"):
                router.apply_dns(_MANUAL, expected=expected, confirm=True)


@pytest.mark.parametrize("after", [_dns_ethernet(), _dns_ethernet(True).replace("192.0.2.4", "192.0.2.5"), "invalid"])
def test_dns_unknown_outcome_async(after: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _record_dns_delays(monkeypatch)

    async def run() -> None:
        async with AsyncNetgearClient("10.0.0.1", "admin", "test") as router:
            with pytest.raises(RouterError, match="Inspect the router"):
                await router.apply_dns(_MANUAL, expected=await router.get_dns_status(), confirm=True)

    with respx.mock as mock:
        _dns_routes(mock, _dns_ethernet(), _dns_ethernet(), _dns_ethernet(), after, after, after)
        post = mock.post(_DNS_POST).respond(302, headers={"Location": "https://example.org"})
        asyncio.run(run())
        assert post.call_count == 1


def test_dns_saved_but_inactive() -> None:
    manual = DnsRequest.model_validate({"mode": "manual", "servers": ["192.0.2.53"]})
    changed = _dns_ethernet(True).replace("192.0.2.3", "192.0.2.53").replace("192.0.2.4", "")
    with respx.mock as mock:
        _dns_routes(mock, _dns_ethernet(), _dns_ethernet(), _dns_ethernet(), changed)
        post = mock.post(_DNS_POST).respond(200)
        with (
            NetgearClient("10.0.0.1", "admin", "test") as router,
            pytest.raises(RouterError, match="active DNS readback"),
        ):
            router.apply_dns(manual, expected=router.get_dns_status(), confirm=True)
        assert post.call_count == 1
        sent = cast(Call, post.calls[0]).request
        fields = parse_qs(sent.content.decode(), keep_blank_values=True)
        assert fields["c4_DAddr"] == ["192.0.2.53"]
        assert fields["c4_PDAddr"] == fields["PDAddr4"] == [""]


def test_private_dhcp_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")
    event = "[DHCP IP: (192.0.2.1)] to MAC address 00:11:22:33:44:aa Friday, January 01,2027 01:03:05\n"
    text = _LOGS.replace(
        "</textarea>",
        event * 2 + event.replace("192.0.2.1", "999.1.1.1") + event.replace("January", "Invalid") + "</textarea>",
    )
    with respx.mock as mock:
        mock.get("https://10.0.0.1/FW_log.htm&todo=cfg_init").respond(200, text=text)
        service = _service()
        history = asyncio.run(service.get_dhcp_history())
        assert len(history.assignments) == 2 and history.unparsed == 3
        assert history.assignments[0].mac == "00:11:22:33:44:AA"
        assert "192.0.2." not in asyncio.run(service.list_logs()).model_dump_json()
        expected = history.model_dump(mode="json")
        cli = CliRunner().invoke(app, ["dhcp-history", "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == expected
        response = asyncio.run(_request("/api/v1/dhcp/history", headers={"Authorization": f"Bearer {_TOKEN}"}))
        assert response.json() == expected
        asyncio.run(_mcp_check("get_dhcp_history", expected))


def test_target_mcp_contract() -> None:
    target_names = {
        "network_topology",
        "router_info",
        "detect_double_nat",
        "list_connected_clients",
        "list_dhcp_leases",
        "list_dhcp_reservations",
        "get_dns_settings",
        "get_wifi_status",
        "get_firewall_rules",
        "check_wan_health",
        "plan_network_changes",
    }

    async def run() -> None:
        async with create_connected_server_and_client_session(create_mcp(_service(), target_only=True)) as session:
            tools = (await session.list_tools()).tools
            assert {tool.name for tool in tools} == target_names
            for tool in tools:
                assert tool.annotations and tool.annotations.readOnlyHint and not tool.annotations.destructiveHint
                assert tool.outputSchema
                assert tool.inputSchema.get("required", []) == (
                    ["request"] if tool.name == "plan_network_changes" else []
                )
            for name in (
                "apply_dhcp_reservation",
                "change_firewall_rules",
                "restore_router_config",
                "configure_ip_passthrough",
                "backup_router_config",
            ):
                assert (await session.call_tool(name, {})).isError
            assert (await session.call_tool("router_info", {})).structuredContent == _INFO
            assert (await session.call_tool("list_connected_clients", {})).structuredContent == {"result": _DEVICES}
            assert (await session.call_tool("get_wifi_status", {})).structuredContent == _EXPECTED["wireless"]
            dns = await session.call_tool("get_dns_settings", {})
            assert dns.structuredContent and dns.structuredContent["comparison"] == "automatic"
            preview = await session.call_tool(
                "plan_network_changes",
                {"request": {"reservation": {"name": "sample", "ip": "192.0.2.34", "mac": "02:00:00:00:00:34"}}},
            )
            assert preview.structuredContent and preview.structuredContent["reservation"] == "create"

    with respx.mock as mock:
        _dns_routes(mock, _dns_ethernet())
        mock.get("https://10.0.0.1/LAN_lan.htm&todo=cfg_init").respond(
            200, content=(Path(__file__).parent / "fixtures/lan.html").read_bytes()
        )
        asyncio.run(run())


def _record_dns_delays(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Observe backoff in both clients without delaying tests."""
    delays: list[int] = []

    async def pause(seconds: int) -> None:
        delays.append(seconds)

    monkeypatch.setattr("netgear._sync.sleep", delays.append)
    monkeypatch.setattr("netgear._async_client.sleep", pause)
    return delays


@pytest.mark.parametrize("use_async", [True, False])
@pytest.mark.parametrize("recovered", [True, False])
def test_dns_readback_reconnect(use_async: bool, recovered: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Transient failures allow bounded fresh reads and never a second save."""
    delays = _record_dns_delays(monkeypatch)

    async def run() -> None:
        async with AsyncNetgearClient("10.0.0.1", "admin", "test") as client:
            result = await client.apply_dns(_MANUAL, expected=await client.get_dns_status(), confirm=True)
            assert result.comparison == "matched"

    def apply() -> None:
        if use_async:
            asyncio.run(run())
        else:
            with NetgearClient("10.0.0.1", "admin", "test") as client:
                result = client.apply_dns(_MANUAL, expected=client.get_dns_status(), confirm=True)
                assert result.comparison == "matched"

    with respx.mock as mock:
        _dns_routes(
            mock,
            _dns_ethernet(),
            _dns_ethernet(),
            _dns_ethernet(),
            "unavailable",
            "unavailable",
            _dns_ethernet(True) if recovered else "unavailable",
        )
        post = mock.post(_DNS_POST).mock(side_effect=httpx.ReadTimeout)
        if recovered:
            apply()
        else:
            with pytest.raises(RouterError, match="Unknown DNS outcome"):
                apply()
        assert post.call_count == 1
        logins = [
            c for c in cast(list[Call], mock.calls) if c.request.headers.get("SOAPAction", "").endswith("#SOAPLogin")
        ]
        assert len(logins) == 3
        assert delays == [5, 10]


@pytest.mark.parametrize("transient", ["0", "invalid"])
def test_dns_transition_recovers_wan(monkeypatch: pytest.MonkeyPatch, transient: str) -> None:
    """A temporary WAN outage or invalid SOAP payload must not repeat the mutation."""
    delays = _record_dns_delays(monkeypatch)
    wan_calls = 0

    def wan_transition(request: httpx.Request) -> httpx.Response:
        nonlocal wan_calls
        result = _reply(request)
        if b"NewDNSEnabled" in result.content:
            wan_calls += 1
            if wan_calls == 3:
                return httpx.Response(
                    200, content=result.content.replace(b"<NewDNSEnabled>1", b"<NewDNSEnabled>" + transient.encode())
                )
        return result

    with respx.mock as mock:
        _dns_routes(mock, *([_dns_ethernet()] * 3), _dns_ethernet(True), _dns_ethernet(True))
        mock.post(_URL).mock(side_effect=wan_transition)
        post = mock.post(_DNS_POST).respond(200)
        with NetgearClient("10.0.0.1", "admin", "test") as client:
            result = client.apply_dns(_MANUAL, expected=client.get_dns_status(), confirm=True)
            assert result.comparison == "matched"
        assert wan_calls == 4 and delays == [5]
        assert post.call_count == 1
