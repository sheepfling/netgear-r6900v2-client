"""Cross-interface contracts for the read-only settings displays."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import SecretStr
from typer.testing import CliRunner

from netgear import AsyncNetgearClient, RouterService
from netgear.administration import parse_access_control, parse_email, parse_operation_mode, parse_web_management
from netgear.api import create_api
from netgear.cli import app
from netgear.mcp import create_mcp
from netgear.policies import parse_schedule, parse_services, parse_sites
from netgear.settings import parse_firewall, parse_ipv6, parse_vpn, parse_wps

_TOKEN = "test-secret-" * 4
_PATHS = {
    "firewall": "WAN_wan.htm&todo=cfg_init",
    "ipv6": "ipv6.htm",
    "vpn": "setup.cgi?next_file=openvpn.htm&todo=openvpn_check_cfg",
    "wps": "WLG_dualband_adv.htm&todo=cfg_init",
}


def _control(name: str, value: str, kind: str = "hidden") -> str:
    return f'<input type="{kind}" name="{name}" value="{value}">'


def _switch(name: str, value: str) -> str:
    return _control(name, "1", "checkbox") + _control("h_" + name, value)


def _radio(name: str, value: str, options: tuple[str, ...] = ("enable", "disable")) -> str:
    return _control("h_" + name, value) + "".join(_control(name, option, "radio") for option in options)


def _page(content: str) -> str:
    return (
        "<html><form>"
        + content
        + _control("SID", "private-session")
        + _control("pin", "private-pin")
        + _control("pppoe_passwd", "private-password", "password")
        + "</form></html>"
    )


_PAGES = {
    "firewall": _page(
        _switch("disable_spi", "disable")
        + _switch("dmz_enable", "disable")
        + _switch("rspToPing", "enable")
        + _switch("disable_sipalg", "enable")
        + _switch("disable_igmp", "disable")
        + _radio("NatInboundFiltering", "security", ("Secured", "Open"))
        + _radio("ipsec_pass", "disable")
        + _radio("pptp_pass", "enable")
        + _radio("l2tp_pass", "disable")
    ),
    "wps": _page(
        _switch("pin_enable", "disable")
        + _switch("wps_auto_lockdown", "enable")
        + _switch("wsc_config", "disable")
        + _switch("wsc_config_an", "enable")
        + _control("max_pin_failed", "3", "text")
    ),
    "vpn": _page(
        _switch("openvpn_enable", "enable")
        + _radio("openvpn_tun_protocol", "tcp", ("udp", "tcp"))
        + _radio("openvpn_tap_protocol", "udp", ("udp", "tcp"))
        + _control("openvpn_tun_port", "1234", "text")
        + _control("openvpn_tap_port", "4321", "text")
        + _radio("openvpn_type", "lan", ("all", "lan", "auto"))
    ),
    "ipv6": _page(
        '<select name="con_type"><option value="disable">Disabled</option>'
        '<option value="autoConfig">Auto Config</option><option value="auto">Auto Detect</option></select>'
        + _control("h_con_type", "autoConfig")
    ),
}
_EXPECTED: dict[str, object] = {
    "firewall": {
        "port_scan_and_dos_protection": True,
        "dmz_enabled": False,
        "respond_to_wan_ping": True,
        "nat_filtering": "secured",
        "sip_alg_enabled": False,
        "igmp_proxy_enabled": True,
        "ipsec_passthrough": False,
        "pptp_passthrough": True,
        "l2tp_passthrough": False,
    },
    "wps": {
        "router_pin_enabled": False,
        "auto_lockout_enabled": True,
        "failed_attempt_limit": 3,
        "keep_settings_2_4_ghz": False,
        "keep_settings_5_ghz": True,
    },
    "ipv6": {"mode": "auto_config", "available_modes": ["disabled", "auto_config", "auto_detect"]},
    "vpn": {
        "enabled": True,
        "tun": {"protocol": "tcp", "port": 1234},
        "tap": {"protocol": "udp", "port": 4321},
        "client_access": "home_only",
    },
}


_POLICY_TOOLS = {
    "site-blocking": "get_site_blocking",
    "service-blocking": "get_service_blocking",
    "blocking-schedule": "get_blocking_schedule",
    "wireless-advanced": "get_advanced_wireless",
}
_PATHS.update(
    {
        "site-blocking": "BKS_keyword.htm&todo=cfg_init",
        "service-blocking": "BKS_service.htm&todo=cfg_init",
        "blocking-schedule": "FW_schedule.htm&todo=cfg_init",
        "wireless-advanced": "WLG_dualband_adv.htm&todo=cfg_init",
    }
)


def _choice(name: str, value: str, label: str) -> str:
    return f'<select name="{name}"><option value="{value}">{label}</option></select>' + _control("h_" + name, value)


def _table(header: str, row: str, identifier: str = "") -> str:
    def cells(values: str) -> str:
        return "<tr>" + "".join(f"<td>{v}</td>" for v in values.split("|")) + "</tr>"

    return f'<table id="{identifier}">' + cells(header) + (cells(row) if row else "") + "</table>"


_MODES = ("never", "perschedule", "always")
_PAGES.update(
    {
        "site-blocking": _page(
            _radio("skeyword", "perschedule", _MODES)
            + _switch("trustipenble", "enable")
            + _control("c4_cfTrusted_IPAddress", "192.0.2.10")
            + _control("h_KeyWordList", "example")
            + '<select name="cfKeyWord_DomainList"><option value="0">example</option></select>'
        ),
        "service-blocking": _page(
            _radio("skeyword", "always", _MODES) + _table("|#|Service Type|Port|IP Address", "|1|UDP|1000-1002|All")
        ),
        "blocking-schedule": _page(
            _switch("checkboxNameAll", "disable")
            + "".join(
                _switch("checkboxName" + day, "enable" if day in ("Fri", "Sat") else "disable")
                for day in ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
            )
            + _switch("checkboxNamehours", "disable")
            + _switch("adjust", "disable")
            + _choice("time_zone", "0", "UTC")
            + _control("starthour", "22", "text")
            + _control("startminute", "30", "text")
            + _control("endhour", "6", "text")
            + _control("endminute", "00", "text")
        ),
        "wireless-advanced": (Path(__file__).parent / "fixtures/wireless-advanced.html").read_text(),
    }
)
_BAND = {
    "enabled": True,
    "fragmentation_threshold": 2346,
    "rts_threshold": 2347,
    "transmit_power_percent": 75,
}
_EXPECTED.update(
    {
        "site-blocking": {"mode": "scheduled", "trusted_ip": "192.0.2.10", "keywords": ["example"]},
        "service-blocking": {
            "mode": "always",
            "rules": [{"service_type": "UDP", "port": "1000-1002", "ip_scope": "All"}],
        },
        "blocking-schedule": {
            "days": ["friday", "saturday"],
            "all_day": False,
            "start_minute": 1350,
            "end_minute": 360,
            "time_zone_label": "UTC",
            "adjust_for_daylight_saving": False,
        },
        "wireless-advanced": {
            "band_2_4": {
                **_BAND,
                "preamble": "long",
                "schedule_enabled": True,
                "off_periods": [{"start": "22:00", "end": "06:00", "recurrence": "Every day"}],
            },
            "band_5": {**_BAND, "preamble": None, "schedule_enabled": False, "off_periods": []},
            "implicit_beamforming": True,
            "mu_mimo": False,
            "airtime_fairness": True,
        },
    }
)


_PATHS.update(
    {
        key: f"{name}.htm&todo=cfg_init"
        for key, name in {
            "ntp": "FW_ntp",
            "ddns": "DNS_ddns",
            "email": "FW_email",
            "vlan": "VLAN_tables",
            "led": "LED_settings",
            "access-control": "AccessControl",
        }.items()
    }
)
_POLICY_TOOLS["access-control"] = "get_access_control"


def _access_table(selector: str, row: str) -> str:
    header = (
        "|Status|Device Name|IP Address|MAC Address|Connection Type"
        if selector == "all_sel"
        else "|Device Name|MAC Address|Connection Type"
    )
    return _table(_control(selector, "", "checkbox") + header, row)


_PAGES.update(
    {
        "ntp": _page(
            _radio("use_ntpserver", "other", ("netgear", "other"))
            + _control("ntp_server", "private.example", "text")
            + _choice("time_zone", "0", "UTC")
            + _switch("adjust", "disable")
        ),
        "ddns": _page(
            _switch("sysDNSActive", "enable")
            + _choice("sysDNSProviderlist", "noipdns", "www.No-IP.com")
            + _control("sysDNSHost", "private.example", "text")
            + _control("sysDNSUser", "private-user", "text")
            + _control("sysDNSPassword", "private-password", "password")
        ),
        "email": _page(
            _switch("email_notify", "enable")
            + _switch("smtp_ssl", "enable")
            + _switch("smtp_auth", "enable")
            + _switch("gd_mail_notify", "disable")
            + _switch("block_site", "enable")
            + _choice("cfAlert_Select", "4", "Weekly")
            + _choice("cfAlert_Day", "1", "Monday")
            + _choice("cfAlert_Hour", "12", "12:00")
            + _radio("cfAlert_am", "pm", ("am", "pm"))
            + _control("auth_pwd", "private-password", "password")
            + _control("email_addr", "private@example.invalid", "text")
        ),
        "vlan": _page(
            _switch("vlan_bridge_enable", "disable")
            + _radio("vlan_enable", "enable")
            + _table(
                "|Enable|Name|VLAN ID|Priority|Wired Ports|Wireless",
                "||private-name|101|7|LAN 1|private-network",
            )
        ),
        "led": _page(_radio("led_ctrl", "off", ("blink", "noblink", "off"))),
        "access-control": _page(
            _switch("acswitch", "disable")
            + _radio("acmode", "BlockNew", ("AllowNew", "BlockNew"))
            + _access_table(
                "all_sel",
                "|Allowed|private-device|192.0.2.1|00:11:22:33:44:01|Wireless(private-network)",
            )
            + _access_table("all_sel_block", "|private-blocked|00:11:22:33:44:02|Wired")
            + _access_table("all_sel_allow", "|private-allowed|00:11:22:33:44:03|Unknown")
        ),
    }
)
_EXPECTED.update(
    {
        "ntp": {
            "server_source": "custom",
            "time_zone_label": "UTC",
            "adjust_for_daylight_saving": False,
        },
        "ddns": {"enabled": True, "provider": "no_ip", "available_providers": ["no_ip"]},
        "email": {
            "enabled": True,
            "smtp_ssl": True,
            "smtp_authentication": True,
            "immediate_alerts": True,
            "download_notifications": False,
            "log_frequency": "weekly",
            "weekday": "monday",
            "local_hour": 12,
        },
        "vlan": {
            "enabled": False,
            "mode": "tagged",
            "displayed_groups": [{"vlan_id": 101, "priority": 7}],
        },
        "led": {"mode": "power_only"},
        "access-control": {
            "enabled": False,
            "new_devices": "block",
            "connected": [
                {
                    "mac": "00:11:22:33:44:01",
                    "connection": "wireless",
                    "ip": "192.0.2.1",
                    "status": "allowed",
                }
            ],
            "offline_allowed": [{"mac": "00:11:22:33:44:03", "connection": "unknown"}],
            "offline_blocked": [{"mac": "00:11:22:33:44:02", "connection": "wired"}],
        },
    }
)


_PATHS.update(
    {
        "operation-mode": "WLG_opmode_main.htm&todo=cfg_init",
        "web-management": "FW_remote.htm&todo=cfg_init",
    }
)
_POLICY_TOOLS.update({"operation-mode": "get_operation_mode", "web-management": "get_web_management"})
_PAGES.update(
    {
        "operation-mode": _page(_radio("operation_type", "ap", ("router", "ap", "bridge"))),
        "web-management": _page(
            _switch("local_mg_enable", "enable")
            + _switch("remote_mg_enable", "enable")
            + _radio("rm_access", "ip_range", ("ip_single", "ip_range", "all"))
            + _control("http_rmport", "8443", "text")
            + _control("c4_start_ip_", "192.0.2.12")
            + _control("c4_fin_ip_", "192.0.2.33")
        ),
    }
)
_EXPECTED.update(
    {
        "operation-mode": {"mode": "access_point"},
        "web-management": {
            "require_https": True,
            "remote_enabled": True,
            "remote_scope": "address_range",
            "remote_port": 8443,
        },
    }
)


async def _api(key: str, *, check_mcp: bool) -> httpx.Response:
    service = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", "test"))
    transport = httpx.ASGITransport(app=create_api(service, SecretStr(_TOKEN)))
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        response = await client.get(f"/api/v1/{key}", headers={"Authorization": f"Bearer {_TOKEN}"})
    if check_mcp:
        async with create_connected_server_and_client_session(create_mcp(service)) as session:
            result = await session.call_tool(_POLICY_TOOLS.get(key, f"get_{key}_status"), {})
            assert not result.isError and result.structuredContent == _EXPECTED[key]
    return response


@pytest.fixture
def local_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=test\n")


@pytest.mark.usefixtures("local_env")
@pytest.mark.parametrize("key", list(_PATHS))
def test_display_parity(key: str) -> None:
    """Require the same projection and one reviewed read per client."""
    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/" + _PATHS[key]).respond(200, text=_PAGES[key])
        cli = CliRunner().invoke(app, [key, "--json"])
        assert cli.exit_code == 0 and json.loads(cli.output) == _EXPECTED[key]
        response = asyncio.run(_api(key, check_mcp=True))
        assert response.json() == _EXPECTED[key] and response.headers["cache-control"] == "no-store"
        assert route.call_count == len(mock.calls) == 3


@pytest.mark.usefixtures("local_env")
@pytest.mark.parametrize(
    ("key", "old", "new"),
    [
        ("operation-mode", "bridge", "other"),
        ("operation-mode", "h_operation_type", "missing"),
        ("web-management", "8443", "0"),
        ("web-management", "8443", "65536"),
        ("web-management", "ip_range", "other"),
        ("web-management", "h_local_mg_enable", "missing"),
        ("email", "h_smtp_auth", "missing"),
        ("email", 'value="12"', 'value="13"'),
        ("email", 'value="4"', 'value="9"'),
        ("ddns", "noipdns", "private"),
        ("ntp", "h_time_zone", "missing"),
        ("vlan", "<td>101</td>", "<td>4095</td>"),
        ("vlan", "<td>7</td>", "<td>8</td>"),
        ("led", "noblink", "other"),
        ("access-control", "all_sel_allow", "all_sel_block"),
        ("access-control", "192.0.2.1", "private"),
        ("access-control", "00:11:22:33:44:03", "private"),
        ("site-blocking", "192.0.2.10", "private"),
        ("site-blocking", '<option value="0">example</option>', ""),
        ("site-blocking", "perschedule", "unknown"),
        ("service-blocking", "<td>UDP</td>", ""),
        ("service-blocking", "Service Type", "other"),
        ("blocking-schedule", "22", "24"),
        ("blocking-schedule", "30", "60"),
        ("blocking-schedule", "h_checkboxNameSat", "missing"),
        ("wireless-advanced", "2346", "2347"),
        ("wireless-advanced", "WirelessOnOff5G", "missing"),
        ("wireless-advanced", "<td>Every day</td>", ""),
        ("firewall", "security", "private"),
        ("firewall", "h_disable_spi", "missing"),
        ("firewall", "h_pptp_pass", "h_ipsec_pass"),
        ("wps", 'value="3"', 'value="0"'),
        ("wps", "h_pin_enable", "missing"),
        ("wps", "</html>", ""),
        ("vpn", "1234", "65536"),
        ("vpn", "4321", "0"),
        ("vpn", "h_openvpn_type", "missing"),
        ("vpn", "tcp", "private"),
        ("ipv6", "autoConfig", "private"),
        ("ipv6", '<option value="autoConfig">Auto Config</option>', ""),
        ("ipv6", "h_con_type", "missing"),
    ],
)
def test_invalid_display(key: str, old: str, new: str) -> None:
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/" + _PATHS[key]).respond(200, text=_PAGES[key].replace(old, new))
        cli = CliRunner().invoke(app, [key, "--json"])
        assert cli.exit_code == 1 and "private" not in cli.output
        response = asyncio.run(_api(key, check_mcp=False))
        assert response.status_code == 502 and "private" not in response.text


def test_alternate_states() -> None:
    assert parse_firewall(_PAGES["firewall"].replace("security", "open").encode()).nat_filtering == "open"
    assert parse_wps(_PAGES["wps"].replace("disable", "enable").encode()).router_pin_enabled
    assert not parse_vpn(_PAGES["vpn"].replace('value="enable"', 'value="disable"').encode()).enabled
    assert (
        parse_ipv6(
            _PAGES["ipv6"].replace(_control("h_con_type", "autoConfig"), _control("h_con_type", "disable")).encode()
        ).mode
        == "disabled"
    )


def test_empty_and_disabled_policies() -> None:

    page = (
        _PAGES["site-blocking"]
        .replace('value="enable"', 'value="disable"')
        .replace("192.0.2.10", "private")
        .replace('<option value="0">example</option>', "")
        .replace('value="example"', 'value=""')
    )
    status = parse_sites(page.encode())
    assert status.trusted_ip is None and status.keywords == ()
    assert (
        parse_services(
            _page(_radio("skeyword", "never", _MODES) + _table("|#|Service Type|Port|IP Address", "")).encode()
        ).rules
        == ()
    )
    all_day = _page(
        _switch("checkboxNameAll", "enable")
        + _switch("checkboxNamehours", "enable")
        + _switch("adjust", "enable")
        + _choice("time_zone", "0", "UTC")
    )
    schedule = parse_schedule(all_day.encode())
    assert len(schedule.days) == 7 and schedule.all_day
    assert schedule.start_minute == 0 and schedule.end_minute == 1440


def test_email_schedule_variants() -> None:

    daily = (
        _PAGES["email"]
        .replace('value="4"', 'value="3"')
        .replace('name="h_cfAlert_am" value="pm"', 'name="h_cfAlert_am" value="am"')
    )
    assert parse_email(daily.encode()).local_hour == 0
    assert parse_email(daily.encode()).weekday is None
    full = parse_email(daily.replace('value="3"', 'value="1"').encode())
    assert full.log_frequency == "when_full" and full.local_hour is None and full.weekday is None


def test_empty_offline_lists() -> None:

    blank = "".join(
        _access_table(name, "").replace("</table>", "<tr> </tr></table>") for name in ("all_sel_allow", "all_sel_block")
    )
    page = _page(
        _switch("acswitch", "enable")
        + _radio("acmode", "AllowNew", ("AllowNew", "BlockNew"))
        + _access_table("all_sel", "")
        + blank
    )
    result = parse_access_control(page.encode())
    assert result.enabled and result.new_devices == "allow"
    assert result.connected == result.offline_allowed == result.offline_blocked == ()


@pytest.mark.parametrize(("choice", "expected"), [("ap", "access_point"), ("bridge", "bridge"), ("router", "router")])
def test_router_roles(choice: str, expected: str) -> None:

    page = _page(_radio("operation_type", choice, ("router", "ap", "bridge")))
    assert parse_operation_mode(page.encode()).mode == expected


def test_inactive_remote_scope() -> None:

    page = _page(
        _switch("local_mg_enable", "disable")
        + _switch("remote_mg_enable", "disable")
        + _radio("rm_access", "all", ("ip_single", "ip_range", "all"))
        + _control("http_rmport", "8443", "text")
    )
    result = parse_web_management(page.encode())
    assert not result.remote_enabled and not result.require_https
    assert result.remote_scope == "everyone"
