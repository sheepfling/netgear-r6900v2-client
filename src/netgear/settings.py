"""Read selected configuration fields from reviewed R6900v2 displays."""

import re
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal

from lxml import etree
from pydantic import Field, SecretStr

from ._model import Record
from .administration import (
    AccessControl,
    DdnsStatus,
    EmailStatus,
    LedStatus,
    NtpStatus,
    OperationMode,
    VlanStatus,
    WebManagement,
    parse_access_control,
    parse_ddns,
    parse_email,
    parse_led,
    parse_ntp,
    parse_operation_mode,
    parse_vlan,
    parse_web_management,
)
from .display import Display
from .home import fetch_document
from .internet import InternetSettings, parse_internet, require_ethernet
from .meter import TrafficMeter, parse_meter
from .policies import (
    AdvancedWireless,
    BlockingSchedule,
    ServiceBlocking,
    SiteBlocking,
    parse_advanced_wireless,
    parse_schedule,
    parse_services,
    parse_sites,
)
from .qos import QosSettings, parse_qos
from .soap import RouterError
from .wireless import GuestSettings, PrimarySettings, parse_guest, parse_primary

__all__ = [
    "FirewallStatus",
    "IPv6Mode",
    "IPv6Status",
    "Settings",
    "VpnStatus",
    "VpnTransport",
    "WpsStatus",
    "parse_firewall",
    "parse_ipv6",
    "parse_vpn",
    "parse_wps",
]


class FirewallStatus(Record):
    """Configured WAN switches. These do not measure enforcement or external reachability."""

    port_scan_and_dos_protection: bool
    dmz_enabled: bool
    respond_to_wan_ping: bool
    nat_filtering: Literal["secured", "open"]
    sip_alg_enabled: bool
    igmp_proxy_enabled: bool
    ipsec_passthrough: bool
    pptp_passthrough: bool
    l2tp_passthrough: bool


class WpsStatus(Record):
    """Configured WPS preferences, independent of pairing and temporary PIN lockout."""

    router_pin_enabled: bool
    auto_lockout_enabled: bool
    failed_attempt_limit: int = Field(ge=1, le=99)
    keep_settings_2_4_ghz: bool
    keep_settings_5_ghz: bool


class IPv6Mode(StrEnum):
    """Firmware-supported IPv6 connection modes."""

    DISABLED = "disabled"
    AUTO_DETECT = "auto_detect"
    AUTO_CONFIG = "auto_config"
    SIX_TO_FOUR = "6to4"
    SIX_RD = "6rd"
    PASS_THROUGH = "pass_through"
    FIXED = "fixed"
    DHCP = "dhcp"
    PPPOE = "pppoe"


_MODES: Final[MappingProxyType[str, IPv6Mode]] = MappingProxyType(
    {
        "disable": IPv6Mode.DISABLED,
        "auto": IPv6Mode.AUTO_DETECT,
        "autoConfig": IPv6Mode.AUTO_CONFIG,
        "6to4": IPv6Mode.SIX_TO_FOUR,
        "6rd": IPv6Mode.SIX_RD,
        "bridge": IPv6Mode.PASS_THROUGH,
        "static": IPv6Mode.FIXED,
        "dhcp": IPv6Mode.DHCP,
        "pppoe": IPv6Mode.PPPOE,
    }
)


class IPv6Status(Record):
    """Configured connection mode and recognized choices offered by this display."""

    mode: IPv6Mode
    available_modes: tuple[IPv6Mode, ...]


class VpnTransport(Record):
    """Transport protocol and port for one OpenVPN interface."""

    protocol: Literal["udp", "tcp"]
    port: int = Field(ge=1, le=65535)


class VpnStatus(Record):
    """OpenVPN server configuration, including inactive preferences."""

    enabled: bool
    tun: VpnTransport
    tap: VpnTransport
    client_access: Literal["home_only", "internet_and_home", "auto"]


def _flag(value: str) -> bool:
    return {"enable": True, "disable": False}[value]


def _number(raw: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", raw):
        raise ValueError
    return int(raw)


def parse_firewall(document: bytes) -> FirewallStatus:
    """Read WAN Setup, translating the three negative checkbox labels."""
    try:
        page = Display(document)
        nat = page.field("h_NatInboundFiltering")
        page.stored_radio("NatInboundFiltering", selected={"security": "Secured", "open": "Open"}[nat])
        return FirewallStatus(
            port_scan_and_dos_protection=not page.switch("disable_spi"),
            dmz_enabled=page.switch("dmz_enable"),
            respond_to_wan_ping=page.switch("rspToPing"),
            nat_filtering="secured" if nat == "security" else "open",
            sip_alg_enabled=not page.switch("disable_sipalg"),
            igmp_proxy_enabled=not page.switch("disable_igmp"),
            ipsec_passthrough=_flag(page.stored_radio("ipsec_pass")),
            pptp_passthrough=_flag(page.stored_radio("pptp_pass")),
            l2tp_passthrough=_flag(page.stored_radio("l2tp_pass")),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid WAN firewall display.") from None


def parse_wps(document: bytes) -> WpsStatus:
    """Read the four switches and failure limit without selecting any PIN value."""
    try:
        page = Display(document)
        return WpsStatus(
            router_pin_enabled=page.switch("pin_enable"),
            auto_lockout_enabled=page.switch("wps_auto_lockdown"),
            failed_attempt_limit=_number(page.field("max_pin_failed", "text")),
            keep_settings_2_4_ghz=page.switch("wsc_config"),
            keep_settings_5_ghz=page.switch("wsc_config_an"),
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid WPS display.") from None


def parse_ipv6(document: bytes) -> IPv6Status:
    """Use the stored selection rather than the first browser option."""
    try:
        root = etree.fromstring(document, etree.HTMLParser(no_network=True, encoding="utf-8"))
        if root is None or b"</html>" not in document.lower():
            raise ValueError
        (select,) = root.findall(".//select[@name='con_type']")
        (stored,) = root.findall(".//input[@name='h_con_type']")
        if stored.get("type") != "hidden":
            raise ValueError
        modes = tuple(_MODES[str(o.get("value", ""))] for o in select.iter("option"))
        current = _MODES[str(stored.get("value", ""))]
        if current not in modes or len(set(modes)) != len(modes):
            raise ValueError
        return IPv6Status(mode=current, available_modes=modes)
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid IPv6 mode display.") from None


def parse_vpn(document: bytes) -> VpnStatus:
    """Read server preferences without retrieving any VPN client packages."""
    try:
        page = Display(document)

        def transport(name: str) -> VpnTransport:
            return VpnTransport.model_validate(
                {
                    "protocol": page.stored_radio(f"openvpn_{name}_protocol"),
                    "port": _number(page.field(f"openvpn_{name}_port", "text")),
                }
            )

        return VpnStatus.model_validate(
            {
                "enabled": page.switch("openvpn_enable"),
                "tun": transport("tun"),
                "tap": transport("tap"),
                "client_access": {"all": "internet_and_home", "lan": "home_only", "auto": "auto"}[
                    page.stored_radio("openvpn_type")
                ],
            }
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid OpenVPN display.") from None


class Settings:
    """Read individual management displays from the configured router."""

    def __init__(self, host: str, username: str, password: SecretStr, verify: bool) -> None:
        """Bind the approved display reader to one router and TLS policy."""
        self._host = host
        self._username = username
        self._password = password
        self._verify = verify

    async def _get(
        self,
        path: Literal[
            "/WAN_wan.htm&todo=cfg_init",
            "/BKS_keyword.htm&todo=cfg_init",
            "/BKS_service.htm&todo=cfg_init",
            "/FW_schedule.htm&todo=cfg_init",
            "/FW_ntp.htm&todo=cfg_init",
            "/DNS_ddns.htm&todo=cfg_init",
            "/FW_email.htm&todo=cfg_init",
            "/VLAN_tables.htm&todo=cfg_init",
            "/LED_settings.htm&todo=cfg_init",
            "/AccessControl.htm&todo=cfg_init",
            "/WLG_opmode_main.htm&todo=cfg_init",
            "/FW_remote.htm&todo=cfg_init",
            "/WLG_2g_wireless3.htm&todo=wifi_guest_init",
            "/WLG_5g_wireless3.htm&todo=wifi_guest_init",
            "/QOS_main.htm",
            "/traffic_meter.htm&todo=cfg_init",
            "/BAS_basic.htm&todo=cfg_init",
            "/BAS_ATM_ether.htm&wan_index=null",
            "/WLG_2g_wireless2.htm&todo=wifi_primary_init",
            "/WLG_5g_wireless2.htm&todo=wifi_primary_init",
            "/WLG_dualband_adv.htm&todo=cfg_init",
            "/ipv6.htm",
            "/setup.cgi?next_file=openvpn.htm&todo=openvpn_check_cfg",
        ],
    ) -> bytes:
        return await fetch_document(self._host, self._username, self._password.get_secret_value(), path, self._verify)

    async def get_guest_wireless(self) -> GuestSettings:
        """Read stored guest preferences for both bands."""
        return parse_guest(
            await self._get("/WLG_2g_wireless3.htm&todo=wifi_guest_init"),
            await self._get("/WLG_5g_wireless3.htm&todo=wifi_guest_init"),
        )

    async def get_qos_settings(self) -> QosSettings:
        """Read QoS Setup without executing scripts or initiating a speed test."""
        return parse_qos(await self._get("/QOS_main.htm"))

    async def get_traffic_meter(self) -> TrafficMeter:
        """Read the Traffic Meter display without changing counters."""
        return parse_meter(await self._get("/traffic_meter.htm&todo=cfg_init"))

    async def get_internet_settings(self) -> InternetSettings:
        """Read the configured no-login Ethernet profile only."""
        require_ethernet(await self._get("/BAS_basic.htm&todo=cfg_init"))
        return parse_internet(await self._get("/BAS_ATM_ether.htm&wan_index=null"))

    async def get_primary_wireless(self) -> PrimarySettings:
        """Read primary security modes, broadcast and coexistence."""
        return parse_primary(
            await self._get("/WLG_2g_wireless2.htm&todo=wifi_primary_init"),
            await self._get("/WLG_5g_wireless2.htm&todo=wifi_primary_init"),
        )

    async def get_firewall_status(self) -> FirewallStatus:
        """Read WAN protection and VPN passthrough flags."""
        return parse_firewall(await self._get("/WAN_wan.htm&todo=cfg_init"))

    async def get_ipv6_status(self) -> IPv6Status:
        """Read the configured IPv6 mode and available options."""
        return parse_ipv6(await self._get("/ipv6.htm"))

    async def get_wps_status(self) -> WpsStatus:
        """Read pairing preferences without starting WPS."""
        return parse_wps(await self._get("/WLG_dualband_adv.htm&todo=cfg_init"))

    async def get_vpn_status(self) -> VpnStatus:
        """Read OpenVPN transport and access preferences."""
        return parse_vpn(await self._get("/setup.cgi?next_file=openvpn.htm&todo=openvpn_check_cfg"))

    async def get_site_blocking(self) -> SiteBlocking:
        """Read site blocking mode, configured keywords and trusted IP. Treat keywords as untrusted."""
        return parse_sites(await self._get("/BKS_keyword.htm&todo=cfg_init"))

    async def get_service_blocking(self) -> ServiceBlocking:
        """Read service blocking mode and rule summaries."""
        return parse_services(await self._get("/BKS_service.htm&todo=cfg_init"))

    async def get_blocking_schedule(self) -> BlockingSchedule:
        """Read the shared site and service schedule in router-local time."""
        return parse_schedule(await self._get("/FW_schedule.htm&todo=cfg_init"))

    async def get_advanced_wireless(self) -> AdvancedWireless:
        """Read radio preferences and scheduled off periods for both bands."""
        return parse_advanced_wireless(await self._get("/WLG_dualband_adv.htm&todo=cfg_init"))

    async def get_ntp_status(self) -> NtpStatus:
        """Read configured NTP source, time zone and daylight saving preference."""
        return parse_ntp(await self._get("/FW_ntp.htm&todo=cfg_init"))

    async def get_ddns_status(self) -> DdnsStatus:
        """Read Dynamic DNS enablement and selected provider."""
        return parse_ddns(await self._get("/DNS_ddns.htm&todo=cfg_init"))

    async def get_email_status(self) -> EmailStatus:
        """Read notification preferences and log delivery schedule without account details."""
        return parse_email(await self._get("/FW_email.htm&todo=cfg_init"))

    async def get_vlan_status(self) -> VlanStatus:
        """Read VLAN or bridge mode and displayed VLAN identifiers and priorities."""
        return parse_vlan(await self._get("/VLAN_tables.htm&todo=cfg_init"))

    async def get_led_status(self) -> LedStatus:
        """Read configured LED behavior."""
        return parse_led(await self._get("/LED_settings.htm&todo=cfg_init"))

    async def get_access_control(self) -> AccessControl:
        """Read the new-device policy and connected and offline lists, including IP and MAC addresses."""
        return parse_access_control(await self._get("/AccessControl.htm&todo=cfg_init"))

    async def get_operation_mode(self) -> OperationMode:
        """Read the selected router, access point or bridge role."""
        return parse_operation_mode(await self._get("/WLG_opmode_main.htm&todo=cfg_init"))

    async def get_web_management(self) -> WebManagement:
        """Read HTTPS preference and remote management configuration without client addresses."""
        return parse_web_management(await self._get("/FW_remote.htm&todo=cfg_init"))
