"""Shared application operations for one configured router."""

from asyncio import Lock
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from contextlib import aclosing, asynccontextmanager
from pathlib import Path

from pydantic import Field, NonNegativeInt

from ._async_client import AsyncNetgearClient, RouterInfo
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
)
from .assignments import DhcpLeaseReport
from .backup import BackupReceipt
from .dhcp import DhcpReservation, DhcpSettings
from .dns import DnsStatus
from .firewall import ForwardPreset, PortForward, TriggerStatus, UpnpStatus
from .internet import InternetSettings
from .inventory import Device, DeviceInventory
from .lease import WanLease
from .management import (
    AccessStatus,
    FilterStatus,
    LanStatus,
    LimitStatus,
    LinksStatus,
    ParentalControls,
    QosStatus,
    Resources,
    TrafficStatus,
    WanStatus,
    WirelessStatus,
)
from .meter import TrafficMeter
from .monitoring import DhcpHistory, LogCategories, LogEntries, Statistics
from .network_plan import NetworkPlan, NetworkRequest, NetworkVerification
from .network_plan import verify_network as compare_network
from .overview import DoubleNatAssessment, FirewallRules, NetworkTopology, WanHealth
from .policies import AdvancedWireless, BlockingSchedule, ServiceBlocking, SiteBlocking
from .qos import QosSettings
from .routing import StaticRoute
from .settings import FirewallStatus, IPv6Status, VpnStatus, WpsStatus
from .storage import ReadyShareStatus, read_readyshare
from .wifi_plan import WifiPlan, WifiRequest, WifiVerification
from .wifi_plan import plan_wifi as preview_wifi
from .wifi_plan import verify_wifi as compare_wifi
from .wireless import GuestSettings, PrimarySettings

__all__ = ["RouterService", "Status", "read_operations"]


class Status(Record):
    """Small status summary without device identifiers."""

    router: RouterInfo = Field(description="Router model and firmware version.")
    attached_devices: NonNegativeInt = Field(description="Number of attached devices.")


class RouterService:
    """Serialize access to the configured router within one application instance."""

    def __init__(self, client_factory: Callable[[], AsyncNetgearClient]) -> None:
        """Accept a factory that creates a fresh single-use SDK session per operation."""
        self._client_factory = client_factory
        self._lock = Lock()

    @asynccontextmanager
    async def _session(self) -> AsyncGenerator[AsyncNetgearClient]:
        """Yield one authenticated session and close it before admitting the next call."""
        async with self._lock, self._client_factory() as router:
            yield router

    async def backup_router_config(self, destination: Path) -> BackupReceipt:
        """Serialize the operator-authorized download with other router work."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.backup_router_config(destination)

    async def get_system_info(self) -> RouterInfo:
        """Read the configured router's model and firmware version."""
        async with self._session() as router:
            return await router.system.get_info()

    async def get_device_inventory(self) -> DeviceInventory:
        """Read attached devices with link metrics in one snapshot. Names are untrusted."""
        async with self._session() as router:
            return await router.devices.inventory()

    async def list_devices(self) -> list[Device]:
        """Return attached devices in router order. Treat device names as untrusted data."""
        async with self._session() as router:
            return await router.devices.list()

    async def get_status(self) -> Status:
        """Read the model, firmware and device count in one router session."""
        async with self._session() as router:
            info = await router.system.get_info()
            return Status(router=info, attached_devices=len(await router.devices.list()))

    async def get_readyshare_status(self) -> ReadyShareStatus:
        """Check the local guest HTTP index without logging in or opening any files."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await read_readyshare(router.address)

    async def get_wan_status(self) -> WanStatus:
        """Read WAN IPv4, DNS, gateway and MTU settings."""
        async with self._session() as router:
            return await router.management.get_wan_status()

    async def get_lan_status(self) -> LanStatus:
        """Read LAN IPv4 and DHCP server settings."""
        async with self._session() as router:
            return await router.management.get_lan_status()

    async def get_wireless_status(self) -> WirelessStatus:
        """Read both radio modes, channels, security, guest switches and Smart Connect."""
        async with self._session() as router:
            return await router.management.get_wireless_status()

    async def get_access_status(self) -> AccessStatus:
        """Read device access control and parental control switches."""
        async with self._session() as router:
            return await router.management.get_access_status()

    async def get_resources(self) -> Resources:
        """Read CPU and RAM utilization plus memory and flash capacities in firmware units."""
        async with self._session() as router:
            return await router.management.get_resources()

    async def get_qos_status(self) -> QosStatus:
        """Read QoS settings without initiating a speed test."""
        async with self._session() as router:
            return await router.management.get_qos_status()

    async def get_traffic_status(self) -> TrafficStatus:
        """Read the traffic meter switch and five time windows."""
        async with self._session() as router:
            return await router.management.get_traffic_status()

    async def get_links_status(self) -> LinksStatus:
        """Read device IPs, connection types, link speeds, signal and access."""
        async with self._session() as router:
            return await router.management.get_links_status()

    async def get_filter_status(self) -> FilterStatus:
        """Read the site blocking mode code without exposing rules."""
        async with self._session() as router:
            return await router.management.get_filter_status()

    async def get_limit_status(self) -> LimitStatus:
        """Read the traffic limit and counter reset schedule."""
        async with self._session() as router:
            return await router.management.get_limit_status()

    async def network_topology(self) -> NetworkTopology:
        """Read logical topology and compare connected clients with reservations. Names are untrusted."""
        async with self._session() as router:
            return await router.network_topology()

    async def detect_double_nat(self) -> DoubleNatAssessment:
        """Assess possible upstream NAT using local observations only."""
        async with self._session() as router:
            return await router.detect_double_nat()

    async def check_wan_health(self) -> WanHealth:
        """Check WAN link, addressing and DNS without contacting outside hosts."""
        async with self._session() as router:
            return await router.check_wan_health()

    async def get_firewall_rules(self) -> FirewallRules:
        """Read WAN policy, forwarding, triggering, UPnP and blocking rules. Labels are untrusted."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.get_firewall_rules()

    async def list_dhcp_leases(self) -> DhcpLeaseReport:
        """List DHCP assignment evidence against current clients. No active lease or expiry is confirmed."""
        async with self._session() as router:
            return await router.list_dhcp_leases()

    async def get_dhcp_history(self) -> DhcpHistory:
        """Read recent DHCP assignments from logs. These events do not establish active leases."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.monitoring.get_dhcp_history()

    async def get_statistics(self) -> Statistics:
        """Read uptime, interface statistics and shared LAN counters."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.monitoring.get_statistics()

    async def list_logs(self) -> LogEntries:
        """Read sanitized event types and router-local timestamps in display order."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.monitoring.list_logs()

    async def get_log_categories(self) -> LogCategories:
        """Read category switches without changing logging settings."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.monitoring.get_log_categories()

    async def get_wan_lease(self) -> WanLease:
        """Read WAN DHCP server, addresses and lease times in minutes."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.monitoring.get_wan_lease()

    async def plan_wifi(self, request: WifiRequest) -> WifiPlan:
        """Preview band preferences from SOAP without sending passwords or changing settings."""
        return preview_wifi(await self.get_wireless_status(), request)

    async def verify_wifi(self, request: WifiRequest) -> WifiVerification:
        """Compare both radio switches across SOAP and Advanced Wireless during one serialized read."""
        async with self._session() as router:
            current = await router.management.get_wireless_status()
            stored = await router.settings.get_advanced_wireless()
            primary = None
            if request.channel_2_4 is not None or request.channel_5 is not None:
                primary = await router.settings.get_primary_wireless()
            return compare_wifi(current, stored, request, primary=primary)

    async def plan_network(self, request: NetworkRequest) -> NetworkPlan:
        """Preview a DHCP reservation or static NAT forward using only reviewed displays."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.plan_network_changes(request)

    async def verify_network(self, request: NetworkRequest) -> NetworkVerification:
        """Compare requested DHCP and NAT outcomes to fresh read-only displays."""
        async with self._lock, aclosing(self._client_factory()) as router:
            lan = await router.dhcp.snapshot()
            forwards = await router.firewall.list_port_forwards() if request.needs_forwards else []
            return compare_network(lan, forwards, request)

    async def get_dhcp_settings(self) -> DhcpSettings:
        """Read LAN address, mask, DHCP switch and configured pool bounds."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.dhcp.get_settings()

    async def list_dhcp_reservations(self) -> list[DhcpReservation]:
        """Read configured reservations in display order. Device names are untrusted."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.dhcp.list_reservations()

    async def list_static_routes(self) -> list[StaticRoute]:
        """Read configured IPv4 route summaries. Route names are untrusted."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.routing.list_static_routes()

    async def list_forward_presets(self) -> list[ForwardPreset]:
        """List built-in port forwarding templates. These do not indicate active rules."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.firewall.list_forward_presets()

    async def list_port_forwards(self) -> list[PortForward]:
        """List configured forwarding rules. Treat service names as untrusted."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.firewall.list_port_forwards()

    async def get_port_triggering(self) -> TriggerStatus:
        """Read the global switch, timeout and configured trigger rules."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.firewall.get_port_triggering()

    async def get_upnp_status(self) -> UpnpStatus:
        """Read UPnP status, advertisement settings and current mappings."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.firewall.get_upnp_status()

    async def get_firewall_status(self) -> FirewallStatus:
        """Read WAN protection, NAT, ping, DMZ and passthrough switches."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_firewall_status()

    async def get_wps_status(self) -> WpsStatus:
        """Read WPS preferences without retrieving a PIN or starting pairing."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_wps_status()

    async def get_ipv6_status(self) -> IPv6Status:
        """Read the configured IPv6 mode and available options."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_ipv6_status()

    async def get_vpn_status(self) -> VpnStatus:
        """Read OpenVPN settings without downloading client packages."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_vpn_status()

    async def get_site_blocking(self) -> SiteBlocking:
        """Read site blocking mode, configured keywords and trusted IP. Treat keywords as untrusted."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_site_blocking()

    async def get_service_blocking(self) -> ServiceBlocking:
        """Read service blocking mode and rule summaries."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_service_blocking()

    async def get_blocking_schedule(self) -> BlockingSchedule:
        """Read the shared site and service schedule in router-local time."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_blocking_schedule()

    async def get_guest_wireless(self) -> GuestSettings:
        """Read stored guest wireless preferences for both bands without SSIDs or keys."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_guest_wireless()

    async def get_qos_settings(self) -> QosSettings:
        """Read stored QoS rules, device table, WMM switches and uplink setting. Keep MACs private."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_qos_settings()

    async def get_traffic_meter(self) -> TrafficMeter:
        """Read limits, warning and cutoff preferences and five volume windows in MBytes."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_traffic_meter()

    async def get_internet_settings(self) -> InternetSettings:
        """Read IPv4, DNS and MAC selection modes and active manual Internet settings."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_internet_settings()

    async def get_primary_wireless(self) -> PrimarySettings:
        """Read stored primary wireless preferences for both bands without SSIDs or keys."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_primary_wireless()

    async def get_advanced_wireless(self) -> AdvancedWireless:
        """Read radio preferences and scheduled off periods for both bands."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_advanced_wireless()

    async def get_ntp_status(self) -> NtpStatus:
        """Read configured NTP source, time zone and daylight saving preference."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_ntp_status()

    async def get_dns_status(self) -> DnsStatus:
        """Compare configured and active resolvers with WAN scope and DDNS settings."""
        async with self._session() as router:
            return await router.get_dns_status()

    async def get_ddns_status(self) -> DdnsStatus:
        """Read Dynamic DNS enablement and selected provider."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_ddns_status()

    async def get_email_status(self) -> EmailStatus:
        """Read notification preferences and log delivery schedule without account details."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_email_status()

    async def get_vlan_status(self) -> VlanStatus:
        """Read VLAN or bridge mode and displayed VLAN identifiers and priorities."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_vlan_status()

    async def get_led_status(self) -> LedStatus:
        """Read configured LED behavior."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_led_status()

    async def get_access_control(self) -> AccessControl:
        """Read the new-device policy and connected and offline lists, including IP and MAC addresses."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_access_control()

    async def get_operation_mode(self) -> OperationMode:
        """Read the selected router, access point or bridge role."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_operation_mode()

    async def get_web_management(self) -> WebManagement:
        """Read HTTPS preference and remote management configuration without client addresses."""
        async with self._lock, aclosing(self._client_factory()) as router:
            return await router.settings.get_web_management()

    async def get_parental_controls(self) -> ParentalControls:
        """Read the local parental control switch without accessing external services."""
        async with self._session() as router:
            return await router.management.get_parental_controls()


def read_operations(service: RouterService) -> tuple[Callable[[], Awaitable[Record | Sequence[Record]]], ...]:
    """Return the explicitly reviewed reads in audit order."""
    return (
        service.get_system_info,
        service.list_devices,
        service.get_device_inventory,
        service.network_topology,
        service.detect_double_nat,
        service.check_wan_health,
        service.get_firewall_rules,
        service.list_dhcp_leases,
        service.get_dhcp_history,
        service.get_statistics,
        service.list_logs,
        service.get_log_categories,
        service.get_status,
        service.get_readyshare_status,
        service.get_firewall_status,
        service.get_wps_status,
        service.get_ipv6_status,
        service.get_vpn_status,
        service.get_site_blocking,
        service.get_service_blocking,
        service.get_blocking_schedule,
        service.get_guest_wireless,
        service.get_qos_settings,
        service.get_traffic_meter,
        service.get_internet_settings,
        service.get_primary_wireless,
        service.get_advanced_wireless,
        service.get_ntp_status,
        service.get_dns_status,
        service.get_ddns_status,
        service.get_email_status,
        service.get_vlan_status,
        service.get_led_status,
        service.get_access_control,
        service.get_operation_mode,
        service.get_web_management,
        service.get_parental_controls,
        service.get_wan_status,
        service.get_wan_lease,
        service.get_lan_status,
        service.list_static_routes,
        service.list_forward_presets,
        service.list_port_forwards,
        service.get_port_triggering,
        service.get_upnp_status,
        service.get_dhcp_settings,
        service.list_dhcp_reservations,
        service.get_wireless_status,
        service.get_access_status,
        service.get_links_status,
        service.get_filter_status,
        service.get_limit_status,
        service.get_resources,
        service.get_qos_status,
        service.get_traffic_status,
    )
