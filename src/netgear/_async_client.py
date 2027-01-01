"""Single-use SDK sessions and device identity reads."""

from asyncio import sleep
from collections.abc import Sequence
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from types import TracebackType
from typing import Literal, Self, overload

from pydantic import AwareDatetime, Field, NonNegativeInt, SecretStr, ValidationError

from ._model import Record
from ._responses import Attached, Identity
from .administration import AccessControl, DdnsStatus
from .assignments import DhcpLeaseReport
from .backup import BackupReceipt, download_backup
from .config import RouterConfig
from .dhcp import Dhcp, DhcpSnapshot
from .dns import DnsRequest, DnsStatus, dns_status, submit_dns, validate_dns
from .firewall import Firewall, PortForward
from .forwarding import ForwardProtocol, apply_forward
from .guest import GuestChange, GuestSnapshot, guest_profile
from .inventory import Device, DeviceInventory, parse_device_inventory, parse_inventory
from .lan_changes import AccessChange, save_lan_change
from .maintenance import DdnsChange, MaintenanceSubmission, check_restore_form, read_archive, submit_maintenance
from .management import Management
from .monitoring import Monitoring
from .network_plan import NetworkPlan, NetworkRequest, plan_network
from .overview import ConfigurationSnapshot, DoubleNatAssessment, FirewallRules, NetworkTopology, WanHealth
from .policies import AdvancedWireless
from .primary import PrimarySnapshot, SsidChange, apply_primary, primary_snapshot
from .radio import apply_radio
from .reservations import PoolChange, apply_reservation
from .routing import Routing
from .settings import Settings
from .soap import RouterError, Soap
from .wifi_plan import WifiRequest

__all__ = [
    "AsyncNetgearClient",
    "Device",
    "Devices",
    "RecoveryObservation",
    "RecoveryReport",
    "RestorePreflight",
    "RouterInfo",
    "System",
]


class RouterInfo(Record):
    """Validated model and firmware labels without serial numbers."""

    model: str = Field(pattern=r"^[A-Za-z0-9._-]{1,48}$")
    firmware: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")


class RestorePreflight(Record):
    """Receipt, target and form checks only. The native archive remains opaque."""

    target: RouterInfo
    archive_size_bytes: int = Field(ge=1024)
    compatibility: Literal["unverified"] = "unverified"


class RecoveryReport(Record):
    """Local recovery evidence only. A lower uptime does not identify the cause."""

    uptime_decreased: bool
    wan: WanHealth
    changed_sections: tuple[str, ...] | None


class RecoveryObservation(Record):
    """Time-bounded observation for comparison across authenticated sessions."""

    observed_at: AwareDatetime
    address: IPv4Address = Field(repr=False)
    identity: RouterInfo
    uptime_seconds: NonNegativeInt
    wan: WanHealth

    def compare(
        self,
        before: "RecoveryObservation",
        *,
        expected: ConfigurationSnapshot | None = None,
        actual: ConfigurationSnapshot | None = None,
    ) -> RecoveryReport:
        """Compare with a prior profile and optionally check a pair of private settings snapshots."""
        if self.address != before.address or self.identity != before.identity:
            raise ValueError("Router address, model or firmware changed.")
        if self.observed_at <= before.observed_at:
            raise ValueError("Expected a later observation.")
        if (expected is None) != (actual is None):
            raise ValueError("Supply both configuration snapshots or neither.")
        return RecoveryReport(
            uptime_decreased=self.uptime_seconds < before.uptime_seconds,
            wan=self.wan,
            changed_sections=actual.changed_sections(expected) if actual is not None and expected is not None else None,
        )


class System:
    """Identity reads for an authenticated session."""

    def __init__(self, soap: Soap) -> None:
        """Bind the authenticated SOAP transport."""
        self._soap = soap

    async def get_info(self) -> RouterInfo:
        """Read the router model and firmware version."""
        fields = await self._soap.read(Identity)
        try:
            return RouterInfo(model=fields.model, firmware=fields.firmware)
        except (KeyError, ValidationError):
            raise RouterError("Invalid router identity response.") from None


class Devices:
    """Attached-device reads for an authenticated session."""

    def __init__(self, soap: Soap) -> None:
        """Bind the authenticated SOAP transport."""
        self._soap = soap

    async def inventory(self) -> DeviceInventory:
        """Read identity and link metrics from a single counted device response."""
        fields = await self._soap.read(Attached)
        return parse_device_inventory(fields.payload)

    async def list(self) -> list[Device]:
        """Return device identities in router order, including untrusted names."""
        fields = await self._soap.read(Attached)
        return parse_inventory(fields.payload)


class AsyncNetgearClient:
    """Single-use async session with the router on the local LAN."""

    @overload
    def __init__(self, host: RouterConfig, *, verify: bool = True) -> None: ...

    @overload
    def __init__(self, host: str, username: str, password: str, *, verify: bool = True) -> None: ...

    def __init__(
        self, host: str | RouterConfig, username: str | None = None, password: str | None = None, *, verify: bool = True
    ) -> None:
        """Prepare a session from a validated configuration or explicit credentials."""
        if isinstance(host, RouterConfig):
            if username is not None or password is not None:
                raise TypeError("Supply credentials only once.")
            config = host
        else:
            if username is None or password is None:
                raise TypeError("Both username and password are required.")
            config = RouterConfig(address=IPv4Address(host), username=username, password=SecretStr(password))
        address = config.address
        username = config.username
        self.address = address
        self._verify = verify
        self._started = False
        self._soap = Soap(str(address), verify)
        self._username = username
        self._password = config.password
        self.firewall = Firewall(str(address), username, self._password, verify)
        self.settings = Settings(str(address), username, self._password, verify)
        self.routing = Routing(str(address), username, self._password, verify)
        self.dhcp = Dhcp(str(address), username, self._password, verify)
        self.system = System(self._soap)
        self.devices = Devices(self._soap)
        self.monitoring = Monitoring(str(address), username, self._password, verify)
        self.management = Management(self._soap)

    async def __aenter__(self) -> Self:
        """Authenticate and close the transport if login fails."""
        if self._started:
            raise RouterError("Router sessions are single-use.")
        self._started = True
        try:
            await self._soap.login(self._username, self._password.get_secret_value())
        except BaseException:
            await self.aclose()
            raise
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the session on normal or exceptional exit."""
        await self.aclose()

    async def aclose(self) -> None:
        """Release HTTP resources even if a SOAP session was never opened."""
        self._started = True
        await self._soap.close()

    async def apply_reservation(
        self, request: NetworkRequest, *, expected: DhcpSnapshot, confirm: bool = False, reassign: bool = False
    ) -> DhcpSnapshot:
        """Verify the full DHCP table. IP or MAC edits also require reassign=True."""
        return await apply_reservation(
            str(self.address), self._username, self._password, self._verify, request, expected, confirm, reassign
        )

    async def apply_pool(
        self, change: PoolChange, *, expected: DhcpSnapshot, confirm: bool = False, wired: bool = False
    ) -> DhcpSnapshot:
        """Set the DHCP pool and verify settings and all reservations."""
        target = change.target(expected)
        await save_lan_change(
            str(self.address), self._username, self._password, self._verify, change, expected, confirm, wired
        )
        after = await self.dhcp.snapshot()
        if after != target:
            raise RouterError("Pool readback differs. Inspect the router before retrying.")
        return after

    async def apply_access(
        self, change: AccessChange, *, expected: AccessControl, confirm: bool = False, wired: bool = False
    ) -> AccessControl:
        """Allow or block a connected device while preserving the existing policy."""
        target = change.target(expected)
        await save_lan_change(
            str(self.address), self._username, self._password, self._verify, change, expected, confirm, wired
        )
        after = await self.settings.get_access_control()
        if after != target:
            raise RouterError("Access readback differs. Inspect the router before retrying.")
        return after

    async def get_guest_snapshot(self) -> GuestSnapshot:
        """Read both guest profiles without exporting their names or keys."""
        return await guest_profile(str(self.address), self._username, self._password, self._verify)

    async def apply_guest(
        self, change: GuestChange, *, expected: GuestSnapshot, confirm: bool = False, wired: bool = False
    ) -> GuestSnapshot:
        """Change one guest band and verify both profiles."""
        return await guest_profile(
            str(self.address),
            self._username,
            self._password,
            self._verify,
            change=change,
            expected=expected,
            confirm=confirm,
            wired=wired,
        )

    async def apply_forward(
        self,
        request: NetworkRequest,
        *,
        expected: Sequence[PortForward],
        expected_protocol: ForwardProtocol = "TCP",
        remap: bool = False,
        confirm: bool = False,
    ) -> list[PortForward]:
        """Change one static rule. Destination and port edits require remap=True."""
        return await apply_forward(
            str(self.address),
            self._username,
            self._password,
            self._verify,
            request,
            expected,
            confirm,
            expected_protocol,
            remap,
        )

    async def apply_radio(
        self,
        request: WifiRequest,
        *,
        expected: AdvancedWireless,
        confirm: bool = False,
        wired: bool = False,
        accept_long_preamble: bool = False,
    ) -> AdvancedWireless:
        """Change one radio. Disabling requires wired access and preamble defaults need separate consent."""
        return await apply_radio(
            str(self.address),
            self._username,
            self._password,
            self._verify,
            request,
            expected,
            confirm,
            wired,
            accept_long_preamble,
        )

    async def get_primary_snapshot(self) -> PrimarySnapshot:
        """Read the reviewed US dual-band form and capture a same-process change precondition."""
        return await primary_snapshot(str(self.address), self._username, self._password, self._verify)

    async def apply_primary(
        self,
        request: WifiRequest | SsidChange,
        *,
        expected: PrimarySnapshot,
        new_password: SecretStr | None = None,
        confirm: bool = False,
        wired: bool = False,
    ) -> PrimarySnapshot:
        """Change a single SSID, channel or primary WPA2 key and verify the whole saved profile."""
        return await apply_primary(
            str(self.address),
            self._username,
            self._password,
            self._verify,
            request,
            expected,
            new_password,
            confirm,
            wired,
        )

    async def get_dns_status(self) -> DnsStatus:
        """Compare saved and active resolvers, DDNS provider choices and upstream address scope."""
        role = await self.settings.get_operation_mode()
        internet = await self.settings.get_internet_settings()
        ddns = await self.settings.get_ddns_status()
        wan = await self.management.get_wan_status()
        return dns_status(internet, wan, role, ddns)

    async def apply_dns(self, request: DnsRequest, *, expected: DnsStatus, confirm: bool = False) -> DnsStatus:
        """Change the DHCP WAN resolver preference once and verify saved and active DNS."""
        if confirm is not True or str(self.address) != "10.0.0.1":
            raise RouterError("Explicit confirmation and the approved router are required.")
        validate_dns(request, expected)
        before = await self.get_dns_status()
        if before != expected:
            raise RouterError("DNS or WAN state changed. Refresh before continuing.")
        await submit_dns(str(self.address), self._username, self._password, self._verify, before.internet, request)
        after = await self._read_dns_after_save()
        target = before.internet.model_copy(update={"dns_mode": request.mode, "manual_dns_servers": request.servers})
        if (
            after.internet != target
            or after.ddns != before.ddns
            or after.role != before.role
            or after.comparison not in ("automatic", "matched")
        ):
            raise RouterError("Saved or active DNS readback differs. Inspect the router before retrying.")
        return after

    async def _read_dns_after_save(self) -> DnsStatus:
        """Allow WAN status to settle after a save. Only repeat observations."""
        for delay in (0, 5, 10):
            try:
                if delay:
                    await sleep(delay)
                    async with AsyncNetgearClient(
                        str(self.address), self._username, self._password.get_secret_value(), verify=self._verify
                    ) as fresh:
                        status = await fresh.get_dns_status()
                else:
                    status = await self.get_dns_status()
            except RouterError:
                continue
            if status.comparison != "unavailable":
                return status
        raise RouterError("Unknown DNS outcome. Inspect the router before retrying.")

    async def _check_maintenance(self, confirm: bool) -> None:
        """Bind disruptive submissions to a confirmed, authenticated firmware identity."""
        if confirm is not True or str(self.address) != "10.0.0.1":
            raise RouterError("Explicit confirmation and the approved router are required.")
        await self._maintenance_target()

    async def _maintenance_target(self) -> RouterInfo:
        """Require the reviewed address and model before inspecting maintenance forms."""
        if str(self.address) != "10.0.0.1":
            raise RouterError("Maintenance requires the approved router.")
        info = await self.system.get_info()
        if info.model != "R6900v2" or info.firmware != "V1.2.1.92":
            raise RouterError("Unreviewed router identity or firmware.")
        return info

    async def check_restore(self, source: Path, receipt: BackupReceipt) -> RestorePreflight:
        """Validate local integrity and the remote upload form without sending the archive."""
        read_archive(source, receipt)
        info = await self._maintenance_target()
        await check_restore_form(str(self.address), self._username, self._password, self._verify)
        return RestorePreflight(target=info, archive_size_bytes=receipt.size_bytes)

    async def reboot(self, *, confirm: bool = False) -> MaintenanceSubmission:
        """Submit one reboot request. Reconnect separately and verify uptime."""
        await self._check_maintenance(confirm)
        status = await submit_maintenance(str(self.address), self._username, self._password, self._verify, reboot=True)
        return MaintenanceSubmission(operation="reboot", http_status=status)

    async def restore_router_config(
        self, source: Path, receipt: BackupReceipt, *, confirm: bool = False
    ) -> MaintenanceSubmission:
        """Submit a trusted native backup once. Verify recovery separately."""
        await self._check_maintenance(confirm)
        archive = read_archive(source, receipt)
        status = await submit_maintenance(
            str(self.address), self._username, self._password, self._verify, archive=archive
        )
        return MaintenanceSubmission(operation="restore", http_status=status)

    async def apply_ddns(self, change: DdnsChange, *, expected: DdnsStatus, confirm: bool = False) -> DdnsStatus:
        """Update an existing DDNS account and check the visible provider and switch."""
        await self._check_maintenance(confirm)
        await submit_maintenance(
            str(self.address), self._username, self._password, self._verify, change=change, expected=expected
        )
        after = await self.settings.get_ddns_status()
        if (
            after.enabled != change.enabled
            or after.provider != change.provider
            or after.available_providers != expected.available_providers
        ):
            raise RouterError("DDNS readback differs. Verify manually before retrying.")
        return after

    async def backup_router_config(self, destination: Path) -> BackupReceipt:
        """Download a sensitive native backup to a new private .cfg file. Never restore or overwrite."""
        return await download_backup(str(self.address), self._username, self._password, self._verify, destination)

    async def detect_double_nat(self) -> DoubleNatAssessment:
        """Classify upstream NAT evidence using local role and WAN state only."""
        return DoubleNatAssessment.assess(
            await self.settings.get_operation_mode(), await self.management.get_wan_status()
        )

    async def list_dhcp_leases(self) -> DhcpLeaseReport:
        """Correlate logged assignments with attached clients. Active lease state and expiry are unknown."""
        history = await self.monitoring.get_dhcp_history()
        return DhcpLeaseReport.correlate(history, await self.devices.list())

    async def network_topology(self) -> NetworkTopology:
        """Read logical topology and match connected identities against DHCP reservations."""
        return NetworkTopology.assemble(
            await self.settings.get_operation_mode(),
            await self.management.get_wan_status(),
            await self.dhcp.snapshot(),
            await self.devices.inventory(),
            await self.routing.list_static_routes(),
        )

    async def observe_recovery(self) -> RecoveryObservation:
        """Read identity, uptime and WAN readiness without changing state or polling."""
        identity = await self.system.get_info()
        role = await self.settings.get_operation_mode()
        wan = await self.management.get_wan_status()
        stats = await self.monitoring.get_statistics()
        return RecoveryObservation(
            observed_at=datetime.now(UTC),
            address=self.address,
            identity=identity,
            uptime_seconds=stats.uptime_seconds,
            wan=WanHealth.assess(role, wan, stats),
        )

    async def check_wan_health(self) -> WanHealth:
        """Check local WAN link, addressing and DNS without active Internet tests."""
        return WanHealth.assess(
            await self.settings.get_operation_mode(),
            await self.management.get_wan_status(),
            await self.monitoring.get_statistics(),
        )

    async def get_firewall_rules(self) -> FirewallRules:
        """Collect WAN, forwarding, triggering, UPnP and blocking preferences sequentially."""
        return FirewallRules(
            wan=await self.settings.get_firewall_status(),
            forwards=tuple(await self.firewall.list_port_forwards()),
            triggering=await self.firewall.get_port_triggering(),
            upnp=await self.firewall.get_upnp_status(),
            sites=await self.settings.get_site_blocking(),
            services=await self.settings.get_service_blocking(),
            schedule=await self.settings.get_blocking_schedule(),
        )

    async def get_configuration(self) -> ConfigurationSnapshot:
        """Collect modeled settings without passwords, SSIDs or session data. Keep the result private."""
        return ConfigurationSnapshot(
            role=await self.settings.get_operation_mode(),
            internet=await self.settings.get_internet_settings(),
            ddns=await self.settings.get_ddns_status(),
            dhcp=await self.dhcp.snapshot(),
            routes=tuple(await self.routing.list_static_routes()),
            primary=await self.settings.get_primary_wireless(),
            guest=await self.settings.get_guest_wireless(),
            advanced=await self.settings.get_advanced_wireless(),
            firewall=await self.get_firewall_rules(),
        )

    async def plan_network_changes(self, request: NetworkRequest) -> NetworkPlan:
        """Preview one linked DHCP and forwarding change without submitting it."""
        lan = await self.dhcp.snapshot()
        forwards = await self.firewall.list_port_forwards() if request.needs_forwards else []
        return plan_network(lan, forwards, request)
