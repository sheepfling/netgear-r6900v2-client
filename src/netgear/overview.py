"""Typed observations composed from sequential R6900v2 reads."""

from ipaddress import IPv4Address
from typing import Literal

from ._model import Record
from .administration import DdnsStatus, OperationMode
from .dhcp import DhcpSnapshot
from .dns import WanScope, wan_scope
from .firewall import PortForward, TriggerStatus, UpnpStatus
from .internet import InternetSettings
from .inventory import DeviceInventory, InventoryDevice
from .management import WanStatus
from .monitoring import Interface, Statistics
from .policies import AdvancedWireless, BlockingSchedule, ServiceBlocking, SiteBlocking
from .routing import StaticRoute
from .settings import FirewallStatus
from .soap import RouterError
from .wireless import GuestSettings, PrimarySettings

__all__ = [
    "ConfigurationSnapshot",
    "DoubleNatAssessment",
    "FirewallRules",
    "NetworkTopology",
    "TopologyClient",
    "WanHealth",
]


class DoubleNatAssessment(Record):
    """Local evidence only. An upstream translation cannot be proven from this router."""

    role: OperationMode
    wan_scope: WanScope
    result: Literal["possible", "no_local_indication", "unknown", "not_routing"]

    @classmethod
    def assess(cls, role: OperationMode, wan: WanStatus) -> "DoubleNatAssessment":
        """Distinguish private and carrier-shared WANs from a public or missing address."""
        scope = wan_scope(wan, role)
        if role.mode != "router":
            return cls(role=role, wan_scope=scope, result="not_routing")
        if scope in ("private", "shared"):
            return cls(role=role, wan_scope=scope, result="possible")
        return cls(role=role, wan_scope=scope, result="no_local_indication" if scope == "global" else "unknown")


class TopologyClient(Record):
    """Match attached identities against configured assignments without assuming DHCP use."""

    device: InventoryDevice
    reservation: Literal["matched", "conflict", "none"]


class NetworkTopology(Record):
    """Logical router view. No switch-port or upstream device identity is inferred."""

    nat: DoubleNatAssessment
    wan_address: IPv4Address
    upstream_gateway: IPv4Address
    dhcp: DhcpSnapshot
    clients: tuple[TopologyClient, ...]
    static_routes: tuple[StaticRoute, ...]

    @classmethod
    def assemble(
        cls,
        role: OperationMode,
        wan: WanStatus,
        dhcp: DhcpSnapshot,
        inventory: DeviceInventory,
        routes: list[StaticRoute],
    ) -> "NetworkTopology":
        """Identify conflicts even when only one of IP and MAC matches."""
        clients: list[TopologyClient] = []
        for device in inventory.devices:
            same = [r for r in dhcp.reservations if r.ip == device.ip or r.mac.casefold() == device.mac.casefold()]
            exact = len(same) == 1 and same[0].ip == device.ip and same[0].mac.casefold() == device.mac.casefold()
            clients.append(
                TopologyClient(device=device, reservation="matched" if exact else "conflict" if same else "none")
            )
        return cls(
            nat=DoubleNatAssessment.assess(role, wan),
            wan_address=wan.address,
            upstream_gateway=wan.gateway,
            dhcp=dhcp,
            clients=tuple(clients),
            static_routes=tuple(routes),
        )


type _Issue = Literal[
    "wan_disabled", "link_down", "no_address", "no_gateway", "dns_disabled", "no_resolvers", "half_duplex"
]


class WanHealth(Record):
    """Local WAN observations only. No Internet, DNS or latency probes are sent."""

    state: Literal["ready", "degraded", "down", "not_routing"]
    issues: tuple[_Issue, ...]
    interface: Interface
    nat: DoubleNatAssessment

    @classmethod
    def assess(cls, role: OperationMode, wan: WanStatus, statistics: Statistics) -> "WanHealth":
        """Combine negotiated WAN link state, interface enablement, addressing and DNS."""
        ports = [port for port in statistics.interfaces if port.port == "WAN"]
        if len(ports) != 1:
            raise RouterError("Expected one WAN interface.")
        port = ports[0]
        nat = DoubleNatAssessment.assess(role, wan)
        if role.mode != "router":
            return cls(state="not_routing", issues=(), interface=port, nat=nat)
        issues: list[_Issue] = []
        if not wan.enabled:
            issues.append("wan_disabled")
        if port.speed_mbps is None:
            issues.append("link_down")
        if wan.address.is_unspecified:
            issues.append("no_address")
        down = bool(issues)
        if wan.gateway.is_unspecified:
            issues.append("no_gateway")
        if not wan.dns_enabled:
            issues.append("dns_disabled")
        elif not any(not ip.is_unspecified for ip in wan.dns_servers):
            issues.append("no_resolvers")
        if port.duplex == "Half":
            issues.append("half_duplex")
        return cls(
            state="down" if down else "degraded" if issues else "ready", issues=tuple(issues), interface=port, nat=nat
        )


class FirewallRules(Record):
    """Visible WAN policy, NAT mappings and filtering rules with their shared schedule."""

    wan: FirewallStatus
    forwards: tuple[PortForward, ...]
    triggering: TriggerStatus
    upnp: UpnpStatus
    sites: SiteBlocking
    services: ServiceBlocking
    schedule: BlockingSchedule


class ConfigurationSnapshot(Record):
    """Readable settings for comparison. Includes private LAN identifiers and policy labels."""

    role: OperationMode
    internet: InternetSettings
    ddns: DdnsStatus
    dhcp: DhcpSnapshot
    routes: tuple[StaticRoute, ...]
    primary: PrimarySettings
    guest: GuestSettings
    advanced: AdvancedWireless
    firewall: FirewallRules

    def changed_sections(self, expected: "ConfigurationSnapshot") -> tuple[str, ...]:
        """List differing top-level sections without exporting values or volatile UPnP leases."""
        changes: list[str] = []
        for section in type(self).model_fields:
            if section == "firewall":
                if self.firewall.model_dump(exclude={"upnp": {"mappings"}}) != expected.firewall.model_dump(
                    exclude={"upnp": {"mappings"}}
                ):
                    changes.append(section)
            elif getattr(self, section) != getattr(expected, section):
                changes.append(section)
        return tuple(changes)
