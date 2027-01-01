"""Build the offline firmware index of reviewed SDK reads and their native sources."""

import argparse
from pathlib import Path
from typing import Final, Literal, Never, get_args, get_origin, get_type_hints

from pydantic import Field

from netgear._model import Record
from netgear._responses import Action
from netgear.discovery import Registry
from netgear.services import RouterService, read_operations

__all__ = ["ReadSurface", "SurfaceIndex", "build_index", "main"]

_DOCS: Final = Path(__file__).resolve().parents[1] / "docs"
_OUTPUT: Final = _DOCS / "read-surfaces.json"


class ReadSurface(Record):
    """Direct native inputs or named dependencies for one service operation."""

    operation: str = Field(description="Registered service method.")
    result: str = Field(description="Typed Python return contract.")
    pages: tuple[str, ...] = Field(default=(), description="Router-relative HTTP display paths.")
    soap: tuple[str, ...] = Field(default=(), description="Service and action keys into verified-soap.json.")
    fallback: str | None = Field(default=None, description="Conditional alternative SOAP input.")
    dependencies: tuple[str, ...] = Field(default=(), description="Other reads providing equivalent input data.")


class SurfaceIndex(Record):
    """Static bindings, independent of individual hardware runs."""

    schema_version: Literal[1]
    model: str
    firmware: str
    reads: tuple[ReadSurface, ...]


_SOAP: Final[dict[str, tuple[Action, ...]]] = {
    "get_system_info": (Action.INFO,),
    "list_devices": (Action.DEVICES,),
    "get_device_inventory": (Action.DEVICES,),
    "get_links_status": (Action.LINKS,),
    "get_wan_status": (Action.WAN,),
    "get_lan_status": (Action.LAN,),
    "get_wireless_status": (Action.RADIO_24, Action.GUEST_24, Action.RADIO_5, Action.GUEST_5, Action.SMART_CONNECT),
    "get_access_status": (Action.ACCESS_CONTROL, Action.PARENTAL),
    "get_parental_controls": (Action.PARENTAL,),
    "get_filter_status": (Action.FILTER,),
    "get_limit_status": (Action.LIMIT,),
    "get_resources": (Action.RESOURCES,),
    "get_qos_status": (Action.QOS, Action.BANDWIDTH),
    "get_traffic_status": (Action.METER, Action.TRAFFIC),
}

_COMPOSITES: Final[dict[str, tuple[str, ...]]] = {
    "get_status": ("get_system_info", "list_devices"),
    "list_dhcp_leases": ("get_dhcp_history", "list_devices"),
    "network_topology": (
        "get_operation_mode",
        "get_wan_status",
        "get_dhcp_settings",
        "list_dhcp_reservations",
        "get_device_inventory",
        "list_static_routes",
    ),
    "get_dns_status": ("get_operation_mode", "get_internet_settings", "get_ddns_status", "get_wan_status"),
    "detect_double_nat": ("get_operation_mode", "get_wan_status"),
    "check_wan_health": ("get_operation_mode", "get_wan_status", "get_statistics"),
    "get_firewall_rules": (
        "get_firewall_status",
        "list_port_forwards",
        "get_port_triggering",
        "get_upnp_status",
        "get_site_blocking",
        "get_service_blocking",
        "get_blocking_schedule",
    ),
}

_PAGES: Final[dict[str, tuple[str, ...]]] = {
    "get_guest_wireless": ("/WLG_2g_wireless3.htm&todo=wifi_guest_init", "/WLG_5g_wireless3.htm&todo=wifi_guest_init"),
    "get_qos_settings": ("/QOS_main.htm",),
    "get_traffic_meter": ("/traffic_meter.htm&todo=cfg_init",),
    "get_internet_settings": ("/BAS_basic.htm&todo=cfg_init", "/BAS_ATM_ether.htm&wan_index=null"),
    "get_primary_wireless": (
        "/WLG_2g_wireless2.htm&todo=wifi_primary_init",
        "/WLG_5g_wireless2.htm&todo=wifi_primary_init",
    ),
    "get_firewall_status": ("/WAN_wan.htm&todo=cfg_init",),
    "get_ipv6_status": ("/ipv6.htm",),
    "get_wps_status": ("/WLG_dualband_adv.htm&todo=cfg_init",),
    "get_vpn_status": ("/setup.cgi?next_file=openvpn.htm&todo=openvpn_check_cfg",),
    "get_site_blocking": ("/BKS_keyword.htm&todo=cfg_init",),
    "get_service_blocking": ("/BKS_service.htm&todo=cfg_init",),
    "get_blocking_schedule": ("/FW_schedule.htm&todo=cfg_init",),
    "get_advanced_wireless": ("/WLG_dualband_adv.htm&todo=cfg_init",),
    "get_ntp_status": ("/FW_ntp.htm&todo=cfg_init",),
    "get_ddns_status": ("/DNS_ddns.htm&todo=cfg_init",),
    "get_email_status": ("/FW_email.htm&todo=cfg_init",),
    "get_vlan_status": ("/VLAN_tables.htm&todo=cfg_init",),
    "get_led_status": ("/LED_settings.htm&todo=cfg_init",),
    "get_access_control": ("/AccessControl.htm&todo=cfg_init",),
    "get_operation_mode": ("/WLG_opmode_main.htm&todo=cfg_init",),
    "get_web_management": ("/FW_remote.htm&todo=cfg_init",),
    "get_statistics": ("/RST_stattbl.htm", "/RST_interval.htm"),
    "get_dhcp_history": ("/FW_log.htm&todo=cfg_init",),
    "list_logs": ("/FW_log.htm&todo=cfg_init",),
    "get_log_categories": ("/FW_log.htm&todo=cfg_init",),
    "get_wan_lease": ("/setup.cgi?next_file=RST_st_dhcp.htm",),
    "list_forward_presets": ("/FW_forward.htm&todo=cfg_init",),
    "list_port_forwards": ("/FW_forward.htm&todo=cfg_init",),
    "get_port_triggering": ("/FW_pt.htm",),
    "get_upnp_status": ("/UPNP_upnp.htm&todo=cfg_init",),
    "get_readyshare_status": ("/shares/",),
    "get_dhcp_settings": ("/LAN_lan.htm&todo=cfg_init",),
    "list_dhcp_reservations": ("/LAN_lan.htm&todo=cfg_init",),
    "list_static_routes": ("/STR_routes.htm&todo=cfg_init",),
}


def _offline() -> Never:
    raise AssertionError("Surface generation cannot open a router session")


def _key(action: Action) -> str:
    service, name = action.value
    return f"{service}:1 / {name}"


def build_index(registry: Registry) -> SurfaceIndex:
    """Require complete, unambiguous service bindings and reviewed SOAP evidence."""
    reads = read_operations(RouterService(_offline))
    names = {read.__name__ for read in reads}
    bindings = [*_PAGES, *_SOAP, *_COMPOSITES]
    if len(names) != len(reads) or len(bindings) != len(names) or set(bindings) != names:
        raise ValueError(f"Read bindings out of sync: {set(bindings) ^ names} or duplicate operation")
    for inputs in _COMPOSITES.values():
        if not inputs or not set(inputs) <= _PAGES.keys() | _SOAP.keys():
            raise ValueError("Composite inputs must resolve to direct reads")
    reviewed = {f"{op.service} / {op.action}" for op in registry.operations}
    expected = {_key(action) for actions in _SOAP.values() for action in actions}
    if reviewed != expected | {_key(Action.LOGIN)} or len(reviewed) != len(registry.operations):
        raise ValueError("SOAP evidence and reviewed actions differ")
    surfaces: list[ReadSurface] = []
    for read in reads:
        name = read.__name__
        result = get_type_hints(read)["return"]
        surfaces.append(
            ReadSurface(
                operation=name,
                result=f"list[{get_args(result)[0].__name__}]" if get_origin(result) is list else result.__name__,
                pages=_PAGES.get(name, ()),
                soap=tuple(_key(a) for a in _SOAP.get(name, ())),
                fallback=_key(Action.DEVICES) if name == "get_links_status" else None,
                dependencies=_COMPOSITES.get(name, ()),
            )
        )
    return SurfaceIndex(
        schema_version=1,
        model=registry.observed_on.model,
        firmware=registry.observed_on.firmware,
        reads=tuple(surfaces),
    )


def main() -> None:
    """Write or check the tracked firmware index."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    registry = Registry.model_validate_json((_DOCS / "verified-soap.json").read_bytes())
    content = build_index(registry).model_dump_json(indent=2, exclude_defaults=True) + "\n"
    if args.check:
        if _OUTPUT.read_text() != content:
            raise SystemExit("Regenerate with python -m scripts.read_surfaces")
    else:
        _OUTPUT.write_text(content)


if __name__ == "__main__":
    main()
