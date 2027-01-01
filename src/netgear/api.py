"""Local REST interface for read-only management operations."""

from secrets import compare_digest
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import SecretStr
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import API_TOKEN
from .services import RouterService
from .soap import RouterError

__all__ = ["create_api"]


def create_api(service: RouterService, token: SecretStr) -> FastAPI:
    """Build a bearer-protected API. Callers must bind it only to loopback."""
    key = token.get_secret_value()
    if len(key) < 32 or not key.isascii() or not key.isprintable() or " " in key:
        raise ValueError(f"Set {API_TOKEN} to a separate random token of 32+ ASCII characters.")

    async def authorize(
        response: Response,
        credentials: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
    ) -> None:
        if not compare_digest(credentials.credentials.encode(), key.encode()):
            raise HTTPException(401, "Invalid API token", headers={"WWW-Authenticate": "Bearer"})
        response.headers["Cache-Control"] = "no-store"

    api = FastAPI(
        title="Nighthawk local API",
        dependencies=[Depends(authorize)],
        docs_url=None,
        redoc_url=None,
    )
    api.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @api.exception_handler(RouterError)
    async def router_failure(request: Request, exc: RouterError) -> JSONResponse:
        return JSONResponse({"detail": "Router operation failed."}, status_code=502)

    @api.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request."}, status_code=422, headers={"Cache-Control": "no-store"})

    api.post("/api/v1/wifi/plan")(service.plan_wifi)
    api.post("/api/v1/wifi/verify")(service.verify_wifi)
    api.post("/api/v1/network/verify")(service.verify_network)
    api.post("/api/v1/network/plan")(service.plan_network)
    api.get("/api/v1/devices")(service.list_devices)
    api.get("/api/v1/devices/inventory")(service.get_device_inventory)
    api.get("/api/v1/system/info")(service.get_system_info)
    api.get("/api/v1/status")(service.get_status)
    api.get("/api/v1/storage/readyshare")(service.get_readyshare_status)
    api.get("/api/v1/wan")(service.get_wan_status)
    api.get("/api/v1/lan")(service.get_lan_status)
    api.get("/api/v1/wireless")(service.get_wireless_status)
    api.get("/api/v1/access")(service.get_access_status)
    api.get("/api/v1/resources")(service.get_resources)
    api.get("/api/v1/qos")(service.get_qos_status)
    api.get("/api/v1/links")(service.get_links_status)
    api.get("/api/v1/filter")(service.get_filter_status)
    api.get("/api/v1/limit")(service.get_limit_status)
    api.get("/api/v1/traffic")(service.get_traffic_status)
    api.get("/api/v1/stats/interfaces")(service.get_statistics)
    api.get("/api/v1/logs")(service.list_logs)
    api.get("/api/v1/logs/categories")(service.get_log_categories)
    api.get("/api/v1/wan/lease")(service.get_wan_lease)
    api.get("/api/v1/dhcp/settings")(service.get_dhcp_settings)
    api.get("/api/v1/dhcp/reservations")(service.list_dhcp_reservations)
    api.get("/api/v1/routing/static")(service.list_static_routes)
    api.get("/api/v1/firewall/forward-presets")(service.list_forward_presets)
    api.get("/api/v1/firewall/port-forwards")(service.list_port_forwards)
    api.get("/api/v1/firewall/port-triggering")(service.get_port_triggering)
    api.get("/api/v1/upnp")(service.get_upnp_status)
    api.get("/api/v1/firewall")(service.get_firewall_status)
    api.get("/api/v1/wps")(service.get_wps_status)
    api.get("/api/v1/ipv6")(service.get_ipv6_status)
    api.get("/api/v1/vpn")(service.get_vpn_status)
    api.get("/api/v1/site-blocking")(service.get_site_blocking)
    api.get("/api/v1/service-blocking")(service.get_service_blocking)
    api.get("/api/v1/blocking-schedule")(service.get_blocking_schedule)
    api.get("/api/v1/wireless-guest")(service.get_guest_wireless)
    api.get("/api/v1/qos/settings")(service.get_qos_settings)
    api.get("/api/v1/traffic/meter")(service.get_traffic_meter)
    api.get("/api/v1/topology")(service.network_topology)
    api.get("/api/v1/wan/double-nat")(service.detect_double_nat)
    api.get("/api/v1/wan/health")(service.check_wan_health)
    api.get("/api/v1/firewall/rules")(service.get_firewall_rules)
    api.get("/api/v1/dhcp/leases")(service.list_dhcp_leases)
    api.get("/api/v1/dhcp/history")(service.get_dhcp_history)
    api.get("/api/v1/internet")(service.get_internet_settings)
    api.get("/api/v1/wireless-primary")(service.get_primary_wireless)
    api.get("/api/v1/wireless-advanced")(service.get_advanced_wireless)
    api.get("/api/v1/ntp")(service.get_ntp_status)
    api.get("/api/v1/dns")(service.get_dns_status)
    api.get("/api/v1/ddns")(service.get_ddns_status)
    api.get("/api/v1/email")(service.get_email_status)
    api.get("/api/v1/vlan")(service.get_vlan_status)
    api.get("/api/v1/led")(service.get_led_status)
    api.get("/api/v1/access-control")(service.get_access_control)
    api.get("/api/v1/operation-mode")(service.get_operation_mode)
    api.get("/api/v1/web-management")(service.get_web_management)
    api.get("/api/v1/parental-controls")(service.get_parental_controls)
    return api
