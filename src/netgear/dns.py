"""IPv4 resolver preferences, WAN observations and guarded Ethernet DNS saves."""

import re
from contextlib import suppress
from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Final, Literal, Self
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import BeforeValidator, Field, SecretBytes, SecretStr, model_validator

from ._model import Record
from .administration import DdnsStatus, OperationMode
from .display import Display
from .internet import InternetSettings, parse_internet, require_ethernet
from .management import WanStatus
from .soap import RouterError

__all__ = ["DnsRequest", "DnsStatus", "dns_status"]

DNS_MENU: Final = "/BAS_basic.htm&todo=cfg_init"
DNS_PAGE: Final = "/BAS_ATM_ether.htm&wan_index=null"
_PRIVATE: Final = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_SHARED: Final = IPv4Network("100.64.0.0/10")


def _address(value: object) -> str | IPv4Address:
    """Reject integer encodings and bytes at the public request boundary."""
    if not isinstance(value, (str, IPv4Address)):
        raise ValueError("Expected dotted decimal IPv4 text or an IPv4Address.")
    return value


class DnsRequest(Record):
    """Explicit automatic assignment or one or two ordered IPv4 resolvers."""

    mode: Literal["automatic", "manual"]
    servers: tuple[Annotated[IPv4Address, BeforeValidator(_address)], ...] = Field(default=(), max_length=2)

    @model_validator(mode="after")
    def _validate(self) -> Self:
        """Reject missing, duplicate, self-referential or non-unicast targets."""
        if bool(self.servers) != (self.mode == "manual") or len(set(self.servers)) != len(self.servers):
            raise ValueError("Automatic DNS takes no servers. Manual DNS requires one or two distinct servers.")
        for server in self.servers:
            if (
                server.is_loopback
                or server.is_multicast
                or server.is_link_local
                or server.is_reserved
                or int(server) < 2**24
                or str(server) == "10.0.0.1"
            ):
                raise ValueError("Use a unicast resolver other than the router.")
        return self


type WanScope = Literal["private", "shared", "global", "other", "unavailable"]


class DnsStatus(Record):
    """Compare saved preferences with WAN observations without disclosing account credentials."""

    internet: InternetSettings
    role: OperationMode
    ddns: DdnsStatus
    wan_scope: WanScope
    dns_enabled: bool
    active_servers: tuple[IPv4Address, ...]
    uses_gateway: bool
    comparison: Literal["automatic", "matched", "different", "unavailable"]


def wan_scope(wan: WanStatus, role: OperationMode) -> WanScope:
    """Classify the router's WAN without contacting an external service."""
    address = wan.address
    scope: WanScope
    if not wan.enabled or address.is_unspecified or role.mode != "router":
        scope = "unavailable"
    elif any(address in network for network in _PRIVATE):
        scope = "private"
    elif address in _SHARED:
        scope = "shared"
    elif address.is_global and not address.is_multicast:
        scope = "global"
    else:
        scope = "other"
    return scope


def dns_status(internet: InternetSettings, wan: WanStatus, role: OperationMode, ddns: DdnsStatus) -> DnsStatus:
    """Classify the WAN address without claiming passthrough, reachability or registration."""
    scope = wan_scope(wan, role)
    servers = tuple(server for server in wan.dns_servers if not server.is_unspecified)
    if not wan.dns_enabled or scope == "unavailable":
        servers = ()
    comparison: Literal["automatic", "matched", "different", "unavailable"]
    if not servers:
        comparison = "unavailable"
    elif internet.dns_mode == "automatic":
        comparison = "automatic"
    else:
        comparison = "matched" if servers == internet.manual_dns_servers else "different"
    return DnsStatus(
        internet=internet,
        role=role,
        ddns=ddns,
        wan_scope=scope,
        dns_enabled=wan.dns_enabled,
        active_servers=servers,
        uses_gateway=wan.gateway in servers,
        comparison=comparison,
    )


class DnsForm(Record):
    """Session-bound Ethernet form. Never expose the account, hardware or session fields."""

    action: SecretStr = Field(exclude=True, repr=False)
    body: SecretBytes = Field(exclude=True, repr=False)


_HIDDEN: Final = (
    "h_WANAssign",
    "h_DNSAssign",
    "h_MACAssign",
    "default_wan_mac",
    "computer_mac",
    "current_wan_mac",
    "c4_WPethr",
    "c4_WMask",
    "c4_WGateway",
    "c4_DAddr",
    "c4_PDAddr",
    "h_loginreq",
    "runtest",
    "todo",
    "this_file",
    "next_file",
    "SID",
)
_TEXT: Final = (
    "Spoofmac",
    "system_name",
    "domain_name",
    *(f"{name}{i}" for name in ("WPethr", "WMask", "WGateway", "DAddr", "PDAddr") for i in range(1, 5)),
)


def dns_form(document: bytes, expected: InternetSettings, request: DnsRequest) -> DnsForm:
    """Encode only the reviewed no-login DHCP form with default WAN MAC and Test disabled."""
    if parse_internet(document) != expected:
        raise RouterError("Internet preferences changed. Refresh before continuing.")
    page = Display(document)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        page.root.find(".//base") is not None
        or form.get("method", "").upper() != "POST"
        or not re.fullmatch(r"/?setup\.cgi\?id=[A-Za-z0-9]{16}", action)
        or form.get("onsubmit") != "buttonToDisabled(document.forms[0])"
    ):
        raise ValueError
    page.root = form
    names = [node.get("name") for node in form.iter("input", "select", "button", "textarea")]
    reviewed = (*_HIDDEN, *_TEXT, "Apply", "Cancel", "Test", "loginreq", "WANAssign", "MACAssign", "DNSAssign")
    if set(names) != set(reviewed) or len(names) != len(reviewed) + 5 or form.find(".//input[@disabled]") is not None:
        raise ValueError
    (submit,) = form.findall(".//input[@name='Apply']")
    if submit.get("type", "").lower() != "submit" or submit.get("onclick") != "return checkData()":
        raise ValueError
    page.field("Cancel", "reset")
    page.field("Test", "button")
    for name in _TEXT:
        page.field(name, "text")
    fields = {key: page.field(key) for key in _HIDDEN}
    if (
        fields["todo"] != "save"
        or fields["runtest"]
        or fields["this_file"] != "BAS_ATM_ether.htm"
        or fields["next_file"] != "BAS_basic.htm"
        or fields["h_WANAssign"] != "Dynamic"
        or fields["h_MACAssign"] != "0"
        or fields["h_loginreq"] != "no"
        or not fields["default_wan_mac"]
        or fields["default_wan_mac"] != fields["current_wan_mac"]
    ):
        raise ValueError
    for key in ("system_name", "domain_name"):
        fields[key] = page.field(key, "text")
        if not re.fullmatch(r"[ -~]*", fields[key]):
            raise ValueError
    fields["h_DNSAssign"] = "1" if request.mode == "manual" else "0"
    for name in ("loginreq", "WANAssign", "DNSAssign", "MACAssign"):
        fields[name] = fields["h_" + name]
    if request.mode == "manual":
        for index, prefix in enumerate(("DAddr", "PDAddr")):
            value = str(request.servers[index]) if index < len(request.servers) else ""
            fields["c4_" + prefix] = value
            for i, octet in enumerate(value.split(".") if value else [""] * 4, 1):
                fields[f"{prefix}{i}"] = octet
    return DnsForm(action=SecretStr("/" + action.lstrip("/")), body=SecretBytes(urlencode(fields).encode()))


def validate_dns(request: DnsRequest, expected: DnsStatus) -> None:
    """Reject unreviewed profiles and no-op saves before requesting a form."""
    DnsRequest.model_validate(request.model_dump())
    settings = expected.internet
    if (
        expected.role.mode != "router"
        or settings.address_mode != "dhcp"
        or settings.mac_mode != "default"
        or expected.wan_scope == "unavailable"
    ):
        raise RouterError("DNS changes require an active router with DHCP WAN and default MAC.")
    if (settings.dns_mode, settings.manual_dns_servers) == (request.mode, request.servers):
        raise RouterError("Requested DNS preferences are already configured.")


async def submit_dns(
    host: str, username: str, password: SecretStr, verify: bool, expected: InternetSettings, request: DnsRequest
) -> None:
    """Get a fresh form and send exactly one save. The caller independently reads back the result."""
    if host != "10.0.0.1":
        raise RouterError("DNS changes require the approved router.")
    origin = f"https://{host}"
    headers = {"Origin": origin, "Referer": origin + DNS_PAGE, "Content-Type": "application/x-www-form-urlencoded"}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        try:
            for path in (DNS_MENU, DNS_PAGE):
                response = await http.get(path, auth=None)
                if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                    "basic "
                ):
                    response = await http.get(path)
                if response.status_code != 200:
                    raise ValueError
                if path == DNS_MENU:
                    require_ethernet(response.content)
            form = dns_form(response.content, expected, request)
        except (ValueError, KeyError, etree.LxmlError, httpx.HTTPError):
            raise RouterError("Unrecognized Internet Setup form. No DNS save submitted.") from None
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), headers=headers, content=form.body.get_secret_value())
