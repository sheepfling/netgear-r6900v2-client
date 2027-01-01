"""Read only the reviewed R6900v2 navigation documents over HTTPS."""

from ipaddress import IPv4Address
from typing import Literal, get_args

import httpx
from lxml import etree
from pydantic import Field

from ._model import Record
from .pages import Topic
from .soap import RouterError

__all__ = [
    "DocumentPath",
    "HomeMenu",
    "fetch_advanced",
    "fetch_document",
    "fetch_header",
    "fetch_home",
    "parse_home",
    "read_home",
]


class HomeMenu(Record):
    """Recognized labels in the router's home document."""

    model: Literal["R6900v2"] = Field(default="R6900v2", description="Verified page title model.")
    items: tuple[Topic, ...] = Field(description="Unique known menu labels in document order.")


async def read_home(host: str, username: str, password: str, *, verify: bool = True) -> HomeMenu:
    """Return recognized menu labels without following links or retaining settings.

    Raises:
        RouterError: The HTTPS request failed or the page was not recognized.
        ValueError: The address is invalid for a local router.
    """
    document = await fetch_home(host, username, password, verify=verify)
    return parse_home(document)


async def fetch_home(host: str, username: str, password: str, *, verify: bool = True) -> bytes:
    """Fetch only the HTTPS root. Keep the returned private HTML in memory."""
    return await fetch_document(host, username, password, "/", verify)


async def fetch_header(host: str, username: str, password: str, *, verify: bool = True) -> bytes:
    """Read the previously observed display header of this router only."""
    if host != "10.0.0.1":
        raise RouterError("Header capture is limited to the approved router.")
    return await fetch_document(host, username, password, "/top.html", verify)


async def fetch_advanced(host: str, username: str, password: str, *, verify: bool = True) -> bytes:
    """Read the previously displayed Advanced menu document without opening its links."""
    if host != "10.0.0.1":
        raise RouterError("Advanced navigation is limited to the approved router.")
    return await fetch_document(host, username, password, "/adv_index.htm&todo=cfg_init", verify)


type DocumentPath = Literal[
    "/",
    "/top.html",
    "/LAN_lan.htm&todo=cfg_init",
    "/STR_routes.htm&todo=cfg_init",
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
    "/FW_forward.htm&todo=cfg_init",
    "/FW_pt.htm",
    "/UPNP_upnp.htm&todo=cfg_init",
    "/adv_index.htm&todo=cfg_init",
    "/setup.cgi?next_file=RST_st_dhcp.htm",
    "/RST_stattbl.htm",
    "/RST_interval.htm",
    "/FW_log.htm&todo=cfg_init",
]


async def fetch_document(
    host: str,
    username: str,
    password: str,
    path: DocumentPath,
    verify: bool,
) -> bytes:
    """Return the requested reviewed document in memory without following redirects."""
    if path not in get_args(DocumentPath.__value__) or (path != "/" and host != "10.0.0.1"):
        raise RouterError("Unapproved display document.")
    address = IPv4Address(host)
    if not address.is_private or address.is_unspecified or address.is_loopback:
        raise ValueError("Expected a private LAN IPv4 address.")
    url = f"https://{address}{path}"
    try:
        async with httpx.AsyncClient(
            verify=verify,
            trust_env=False,
            follow_redirects=False,
            timeout=30.0 if path in ("/AccessControl.htm&todo=cfg_init", "/QOS_main.htm") else 5.0,
        ) as http:
            response = await http.get(url)
            if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                "basic "
            ):
                response = await http.get(url, auth=(username, password))
            response.raise_for_status()
            if response.status_code != 200:
                raise RouterError("Unexpected router response.")
    except httpx.HTTPError:
        raise RouterError("Router display request failed. Check HTTPS and login.") from None
    return response.content


def parse_home(document: bytes) -> HomeMenu:
    """Return recognized labels from the expected router document in DOM order."""
    root = etree.fromstring(document, parser=etree.HTMLParser(no_network=True))
    if root is None or (root.findtext(".//title") or "").strip() != "NETGEAR Router R6900v2":
        raise RouterError("Unrecognized router home page.")
    labels = {topic.value: topic for topic in Topic}
    items: list[Topic] = []
    for span in root.iter("span"):
        topic = labels.get(" ".join((span.text or "").split()))
        if topic is not None and topic not in items:
            items.append(topic)
    if Topic.HOME not in items:
        raise RouterError("Home menu missing.")
    return HomeMenu(items=tuple(items))
