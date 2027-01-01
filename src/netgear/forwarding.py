"""Explicit, single-rule R6900v2 forwarding operations with independent summary readback."""

import re
from collections.abc import Sequence
from contextlib import suppress
from ipaddress import IPv4Address
from typing import Final, Literal
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import SecretBytes, SecretStr

from ._model import Record
from .dhcp import Dhcp
from .display import Display
from .firewall import Firewall, PortForward, parse_forwards
from .network_plan import NetworkRequest, plan_network, verify_forward_change
from .soap import RouterError

__all__ = ["apply_forward"]

type ForwardProtocol = Literal["TCP", "UDP", "TCP/UDP"]
PROTOCOLS: Final = ("TCP/UDP", "TCP", "UDP")

FORWARD_LIST: Final = "/FW_forward.htm&todo=cfg_init"
FORWARD_EDITOR: Final = "/setup.cgi?todo=nbtscan&next_file=FW_forward_service.htm"
_LIST: Final = "FW_forward.htm"
_EDITOR: Final = "FW_forward_service.htm"


class ForwardForm(Record):
    """Short-lived, private destination and encoded fields for one reviewed form."""

    action: SecretStr
    body: SecretBytes


def _page(document: bytes, source: str, router: IPv4Address) -> tuple[Display, SecretStr]:
    """Return the unique reviewed form and its relative action, including the private session ID."""
    page = Display(document)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        form.get("method", "").upper() != "POST"
        or page.root.find(".//base") is not None
        or not re.fullmatch(r"/?setup\.cgi\?id=[A-Za-z0-9]{16}", action)
    ):
        raise ValueError
    page.root = form
    if (
        page.field("this_file") != source
        or page.field("next_file") != _LIST
        or page.field("todo") != "pfw_add"
        or page.field("lanIP") != str(router)
    ):
        raise ValueError
    return page, SecretStr("/" + action.lstrip("/"))


def validate_forward(request: NetworkRequest, expected: tuple[PortForward, ...]) -> None:
    """Restrict the write path to the observed single-rule and single-range workflow."""
    if request.reservation or request.expected_reservation:
        raise RouterError("Supply a forwarding-only request.")
    old = request.expected_forward
    if expected != ((old,) if old else ()):
        raise RouterError("Creation needs an empty table. Rename or deletion requires the sole expected rule.")
    new = request.forward
    if new and (new.protocol not in PROTOCOLS or not re.fullmatch(r"[A-Za-z0-9_-]{1,30}", new.service)):
        raise RouterError("Use a supported protocol and a simple ASCII service label.")
    if (
        old
        and new
        and (
            new.server_ip != old.server_ip
            or new.service == old.service
            or new.summary().external_ports != old.external_ports
            or new.summary().internal_ports != old.internal_ports
        )
    ):
        raise RouterError("Only a service rename is supported.")
    rule = new.summary() if new else old
    if not rule or len(rule.external_ports) != 1 or rule.external_ports != rule.internal_ports:
        raise RouterError("Use one identical internal and external port range.")


def forward_selection(document: bytes, old: PortForward, router: IPv4Address, *, delete: bool = False) -> ForwardForm:
    """Bind the one-based selector to the sole exact row before editing or deleting it."""
    if parse_forwards(document) != [old]:
        raise ValueError
    page, action = _page(document, _LIST, router)
    (radio,) = page.root.findall(".//input[@name='RouteSelect']")
    if (
        radio.get("type", "").lower() != "radio"
        or radio.get("value") != "1"
        or radio.get("disabled") is not None
        or not any(t.get("id") == "PortForwarding" for t in radio.iterancestors("table"))
        or page.field("entryData") != f"*{old.service};{old.server_ip}^1"
    ):
        raise ValueError
    fields: dict[str, str] = {
        "serv_type": "pf",
        "svs_gm": page.options("svs_gm")[0][0],
        "RouteSelect": "1",
        "ruleSelect": "1",
        "h_ruleSelect": "1",
        "edit": "",
        "todo": "delete" if delete else "edit",
        "lanIP": str(router),
        "this_file": _LIST,
        "next_file": _LIST,
        "SID": page.field("SID"),
        "SV_IP4": "",
    }
    for i, value in enumerate(str(router).split(".")[:3], 1):
        fields[f"SV_IP{i}"] = value
    for key in ("h_pfw_name", "c4_pfw_ip", "h_pfw_proto", "h_pfw_ex_range", "h_pfw_in_range"):
        if page.field(key):
            raise ValueError
        fields[key] = ""
    return ForwardForm(action=action, body=SecretBytes(urlencode(fields).encode("ascii")))


def validate_forward_editor(
    document: bytes, old: PortForward | None, router: IPv4Address, protocol: ForwardProtocol
) -> tuple[Display, SecretStr]:
    """Check the selected service, protocol code, destination and ranges before rename or removal."""
    page, action = _page(document, _EDITOR, router)
    if page.options("srvtype") != [("BOTH", "TCP/UDP"), ("TCP", "TCP"), ("UDP", "UDP")]:
        raise ValueError
    span = f"{old.external_ports[0].start}-{old.external_ports[0].end}" if old else ""
    selection = "1" if old else "0"
    if (
        page.field("entryData") != (f"*{old.service};{old.server_ip}^1" if old else "^0")
        or page.field("same_range", "checkbox") != "use_same_port"
        or page.field("edit") != "0"
        or page.field("h_ruleSelect") != selection
        or page.field("ruleSelect")
        or page.field("c4_server_ip") != (str(old.server_ip) if old else "")
        or page.field("h_srvtype") != (str(PROTOCOLS.index(protocol)) if old else "")
        or page.field("portname", "text") != (old.service if old else "")
        or any(page.field(key, "text") != (span if old else "") for key in ("ex_port_range", "in_port_range"))
    ):
        raise ValueError
    return page, action


def forward_save(document: bytes, request: NetworkRequest, router: IPv4Address) -> ForwardForm:
    """Encode the custom editor fields without changing destination or ports on a rename."""
    old = request.expected_forward
    row = request.forward
    if not row:
        raise ValueError
    page, action = validate_forward_editor(document, old, router, row.protocol)
    span = f"{row.external.start}-{row.external.end}"
    selection = "1" if old else "0"
    fields: dict[str, str] = {
        "portname": row.service,
        "srvtype": "BOTH" if row.protocol == "TCP/UDP" else row.protocol,
        "ex_port_range": span,
        "in_port_range": span,
        "todo": "pfw_add",
        "h_pfw_name": row.service,
        "c4_pfw_ip": str(row.server_ip),
        "h_pfw_proto": str(PROTOCOLS.index(row.protocol)),
        "h_pfw_ex_range": span,
        "h_pfw_in_range": span,
        "h_ruleSelect": selection,
        "ruleSelect": "1" if old else "",
        "edit": selection,
        "lanIP": str(router),
        "h_srvtype": page.field("h_srvtype"),
        "c4_server_ip": page.field("c4_server_ip"),
        "this_file": _EDITOR,
        "next_file": _LIST,
        "SID": page.field("SID"),
    }
    if old:
        fields["same_range"] = "use_same_port"
    for index, octet in enumerate(str(row.server_ip).split("."), 1):
        page.field(f"server_ip{index}", "text")
        fields[f"server_ip{index}"] = octet
    return ForwardForm(action=action, body=SecretBytes(urlencode(fields).encode("ascii")))


async def read_forward_page(http: httpx.AsyncClient, path: str) -> bytes:
    """Answer a single Basic challenge only for approved display reads."""
    if path not in (FORWARD_LIST, FORWARD_EDITOR):
        raise ValueError
    response = await http.get(path, auth=None)
    if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith("basic "):
        response = await http.get(path)
    if response.status_code != 200:
        raise ValueError
    return response.content


async def apply_forward(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    request: NetworkRequest,
    expected: Sequence[PortForward],
    confirm: bool,
    expected_protocol: ForwardProtocol,
) -> list[PortForward]:
    """Submit a single explicit operation and compare the complete visible forwarding table."""
    if confirm is not True or host != "10.0.0.1":
        raise RouterError("Explicit confirmation and the approved router are required.")
    if request.expected_forward and (
        expected_protocol not in PROTOCOLS or (request.forward and request.forward.protocol != expected_protocol)
    ):
        raise RouterError("Expected protocol must match the existing rule.")
    before = tuple(expected)
    validate_forward(request, before)
    router = IPv4Address(host)
    lan = await Dhcp(host, username, password, verify).snapshot()
    if lan.settings.router_address != router or plan_network(lan, before, request).forward != request.operation:
        raise RouterError("Forwarding proposal conflicts with LAN or static rule state.")
    origin = f"https://{host}"
    headers = {"Origin": origin, "Referer": origin + FORWARD_LIST, "Content-Type": "application/x-www-form-urlencoded"}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        try:
            document = await read_forward_page(http, FORWARD_LIST)
            if tuple(parse_forwards(document)) != before:
                raise RouterError("Forwarding table changed. Refresh before continuing.")
            if request.operation == "create":
                editor = await read_forward_page(http, FORWARD_EDITOR)
                headers["Referer"] = origin + FORWARD_EDITOR
                form = forward_save(editor, request, router)
            else:
                old = request.expected_forward
                if old is None:
                    raise ValueError
                selection = forward_selection(document, old, router)
                response = await http.post(
                    selection.action.get_secret_value(), headers=headers, content=selection.body.get_secret_value()
                )
                if response.status_code != 200:
                    raise ValueError
                if request.operation == "edit":
                    headers["Referer"] = origin + selection.action.get_secret_value()
                    form = forward_save(response.content, request, router)
                else:
                    # The list omits protocol. Check the editor, then reacquire a fresh selector and session.
                    validate_forward_editor(response.content, old, router, expected_protocol)
                    refreshed = await read_forward_page(http, FORWARD_LIST)
                    form = forward_selection(refreshed, old, router, delete=True)
        except (ValueError, IndexError, etree.LxmlError, httpx.HTTPError):
            raise RouterError("Unrecognized forwarding form. No rule change submitted.") from None
        # A response can be lost after commit. Never resend a mutation.
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), headers=headers, content=form.body.get_secret_value())
    try:
        after = await Firewall(host, username, password, verify).list_port_forwards()
    except RouterError:
        raise RouterError("Unknown forwarding outcome. Inspect the router before retrying.") from None
    if verify_forward_change(before, after, request) != "summary_match":
        raise RouterError("Forwarding readback differs. Inspect the router before retrying.")
    return after
