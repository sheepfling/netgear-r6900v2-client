"""Explicit single-reservation writes for the reviewed R6900v2 LAN form."""

import re
from contextlib import suppress
from typing import Final
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import SecretBytes, SecretStr

from ._model import Record
from .dhcp import Dhcp, DhcpSnapshot, parse_reservations, parse_settings
from .display import Display
from .firewall import Firewall
from .network_plan import NetworkRequest, plan_network, verify_dhcp_change
from .soap import RouterError

__all__ = ["apply_reservation"]

LAN_PATH: Final[str] = "/LAN_lan.htm&todo=cfg_init"
_EDITOR: Final[str] = "LAN_reserv_add.htm"
_EDIT: Final[str] = "LAN_reserv_edit.htm"
_LAN_FILE: Final[str] = "LAN_lan.htm"


class ReservationForm(Record):
    """Ephemeral form action and body, both carrying private firmware data."""

    action: SecretStr
    body: SecretBytes


def _form(document: bytes, source: str) -> tuple[Display, SecretStr]:
    """Recognize a single same-router form before using any session fields."""
    page = Display(document)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        form.get("method", "").lower() != "post"
        or not re.fullmatch(r"/?setup\.cgi(?:\?id=[A-Za-z0-9]{16})?", action)
        or page.root.find(".//base") is not None
        or page.field("this_file") != source
        or page.field("next_file") != _LAN_FILE
    ):
        raise ValueError
    page.root = form
    return page, SecretStr("/" + action.lstrip("/"))


def encode_lan_action(document: bytes, before: DhcpSnapshot, request: NetworkRequest) -> ReservationForm:
    """Resolve the target against the fresh display before encoding its zero-based radio selection."""
    creating = request.operation == "create"
    selection = ""
    if not creating:
        target = request.expected_reservation
        position = before.reservation_index(target) if target else None
        if position is None:
            raise ValueError
        selection = str(position)
    page, action = _form(document, _LAN_FILE)
    if (
        page.field("h_rip_direction") != "both"
        or page.field("h_sysRIPVersion") != "0"
        or page.field("h_wds") != "disable"
        or page.field("h_apmode") != "1"
        or page.field("dhcp_server", "checkbox") != "dhcp_server"
        or page.field("h_dhcp_server") != "enable"
        or page.field("h_ruleSelect") not in ("", "0")
    ):
        raise ValueError
    for key, value in (("rip_direction", "Both"), ("sysRIPVersion", "Disable")):
        if [code for code, _ in page.options(key)].count(value) != 1:
            raise ValueError
    fields: dict[str, str] = {
        "todo": "nbtscan" if creating else request.operation,
        "this_file": _LAN_FILE,
        "next_file": _EDITOR if creating else _LAN_FILE,
        "SID": page.field("SID"),
        "device_name": page.field("device_name", "text"),
        "dhcp_server": "dhcp_server",
        "rip_direction": "Both",
        "sysRIPVersion": "Disable",
        "h_ruleSelect": selection,
    }
    if not creating:
        fields["ruleSelect"] = selection
    for name in ("h_apmode", "h_wds", "h_rip_direction", "h_sysRIPVersion", "h_dhcp_server"):
        fields[name] = page.field(name)
    for name in ("sysLANIPAddr", "sysLANSubnetMask", "sysPoolStartingAddr", "sysPoolFinishAddr"):
        address = page.field("c4_" + name)
        fields["c4_" + name] = address
        for index, octet in enumerate(address.split("."), 1):
            if index == 4 or not name.startswith("sysPool"):
                fields[f"{name}{index}"] = octet
    return ReservationForm(action=action, body=SecretBytes(urlencode(fields).encode("ascii")))


def validate_rename(request: NetworkRequest) -> None:
    """Allow only a name change while retaining the original IP and MAC."""
    old, new = request.expected_reservation, request.reservation
    if not old or not new or old.ip != new.ip or old.mac.casefold() != new.mac.casefold() or old.name == new.name:
        raise RouterError("Only reservation name changes are supported for edits.")


def encode_reservation(document: bytes, request: NetworkRequest, before: DhcpSnapshot) -> ReservationForm:
    """Check editor identity, original assignment and selected position before saving."""
    editing = request.operation == "edit"
    source = _EDIT if editing else _EDITOR
    page, action = _form(document, source)
    row = request.reservation
    if row is None or page.field("todo") != "save":
        raise ValueError
    page.field("c4_rsv_ip")
    page.field("apply" if editing else "Add", "submit")
    fields: dict[str, str] = {
        "todo": "save",
        "this_file": source,
        "next_file": _LAN_FILE,
        "SID": page.field("SID"),
        "c4_rsv_ip": str(row.ip),
        "dv_name": row.name,
        "rsv_mac": row.mac.upper(),
    }
    if editing:
        validate_rename(request)
        old = request.expected_reservation
        position = before.reservation_index(old) if old else None
        if (
            old is None
            or position is None
            or page.field("edit") != "1"
            or page.field("h_ruleSelect") != str(position)
            or page.field("c4_rsv_ip") != str(old.ip)
            or page.field("rsv_mac", "text").casefold() != old.mac.casefold()
            or page.field("dv_name", "text") != old.name
        ):
            raise ValueError
        fields["edit"] = "1"
        fields["h_ruleSelect"] = str(position)
        fields["rsv_mac"] = page.field("rsv_mac", "text")
    for index, octet in enumerate(str(row.ip).split("."), 1):
        fields[f"rsv_ip{index}"] = octet
    for name in ("dv_name", "rsv_mac", "rsv_ip1", "rsv_ip2", "rsv_ip3", "rsv_ip4"):
        page.field(name, "text")
    return ReservationForm(action=action, body=SecretBytes(urlencode(fields).encode("ascii")))


async def apply_reservation(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    request: NetworkRequest,
    expected: DhcpSnapshot,
    confirm: bool,
) -> DhcpSnapshot:
    """Submit once after fresh checks. Always attempt independent readback after a write."""
    if confirm is not True or host != "10.0.0.1":
        raise RouterError("Explicit confirmation and the approved router are required.")
    if request.forward or request.expected_forward:
        raise RouterError("Only DHCP reservation changes are supported.")
    if request.operation == "edit":
        validate_rename(request)
    deleting = request.operation == "delete"
    settings = expected.settings
    if not settings.enabled:
        raise RouterError("Reservation changes require enabled DHCP.")
    rows = expected.reservations
    if len({entry.ip for entry in rows}) != len(rows) or len({entry.mac.casefold() for entry in rows}) != len(rows):
        raise RouterError("Duplicate IP or MAC in reservation table. Resolve the ambiguity before making changes.")
    if request.operation != "create" and (
        not request.expected_reservation or expected.reservation_index(request.expected_reservation) is None
    ):
        raise RouterError("The expected reservation is missing or changed.")
    row = request.reservation
    if row and (
        not settings.pool_start <= row.ip <= settings.pool_end or not re.fullmatch(r"[A-Za-z0-9_-]{1,20}", row.name)
    ):
        raise RouterError("Use an in-pool address and a short ASCII device label.")
    forwards = await Firewall(host, username, password, verify).list_port_forwards() if deleting else []
    if plan_network(expected, forwards, request).reservation != request.operation:
        raise RouterError("Reservation request conflicts with the baseline or a static forward.")
    origin = f"https://{host}"
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": origin, "Referer": origin + LAN_PATH}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        try:
            # Match the display reader's Basic challenge on the safe LAN read only.
            response = await http.get(LAN_PATH, auth=None)
            if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                "basic "
            ):
                response = await http.get(LAN_PATH)
            if response.status_code != 200:
                raise ValueError
            document = response.content
            before = DhcpSnapshot(settings=parse_settings(document), reservations=tuple(parse_reservations(document)))
            if before != expected:
                raise RouterError("LAN settings or assignments changed. Refresh the snapshot.")
            form = encode_lan_action(document, before, request)
            if not deleting:
                editor = await http.post(
                    form.action.get_secret_value(), headers=headers, content=form.body.get_secret_value()
                )
                if editor.status_code != 200:
                    raise ValueError
                headers["Referer"] = origin + form.action.get_secret_value()
                form = encode_reservation(editor.content, request, before)
        except (ValueError, etree.LxmlError, httpx.HTTPError):
            raise RouterError("Could not validate the reservation form. No change submitted.") from None
        # The firmware can commit before dropping the connection. Never replay the write.
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), headers=headers, content=form.body.get_secret_value())
    try:
        after = await Dhcp(host, username, password, verify).snapshot()
    except RouterError:
        raise RouterError("Reservation outcome unknown. Read LAN Setup before taking further action.") from None
    outcome = verify_dhcp_change(before, after, request)
    if outcome != "matched":
        raise RouterError(f"Reservation readback failed ({outcome}). Inspect LAN Setup before retrying.")
    return after
