"""Single-save pool and connected-device access operations for the R6900v2."""

import re
from contextlib import suppress
from typing import Final, Literal
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import SecretBytes, SecretStr

from ._model import Record
from .administration import AccessControl, ConnectedDevice, parse_access_control
from .dhcp import DhcpSnapshot, parse_reservations, parse_settings
from .display import Display
from .reservations import LAN_PATH, PoolChange, ReservationForm, encode_lan_action
from .soap import RouterError

__all__ = ["AccessChange"]

ACCESS_PATH: Final = "/AccessControl.htm&todo=cfg_init"


class AccessChange(Record):
    """Change only the decision for an exact connected row under an enabled policy."""

    device: ConnectedDevice
    status: Literal["allowed", "blocked"]

    def target(self, before: AccessControl) -> AccessControl:
        """Require a unique device and preserve the global policy and all other rows."""
        mac = self.device.mac.casefold()
        rows = [row for row in before.connected if row.mac.casefold() == mac]
        if (
            not before.enabled
            or rows != [self.device]
            or self.device.status == self.status
            or any(row.mac.casefold() == mac for row in (*before.offline_allowed, *before.offline_blocked))
        ):
            raise RouterError("Require an enabled policy and one current device with a different status.")
        updated = self.device.model_copy(update={"status": self.status})
        return before.model_copy(
            update={"connected": tuple(updated if row == self.device else row for row in before.connected)}
        )


def access_form(document: bytes, change: AccessChange, before: AccessControl) -> ReservationForm:
    """Bind one checkbox to the expected MAC. Reject the management device."""
    change.target(before)
    if parse_access_control(document) != before:
        raise RouterError("Access policy or devices changed. Refresh before continuing.")
    page = Display(document)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        page.root.find(".//base") is not None
        or form.get("method", "").lower() != "post"
        or not re.fullmatch(r"/?setup\.cgi\?id=[a-zA-Z0-9]{16}", action)
    ):
        raise ValueError
    scripts = "\n".join(node.text or "" for node in page.root.iter("script"))
    (manager,) = re.findall(r'\bvar\s+man_mac\s*=\s*"((?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2})"\s*;', scripts)
    if manager.casefold() == change.device.mac.casefold() or not any(
        row.mac.casefold() == manager.casefold() for row in before.connected
    ):
        raise RouterError("Cannot change the management device or identify it safely.")
    page.root = form
    boxes = form.findall(".//input[@name='device_sel']")
    if len(boxes) != len(before.connected):
        raise ValueError
    for box, row in zip(boxes, before.connected, strict=True):
        if (
            box.get("type", "").lower() != "checkbox"
            or box.get("value", "").lower() != row.mac.lower()
            or box.get("checked") is not None
        ):
            raise ValueError
    box = boxes[before.connected.index(change.device)]
    if box.get("disabled") is not None:
        raise ValueError
    mac = str(box.get("value"))
    fields = {
        key: page.field(key)
        for key in (
            "todo",
            "this_file",
            "next_file",
            "cur_dev_flag",
            "edit_dev_info",
            "edit_devmac",
            "allow_or_block",
            "h_acswitch",
            "h_acmode",
            "block_devmac",
            "allow_devmac",
            "del_allowmac",
            "del_blockmac",
            "Text",
            "SID",
        )
    }
    if (
        fields["todo"] != "save"
        or fields["this_file"] != "AccessControl.htm"
        or fields["next_file"] != "AccessControl.htm"
        or fields["cur_dev_flag"] != "0"
        or any(
            fields[k]
            for k in (
                "edit_dev_info",
                "edit_devmac",
                "allow_or_block",
                "block_devmac",
                "allow_devmac",
                "del_allowmac",
                "del_blockmac",
                "Text",
            )
        )
    ):
        raise ValueError
    fields["acswitch"] = page.field("acswitch", "checkbox")
    fields["acmode"] = fields["h_acmode"]
    fields["device_sel"] = mac
    fields["block_devmac" if change.status == "blocked" else "allow_devmac"] = mac + "\x01"
    return ReservationForm(action=SecretStr("/" + action.lstrip("/")), body=SecretBytes(urlencode(fields).encode()))


async def save_lan_change(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    change: PoolChange | AccessChange,
    expected: DhcpSnapshot | AccessControl,
    confirm: bool,
    wired: bool,
) -> None:
    """Revalidate a reviewed local form before one write. Callers check independent readback."""
    if confirm is not True or wired is not True or host != "10.0.0.1":
        raise RouterError("Require confirmation, wired access and the approved router.")
    path = LAN_PATH if isinstance(change, PoolChange) else ACCESS_PATH
    origin = f"https://{host}"
    async with httpx.AsyncClient(
        base_url=origin,
        auth=(username, password.get_secret_value()),
        verify=verify,
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        try:
            result = await http.get(path, auth=None)
            if result.status_code == 401 and result.headers.get("www-authenticate", "").lower().startswith("basic "):
                result = await http.get(path)
            if result.status_code != 200:
                raise ValueError
            document = result.content
            if isinstance(change, PoolChange) and isinstance(expected, DhcpSnapshot):
                if (
                    DhcpSnapshot(settings=parse_settings(document), reservations=tuple(parse_reservations(document)))
                    != expected
                ):
                    raise RouterError("DHCP state changed. Refresh before continuing.")
                form = encode_lan_action(document, expected, change)
            elif isinstance(change, AccessChange) and isinstance(expected, AccessControl):
                form = access_form(document, change, expected)
            else:
                raise ValueError
        except (ValueError, etree.LxmlError, httpx.HTTPError):
            raise RouterError("Unexpected LAN form. Nothing submitted.") from None
        headers = {"Origin": origin, "Referer": origin + path, "Content-Type": "application/x-www-form-urlencoded"}
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), content=form.body.get_secret_value(), headers=headers)
