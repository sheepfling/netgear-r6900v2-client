"""Single-band changes through the R6900v2 Advanced Wireless form."""

import re
from contextlib import suppress
from typing import Final
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import SecretBytes, SecretStr

from ._model import Record
from .display import Display
from .policies import AdvancedWireless, parse_advanced_wireless
from .settings import Settings
from .soap import RouterError
from .wifi_plan import WifiRequest

__all__ = ["apply_radio"]

RADIO_PAGE: Final = "/WLG_dualband_adv.htm&todo=cfg_init"
_SWITCHES: Final = (
    "enable_ap",
    "enable_ap_an",
    "wireless_schedule",
    "wireless_schedule_an",
    "pin_enable",
    "wps_auto_lockdown",
    "wsc_config",
    "wsc_config_an",
    "beamfromaing_enable",
    "mumimo_enable",
    "airtimefairness_enable",
    "enable_other_mode",
    "bridge_Assign",
    "bridge_DNSAssign",
)
_SELECTS: Final = ("enable_shortpreamble", "enable_shortpreamble_an", "wifi_power_percent", "wifi_power_percent1")
_BRIDGE: Final = ("bridge_ether", "bridge_Mask", "bridge_Gateway", "bridge_DAddr", "bridge_PDAddr")
_TEXT: Final = (
    "frag",
    "rts",
    "frag_an",
    "rts_an",
    "max_pin_failed",
    "device_name",
    *(f"{key}{i}" for key in _BRIDGE for i in range(1, 5)),
)
_HIDDEN: Final = (
    *("h_" + key for key in _SWITCHES + _SELECTS),
    *("c4_" + key for key in _BRIDGE),
    "h_wl0_type",
    "h_authAlgm",
    "h_wl0_on",
    "h_wl1_on",
    "show_wps_alert",
    "wifi_btn_on",
    "h_idx_num",
    "h_enable_bridge_mode",
    "save_only",
    "todo",
    "this_file",
    "next_file",
    "ruleSelect",
    "ruleSelect_an",
    "h_ruleSelect",
    "h_ruleSelect_an",
    "nBand",
    "SID",
)


class RadioForm(Record):
    """Keep the session action and private form contents out of diagnostics."""

    action: SecretStr
    body: SecretBytes


def radio_target(
    request: WifiRequest, before: AdvancedWireless, wired: bool, accept_long_preamble: bool
) -> AdvancedWireless:
    """Compute the sole permitted readback, including the UI's default for an unset 5 GHz preamble."""
    if (request.radio_2_4 is None) == (request.radio_5 is None) or any(
        value is not None
        for value in (request.channel_2_4, request.channel_5, request.smart_connect, request.rotate_password)
    ):
        raise RouterError("Request exactly one radio switch and no other Wi-Fi changes.")
    desired = request.radio_2_4 if request.radio_2_4 is not None else request.radio_5
    if type(desired) is not bool:
        raise RouterError("Use a boolean for the radio switch.")
    low, high = before.band_2_4, before.band_5
    if any(b.schedule_enabled or b.off_periods for b in (low, high)):
        raise RouterError("Radio changes require disabled schedules and empty period tables.")
    if request.radio_2_4 is not None:
        low = low.model_copy(update={"enabled": desired})
    else:
        high = high.model_copy(update={"enabled": desired})
    if (low, high) == (before.band_2_4, before.band_5):
        raise RouterError("Radio already has the requested setting.")
    if not low.enabled and not high.enabled:
        raise RouterError("Cannot disable the last enabled radio.")
    if not desired and wired is not True:
        raise RouterError("Confirm wired management access before disabling a radio.")
    if low.preamble is None:
        raise RouterError("Unrecognized 2.4 GHz preamble.")
    if high.preamble is None:
        if accept_long_preamble is not True:
            raise RouterError("Saving would set the blank 5 GHz preamble to long. Explicit consent required.")
        high = high.model_copy(update={"preamble": "long"})
    return before.model_copy(update={"band_2_4": low, "band_5": high})


def encode_radio(document: bytes, before: AdvancedWireless, target: AdvancedWireless) -> RadioForm:
    """Rebuild only the reviewed form, using fresh values for unrelated controls."""
    if parse_advanced_wireless(document) != before:
        raise RouterError("Wireless settings changed. Refresh before continuing.")
    page = Display(document)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        form.get("method", "").upper() != "POST"
        or page.root.find(".//base") is not None
        or not re.fullmatch(r"/?setup\.cgi\?id=[A-Za-z0-9]{16}", action)
        or form.get("onsubmit") != "buttonToDisabled(document.forms[0])"
    ):
        raise ValueError
    page.root = form
    (submit,) = form.findall(".//input[@name='Apply']")
    if submit.get("type", "").lower() != "submit" or submit.get("onclick") != "return checkData(0);":
        raise ValueError
    names = [
        node.get("name")
        for node in form.iter("input", "select", "textarea", "button")
        if node.get("type", "").lower() != "button"
    ]
    reviewed = {*_HIDDEN, *_TEXT, *_SWITCHES, *_SELECTS, "Apply", "bridge_page", "enable_bridge_mode"}
    if len(names) != len(reviewed) or set(names) != reviewed or form.find(".//*[@disabled]") is not None:
        raise ValueError
    fields = {key: page.field(key) for key in _HIDDEN}
    if (
        fields["this_file"] != "WLG_dualband_adv.htm"
        or fields["next_file"] != fields["this_file"]
        or fields["todo"] != "save"
        or fields["wifi_btn_on"] != "1"
        or fields["show_wps_alert"] != "0"
        or fields["h_enable_bridge_mode"]
        or page.field("enable_bridge_mode", "radio") != "1"
        or page.switch("enable_other_mode")
        or fields["h_wl0_on"] != str(int(before.band_2_4.enabled))
        or fields["h_wl1_on"] != str(int(before.band_5.enabled))
        or any(fields[k] for k in ("ruleSelect", "ruleSelect_an", "h_ruleSelect", "h_ruleSelect_an", "nBand"))
    ):
        raise ValueError
    fields.update((key, page.field(key, "text")) for key in _TEXT)
    fields["bridge_page"] = page.field("bridge_page", "")
    fields["save_only"] = "0"
    for key in _SELECTS:
        if key == "enable_shortpreamble_an" and before.band_5.preamble is None:
            if page.options(key)[0][0] != "1":
                raise ValueError
            fields["h_" + key] = "1"
        fields[key] = fields["h_" + key]
    for key in _SWITCHES:
        enabled = page.switch(key)
        if key == "enable_ap":
            enabled = target.band_2_4.enabled
        elif key == "enable_ap_an":
            enabled = target.band_5.enabled
        fields["h_" + key] = "enable" if enabled else "disable"
        if enabled:
            value = page.field(key, "checkbox")
            if value != ("enable" if key.startswith("bridge_") else key):
                raise ValueError
            fields[key] = value
    return RadioForm(action=SecretStr("/" + action.lstrip("/")), body=SecretBytes(urlencode(fields).encode()))


async def apply_radio(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    request: WifiRequest,
    expected: AdvancedWireless,
    confirm: bool,
    wired: bool,
    accept_long_preamble: bool,
) -> AdvancedWireless:
    """Submit at most once and independently verify the stored Advanced Wireless preferences."""
    if confirm is not True or host != "10.0.0.1":
        raise RouterError("Explicit confirmation and the approved router are required.")
    target = radio_target(request, expected, wired, accept_long_preamble)
    origin = f"https://{host}"
    headers = {"Origin": origin, "Referer": origin + RADIO_PAGE, "Content-Type": "application/x-www-form-urlencoded"}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        try:
            response = await http.get(RADIO_PAGE, auth=None)
            if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                "basic "
            ):
                response = await http.get(RADIO_PAGE)
            if response.status_code != 200:
                raise ValueError
            form = encode_radio(response.content, expected, target)
        except (ValueError, IndexError, KeyError, etree.LxmlError, httpx.HTTPError):
            raise RouterError("Unrecognized advanced wireless form. No change submitted.") from None
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), headers=headers, content=form.body.get_secret_value())
    try:
        after = await Settings(host, username, password, verify).get_advanced_wireless()
    except RouterError:
        raise RouterError("Unknown radio outcome. Inspect the router before retrying.") from None
    if after != target:
        raise RouterError("Advanced wireless readback differs. Inspect the router before retrying.")
    return after
