"""One-band guest settings with private dual-frame preconditions and independent verification."""

import re
from contextlib import suppress
from typing import Final, Literal, Self
from urllib.parse import parse_qsl, urlencode

import httpx
from lxml import etree
from pydantic import Field, SecretBytes, SecretStr, StrictBool, model_validator

from ._model import Record
from .display import Display
from .primary import SsidChange, primary_revision
from .rotation import validate_wifi_key
from .soap import RouterError
from .wireless import GuestSettings, parse_guest

__all__ = ["GuestChange", "GuestSnapshot"]

GUEST_PAGE: Final = "/WLG_dualband_guest_idx.htm&todo=cfg_init"
GUEST_LOW: Final = "/WLG_2g_wireless3.htm&todo=wifi_guest_init"
GUEST_HIGH: Final = "/WLG_5g_wireless3.htm&todo=wifi_guest_init"


class GuestChange(Record):
    """Keep omitted fields. A new key selects WPA2-Personal."""

    band: Literal["2.4", "5"]
    enabled: StrictBool | None = None
    broadcast: StrictBool | None = None
    allow_local_access: StrictBool | None = None
    ssid: SecretStr | None = Field(default=None, repr=False, exclude=True)
    password: SecretStr | None = Field(default=None, repr=False, exclude=True)

    @model_validator(mode="after")
    def validate_inputs(self) -> Self:
        """Reject empty changes, invalid names and unsupported keys."""
        if all(v is None for v in (self.enabled, self.broadcast, self.allow_local_access, self.ssid, self.password)):
            raise ValueError("Select at least one guest setting.")
        if self.ssid is not None:
            SsidChange(band=self.band, ssid=self.ssid)
        if self.password is not None:
            validate_wifi_key(self.password)
            if not self.password.get_secret_value().strip("*"):
                raise ValueError("Choose an unmasked key.")
        return self


class GuestSnapshot(Record):
    """Public guest preferences with a process-local check over both private profiles."""

    settings: GuestSettings
    revision: SecretBytes = Field(exclude=True, repr=False)


class GuestForm(Record):
    """Ephemeral authenticated guest editor state."""

    action: SecretStr = Field(exclude=True, repr=False)
    body: SecretBytes = Field(exclude=True, repr=False)
    snapshot: GuestSnapshot


def guest_form(parent: bytes, low: bytes, high: bytes) -> GuestForm:
    """Confirm both frames agree with the parent and retain only the reviewed profile."""
    settings = parse_guest(low, high)
    page = Display(parent)
    (form,) = page.root.findall(".//form")
    action = str(form.get("action", ""))
    if (
        page.root.find(".//base") is not None
        or form.get("method", "").upper() != "POST"
        or not re.fullmatch(r"/?setup\.cgi\?id=[A-Za-z0-9]{16}", action)
    ):
        raise ValueError
    page.root = form
    fixed = {
        "h_ssid_class": "guest",
        "tempSetting": "0",
        "tempRegion": "11",
        "setRegion": "11",
        "only_mode": "0",
        "show_wps_alert": "0",
        "warn_wpawpa2": "0",
        "warn_none_security": "0",
        "warn_wep_conflict_wps": "0",
        "warn_8021x_conflict_wps": "0",
        "h_wds_enable": "disable",
        "h_wds_enable_an": "disable",
        "todo": "save",
        "this_file": "WLG_dualband_guest_idx.htm",
        "next_file": "WLG_dualband_guest_idx.htm",
        "load_2g_frame": "",
        "load_5g_frame": "",
    }
    fields = {"SID": page.field("SID")}
    if page.field("Apply", "submit") != "Apply" or any(node.get("disabled") is None for node in form.iter("select")):
        raise ValueError
    for suffix, doc, path, frame in (("", low, GUEST_LOW, "wl2gsetting"), ("_an", high, GUEST_HIGH, "wl5gsetting")):
        band = Display(doc)
        (child,) = form.findall(f".//iframe[@name='{frame}']")
        if child.get("src") != path[1:]:
            raise ValueError
        for name in (
            "h_ssidSelect",
            "h_enable_ap",
            "h_ssid_bc",
            "h_allow_access",
            "ssid",
            "h_security_type",
            "h_w_channel",
            "h_opmode",
        ):
            key = name + suffix
            source = {"h_enable_ap": "h_enable_bssid", "h_ssid_bc": "h_enable_ssid_bc"}.get(name, name) + suffix
            fields[key] = page.field(key)
            if fields[key] != band.field(source, "text" if name == "ssid" else "hidden"):
                raise ValueError
        for name in (
            "KEY1",
            "KEY2",
            "KEY3",
            "KEY4",
            "radiusServer",
            "radius_rekey_secs",
            "textWpaeRadiusPort",
            "textWpaeRadiusSecret",
        ):
            fixed[name + suffix] = ""
        for name, value in (("h_authAlgm", "3"), ("h_wepenc", "0"), ("h_wep_key_no", "1"), ("h_wpae_mode", "0")):
            fixed[name + suffix] = value
        mode = fields["h_security_type" + suffix]
        key = "passphrase" + suffix
        fields[key] = page.field(key)
        if mode == "WPA2-PSK":
            if fields[key] != band.field(key, "text") or not fields[key].strip("*"):
                raise ValueError
            validate_wifi_key(SecretStr(fields[key]))
        elif mode != "Disable" or fields[key]:
            raise ValueError
    for name, value in fixed.items():
        if page.field(name) != value:
            raise ValueError
        fields[name] = value
    names = [e.get("name") for e in form.iter("input")]
    if (
        len(names) != len(fields) + 2
        or set(names) != set(fields) | {"Apply", "Cancel"}
        or form.find(".//input[@disabled]") is not None
    ):
        raise ValueError
    fields["load_2g_frame"] = "WLG_2g_wireless3.htm"
    fields["load_5g_frame"] = "WLG_5g_wireless3.htm"
    body = urlencode(fields).encode()
    return GuestForm(
        action=SecretStr("/" + action.lstrip("/")),
        body=SecretBytes(body),
        snapshot=GuestSnapshot(settings=settings, revision=primary_revision(body)),
    )


def guest_body(form: GuestForm, change: GuestChange) -> SecretBytes:
    """Encode only the requested band and prevent activation without WPA2."""
    fields = dict(parse_qsl(form.body.get_secret_value().decode(), keep_blank_values=True))
    suffix = "" if change.band == "2.4" else "_an"
    for name, value in (
        ("h_enable_ap", change.enabled),
        ("h_ssid_bc", change.broadcast),
        ("h_allow_access", change.allow_local_access),
    ):
        if value is not None:
            fields[name + suffix] = "enable" if value else "disable"
    if change.ssid is not None:
        fields["ssid" + suffix] = change.ssid.get_secret_value()
    if change.password is not None:
        fields["passphrase" + suffix] = change.password.get_secret_value()
        fields["h_security_type" + suffix] = "WPA2-PSK"
    if (
        change.enabled is True
        and fields["h_allow_access" + suffix] == "enable"
        and change.allow_local_access is not True
    ):
        raise RouterError("Choose guest LAN access explicitly before enabling this profile.")
    if fields["h_enable_ap" + suffix] == "enable" and fields["h_security_type" + suffix] != "WPA2-PSK":
        raise RouterError("Supply a WPA2 key before enabling this guest network.")
    body = urlencode(fields).encode()
    if primary_revision(body) == form.snapshot.revision:
        raise RouterError("Guest preferences are unchanged.")
    return SecretBytes(body)


async def read_guest_form(http: httpx.AsyncClient) -> GuestForm:
    """Read only the reviewed parent and two guest frames."""
    docs: list[bytes] = []
    try:
        for path in (GUEST_PAGE, GUEST_LOW, GUEST_HIGH):
            response = await http.get(path, auth=None)
            if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                "basic "
            ):
                response = await http.get(path)
            if response.status_code != 200:
                raise ValueError
            docs.append(response.content)
        return guest_form(*docs)
    except (httpx.HTTPError, ValueError, etree.LxmlError, KeyError):
        raise RouterError("Unrecognized guest profile. Check the router before proceeding.") from None


async def guest_profile(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    *,
    change: GuestChange | None = None,
    expected: GuestSnapshot | None = None,
    confirm: bool = False,
    wired: bool = False,
) -> GuestSnapshot:
    """Read the guest snapshot or submit a confirmed change and verify all fields."""
    if host != "10.0.0.1" or (change is not None and (confirm is not True or wired is not True or expected is None)):
        raise RouterError("Use the approved router. Changes require a snapshot, confirmation and wired access.")
    origin = f"https://{host}"
    async with httpx.AsyncClient(
        base_url=origin,
        auth=(username, password.get_secret_value()),
        verify=verify,
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        form = await read_guest_form(http)
        if change is None:
            return form.snapshot
        if form.snapshot != expected:
            raise RouterError("Guest preferences changed. Refresh before continuing.")
        body = guest_body(form, change).get_secret_value()
        headers = {
            "Origin": origin,
            "Referer": origin + GUEST_PAGE,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), content=body, headers=headers)
    after = await guest_profile(host, username, password, verify)
    if after.revision != primary_revision(body):
        raise RouterError("Guest readback differs. Inspect the router before retrying.")
    return after
