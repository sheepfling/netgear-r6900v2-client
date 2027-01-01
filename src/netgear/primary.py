"""Guarded single-field changes on the observed US dual-band WPA2 form."""

import hmac
import re
import secrets
from contextlib import suppress
from typing import Final, Literal
from urllib.parse import parse_qsl, urlencode

import httpx
from lxml import etree
from pydantic import Field, SecretBytes, SecretStr, field_validator

from ._model import Record
from ._network import Channel5, Channel24
from .display import Display
from .rotation import validate_wifi_key
from .soap import RouterError
from .wifi_plan import WifiRequest
from .wireless import PrimarySettings, parse_primary

__all__ = ["PrimarySnapshot", "SsidChange"]

PRIMARY_PAGE: Final = "/WLG_dualband_idx.htm&todo=cfg_init"
LOW_PAGE: Final = "/WLG_2g_wireless2.htm&todo=wifi_primary_init"
HIGH_PAGE: Final = "/WLG_5g_wireless2.htm&todo=wifi_primary_init"
_PROCESS_KEY: Final = secrets.token_bytes(32)
_LOW: Final[tuple[Channel24, ...]] = ("Auto", *range(1, 12))
_HIGH: Final[tuple[Channel5, ...]] = ("Auto", 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 149, 153, 157, 161)
_DFS: Final = (52, 56, 60, 64, 100, 104, 108, 112)
# Fixed form values identify the reviewed profile. Never send a default for a missing field.
_FIXED: Final = {
    "h_ssid_class": "primary",
    "tempSetting": "0",
    "tempRegion": "11",
    "setRegion": "11",
    "only_mode": "0",
    "warn_wpawpa2": "0",
    "warn_none_security": "0",
    "warn_wep_conflict_wps": "0",
    "warn_8021x_conflict_wps": "0",
    "h_WRegion": "United States",
    "h_opmode": "300",
    "h_opmode_an": "450",
    "h_wifi_badge_led_enable": "",
    "h_wds": "disable",
    "h_wds_enable_an": "disable",
    "show_wps_alert": "0",
    "wifi_smart_connect_enable": "",
    "todo": "save",
    "load_2g_frame": "",
    "load_5g_frame": "",
    "this_file": "WLG_dualband_idx.htm",
    "next_file": "WLG_dualband_idx.htm",
    **{
        key + suffix: value
        for suffix in ("", "_an")
        for key, value in (
            ("h_ssidSelect", "1"),
            ("h_enable_ap", "enable"),
            ("h_wire_iso", "disable"),
            ("h_security_type", "WPA2-PSK"),
            ("h_authAlgm", "3"),
            ("h_wepenc", "0"),
            ("h_wep_key_no", "1"),
            ("h_wpae_mode", "3"),
            ("KEY1", ""),
            ("KEY2", ""),
            ("KEY3", ""),
            ("KEY4", ""),
            ("radiusServer", ""),
            ("radius_rekey_secs", "3600"),
            ("textWpaeRadiusPort", "1812"),
            ("textWpaeRadiusSecret", ""),
        )
    },
}
_VARIABLE: Final = (
    "ssid",
    "ssid_an",
    "passphrase",
    "passphrase_an",
    "h_w_channel",
    "h_w_channel_an",
    "h_ssid_bc",
    "h_ssid_bc_an",
    "h_enable_bss_coexist",
    "h_allow_access",
    "h_allow_access_an",
    "SID",
)


class PrimarySnapshot(Record):
    """Same-process precondition for the observed US 600/1300 Mbps profile."""

    settings: PrimarySettings
    region: Literal["United States"] = "United States"
    channels_2_4: tuple[Channel24, ...] = _LOW
    channels_5: tuple[Channel5, ...] = _HIGH
    dfs_channels: tuple[int, ...] = _DFS
    revision: SecretBytes = Field(exclude=True, repr=False)


class SsidChange(Record):
    """A single private SSID on the reviewed dual-band profile."""

    band: Literal["2.4", "5"]
    ssid: SecretStr = Field(exclude=True, repr=False, min_length=1, max_length=32)

    @field_validator("ssid")
    @classmethod
    def validate_name(cls, value: SecretStr) -> SecretStr:
        """Limit names to printable ASCII without leading or trailing spaces."""
        name = value.get_secret_value()
        if not re.fullmatch(r"[ -~]{1,32}", name) or name != name.strip():
            raise ValueError("Expected 1 to 32 printable ASCII characters without edge whitespace.")
        return value


class PrimaryChange(Record):
    """One reviewed field with a private replacement value."""

    name: Literal["ssid", "ssid_an", "h_w_channel", "h_w_channel_an", "passphrase", "passphrase_an"]
    value: SecretStr = Field(exclude=True, repr=False)


class PrimaryForm(Record):
    """Transient form with masked transport data and a public snapshot."""

    snapshot: PrimarySnapshot
    action: SecretStr = Field(exclude=True, repr=False)
    body: SecretBytes = Field(exclude=True, repr=False)


def primary_revision(body: bytes) -> SecretBytes:
    """Bind all saved fields except the session identifier to this process."""
    stable = urlencode(sorted((k, v) for k, v in parse_qsl(body.decode(), keep_blank_values=True) if k != "SID"))
    return SecretBytes(hmac.digest(_PROCESS_KEY, stable.encode(), "sha256"))


def primary_form(parent: bytes, low: bytes, high: bytes) -> PrimaryForm:
    """Check the parent and both frames before reconstructing the browser's save payload."""
    settings = parse_primary(low, high)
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
    names = [node.get("name") for node in form.iter("input", "select", "textarea", "button")]
    reviewed = {*_FIXED, *_VARIABLE, "Apply", "Cancel", "enable_smart_connect"}
    if set(names) != reviewed or len(names) != len(reviewed) or form.find(".//input[@disabled]") is not None:
        raise ValueError
    (apply,) = form.findall(".//input[@name='Apply']")
    page.field("Cancel", "reset")
    page.field("enable_smart_connect", "checkbox")
    if (
        apply.get("type") != "button"
        or apply.get("onclick") != "return checkData();"
        or form.find(".//input[@name='enable_smart_connect'][@checked]") is not None
    ):
        raise ValueError
    fields = {name: page.field(name) for name in (*_FIXED, *_VARIABLE)}
    if any(fields[k] != v for k, v in _FIXED.items()) or any(not re.fullmatch(r"[ -~]*", v) for v in fields.values()):
        raise ValueError
    for suffix, source, frame_name, path in (
        ("", low, "wl2gsetting", LOW_PAGE),
        ("_an", high, "wl5gsetting", HIGH_PAGE),
    ):
        (frame,) = form.findall(f".//iframe[@name='{frame_name}']")
        if frame.get("src") != path[1:]:
            raise ValueError
        band = Display(source)
        for key in ("ssid", "passphrase"):
            name = key + suffix
            if not fields[name] or fields[name] != band.field(name, "text"):
                raise ValueError
        if not fields["passphrase" + suffix].strip("*") or len(fields["ssid" + suffix]) > 32:
            raise ValueError
        for control in ("ssid", "passphrase", "w_channel"):
            if band.root.find(f".//*[@name='{control}{suffix}'][@disabled]") is not None:
                raise ValueError
        validate_wifi_key(SecretStr(fields["passphrase" + suffix]))
        for key in ("h_ssidSelect", "h_security_type", "h_ssid_bc", "h_w_channel", "h_opmode", "h_allow_access"):
            name = key + suffix
            if fields[name] != band.field(name):
                raise ValueError
        if fields["h_allow_access" + suffix] not in ("enable", "disable"):
            raise ValueError
    if (
        Display(low).field("h_enable_bss_coexist") != fields["h_enable_bss_coexist"]
        or Display(high).field("dfs_ch_enable") != "1"
        or settings.band_2_4.channel not in _LOW
        or settings.band_5.channel not in _HIGH
    ):
        raise ValueError
    fields["load_2g_frame"] = "WLG_2g_wireless2.htm"
    fields["load_5g_frame"] = "WLG_5g_wireless2.htm"
    body = urlencode(fields).encode()
    return PrimaryForm(
        snapshot=PrimarySnapshot(settings=settings, revision=primary_revision(body)),
        action=SecretStr("/" + action.lstrip("/")),
        body=SecretBytes(body),
    )


def primary_change(request: WifiRequest | SsidChange, key: SecretStr | None) -> PrimaryChange:
    """Return the single allowed form field and its masked replacement."""
    if isinstance(request, SsidChange):
        if key is not None:
            raise RouterError("Rename a network separately from rotating its key.")
        return PrimaryChange(name="ssid" if request.band == "2.4" else "ssid_an", value=request.ssid)
    if (
        any(v is not None for v in (request.smart_connect, request.radio_2_4, request.radio_5))
        or sum(v is not None for v in (request.rotate_password, request.channel_2_4, request.channel_5)) != 1
    ):
        raise RouterError("Choose one primary channel or one password rotation.")
    if request.rotate_password is not None:
        if request.rotate_password not in ("2.4", "5") or key is None:
            raise RouterError("Supply a new key for exactly one band.")
        validate_wifi_key(key)
        if not key.get_secret_value().strip("*"):
            raise RouterError("Choose a key distinguishable from a masked password.")
        return PrimaryChange(name="passphrase" if request.rotate_password == "2.4" else "passphrase_an", value=key)
    if key is not None:
        raise RouterError("A channel change cannot include a password.")
    high = request.channel_5 is not None
    channel = request.channel_5 if high else request.channel_2_4
    if channel not in (_HIGH if high else _LOW) or channel in _DFS or (channel != "Auto" and type(channel) is not int):
        raise RouterError("Use Auto or a reviewed non-DFS channel for this band.")
    return PrimaryChange(
        name="h_w_channel_an" if high else "h_w_channel", value=SecretStr("0" if channel == "Auto" else str(channel))
    )


def encode_primary(form: PrimaryForm, change: PrimaryChange) -> SecretBytes:
    """Replace one value in the fresh, reviewed form without logging its contents."""
    name, value = change.name, change.value
    fields = dict(parse_qsl(form.body.get_secret_value().decode(), keep_blank_values=True))
    if fields[name] == value.get_secret_value():
        raise RouterError("The requested primary preference is already configured.")
    fields[name] = value.get_secret_value()
    return SecretBytes(urlencode(fields).encode())


async def read_primary_form(http: httpx.AsyncClient) -> PrimaryForm:
    """Read the three reviewed documents in browser order."""
    documents: list[bytes] = []
    try:
        for path in (PRIMARY_PAGE, LOW_PAGE, HIGH_PAGE):
            response = await http.get(path, auth=None)
            if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith(
                "basic "
            ):
                response = await http.get(path)
            if response.status_code != 200:
                raise ValueError
            documents.append(response.content)
        return primary_form(*documents)
    except (ValueError, KeyError, IndexError, etree.LxmlError, httpx.HTTPError):
        raise RouterError("Unsupported or inconsistent primary Wi-Fi profile.") from None


async def primary_snapshot(host: str, username: str, password: SecretStr, verify: bool) -> PrimarySnapshot:
    """Read the profile and issue a private precondition without retaining the form."""
    if host != "10.0.0.1":
        raise RouterError("Primary management requires the approved router.")
    async with httpx.AsyncClient(
        base_url=f"https://{host}",
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
    ) as http:
        return (await read_primary_form(http)).snapshot


async def apply_primary(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    request: WifiRequest | SsidChange,
    expected: PrimarySnapshot,
    key: SecretStr | None,
    confirm: bool,
    wired: bool,
) -> PrimarySnapshot:
    """Send one save and verify both profiles, including their private fields, on a fresh session."""
    if host != "10.0.0.1" or confirm is not True or wired is not True:
        raise RouterError("Explicit confirmation, wired access and the approved router are required.")
    change = primary_change(request, key)
    origin = f"https://{host}"
    headers = {"Origin": origin, "Referer": origin + PRIMARY_PAGE, "Content-Type": "application/x-www-form-urlencoded"}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=40,
    ) as http:
        form = await read_primary_form(http)
        if form.snapshot != expected:
            raise RouterError("Primary Wi-Fi settings changed. Refresh before continuing.")
        body = encode_primary(form, change).get_secret_value()
        target = primary_revision(body)
        with suppress(httpx.HTTPError):
            await http.post(form.action.get_secret_value(), headers=headers, content=body)
    try:
        after = await primary_snapshot(host, username, password, verify)
    except RouterError:
        raise RouterError("Unknown Wi-Fi outcome. Inspect the router before retrying.") from None
    if after.revision != target:
        raise RouterError("Primary Wi-Fi readback differs. Inspect the router before retrying.")
    return after
