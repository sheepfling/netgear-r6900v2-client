"""Single-attempt, explicitly confirmed R6900v2 maintenance submissions."""

import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Final, Literal, Self
from urllib.parse import urlencode

import httpx
from lxml import etree
from pydantic import Field, SecretBytes, SecretStr, model_validator

from ._model import Record
from .administration import DdnsStatus, parse_ddns
from .backup import BACKUP_FILE, BACKUP_LIMIT, BACKUP_PAGE, BackupReceipt
from .display import Display
from .soap import RouterError

__all__ = ["DdnsAccount", "DdnsChange", "MaintenanceSubmission"]

REBOOT_PAGE: Final = "/RST_status.htm&todo=cfg_init"
DDNS_PAGE: Final = "/DNS_ddns.htm&todo=cfg_init"


class DdnsAccount(Record):
    """Existing provider account. Keep registration details out of exports."""

    hostname: str = Field(
        max_length=253,
        pattern=r"^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$",
        repr=False,
        exclude=True,
    )
    username: SecretStr = Field(min_length=1, max_length=64, repr=False, exclude=True)
    password: SecretStr = Field(min_length=1, max_length=64, repr=False, exclude=True)


class DdnsChange(Record):
    """Enable an existing account or turn off the currently selected provider."""

    provider: Literal["dyndns", "no_ip"]
    enabled: bool = Field(strict=True)
    account: DdnsAccount | None = Field(default=None, repr=False, exclude=True)

    @model_validator(mode="after")
    def require_account(self) -> Self:
        """Disallow ambiguous updates and accidental credential replacement on disable."""
        if self.enabled != (self.account is not None):
            raise ValueError("Supply the complete account only when enabling DDNS.")
        return self


class MaintenanceSubmission(Record):
    """An HTTP response is not proof that the router restarted or accepted an archive."""

    operation: Literal["restore", "reboot"]
    http_status: int
    verification: Literal["pending"] = "pending"


def read_archive(path: Path, receipt: BackupReceipt) -> SecretBytes:
    """Validate the same bounded private file bytes that will be sent."""
    try:
        if path.suffix.lower() != ".cfg" or not path.is_file() or path.is_symlink():
            raise ValueError
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError
            data = stream.read(BACKUP_LIMIT + 1)
        if (
            not 1024 <= len(data) <= BACKUP_LIMIT
            or b"\0" not in data
            or data.lstrip().startswith(b"<")
            or len(data) != receipt.size_bytes
            or hashlib.sha256(data).hexdigest() != receipt.sha256
        ):
            raise ValueError
        return SecretBytes(data)
    except (ValueError, OSError, AttributeError):
        raise RouterError("Restore requires a private native archive matching its receipt.") from None


def maintenance_form(document: bytes, page_path: str) -> tuple[Display, SecretStr]:
    """Accept only the reviewed named form and local action for this operation."""
    page = Display(document)
    if page.root.find(".//base") is not None:
        raise ValueError
    restore = page_path == BACKUP_PAGE
    (form,) = page.root.findall(".//form[@name='restorefile']" if restore else ".//form")
    action = str(form.get("action", ""))
    target = "restore_config" if restore else "setup"
    if form.get("method", "").upper() != "POST" or not re.fullmatch(rf"/?{target}\.cgi\?id=[a-zA-Z0-9]{{16}}", action):
        raise ValueError
    page.root = form
    if restore:
        if (
            form.get("enctype") != "multipart/form-data"
            or page.field("mtenRestoreCfg", "file")
            or page.field("Restore", "submit") != " Restore "
            or len(form.findall(".//input")) != 2
        ):
            raise ValueError
    elif page_path == REBOOT_PAGE:
        if (
            page.field("todo") != "reboot"
            or page.field("this_file") != "RST_status.htm"
            or page.field("Reboot", "submit") != "Reboot"
            or len(form.findall(".//input")) != 3
        ):
            raise ValueError
    elif page_path == DDNS_PAGE:
        if (
            page.field("todo") != "save"
            or page.field("this_file") != "DNS_ddns.htm"
            or page.field("next_file") != "DNS_ddns.htm"
            or page.field("Apply", "submit") != "Apply"
        ):
            raise ValueError
    else:
        raise ValueError
    for control in form.iter("input", "select"):
        if control.get("disabled") is not None and control.get("name") != "sysDNSPeanuthullHost":
            raise ValueError
    return page, SecretStr("/" + action.lstrip("/"))


def ddns_body(page: Display, change: DdnsChange, expected: DdnsStatus) -> SecretBytes:
    """Preserve unrelated controls and replace only the selected account."""
    if change.provider not in expected.available_providers or (
        not change.enabled and (not expected.enabled or expected.provider != change.provider)
    ):
        raise RouterError("Check the current DDNS provider before changing it.")
    code = "dyndns" if change.provider == "dyndns" else "noipdns"
    fields = {
        "todo": "save",
        "this_file": "DNS_ddns.htm",
        "next_file": "DNS_ddns.htm",
        "SID": page.field("SID"),
        "h_sysDNSActive": "enable" if change.enabled else "disable",
        "h_sysDNSProviderlist": code,
        "sysDNSProviderlist": code,
    }
    for flag in ("h_sysDNSWildCard", "h_sysDNS3322WildCard"):
        fields[flag] = page.field(flag)
    for prefix in ("sysDNS", "sysNOIPDNS", "sysDNS3322", "sysDNSPeanuthull"):
        for suffix in ("Host", "User", "Password"):
            key = prefix + suffix
            if key != "sysDNSPeanuthullHost":
                fields[key] = page.field(key, "password" if suffix == "Password" else "text")
    if change.account:
        prefix = "sysDNS" if change.provider == "dyndns" else "sysNOIPDNS"
        fields["sysDNSActive"] = page.field("sysDNSActive", "checkbox")
        fields[prefix + "Host"] = change.account.hostname
        fields[prefix + "User"] = change.account.username.get_secret_value()
        fields[prefix + "Password"] = change.account.password.get_secret_value()
    return SecretBytes(urlencode(fields).encode("ascii"))


async def maintenance_page(http: httpx.AsyncClient, path: str) -> bytes:
    """Obtain a fresh session form over HTTPS without following redirects."""
    response = await http.get(path, auth=None)
    if response.status_code == 401 and response.headers.get("www-authenticate", "").lower().startswith("basic "):
        response = await http.get(path)
    if response.status_code != 200:
        raise ValueError
    return response.content


async def check_restore_form(host: str, username: str, password: SecretStr, verify: bool) -> None:
    """Inspect the current restore form without receiving any local backup material."""
    if host != "10.0.0.1":
        raise RouterError("Restore checks require the approved router.")
    async with httpx.AsyncClient(
        base_url=f"https://{host}",
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=30,
    ) as http:
        try:
            document = await maintenance_page(http, BACKUP_PAGE)
            maintenance_form(document, BACKUP_PAGE)
        except (httpx.HTTPError, etree.LxmlError, ValueError):
            raise RouterError("Unable to validate the restore form. No upload attempted.") from None


async def submit_maintenance(
    host: str,
    username: str,
    password: SecretStr,
    verify: bool,
    *,
    reboot: bool = False,
    archive: SecretBytes | None = None,
    change: DdnsChange | None = None,
    expected: DdnsStatus | None = None,
) -> int:
    """Issue exactly one POST after validating the matching form. Never replay an ambiguous result."""
    if host != "10.0.0.1" or sum((archive is not None, change is not None, reboot is True)) != 1:
        raise RouterError("Select a single approved maintenance operation.")
    path = BACKUP_PAGE if archive is not None else DDNS_PAGE if change is not None else REBOOT_PAGE
    origin = f"https://{host}"
    headers = {"Origin": origin, "Referer": origin + path}
    async with httpx.AsyncClient(
        base_url=origin,
        verify=verify,
        auth=(username, password.get_secret_value()),
        trust_env=False,
        follow_redirects=False,
        timeout=45,
    ) as http:
        try:
            document = await maintenance_page(http, path)
            page, action = maintenance_form(document, path)
            body = b"Reboot=Reboot&todo=reboot&this_file=RST_status.htm"
            if change is not None:
                if expected is None or parse_ddns(document) != expected:
                    raise RouterError("DDNS status changed. Refresh before continuing.")
                body = ddns_body(page, change, expected).get_secret_value()
        except (httpx.HTTPError, etree.LxmlError, ValueError, KeyError):
            raise RouterError("Unrecognized maintenance form. Nothing submitted.") from None
        try:
            if archive is not None:
                response = await http.post(
                    action.get_secret_value(),
                    headers=headers,
                    data={"Restore": " Restore "},
                    files={"mtenRestoreCfg": (BACKUP_FILE, archive.get_secret_value(), "application/octet-stream")},
                )
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                response = await http.post(action.get_secret_value(), headers=headers, content=body)
            if response.status_code not in (200, 202, 302, 303):
                raise ValueError
            return response.status_code
        except (httpx.HTTPError, ValueError):
            raise RouterError("Unknown submission outcome. Verify manually before retrying.") from None
