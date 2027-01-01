"""Explicit local download of an opaque R6900v2 configuration archive."""

import hashlib
import os
from pathlib import Path
from typing import Final

import httpx
from lxml import etree
from pydantic import PositiveInt, SecretStr

from ._model import Record
from .display import Display
from .soap import RouterError

__all__ = ["BackupReceipt"]

BACKUP_PAGE: Final = "/BAK_backup.htm&todo=cfg_init"
BACKUP_DOWNLOAD: Final = "/setup.cgi?next_file=NETGEAR_R6900v2.cfg&todo=backup_config"
BACKUP_FILE: Final = "NETGEAR_R6900v2.cfg"
BACKUP_LIMIT: Final = 4 * 1024 * 1024


class BackupReceipt(Record):
    """Integrity metadata only. A successful download does not prove restorability."""

    size_bytes: PositiveInt
    sha256: str


def check_backup_page(document: bytes) -> None:
    """Require the exact reviewed download control without interpreting any scripts."""
    page = Display(document)
    (button,) = page.root.findall(".//input[@name='Backup']")
    if (
        page.root.find(".//base") is not None
        or button.get("type", "").lower() != "button"
        or button.get("disabled") is not None
        or button.get("onclick") != f"window.location.href = '{BACKUP_DOWNLOAD[1:]}';"
    ):
        raise ValueError


def _private_file(path: str, flags: int) -> int:
    """Apply the owner-only mode at file creation."""
    return os.open(path, flags | os.O_EXCL, 0o600)


def write_backup(destination: Path, data: bytes) -> BackupReceipt:
    """Exclusively create a private file and remove a partial file on write failure."""
    if not 1024 <= len(data) <= BACKUP_LIMIT or b"\x00" not in data or data.lstrip().startswith(b"<"):
        raise RouterError("Unrecognized configuration download.")
    receipt = BackupReceipt(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    try:
        with open(destination, "xb", opener=_private_file) as stream:
            try:
                if stream.write(data) != len(data):
                    raise OSError
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
    except OSError:
        raise RouterError("Backup needs a new file in a writable private directory.") from None
    return receipt


async def download_backup(
    host: str, username: str, password: SecretStr, verify: bool, destination: Path
) -> BackupReceipt:
    """Accept only the observed local redirect and bounded binary response."""
    if host != "10.0.0.1" or destination.suffix.lower() != ".cfg" or destination.exists() or destination.is_symlink():
        raise RouterError("Use the approved router and a new .cfg file.")
    origin = f"https://{host}"
    headers = {"Referer": origin + BACKUP_PAGE}
    async with httpx.AsyncClient(
        base_url=origin,
        auth=(username, password.get_secret_value()),
        verify=verify,
        trust_env=False,
        follow_redirects=False,
        timeout=30,
    ) as http:
        try:
            page = await http.get(BACKUP_PAGE, auth=None)
            if page.status_code == 401 and page.headers.get("www-authenticate", "").lower().startswith("basic "):
                page = await http.get(BACKUP_PAGE)
            if page.status_code != 200:
                raise ValueError
            check_backup_page(page.content)
            link = await http.get(BACKUP_DOWNLOAD, headers=headers)
            if link.status_code != 302 or link.headers.get("location") != BACKUP_FILE:
                raise ValueError
            async with http.stream("GET", "/" + BACKUP_FILE, headers=headers) as response:
                size = int(response.headers.get("content-length", "0"))
                if (
                    response.status_code != 200
                    or response.headers.get("content-type") != "application/"
                    or "content-encoding" in response.headers
                    or not 1024 <= size <= BACKUP_LIMIT
                ):
                    raise ValueError
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > size:
                        raise ValueError
                    data.extend(chunk)
                if len(data) != size:
                    raise ValueError
        except (httpx.HTTPError, ValueError, etree.LxmlError):
            raise RouterError("Backup download failed or did not match the reviewed firmware.") from None
    return write_backup(destination, bytes(data))
