"""Read the local ReadySHARE HTTP index without authentication or file access."""

from ipaddress import IPv4Address
from typing import Literal

import httpx
from lxml import etree
from pydantic import Field

from ._model import Record

__all__ = ["ReadyShareStatus", "read_readyshare"]


class ReadyShareStatus(Record):
    """Guest HTTP evidence only. Physical USB detection and SMB access are separate."""

    state: Literal[
        "no_shares",
        "share_unavailable",
        "index_available",
        "access_restricted",
        "unexpected",
        "unreachable",
    ]
    http_status: int | None = Field(description="HTTP status, absent on connection failure.")


async def read_readyshare(address: IPv4Address) -> ReadyShareStatus:
    """Read only the LAN share index and return a classification without names or contents."""
    if not address.is_private or address.is_loopback or address.is_unspecified:
        raise ValueError("Expected a private LAN address.")
    try:
        async with (
            httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=6) as client,
            client.stream(
                "GET",
                f"http://{address}/shares/",
                headers={"Host": "readyshare.routerlogin.net", "Accept-Encoding": "identity"},
            ) as response,
        ):
            code = response.status_code
            if code in (401, 403):
                return ReadyShareStatus(state="access_restricted", http_status=code)
            unknown = ReadyShareStatus(state="unexpected", http_status=code)
            if code not in (200, 503) or response.headers.get("content-encoding", "identity") != "identity":
                return unknown
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > 262144:
                    return unknown
                data.extend(chunk)
    except httpx.HTTPError:
        return ReadyShareStatus(state="unreachable", http_status=None)
    if not data.strip():
        return unknown
    root = etree.fromstring(bytes(data), parser=etree.HTMLParser(no_network=True))
    if root is None:
        return unknown
    headings = {" ".join((el.text or "").split()).casefold() for el in root.iter("title", "h1")}
    if code == 503 and "503 no shares available" in headings:
        return ReadyShareStatus(state="no_shares", http_status=code)
    if code == 503 and "503 the share is not available" in headings:
        return ReadyShareStatus(state="share_unavailable", http_status=code)
    if code == 200 and headings.intersection({"index of /shares/", "index of /shares"}):
        return ReadyShareStatus(state="index_available", http_status=code)
    return unknown
