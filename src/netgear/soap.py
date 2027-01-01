"""Authenticated HTTPS transport limited to reviewed SOAP actions."""

from secrets import token_hex
from typing import Final
from xml.sax.saxutils import escape

import httpx
from lxml import etree

# lxml's public factory returns this type. ElementBase is only for custom subclasses.
from lxml.etree import _Element  # pyright: ignore[reportPrivateUsage]
from pydantic import ValidationError

from ._responses import Action, Link, Response

__all__ = ["PATH", "Action", "InvalidXml", "RouterError", "Soap", "build_request", "decode_fields", "parse_response"]


class RouterError(Exception):
    """Router failure with a message safe for the CLI."""


class InvalidXml(RouterError):
    """The router returned a syntactically invalid XML document."""


PATH: Final[str] = "/soap/server_sa/"


def build_request(http: httpx.Client | httpx.AsyncClient, action: Action, session: str, fields: str) -> httpx.Request:
    """Build one SOAP envelope with the reviewed action and session ID."""
    service, method = action.value
    urn = f"urn:NETGEAR-ROUTER:service:{service}:1"
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Header><SessionID>{session}</SessionID></SOAP-ENV:Header>
<SOAP-ENV:Body>
<M1:{method} xmlns:M1="{urn}">
{fields}</M1:{method}>
</SOAP-ENV:Body>
</SOAP-ENV:Envelope>"""
    return http.build_request(
        "POST",
        PATH,
        content=body.encode(),
        headers={"SOAPAction": f"{urn}#{method}", "Content-Type": "multipart/form-data"},
    )


def parse_response(action: Action, content: bytes) -> _Element:
    """Validate the envelope and select the one response for the requested action."""
    method = action.value[1]
    try:
        root = etree.fromstring(
            content,
            parser=etree.XMLParser(resolve_entities=False, no_network=True, remove_comments=True, remove_pis=True),
        )
    except etree.XMLSyntaxError:
        raise InvalidXml(f"{method} returned invalid XML.") from None
    if root.getroottree().docinfo.internalDTD is not None:
        raise RouterError("Unexpected XML document type.")
    codes = root.findall(".//{*}ResponseCode")
    if len(codes) != 1 or codes[0].text not in ("0", "000", "0000") or root.find(".//{*}Fault") is not None:
        raise RouterError(f"Router rejected {method}. Check credentials and firmware.")
    if action is Action.LOGIN:
        return root
    results = root.findall(f".//{{*}}{method}Response")
    if len(results) != 1:
        raise RouterError(f"Expected one {method} response.")
    return results[0]


def decode_fields[T: Response](schema: type[T], node: _Element) -> T:
    """Validate one flat XML record and discard unsupported or sensitive fields."""
    aliases = {name.casefold(): name for name in schema.field_names()}
    values: dict[str, str] = {}
    for child in node:
        name = aliases.get(etree.QName(child).localname.casefold())
        if name is None:
            continue
        if name in values or len(child):
            raise RouterError("Ambiguous SOAP response field.")
        values[name] = child.text or ""
    try:
        return schema.model_validate(values)
    except ValidationError:
        raise RouterError(f"Invalid {schema.action.value[1]} response.") from None


class Soap:
    """Authenticated HTTPS transport for explicitly reviewed actions."""

    def __init__(self, host: str, verify: bool) -> None:
        """Create an isolated HTTPS client for the selected LAN host."""
        self._session = token_hex(10).upper()
        self._http = httpx.AsyncClient(
            base_url=f"https://{host}",
            verify=verify,
            trust_env=False,
            timeout=30,
            follow_redirects=False,
        )

    async def close(self) -> None:
        """Release the HTTP session and its router cookies."""
        await self._http.aclose()

    async def login(self, username: str, password: str) -> None:
        """Establish a SOAP session using administrator credentials."""
        await self._post(
            Action.LOGIN, f"<Username>{escape(username)}</Username>\n<Password>{escape(password)}</Password>\n"
        )
        if not self._http.cookies:
            raise RouterError("Router did not establish a login session.")

    async def read[T: Response](self, schema: type[T]) -> T:
        """Read one flat action into its declared response type."""
        if schema.action in (Action.LOGIN, Action.LINKS) or not self._http.cookies:
            raise RouterError("Expected a logged-in session and a flat read action.")
        return decode_fields(schema, await self._post(schema.action))

    async def links(self) -> tuple[Link, ...]:
        """Return validated device rows in router order."""
        if not self._http.cookies:
            raise RouterError("A logged-in session is required.")
        result = await self._post(Action.LINKS)
        tables = result.findall("{*}NewAttachDevice")
        if len(tables) != 1:
            raise RouterError("Expected one attached device table.")
        table = tables[0]
        if (table.text or "").strip() or any(
            etree.QName(row).localname != "Device" or (row.tail or "").strip() for row in table
        ):
            raise RouterError("Invalid device table.")
        return tuple(decode_fields(Link, row) for row in table)

    async def _post(self, action: Action, fields: str = "") -> _Element:
        """Return the single reviewed response element after envelope validation."""
        request = build_request(self._http, action, self._session, fields)
        try:
            response = await self._http.send(request)
            response.raise_for_status()
        except httpx.HTTPError:
            raise RouterError(f"{action.value[1]} HTTPS request failed. Check router access and TLS.") from None
        return parse_response(action, response.content)
