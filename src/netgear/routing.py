"""Static routes visible in the R6900v2 Advanced Setup list."""

from ipaddress import IPv4Address

from lxml import etree
from pydantic import Field, SecretStr

from ._model import Record
from .home import fetch_document
from .soap import RouterError

__all__ = ["Routing", "StaticRoute", "parse_routes"]


class StaticRoute(Record):
    """Display fields only. No subnet prefix or metric is inferred."""

    active: bool
    name: str = Field(min_length=1, pattern=r"^[^\x00-\x1f\x7f]+$")
    destination: IPv4Address
    gateway: IPv4Address


def parse_routes(document: bytes) -> list[StaticRoute]:
    """Require one recognizable table and reject unsupported row formats."""
    try:
        root = etree.fromstring(document, etree.HTMLParser(no_network=True, encoding="utf-8"))
        if root is None or b"</html>" not in document.lower():
            raise ValueError
        for button in ("Add", "Edit", "Delete"):
            if len(root.findall(f".//input[@type='button'][@name='{button}']")) != 1:
                raise ValueError
        result: list[StaticRoute] | None = None
        for table in root.iter("table"):
            if table.find(".//table") is not None:
                continue
            rows = table.findall(".//tr")
            if not rows:
                continue
            header = ["".join(str(t) for t in cell.itertext()).strip() for cell in rows[0].findall("td")]
            if header != ["", "#", "Active", "Name", "Destination", "Gateway"]:
                continue
            if result is not None or table.find(".//script") is not None:
                raise ValueError
            result = []
            for row in rows[1:]:
                cells = ["".join(str(t) for t in cell.itertext()).strip() for cell in row.findall("td")]
                _, number, active, name, destination, gateway = cells
                if not number.isdecimal():
                    raise ValueError
                result.append(
                    StaticRoute(
                        active={"yes": True, "no": False}[active.lower()],
                        name=name,
                        destination=IPv4Address(destination),
                        gateway=IPv4Address(gateway),
                    )
                )
        if result is None:
            raise ValueError
        return result
    except (KeyError, ValueError, etree.LxmlError):
        raise RouterError("Invalid static route table.") from None


class Routing:
    """Read the configured routes from the approved display only."""

    def __init__(self, host: str, username: str, password: SecretStr, verify: bool) -> None:
        """Bind the approved display reader to one router and TLS policy."""
        self._host = host
        self._username = username
        self._password = password
        self._verify = verify

    async def list_static_routes(self) -> list[StaticRoute]:
        """Read the route summaries without opening their editors."""
        return parse_routes(
            await fetch_document(
                self._host,
                self._username,
                self._password.get_secret_value(),
                "/STR_routes.htm&todo=cfg_init",
                self._verify,
            )
        )
